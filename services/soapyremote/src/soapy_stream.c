/* SPDX-License-Identifier: MIT */
/*
 * High-throughput SoapyRemote streaming engine for w1700k-soapyremote.
 *
 * Implements upstream pothosware/SoapyRemote StreamDatagramHeader (24B big-endian),
 * windowed flow-control ACK handling, NAT-safe peer address learning, sendmmsg()
 * batching, NEON/SSE2/SWAR format conversion, TCP stream mode, and Fast-path 1
 * kernel export.c offload with automatic fallback.
 */
#define _GNU_SOURCE
#include "soapy_stream.h"
#define DDC_DECIM_IMPLEMENTATION
#include "ddc_decim.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sched.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static void set_err(char *buf, size_t cap, const char *fmt, ...)
{
	va_list ap;

	if (!buf || cap == 0)
		return;
	va_start(ap, fmt);
	vsnprintf(buf, cap, fmt, ap);
	va_end(ap);
}

static inline void put_be32(uint8_t *dst, uint32_t v)
{
	dst[0] = (uint8_t)(v >> 24);
	dst[1] = (uint8_t)(v >> 16);
	dst[2] = (uint8_t)(v >> 8);
	dst[3] = (uint8_t)v;
}

static inline void put_be64(uint8_t *dst, uint64_t v)
{
	put_be32(dst, (uint32_t)(v >> 32));
	put_be32(dst + 4, (uint32_t)v);
}

static inline uint32_t get_be32(const uint8_t *src)
{
	return ((uint32_t)src[0] << 24) | ((uint32_t)src[1] << 16) |
	       ((uint32_t)src[2] << 8) | (uint32_t)src[3];
}

static inline int64_t now_monotonic_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

static void write_dgram_hdr(uint8_t dst[SOAPY_REMOTE_DGRAM_HDR_BYTES],
			    uint32_t bytes, uint32_t seq, uint32_t elems,
			    int32_t flags, int64_t time_ns)
{
	put_be32(dst + 0, bytes);
	put_be32(dst + 4, seq);
	put_be32(dst + 8, elems);
	put_be32(dst + 12, (uint32_t)flags);
	put_be64(dst + 16, (uint64_t)time_ns);
}

static void tune_socket_sndbuf(int fd, size_t window)
{
	int req = (window > (size_t)(64 * 1024 * 1024)) ? (64 * 1024 * 1024) : (int)window;

	if (req < 262144)
		req = 262144;
	/* Try requested window, then step down gracefully if kernel wmem_max is smaller. */
	if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &req, sizeof(req)) != 0) {
		int fallback = 4 * 1024 * 1024;

		(void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &fallback, sizeof(fallback));
	}
}

static void set_port_on_sockaddr(struct sockaddr_storage *ss, uint16_t port_host)
{
	if (ss->ss_family == AF_INET)
		((struct sockaddr_in *)ss)->sin_port = htons(port_host);
	else if (ss->ss_family == AF_INET6)
		((struct sockaddr_in6 *)ss)->sin6_port = htons(port_host);
}

static uint16_t get_port_from_sockaddr(const struct sockaddr_storage *ss)
{
	if (ss->ss_family == AF_INET)
		return ntohs(((const struct sockaddr_in *)ss)->sin_port);
	if (ss->ss_family == AF_INET6)
		return ntohs(((const struct sockaddr_in6 *)ss)->sin6_port);
	return 0;
}

static bool same_ip_addr(const struct sockaddr_storage *a, const struct sockaddr_storage *b)
{
	if (a->ss_family != b->ss_family)
		return false;
	if (a->ss_family == AF_INET) {
		const struct sockaddr_in *sa = (const struct sockaddr_in *)a;
		const struct sockaddr_in *sb = (const struct sockaddr_in *)b;

		return sa->sin_addr.s_addr == sb->sin_addr.s_addr;
	}
	if (a->ss_family == AF_INET6) {
		const struct sockaddr_in6 *sa = (const struct sockaddr_in6 *)a;
		const struct sockaddr_in6 *sb = (const struct sockaddr_in6 *)b;

		return memcmp(&sa->sin6_addr, &sb->sin6_addr, 16) == 0;
	}
	return false;
}

/* Drain all pending 24-byte flow-control ACKs non-blockingly and learn NAT-mapped peer port. */
static void drain_acks(struct soapy_stream *st)
{
	if (st->stream_fd < 0)
		return;
	for (int iter = 0; iter < 64; iter++) {
		uint8_t buf[SOAPY_REMOTE_DGRAM_HDR_BYTES];
		struct sockaddr_storage from;
		socklen_t from_len = sizeof(from);
		ssize_t n;

		if (st->datagram_mode) {
			n = recvfrom(st->stream_fd, buf, sizeof(buf), MSG_DONTWAIT,
				     (struct sockaddr *)&from, &from_len);
			if (n < 0)
				break;
			if ((size_t)n < SOAPY_REMOTE_DGRAM_HDR_BYTES)
				continue;
		} else {
			size_t need = SOAPY_REMOTE_DGRAM_HDR_BYTES - st->tcp_ack_len;

			n = recv(st->stream_fd, st->tcp_ack_buf + st->tcp_ack_len, need, MSG_DONTWAIT);
			if (n <= 0)
				break;
			st->tcp_ack_len += (size_t)n;
			if (st->tcp_ack_len < SOAPY_REMOTE_DGRAM_HDR_BYTES)
				break;
			memcpy(buf, st->tcp_ack_buf, SOAPY_REMOTE_DGRAM_HDR_BYTES);
			st->tcp_ack_len = 0;
		}
		uint32_t bytes = get_be32(buf + 0);
		uint32_t ack_seq = get_be32(buf + 4);
		uint32_t ack_win = get_be32(buf + 8);

		if (bytes != SOAPY_REMOTE_DGRAM_HDR_BYTES)
			continue;
		if (st->datagram_mode) {
			pthread_mutex_lock(&st->addr_lock);
			if (same_ip_addr(&from, &st->peer_data_addr)) {
				st->peer_data_addr = from;
				st->peer_data_len = from_len;
			}
			pthread_mutex_unlock(&st->addr_lock);
		}
		st->got_ack = true;
		st->last_acked_seq = ack_seq;
		if (ack_win > 0) {
			if (ack_win > 0x3fffffffU)
				ack_win = 0x3fffffffU;
			st->flow_ctrl_active = true;
			st->max_in_flight = ack_win;
		}
	}
}

static void emit_overflow_status(struct soapy_stream *st, int64_t time_ns)
{
	if (st->status_fd < 0)
		return;
	uint8_t hdr[SOAPY_REMOTE_DGRAM_HDR_BYTES];

	write_dgram_hdr(hdr, SOAPY_REMOTE_DGRAM_HDR_BYTES, 1U /* chanMask */,
			(uint32_t)SOAPY_SDR_OVERFLOW, SOAPY_SDR_HAS_TIME, time_ns);
	if (st->datagram_mode) {
		(void)sendto(st->status_fd, hdr, sizeof(hdr), MSG_DONTWAIT | MSG_NOSIGNAL,
			     (const struct sockaddr *)&st->peer_status_addr, st->peer_status_len);
	} else {
		(void)send(st->status_fd, hdr, sizeof(hdr), MSG_DONTWAIT | MSG_NOSIGNAL);
	}
}

static bool wait_flow_window(struct soapy_stream *st)
{
	drain_acks(st);
	if (!st->flow_ctrl_active || st->max_in_flight == 0)
		return true;

	/* Signed modular difference avoids deadlock if peer ACKs ahead of send_seq. */
	while ((int32_t)(st->send_seq - st->last_acked_seq) >= (int32_t)st->max_in_flight) {
		pthread_mutex_lock(&st->state_lock);
		bool keep = st->active && !st->stop_thread;

		pthread_mutex_unlock(&st->state_lock);
		if (!keep)
			return false;
		struct pollfd pfd = { .fd = st->stream_fd, .events = POLLIN, .revents = 0 };
		int pr = poll(&pfd, 1, 2);

		if (pr > 0)
			drain_acks(st);
	}
	return true;
}

static void apply_thread_priority_and_affinity(double priority, int pump_cpu)
{
	/* Never collide with pump_thread_main on pump_cpu (avoids DMA ring starvation). */
	if (pump_cpu >= 0 && pump_cpu < CPU_SETSIZE) {
		cpu_set_t cpus;

		CPU_ZERO(&cpus);
		if (sched_getaffinity(0, sizeof(cpus), &cpus) == 0 &&
		    CPU_COUNT(&cpus) > 1 && CPU_ISSET(pump_cpu, &cpus)) {
			CPU_CLR(pump_cpu, &cpus);
			(void)sched_setaffinity(0, sizeof(cpus), &cpus);
		}
	}
	/* Use nice priority (never SCHED_FIFO) so CPU-bound DDC cannot starve kernel
	 * threads (sdr-export, ksoftirqd) or pump_thread_main (nice -20). */
	if (priority >= 0.5)
		(void)setpriority(PRIO_PROCESS, (id_t)syscall(SYS_gettid), -10);
	else if (priority > 0.0)
		(void)setpriority(PRIO_PROCESS, (id_t)syscall(SYS_gettid), -5);
}

static void convert_chunk_iq14(enum soapy_sample_fmt fmt, const int16_t *iq14,
			       size_t elems, uint8_t *dst)
{
	switch (fmt) {
	case SOAPY_FMT_CS12:
		ddc_decim_pack_cs12(iq14, elems, dst);
		break;
	case SOAPY_FMT_CS16:
		ddc_decim_pack_cs16(iq14, elems, (int16_t *)dst);
		break;
	case SOAPY_FMT_CF32:
		ddc_decim_pack_cf32(iq14, elems, (float *)dst);
		break;
	}
}

static void convert_chunk(enum soapy_sample_fmt fmt, const uint32_t *words,
			  size_t elems, uint8_t *dst)
{
	switch (fmt) {
	case SOAPY_FMT_CS12:
		soapy_conv_raw14_to_cs12(words, elems, dst);
		break;
	case SOAPY_FMT_CS16:
		soapy_conv_raw14_to_cs16(words, elems, (int16_t *)dst);
		break;
	case SOAPY_FMT_CF32:
		soapy_conv_raw14_to_cf32(words, elems, (float *)dst);
		break;
	}
}

static inline size_t effective_batch_limit(const struct soapy_stream *st)
{
	size_t lim = SOAPY_STREAM_BATCH_MAX;

	if (st->flow_ctrl_active && st->max_in_flight > 0U) {
		size_t half = (size_t)(st->max_in_flight / 2U);

		if (half < 1U)
			half = 1U;
		if (half < lim)
			lim = half;
	}
	return lim;
}

static int flush_udp_batch(struct soapy_stream *st, struct mmsghdr *msgs,
			   struct iovec *iovs, const size_t *lens,
			   const uint32_t *elem_counts, size_t count)
{
	if (count == 0)
		return 0;
	struct sockaddr_storage dst;
	socklen_t dlen;

	pthread_mutex_lock(&st->addr_lock);
	dst = st->peer_data_addr;
	dlen = st->peer_data_len;
	pthread_mutex_unlock(&st->addr_lock);

	for (size_t i = 0; i < count; i++) {
		iovs[i].iov_base = st->batch_slab + i * st->batch_stride;
		iovs[i].iov_len = lens[i];
		memset(&msgs[i], 0, sizeof(msgs[i]));
		msgs[i].msg_hdr.msg_name = &dst;
		msgs[i].msg_hdr.msg_namelen = dlen;
		msgs[i].msg_hdr.msg_iov = &iovs[i];
		msgs[i].msg_hdr.msg_iovlen = 1;
	}

	size_t sent_idx = 0;
	int eagain_spins = 0;

	while (sent_idx < count) {
		int r = sendmmsg(st->stream_fd, msgs + sent_idx,
				 (unsigned int)(count - sent_idx), MSG_NOSIGNAL);

		if (r < 0) {
			if (errno == EINTR)
				continue;
			if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS) {
				pthread_mutex_lock(&st->state_lock);
				bool keep = st->active && !st->stop_thread;

				pthread_mutex_unlock(&st->state_lock);
				if (!keep || ++eagain_spins > 50)
					break;
				drain_acks(st);
				usleep(50);
				continue;
			}
			return -1;
		}
		if (r == 0)
			break;
		eagain_spins = 0;
		for (int j = 0; j < r; j++) {
			size_t idx = sent_idx + (size_t)j;

			atomic_fetch_add_explicit(&st->dgrams_tx, 1, memory_order_relaxed);
			atomic_fetch_add_explicit(&st->elems_tx, elem_counts[idx], memory_order_relaxed);
			atomic_fetch_add_explicit(&st->bytes_tx, lens[idx], memory_order_relaxed);
		}
		sent_idx += (size_t)r;
	}
	return 0;
}

static int send_tcp_dgram(struct soapy_stream *st, const uint8_t *buf, size_t len, uint32_t elems)
{
	size_t sent = 0;

	while (sent < len) {
		pthread_mutex_lock(&st->state_lock);
		bool keep = st->active && !st->stop_thread;

		pthread_mutex_unlock(&st->state_lock);
		if (!keep)
			return -1;
		struct pollfd pfd = { .fd = st->stream_fd, .events = POLLOUT, .revents = 0 };
		int pr = poll(&pfd, 1, 50);

		if (pr < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (pr == 0) {
			drain_acks(st);
			continue;
		}
		ssize_t n = send(st->stream_fd, buf + sent, len - sent, MSG_NOSIGNAL | MSG_DONTWAIT);

		if (n < 0) {
			if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
				continue;
			return -1;
		}
		if (n == 0)
			return -1;
		sent += (size_t)n;
	}
	atomic_fetch_add_explicit(&st->dgrams_tx, 1, memory_order_relaxed);
	atomic_fetch_add_explicit(&st->elems_tx, elems, memory_order_relaxed);
	atomic_fetch_add_explicit(&st->bytes_tx, len, memory_order_relaxed);
	return 0;
}

static void *stream_worker_main(void *arg)
{
	struct soapy_stream *st = (struct soapy_stream *)arg;
	struct mmsghdr msgs[SOAPY_STREAM_BATCH_MAX];
	struct iovec iovs[SOAPY_STREAM_BATCH_MAX];
	size_t batch_lens[SOAPY_STREAM_BATCH_MAX];
	uint32_t batch_elems[SOAPY_STREAM_BATCH_MAX];
	uint32_t mock_words[SOAPY_RADIO_SLICE_ELEMS];
	struct soapy_mock_gen mock_gen;
	struct ddc_decim_engine ddc_eng;

	apply_thread_priority_and_affinity(st->priority, st->radio ? st->radio->pump_cpu : -1);

	for (;;) {
		pthread_mutex_lock(&st->state_lock);
		st->worker_running = false;
		pthread_cond_broadcast(&st->state_cond);
		while (!st->active && !st->stop_thread)
			pthread_cond_wait(&st->state_cond, &st->state_lock);
		if (st->stop_thread) {
			pthread_mutex_unlock(&st->state_lock);
			break;
		}
		st->worker_running = true;
		enum soapy_stream_path path = st->active_path;
		size_t burst_rem = st->burst_rem;
		bool finite_burst = (burst_rem > 0);

		pthread_mutex_unlock(&st->state_lock);

		/* Wait up to 300 ms for client's initial gratuitous UDP ACK (punches NAT/firewall
		 * pinhole and teaches us peer's real NAT port + flow-control window before pkt #0). */
		if (st->datagram_mode && st->stream_fd >= 0 && !st->got_ack) {
			for (int w = 0; w < 60 && !st->got_ack; w++) {
				pthread_mutex_lock(&st->state_lock);
				bool keep = st->active && !st->stop_thread;

				pthread_mutex_unlock(&st->state_lock);
				if (!keep)
					goto done_active;
				struct pollfd pfd = { .fd = st->stream_fd, .events = POLLIN, .revents = 0 };

				if (poll(&pfd, 1, 5) > 0)
					drain_acks(st);
			}
		}

		if (path == SOAPY_PATH_KERNEL_EXPORT) {
			/* Kernel export thread transmits directly from DMA ring pages; monitor ACKs,
			 * live DDC transition (e.g. SDRangel setSampleRate while streaming), and pump health. */
			int pump_dead_ticks = 0;
			bool transitioned_to_ddc = false;

			while (1) {
				pthread_mutex_lock(&st->state_lock);
				bool keep = st->active && !st->stop_thread;

				pthread_mutex_unlock(&st->state_lock);
				if (!keep)
					break;
				drain_acks(st);
				if (soapy_radio_ddc_engaged(st->radio)) {
					pthread_mutex_lock(&st->state_lock);
					if (st->active)
						st->active_path = SOAPY_PATH_USERSPACE_DDC_UDP;
					pthread_mutex_unlock(&st->state_lock);
					transitioned_to_ddc = true;
					break;
				}
				if (atomic_load_explicit(&st->radio->pump_done, memory_order_acquire)) {
					if (++pump_dead_ticks >= 40) {
						fprintf(stderr,
							"w1700k-soapyremote: kernel export pump exited early (rc=%d err=%d)\n",
							st->radio->pump_rc, st->radio->pump_err);
						goto done_active;
					}
				} else {
					pump_dead_ticks = 0;
				}
				usleep(5000);
			}
			if (!transitioned_to_ddc)
				goto done_active;
		}

		/* Fast-path 2: Userspace mmap DMA ring OR deterministic --mock generator (+ optional DDC). */
		uint64_t ring_seq = 0;

		if (!st->radio->mock && st->radio->completed)
			ring_seq = __atomic_load_n(st->radio->completed, __ATOMIC_ACQUIRE);

		struct soapy_ddc_snapshot snap;

		soapy_radio_get_ddc_snapshot(st->radio, &snap);
		uint32_t seen_ddc_gen = atomic_load_explicit(&st->radio->ddc_gen, memory_order_acquire);
		bool use_ddc = snap.ddc_engaged;
		double rf_fs = snap.rf_rate_hz;
		double out_fs = snap.out_rate_hz;
		unsigned cur_decim = snap.ddc_decim;
		size_t ddc_accum_head = 0;
		size_t ddc_accum_len = 0;

		ddc_decim_init(&ddc_eng, rf_fs, snap.ddc_offset_hz, cur_decim);
		/* Always generate mock tone at wideband RF rate so DDC offset shifts the tone accurately! */
		soapy_mock_gen_init(&mock_gen, rf_fs, st->radio->mock_tone_hz);
		int64_t mock_start_ns = now_monotonic_ns();
		uint64_t mock_sent_elems = 0;
		int pump_dead_ticks = 0;

		for (;;) {
			pthread_mutex_lock(&st->state_lock);
			bool keep = st->active && !st->stop_thread;

			pthread_mutex_unlock(&st->state_lock);
			if (!keep)
				break;
			if (!wait_flow_window(st))
				break;

			/* Check for live DDC retune / rate change via atomic generation counter. */
			uint32_t cur_gen = atomic_load_explicit(&st->radio->ddc_gen, memory_order_acquire);

			if (cur_gen != seen_ddc_gen) {
				struct soapy_ddc_snapshot ns;

				soapy_radio_get_ddc_snapshot(st->radio, &ns);
				seen_ddc_gen = cur_gen;
				if (ns.ddc_engaged == use_ddc &&
				    fabs(ns.rf_rate_hz - rf_fs) < 1.0 &&
				    ns.ddc_decim == cur_decim) {
					/* Glitch-free phase-continuous NCO offset update! */
					ddc_decim_set_offset(&ddc_eng, ns.ddc_offset_hz);
				} else {
					use_ddc = ns.ddc_engaged;
					rf_fs = ns.rf_rate_hz;
					out_fs = ns.out_rate_hz;
					cur_decim = ns.ddc_decim;
					pthread_mutex_lock(&st->state_lock);
					if (st->active) {
						if (st->radio->mock)
							st->active_path = use_ddc ? SOAPY_PATH_MOCK_DDC : SOAPY_PATH_MOCK;
						else if (st->datagram_mode)
							st->active_path = use_ddc ? SOAPY_PATH_USERSPACE_DDC_UDP : SOAPY_PATH_USERSPACE_UDP;
						else
							st->active_path = use_ddc ? SOAPY_PATH_USERSPACE_DDC_TCP : SOAPY_PATH_USERSPACE_TCP;
					}
					pthread_mutex_unlock(&st->state_lock);
					ddc_decim_init(&ddc_eng, rf_fs, ns.ddc_offset_hz, cur_decim);
					ddc_accum_head = 0;
					ddc_accum_len = 0;
					soapy_mock_gen_init(&mock_gen, rf_fs, st->radio->mock_tone_hz);
					mock_start_ns = now_monotonic_ns();
					mock_sent_elems = 0;
				}
			}

			size_t batch_cnt = 0;

			if (st->radio->mock) {
				/* Pace mock mode smoothly to configured output sample rate without starving burst tests. */
				double pace_fs = (out_fs > 1e4) ? out_fs : 40e6;
				double target_ns = (double)mock_sent_elems * (1e9 / pace_fs);
				int64_t elapsed_ns = now_monotonic_ns() - mock_start_ns;

				if (!finite_burst && target_ns > (double)elapsed_ns + 200000.0) {
					int64_t sleep_us = (int64_t)((target_ns - (double)elapsed_ns) / 1000.0);

					if (sleep_us > 2000)
						sleep_us = 2000;
					if (sleep_us > 50)
						usleep((useconds_t)sleep_us);
				}

				soapy_mock_gen_raw14(&mock_gen, mock_words, SOAPY_RADIO_SLICE_ELEMS);
				int64_t ts = now_monotonic_ns();

				if (use_ddc && st->ddc_accum) {
					if (ddc_accum_head == ddc_accum_len) {
						ddc_accum_head = 0;
						ddc_accum_len = 0;
					} else if (ddc_accum_len + SOAPY_RADIO_SLICE_ELEMS > st->ddc_accum_cap &&
						   ddc_accum_head > 0) {
						size_t rem = ddc_accum_len - ddc_accum_head;

						memmove(st->ddc_accum, st->ddc_accum + 2U * ddc_accum_head,
							rem * 2U * sizeof(int16_t));
						ddc_accum_head = 0;
						ddc_accum_len = rem;
					}
					if (ddc_accum_len < st->ddc_accum_cap) {
						size_t got = ddc_decim_process_raw14(&ddc_eng, mock_words,
										     SOAPY_RADIO_SLICE_ELEMS,
										     st->ddc_accum + 2U * ddc_accum_len,
										     st->ddc_accum_cap - ddc_accum_len);
						ddc_accum_len += got;
					}
					/* Accumulate into full MTU chunks (or flush final partial burst). */
					while ((ddc_accum_len - ddc_accum_head) >= st->chunk_elems ||
					       (finite_burst && (ddc_accum_len - ddc_accum_head) >= burst_rem && burst_rem > 0)) {
						size_t avail = ddc_accum_len - ddc_accum_head;
						size_t n = (avail >= st->chunk_elems) ?
							   st->chunk_elems : avail;
						int32_t dflags = SOAPY_SDR_HAS_TIME;

						if (finite_burst) {
							if (n >= burst_rem) {
								n = burst_rem;
								dflags |= SOAPY_SDR_END_BURST;
							}
							burst_rem -= n;
						}
						uint32_t pay = (uint32_t)(n * st->elem_bytes);
						uint32_t tot = SOAPY_REMOTE_DGRAM_HDR_BYTES + pay;
						uint8_t *dst = st->batch_slab + batch_cnt * st->batch_stride;

						write_dgram_hdr(dst, tot, st->send_seq++, (uint32_t)n, dflags, ts);
						convert_chunk_iq14(st->fmt, st->ddc_accum + 2U * ddc_accum_head, n,
								   dst + SOAPY_REMOTE_DGRAM_HDR_BYTES);
						ddc_accum_head += n;
						if (ddc_accum_head == ddc_accum_len) {
							ddc_accum_head = 0;
							ddc_accum_len = 0;
						}
						batch_lens[batch_cnt] = tot;
						batch_elems[batch_cnt] = (uint32_t)n;
						batch_cnt++;
						mock_sent_elems += n;

						if (!st->datagram_mode) {
							if (send_tcp_dgram(st, dst, tot, (uint32_t)n) != 0) {
								batch_cnt = 0;
								goto done_active;
							}
							batch_cnt = 0;
						} else if (batch_cnt >= effective_batch_limit(st)) {
							if (flush_udp_batch(st, msgs, iovs, batch_lens,
									    batch_elems, batch_cnt) != 0)
								goto done_active;
							batch_cnt = 0;
							drain_acks(st);
						}
						if (finite_burst && burst_rem == 0)
							break;
					}
					if (st->datagram_mode && batch_cnt > 0) {
						if (flush_udp_batch(st, msgs, iovs, batch_lens,
								    batch_elems, batch_cnt) != 0)
							goto done_active;
						batch_cnt = 0;
					}
					if (finite_burst && burst_rem == 0)
						goto done_active;
				} else {
					size_t off = 0;

					while (off < SOAPY_RADIO_SLICE_ELEMS) {
						size_t n = SOAPY_RADIO_SLICE_ELEMS - off;

						if (n > st->chunk_elems)
							n = st->chunk_elems;
						int32_t dflags = SOAPY_SDR_HAS_TIME;

						if (finite_burst) {
							if (n >= burst_rem) {
								n = burst_rem;
								dflags |= SOAPY_SDR_END_BURST;
							}
							burst_rem -= n;
						}
						uint32_t pay = (uint32_t)(n * st->elem_bytes);
						uint32_t tot = SOAPY_REMOTE_DGRAM_HDR_BYTES + pay;
						uint8_t *dst = st->batch_slab + batch_cnt * st->batch_stride;

						write_dgram_hdr(dst, tot, st->send_seq++, (uint32_t)n, dflags, ts);
						convert_chunk(st->fmt, mock_words + off, n,
							      dst + SOAPY_REMOTE_DGRAM_HDR_BYTES);
						batch_lens[batch_cnt] = tot;
						batch_elems[batch_cnt] = (uint32_t)n;
						batch_cnt++;
						off += n;
						mock_sent_elems += n;

						if (!st->datagram_mode) {
							if (send_tcp_dgram(st, dst, tot, (uint32_t)n) != 0) {
								batch_cnt = 0;
								goto done_active;
							}
							batch_cnt = 0;
						} else if (batch_cnt >= effective_batch_limit(st)) {
							if (flush_udp_batch(st, msgs, iovs, batch_lens,
									    batch_elems, batch_cnt) != 0)
								goto done_active;
							batch_cnt = 0;
							drain_acks(st);
						}
						if (finite_burst && burst_rem == 0)
							break;
					}
					if (st->datagram_mode && batch_cnt > 0) {
						if (flush_udp_batch(st, msgs, iovs, batch_lens,
								    batch_elems, batch_cnt) != 0)
							goto done_active;
						batch_cnt = 0;
					}
					if (finite_burst && burst_rem == 0)
						goto done_active;
				}
			} else {
				/* Live /dev/w1700k-sdr mmap DMA ring reader. */
				if (!st->radio->completed || !st->radio->slices) {
					usleep(1000);
					continue;
				}
				if (atomic_load_explicit(&st->radio->pump_done, memory_order_acquire)) {
					if (++pump_dead_ticks >= 250) {
						fprintf(stderr,
							"w1700k-soapyremote: DMA pump stopped unexpectedly (rc=%d err=%d)\n",
							st->radio->pump_rc, st->radio->pump_err);
						goto done_active;
					}
					usleep(1000);
					continue;
				}
				pump_dead_ticks = 0;
				uint64_t comp = __atomic_load_n(st->radio->completed, __ATOMIC_ACQUIRE);

				if (comp <= ring_seq) {
					drain_acks(st);
					usleep(50);
					continue;
				}
				uint64_t lag = comp - ring_seq;
				uint64_t safe_lim = (st->radio->n_slices > st->radio->slots + 64U) ?
						    (uint64_t)(st->radio->n_slices - st->radio->slots - 64U) : 64U;

				if (lag > safe_lim) {
					uint64_t skip = lag - 32U;

					ring_seq += skip;
					atomic_fetch_add_explicit(&st->overflows, 1, memory_order_relaxed);
					emit_overflow_status(st, now_monotonic_ns());
				}

				int slices_done = 0;

				while (ring_seq < comp && slices_done < 32) {
					uint32_t idx = (uint32_t)(ring_seq % st->radio->n_slices);
					uint32_t len = (st->radio->ctrl[idx] >> 16) & 0x3fffU;

					ring_seq++;
					if (len != SOAPY_RADIO_SLICE_BYTES)
						continue;
					slices_done++;
					const uint32_t *words = (const uint32_t *)(st->radio->slices +
										   (size_t)idx * SOAPY_RADIO_SLICE_BYTES);
					int64_t ts = now_monotonic_ns();

					if (use_ddc && st->ddc_accum) {
						if (ddc_accum_head == ddc_accum_len) {
							ddc_accum_head = 0;
							ddc_accum_len = 0;
						} else if (ddc_accum_len + SOAPY_RADIO_SLICE_ELEMS > st->ddc_accum_cap &&
							   ddc_accum_head > 0) {
							size_t rem = ddc_accum_len - ddc_accum_head;

							memmove(st->ddc_accum, st->ddc_accum + 2U * ddc_accum_head,
								rem * 2U * sizeof(int16_t));
							ddc_accum_head = 0;
							ddc_accum_len = rem;
						}
						if (ddc_accum_len < st->ddc_accum_cap) {
							size_t got = ddc_decim_process_raw14(&ddc_eng, words,
											     SOAPY_RADIO_SLICE_ELEMS,
											     st->ddc_accum + 2U * ddc_accum_len,
											     st->ddc_accum_cap - ddc_accum_len);
							ddc_accum_len += got;
						}
						while ((ddc_accum_len - ddc_accum_head) >= st->chunk_elems ||
						       (finite_burst && (ddc_accum_len - ddc_accum_head) >= burst_rem && burst_rem > 0)) {
							size_t avail = ddc_accum_len - ddc_accum_head;
							size_t n = (avail >= st->chunk_elems) ?
								   st->chunk_elems : avail;
							int32_t dflags = SOAPY_SDR_HAS_TIME;

							if (finite_burst) {
								if (n >= burst_rem) {
									n = burst_rem;
									dflags |= SOAPY_SDR_END_BURST;
								}
								burst_rem -= n;
							}
							uint32_t pay = (uint32_t)(n * st->elem_bytes);
							uint32_t tot = SOAPY_REMOTE_DGRAM_HDR_BYTES + pay;
							uint8_t *dst = st->batch_slab + batch_cnt * st->batch_stride;

							write_dgram_hdr(dst, tot, st->send_seq++, (uint32_t)n, dflags, ts);
							convert_chunk_iq14(st->fmt, st->ddc_accum + 2U * ddc_accum_head, n,
									   dst + SOAPY_REMOTE_DGRAM_HDR_BYTES);
							ddc_accum_head += n;
							if (ddc_accum_head == ddc_accum_len) {
								ddc_accum_head = 0;
								ddc_accum_len = 0;
							}
							batch_lens[batch_cnt] = tot;
							batch_elems[batch_cnt] = (uint32_t)n;
							batch_cnt++;

							if (!st->datagram_mode) {
								if (send_tcp_dgram(st, dst, tot, (uint32_t)n) != 0) {
									batch_cnt = 0;
									goto done_active;
								}
								batch_cnt = 0;
							} else if (batch_cnt >= effective_batch_limit(st)) {
								if (flush_udp_batch(st, msgs, iovs, batch_lens,
										    batch_elems, batch_cnt) != 0)
									goto done_active;
								batch_cnt = 0;
								if (!wait_flow_window(st))
									goto done_active;
							}
							if (finite_burst && burst_rem == 0)
								break;
						}
					} else {
						size_t off = 0;

						while (off < SOAPY_RADIO_SLICE_ELEMS) {
							size_t n = SOAPY_RADIO_SLICE_ELEMS - off;

							if (n > st->chunk_elems)
								n = st->chunk_elems;
							int32_t dflags = SOAPY_SDR_HAS_TIME;

							if (finite_burst) {
								if (n >= burst_rem) {
									n = burst_rem;
									dflags |= SOAPY_SDR_END_BURST;
								}
								burst_rem -= n;
							}
							uint32_t pay = (uint32_t)(n * st->elem_bytes);
							uint32_t tot = SOAPY_REMOTE_DGRAM_HDR_BYTES + pay;
							uint8_t *dst = st->batch_slab + batch_cnt * st->batch_stride;

							write_dgram_hdr(dst, tot, st->send_seq++, (uint32_t)n, dflags, ts);
							convert_chunk(st->fmt, words + off, n,
								      dst + SOAPY_REMOTE_DGRAM_HDR_BYTES);
							batch_lens[batch_cnt] = tot;
							batch_elems[batch_cnt] = (uint32_t)n;
							batch_cnt++;
							off += n;

							if (!st->datagram_mode) {
								if (send_tcp_dgram(st, dst, tot, (uint32_t)n) != 0) {
									batch_cnt = 0;
									goto done_active;
								}
								batch_cnt = 0;
							} else if (batch_cnt >= effective_batch_limit(st)) {
								if (flush_udp_batch(st, msgs, iovs, batch_lens,
										    batch_elems, batch_cnt) != 0)
									goto done_active;
								batch_cnt = 0;
								if (!wait_flow_window(st))
									goto done_active;
							}
							if (finite_burst && burst_rem == 0)
								break;
						}
					}
					if (finite_burst && burst_rem == 0)
						break;
				}
				if (st->datagram_mode && batch_cnt > 0) {
					if (flush_udp_batch(st, msgs, iovs, batch_lens, batch_elems, batch_cnt) != 0)
						goto done_active;
					batch_cnt = 0;
				}
				if (finite_burst && burst_rem == 0)
					goto done_active;
			}
		}
done_active:
		pthread_mutex_lock(&st->state_lock);
		bool need_stop_pump = st->active && !st->bypass_mode && st->radio != NULL;

		st->active = false;
		st->burst_rem = 0;
		st->active_path = SOAPY_PATH_IDLE;
		if (need_stop_pump) {
			/* Abnormal/burst exit: stop DMA pump outside state_lock to preserve lock order. */
			pthread_mutex_unlock(&st->state_lock);
			soapy_radio_stop_pump(st->radio);
			pthread_mutex_lock(&st->state_lock);
		}
		st->worker_running = false;
		pthread_cond_broadcast(&st->state_cond);
		pthread_mutex_unlock(&st->state_lock);
		continue;
	}
	return NULL;
}

static int accept_with_timeout(int listen_fd, int timeout_ms)
{
	struct pollfd pfd = { .fd = listen_fd, .events = POLLIN, .revents = 0 };
	int r;

	do {
		r = poll(&pfd, 1, timeout_ms);
	} while (r < 0 && errno == EINTR);
	if (r <= 0)
		return -1;
	return accept4(listen_fd, NULL, NULL, SOCK_CLOEXEC);
}

int soapy_stream_create(struct soapy_stream **out, int stream_id,
			struct soapy_radio *radio, const struct soapy_stream_opts *opts,
			char *server_port_out, size_t server_port_cap,
			char *errbuf, size_t errcap)
{
	*out = NULL;
	if (!radio || !opts) {
		set_err(errbuf, errcap, "invalid stream args");
		return -1;
	}
	size_t elem_bytes = soapy_fmt_elem_bytes(opts->fmt);
	size_t mtu = opts->mtu ? opts->mtu :
		     (opts->datagram_mode ? SOAPY_REMOTE_DEFAULT_MTU : SOAPY_RPC_SOCKET_BUFFMAX);

	if (mtu < SOAPY_REMOTE_PROTO_HDR_BYTES + SOAPY_REMOTE_DGRAM_HDR_BYTES + elem_bytes) {
		set_err(errbuf, errcap, "remote:mtu %zu too small for format %s",
			mtu, soapy_fmt_name(opts->fmt));
		return -1;
	}
	if (mtu > 65500U)
		mtu = 65500U;
	size_t xfer = mtu - SOAPY_REMOTE_PROTO_HDR_BYTES;
	size_t chunk_elems = (xfer - SOAPY_REMOTE_DGRAM_HDR_BYTES) / elem_bytes;

	if (chunk_elems == 0) {
		set_err(errbuf, errcap, "zero elements per datagram");
		return -1;
	}

	struct soapy_stream *st = calloc(1U, sizeof(*st));

	if (!st) {
		set_err(errbuf, errcap, "out of memory");
		return -1;
	}
	st->id = stream_id;
	st->radio = radio;
	st->fmt = opts->fmt;
	st->elem_bytes = elem_bytes;
	st->datagram_mode = opts->datagram_mode;
	st->bypass_mode = opts->bypass_mode;
	st->mtu = mtu;
	st->xfer_size = xfer;
	st->chunk_elems = chunk_elems;
	st->window = opts->window ? opts->window : SOAPY_REMOTE_DEFAULT_WINDOW;
	st->priority = opts->priority;
	st->stream_fd = -1;
	st->status_fd = -1;
	pthread_mutex_init(&st->addr_lock, NULL);
	pthread_mutex_init(&st->state_lock, NULL);
	pthread_cond_init(&st->state_cond, NULL);

	if (server_port_out && server_port_cap > 0)
		server_port_out[0] = '\0';

	if (opts->bypass_mode) {
		*out = st;
		return 0;
	}

	/* Allocate 64-datagram aligned slab for sendmmsg batching + DDC accumulator. */
	st->batch_stride = (xfer + 63U) & ~63U;
	st->batch_slab = calloc(SOAPY_STREAM_BATCH_MAX, st->batch_stride);
	st->ddc_accum_cap = st->chunk_elems * 2U + SOAPY_RADIO_SLICE_ELEMS * 2U;
	st->ddc_accum = calloc(st->ddc_accum_cap * 2U, sizeof(int16_t));
	if (!st->batch_slab || !st->ddc_accum) {
		set_err(errbuf, errcap, "out of memory for stream batch buffers");
		goto fail;
	}

	struct sockaddr_storage local_addr, peer_addr;
	socklen_t local_len = sizeof(local_addr), peer_len = sizeof(peer_addr);

	if (getsockname(opts->rpc_fd, (struct sockaddr *)&local_addr, &local_len) != 0 ||
	    getpeername(opts->rpc_fd, (struct sockaddr *)&peer_addr, &peer_len) != 0) {
		set_err(errbuf, errcap, "getsockname/getpeername failed: %s", strerror(errno));
		goto fail;
	}
	int family = local_addr.ss_family;

	set_port_on_sockaddr(&local_addr, 0);

	if (opts->datagram_mode) {
		if (opts->client_data_port == 0) {
			set_err(errbuf, errcap, "missing client UDP data port");
			goto fail;
		}
		st->stream_fd = socket(family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		st->status_fd = socket(family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (st->stream_fd < 0 || st->status_fd < 0) {
			set_err(errbuf, errcap, "UDP socket creation failed: %s", strerror(errno));
			goto fail;
		}
		if (bind(st->stream_fd, (const struct sockaddr *)&local_addr, local_len) != 0) {
			set_err(errbuf, errcap, "UDP stream bind failed: %s", strerror(errno));
			goto fail;
		}
		(void)bind(st->status_fd, (const struct sockaddr *)&local_addr, local_len);
		struct sockaddr_storage bound;
		socklen_t blen = sizeof(bound);

		if (getsockname(st->stream_fd, (struct sockaddr *)&bound, &blen) != 0) {
			set_err(errbuf, errcap, "getsockname on UDP stream failed");
			goto fail;
		}
		st->server_port = get_port_from_sockaddr(&bound);
		tune_socket_sndbuf(st->stream_fd, st->window);

		st->peer_data_addr = peer_addr;
		st->peer_data_len = peer_len;
		set_port_on_sockaddr(&st->peer_data_addr, opts->client_data_port);

		st->peer_status_addr = peer_addr;
		st->peer_status_len = peer_len;
		set_port_on_sockaddr(&st->peer_status_addr, opts->client_status_port);

		if (server_port_out && server_port_cap > 0)
			snprintf(server_port_out, server_port_cap, "%u", (unsigned)st->server_port);
	} else {
		/* TCP stream mode: exact upstream two-step handshake (ClientHandler.cpp:393-415). */
		int lfd = socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0);

		if (lfd < 0) {
			set_err(errbuf, errcap, "TCP stream socket failed: %s", strerror(errno));
			goto fail;
		}
		int one = 1;

		(void)setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
		if (bind(lfd, (const struct sockaddr *)&local_addr, local_len) != 0 ||
		    listen(lfd, 2) != 0) {
			set_err(errbuf, errcap, "TCP stream bind/listen failed: %s", strerror(errno));
			close(lfd);
			goto fail;
		}
		struct sockaddr_storage bound;
		socklen_t blen = sizeof(bound);

		if (getsockname(lfd, (struct sockaddr *)&bound, &blen) != 0) {
			set_err(errbuf, errcap, "TCP stream getsockname failed");
			close(lfd);
			goto fail;
		}
		st->server_port = get_port_from_sockaddr(&bound);
		char port_str[16];

		snprintf(port_str, sizeof(port_str), "%u", (unsigned)st->server_port);
		if (server_port_out && server_port_cap > 0)
			snprintf(server_port_out, server_port_cap, "%s", port_str);

		/* Intermediate RPC packet carrying serverBindPort so client connects stream + status. */
		struct soapy_packer tcp_reply;

		soapy_packer_init(&tcp_reply, opts->rpc_version);
		soapy_pack_string(&tcp_reply, port_str);
		int sret = soapy_packer_send(&tcp_reply, opts->rpc_fd);

		soapy_packer_free(&tcp_reply);
		if (sret != 0) {
			set_err(errbuf, errcap, "failed to send TCP serverBindPort");
			close(lfd);
			goto fail;
		}

		st->stream_fd = accept_with_timeout(lfd, 10000);
		st->status_fd = accept_with_timeout(lfd, 10000);
		close(lfd);
		if (st->stream_fd < 0 || st->status_fd < 0) {
			set_err(errbuf, errcap, "TCP stream accept timed out or failed");
			goto fail;
		}
		(void)setsockopt(st->stream_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
		(void)setsockopt(st->status_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
		tune_socket_sndbuf(st->stream_fd, st->window);
	}

	if (pthread_create(&st->worker_thr, NULL, stream_worker_main, st) != 0) {
		set_err(errbuf, errcap, "failed to create stream worker thread");
		goto fail;
	}
	st->thread_started = true;
	*out = st;
	return 0;

fail:
	soapy_stream_destroy(st);
	return -1;
}

int soapy_stream_activate(struct soapy_stream *st, int flags, int64_t time_ns,
			  size_t num_elems, char *errbuf, size_t errcap)
{
	if (!st)
		return SOAPY_SDR_STREAM_ERROR;
	if (st->bypass_mode)
		return 0;

	pthread_mutex_lock(&st->state_lock);
	if (st->active) {
		pthread_mutex_unlock(&st->state_lock);
		return 0;
	}
	while (st->thread_started && st->worker_running)
		pthread_cond_wait(&st->state_cond, &st->state_lock);
	pthread_mutex_unlock(&st->state_lock);

	/* Decide Fast-path 1 (kernel export.c) vs Fast-path 2 (userspace mmap + NEON + sendmmsg / DDC). */
	bool ddc_on = soapy_radio_ddc_engaged(st->radio);
	enum soapy_stream_path chosen;

	if (st->radio->mock) {
		chosen = ddc_on ? SOAPY_PATH_MOCK_DDC : SOAPY_PATH_MOCK;
	} else if (ddc_on) {
		chosen = st->datagram_mode ? SOAPY_PATH_USERSPACE_DDC_UDP : SOAPY_PATH_USERSPACE_DDC_TCP;
	} else {
		chosen = st->datagram_mode ? SOAPY_PATH_USERSPACE_UDP : SOAPY_PATH_USERSPACE_TCP;
	}

	if (!st->radio->mock) {
		bool try_kernel = false;
		uint16_t exp_flag = 0;

		/* Kernel export.c streams raw undecimated wideband slices; bypass when DDC is engaged. */
		if (!ddc_on && st->datagram_mode && num_elems == 0 && st->radio->kernel_export_enable &&
		    st->peer_data_addr.ss_family == AF_INET) {
			if (st->fmt == SOAPY_FMT_CS12) {
				try_kernel = true;
				exp_flag = W1700K_SDR_EXPORT_SOAPY_CS12;
			} else if (st->fmt == SOAPY_FMT_CS16 && st->radio->kernel_export_raw_cs16) {
				try_kernel = true;
				exp_flag = W1700K_SDR_EXPORT_SOAPY_CS16;
			}
		}

		/* Give UDP client up to 50 ms to deliver gratuitous ACK before resolving peer NAT port
		 * for kernel export (upstream SoapyStreamEndpoint sends ACK at end of setupStream). */
		if (try_kernel && st->datagram_mode && !st->got_ack && st->stream_fd >= 0) {
			for (int w = 0; w < 10 && !st->got_ack; w++) {
				struct pollfd pfd = { .fd = st->stream_fd, .events = POLLIN, .revents = 0 };

				if (poll(&pfd, 1, 5) > 0)
					drain_acks(st);
			}
		}

		bool started_kernel = false;

		if (try_kernel) {
			struct w1700k_sdr_stream_export exp_cfg;
			struct sockaddr_in dst4;

			pthread_mutex_lock(&st->addr_lock);
			dst4 = *(const struct sockaddr_in *)&st->peer_data_addr;
			pthread_mutex_unlock(&st->addr_lock);

			if (soapy_radio_resolve_export(st->radio, &dst4, htons(st->server_port),
						       (uint32_t)st->mtu, exp_flag, &exp_cfg) == 0 &&
			    soapy_radio_probe_export(st->radio, &exp_cfg)) {
				char kerr[128] = "";

				if (soapy_radio_start_pump(st->radio, &exp_cfg, kerr, sizeof(kerr)) == 0) {
					chosen = SOAPY_PATH_KERNEL_EXPORT;
					started_kernel = true;
				}
			}
		}

		if (!started_kernel) {
			if (soapy_radio_start_pump(st->radio, NULL, errbuf, errcap) != 0)
				return SOAPY_SDR_STREAM_ERROR;
		}
	}

	pthread_mutex_lock(&st->state_lock);
	st->activate_flags = flags;
	st->activate_time_ns = time_ns;
	st->burst_rem = num_elems;
	st->active_path = chosen;
	st->active = true;
	pthread_cond_broadcast(&st->state_cond);
	pthread_mutex_unlock(&st->state_lock);
	return 0;
}

int soapy_stream_deactivate(struct soapy_stream *st, int flags, int64_t time_ns)
{
	(void)flags;
	(void)time_ns;
	if (!st)
		return SOAPY_SDR_STREAM_ERROR;
	pthread_mutex_lock(&st->state_lock);
	st->active = false;
	st->burst_rem = 0;
	st->active_path = SOAPY_PATH_IDLE;
	pthread_cond_broadcast(&st->state_cond);
	while (st->thread_started && st->worker_running)
		pthread_cond_wait(&st->state_cond, &st->state_lock);
	pthread_mutex_unlock(&st->state_lock);

	if (!st->bypass_mode && st->radio)
		soapy_radio_stop_pump(st->radio);
	return 0;
}

void soapy_stream_destroy(struct soapy_stream *st)
{
	if (!st)
		return;
	if (st->thread_started) {
		pthread_mutex_lock(&st->state_lock);
		st->active = false;
		st->stop_thread = true;
		pthread_cond_broadcast(&st->state_cond);
		pthread_mutex_unlock(&st->state_lock);
		pthread_join(st->worker_thr, NULL);
		st->thread_started = false;
	}
	if (!st->bypass_mode && st->radio)
		soapy_radio_stop_pump(st->radio);
	if (st->stream_fd >= 0) {
		close(st->stream_fd);
		st->stream_fd = -1;
	}
	if (st->status_fd >= 0) {
		close(st->status_fd);
		st->status_fd = -1;
	}
	free(st->batch_slab);
	st->batch_slab = NULL;
	free(st->ddc_accum);
	st->ddc_accum = NULL;
	pthread_cond_destroy(&st->state_cond);
	pthread_mutex_destroy(&st->state_lock);
	pthread_mutex_destroy(&st->addr_lock);
	free(st);
}

const char *soapy_stream_path_name(enum soapy_stream_path p)
{
	switch (p) {
	case SOAPY_PATH_KERNEL_EXPORT: return "kernel_export";
	case SOAPY_PATH_USERSPACE_UDP: return "userspace_udp";
	case SOAPY_PATH_USERSPACE_TCP: return "userspace_tcp";
	case SOAPY_PATH_MOCK: return "mock";
	case SOAPY_PATH_USERSPACE_DDC_UDP: return "userspace_ddc_udp";
	case SOAPY_PATH_USERSPACE_DDC_TCP: return "userspace_ddc_tcp";
	case SOAPY_PATH_MOCK_DDC: return "mock_ddc";
	default: return "idle";
	}
}
