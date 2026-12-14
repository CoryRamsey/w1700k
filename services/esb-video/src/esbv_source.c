// SPDX-License-Identifier: MIT
/*
 * Resilient upstream ESB PCAP stream runner supporting:
 *   - Unix domain sockets (unix:///tmp/esb.sock or unix:/tmp/esb.sock)
 *   - TCP streams (host:port, exponential backoff 500ms..10s)
 *   - Local PCAP file replay with real-time timestamp pacing
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "esbv.h"

#define READ_BUF_SIZE 65536
#define MESH_STATE_MAX_BYTES 65536u
#define REMOTE_TCP_COOLDOWN_MS 5000LL

struct esbv_source {
	char source_addr[256];
	char dial_addr[256];
	char mesh_sock[256];
	char local_sock[256];
	char mesh_state_path[256];
	char pcap_file[256];
	int is_unix;
	int auto_mesh_unix;
	int is_file;

	esbv_packet_cb on_packet;
	void *cb_ctx;

	pthread_mutex_t mu;
	struct esbv_source_status status;
	int active_fd;

	pthread_t thread;
	int started;
	atomic_int stopping;
	uint64_t next_id;
};

struct buf_reader {
	int fd;
	uint8_t buf[READ_BUF_SIZE];
	size_t pos;
	size_t len;
};

struct promote_probe {
	const char *mesh_sock;
	const char *mesh_state_path;
	int check_remote;
	int64_t remote_retry_after_ms;
};

static int64_t mono_now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

static int unix_sock_ready(const char *path)
{
	struct stat st;

	return path && path[0] && stat(path, &st) == 0 && S_ISSOCK(st.st_mode);
}

/* Depth-aware, string-aware top-level JSON key lookup (depth == 1 inside root '{ ... }').
 * Never matches keys nested inside peers[] or child objects. */
static const char *json_find_top_val(const char *json, const char *want_key)
{
	if (!json || !want_key || !want_key[0])
		return NULL;
	size_t klen = strlen(want_key);
	int depth = 0, in_str = 0, esc = 0;
	const char *kstart = NULL;

	for (const char *p = json; *p; p++) {
		char c = *p;

		if (in_str) {
			if (esc) {
				esc = 0;
			} else if (c == '\\') {
				esc = 1;
			} else if (c == '"') {
				in_str = 0;
				if (depth == 1 && kstart) {
					size_t len = (size_t)(p - kstart);
					const char *q = p + 1;

					while (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n')
						q++;
					if (*q == ':' && len == klen && memcmp(kstart, want_key, klen) == 0) {
						q++;
						while (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n')
							q++;
						return *q ? q : NULL;
					}
				}
				kstart = NULL;
			}
			continue;
		}
		if (c == '"') {
			in_str = 1;
			if (depth == 1)
				kstart = p + 1;
		} else if (c == '{' || c == '[') {
			depth++;
		} else if (c == '}' || c == ']') {
			depth--;
			if (depth <= 0)
				break;
		}
	}
	return NULL;
}

static int validate_lan_ipv4_endpoint(const char *ep, char out_ip[20], uint16_t *out_port)
{
	if (!ep || !ep[0] || !out_ip || !out_port)
		return 0;
	const char *colon = strchr(ep, ':');

	if (!colon || strchr(colon + 1, ':') != NULL)
		return 0;
	size_t hlen = (size_t)(colon - ep);

	if (hlen < 7u || hlen >= 16u)
		return 0;
	char host[20];

	memcpy(host, ep, hlen);
	host[hlen] = '\0';

	const char *pstr = colon + 1;

	if (!pstr[0])
		return 0;
	unsigned long pval = 0;

	for (const char *q = pstr; *q; q++) {
		if (*q < '0' || *q > '9')
			return 0;
		pval = pval * 10ul + (unsigned long)(*q - '0');
		if (pval > 65535ul)
			return 0;
	}
	if (pval < 1024ul || pval > 65535ul)
		return 0;

	struct in_addr ina;

	if (inet_pton(AF_INET, host, &ina) != 1)
		return 0;
	uint32_t ip = ntohl(ina.s_addr);
	int ok_lan = ((ip & 0xff000000u) == 0x0a000000u) ||	/* 10.0.0.0/8 */
		     ((ip & 0xfff00000u) == 0xac100000u) ||	/* 172.16.0.0/12 */
		     ((ip & 0xffff0000u) == 0xc0a80000u) ||	/* 192.168.0.0/16 */
		     ((ip & 0xffff0000u) == 0xa9fe0000u) ||	/* 169.254.0.0/16 */
		     ((ip & 0xff000000u) == 0x7f000000u);	/* 127.0.0.0/8 */

	if (!ok_lan)
		return 0;
	snprintf(out_ip, 20, "%s", host);
	*out_port = (uint16_t)pval;
	return 1;
}

static int read_mesh_merged_tcp(const char *state_path, char out_ip[20], uint16_t *out_port)
{
	if (!state_path || !state_path[0] || !out_ip || !out_port)
		return 0;
	FILE *f = fopen(state_path, "rb");

	if (!f)
		return 0;
	char *buf = malloc(MESH_STATE_MAX_BYTES + 1u);

	if (!buf) {
		fclose(f);
		return 0;
	}
	size_t n = fread(buf, 1, MESH_STATE_MAX_BYTES, f);

	fclose(f);
	if (n == 0) {
		free(buf);
		return 0;
	}
	buf[n] = '\0';

	/* Only followers promote to leader's TCP merged relay (leaders use local /tmp/esb-mesh.sock). */
	const char *lv = json_find_top_val(buf, "is_leader");

	if (!lv || strncmp(lv, "false", 5) != 0) {
		free(buf);
		return 0;
	}
	const char *ev = json_find_top_val(buf, "merged_tcp_endpoint");

	if (!ev || *ev != '"') {
		free(buf);
		return 0;
	}
	ev++;
	char raw_ep[64];
	size_t o = 0;

	while (*ev && *ev != '"' && *ev != '\\' && o + 1 < sizeof(raw_ep))
		raw_ep[o++] = *ev++;
	raw_ep[o] = '\0';
	int valid = (*ev == '"') && validate_lan_ipv4_endpoint(raw_ep, out_ip, out_port);

	free(buf);
	return valid ? 1 : 0;
}

static int promote_probe_ready(const struct promote_probe *pp)
{
	if (!pp)
		return 0;
	if (pp->mesh_sock && unix_sock_ready(pp->mesh_sock))
		return 1;
	if (pp->check_remote && pp->mesh_state_path && pp->mesh_state_path[0] &&
	    mono_now_ms() >= pp->remote_retry_after_ms) {
		char ip[20];
		uint16_t port = 0;

		if (read_mesh_merged_tcp(pp->mesh_state_path, ip, &port))
			return 1;
	}
	return 0;
}

static int br_read_full(struct buf_reader *r, atomic_int *stopping, uint8_t *dst, size_t need,
			int *out_eof, const struct promote_probe *probe, int *out_promote,
			char *err_buf, size_t err_cap)
{
	size_t got = 0;

	*out_eof = 0;
	if (out_promote)
		*out_promote = 0;
	while (got < need) {
		if (r->pos < r->len) {
			size_t avail = r->len - r->pos;
			size_t take = (need - got) < avail ? (need - got) : avail;

			memcpy(dst + got, r->buf + r->pos, take);
			r->pos += take;
			got += take;
			continue;
		}
		if (atomic_load(stopping)) {
			*out_eof = 1;
			return -1;
		}
		if (probe) {
			struct pollfd pfd = { .fd = r->fd, .events = POLLIN };
			int pr = poll(&pfd, 1, 250);

			if (pr == 0) {
				if (promote_probe_ready(probe)) {
					if (out_promote)
						*out_promote = 1;
					return -1;
				}
				continue;
			}
			if (pr < 0) {
				if (errno == EINTR)
					continue;
				snprintf(err_buf, err_cap, "poll error: %s", strerror(errno));
				return -1;
			}
		}
		ssize_t n = read(r->fd, r->buf, sizeof(r->buf));

		if (n > 0) {
			r->pos = 0;
			r->len = (size_t)n;
		} else if (n == 0) {
			*out_eof = 1;
			return -1;
		} else {
			if (errno == EINTR)
				continue;
			snprintf(err_buf, err_cap, "read error: %s", strerror(errno));
			return -1;
		}
	}
	return 0;
}

static void sleep_interruptible_ms(atomic_int *stopping, int total_ms)
{
	int rem = total_ms;

	while (rem > 0 && !atomic_load(stopping)) {
		int step = rem > 50 ? 50 : rem;
		struct timespec ts = {
			.tv_sec = step / 1000,
			.tv_nsec = (long)(step % 1000) * 1000000L,
		};
		nanosleep(&ts, NULL);
		rem -= step;
	}
}

static void set_connected(struct esbv_source *s, uint32_t link_type)
{
	pthread_mutex_lock(&s->mu);
	s->status.connected = 1;
	s->status.last_error[0] = '\0';
	s->status.connected_at_ms = esbv_now_utc_ms();
	s->status.link_type = link_type;
	pthread_mutex_unlock(&s->mu);
}

static void set_disconnected(struct esbv_source *s, const char *err_msg, int count_reconnect)
{
	pthread_mutex_lock(&s->mu);
	s->status.connected = 0;
	snprintf(s->status.last_error, sizeof(s->status.last_error), "%s",
		 err_msg ? err_msg : "disconnected");
	if (count_reconnect)
		s->status.reconnects++;
	pthread_mutex_unlock(&s->mu);
}

static int connect_nonblock(int fd, const struct sockaddr *sa, socklen_t salen,
			    atomic_int *stopping, int timeout_ms, char *err_buf, size_t err_cap)
{
	int fl = fcntl(fd, F_GETFL, 0);

	if (fl >= 0)
		fcntl(fd, F_SETFL, fl | O_NONBLOCK);

	int rc = connect(fd, sa, salen);

	if (rc == 0)
		goto restore;
	if (errno != EINPROGRESS) {
		snprintf(err_buf, err_cap, "connect: %s", strerror(errno));
		return -1;
	}

	int elapsed = 0;

	while (elapsed < timeout_ms) {
		if (atomic_load(stopping)) {
			snprintf(err_buf, err_cap, "canceled");
			return -1;
		}
		struct pollfd pfd = { .fd = fd, .events = POLLOUT };
		int step = (timeout_ms - elapsed) > 100 ? 100 : (timeout_ms - elapsed);
		int pr = poll(&pfd, 1, step);

		if (pr > 0) {
			int so_err = 0;
			socklen_t sl = sizeof(so_err);

			if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &sl) < 0 || so_err != 0) {
				snprintf(err_buf, err_cap, "connect: %s",
					 strerror(so_err ? so_err : errno));
				return -1;
			}
			goto restore;
		}
		if (pr < 0 && errno != EINTR) {
			snprintf(err_buf, err_cap, "poll: %s", strerror(errno));
			return -1;
		}
		elapsed += step;
	}
	snprintf(err_buf, err_cap, "connect timeout");
	return -1;

restore:
	if (fl >= 0)
		fcntl(fd, F_SETFL, fl);
	return 0;
}

static int dial_unix(const char *path, atomic_int *stopping, char *err_buf, size_t err_cap)
{
	struct sockaddr_un uaddr;

	if (strlen(path) >= sizeof(uaddr.sun_path)) {
		snprintf(err_buf, err_cap, "unix path too long");
		return -1;
	}
	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);

	if (fd < 0) {
		snprintf(err_buf, err_cap, "socket: %s", strerror(errno));
		return -1;
	}
	memset(&uaddr, 0, sizeof(uaddr));
	uaddr.sun_family = AF_UNIX;
	memcpy(uaddr.sun_path, path, strlen(path) + 1);
	if (connect_nonblock(fd, (struct sockaddr *)&uaddr, sizeof(uaddr),
			     stopping, 5000, err_buf, err_cap) != 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static int dial_tcp(const char *addr, atomic_int *stopping, char *err_buf, size_t err_cap)
{
	char host[192] = "";
	char port[16] = "";

	if (addr[0] == '[') {
		const char *rb = strchr(addr, ']');

		if (!rb || rb[1] != ':') {
			snprintf(err_buf, err_cap, "invalid host:port");
			return -1;
		}
		size_t hlen = (size_t)(rb - (addr + 1));

		if (hlen >= sizeof(host))
			hlen = sizeof(host) - 1;
		memcpy(host, addr + 1, hlen);
		host[hlen] = '\0';
		snprintf(port, sizeof(port), "%s", rb + 2);
	} else {
		const char *colon = strrchr(addr, ':');

		if (!colon) {
			snprintf(err_buf, err_cap, "missing port in %.120s", addr);
			return -1;
		}
		size_t hlen = (size_t)(colon - addr);

		if (hlen >= sizeof(host))
			hlen = sizeof(host) - 1;
		memcpy(host, addr, hlen);
		host[hlen] = '\0';
		snprintf(port, sizeof(port), "%s", colon + 1);
	}

	struct addrinfo hints, *res = NULL;

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	int gai = getaddrinfo(host[0] ? host : "127.0.0.1", port, &hints, &res);

	if (gai != 0 || !res) {
		snprintf(err_buf, err_cap, "resolve: %s", gai_strerror(gai));
		return -1;
	}

	int fd = -1;

	for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
		fd = socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC, ai->ai_protocol);
		if (fd < 0)
			continue;
		int one = 1;

		setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
#ifdef TCP_KEEPIDLE
		int idle = 15;

		setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
#endif
		if (connect_nonblock(fd, ai->ai_addr, ai->ai_addrlen,
				     stopping, 5000, err_buf, err_cap) == 0)
			break;
		close(fd);
		fd = -1;
	}
	freeaddrinfo(res);
	return fd;
}

/* Direct IPv4-only TCP dialer (no DNS resolution) with short timeout for leader merged relay. */
static int dial_tcp_ipv4(const char *ip_str, uint16_t port, atomic_int *stopping,
			 int timeout_ms, char *err_buf, size_t err_cap)
{
	struct sockaddr_in sin;

	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_port = htons(port);
	if (inet_pton(AF_INET, ip_str, &sin.sin_addr) != 1) {
		snprintf(err_buf, err_cap, "invalid ipv4");
		return -1;
	}
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);

	if (fd < 0) {
		snprintf(err_buf, err_cap, "socket: %s", strerror(errno));
		return -1;
	}
	int one = 1;

	setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
#ifdef TCP_KEEPIDLE
	int idle = 15;

	setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
#endif
	if (connect_nonblock(fd, (struct sockaddr *)&sin, sizeof(sin),
			     stopping, timeout_ms, err_buf, err_cap) != 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static int consume_pcap_fd(struct esbv_source *s, int fd, int paced,
			   const struct promote_probe *probe, int *out_promote,
			   int *out_eof, char *err_buf, size_t err_cap)
{
	struct buf_reader *br = calloc(1, sizeof(*br));
	uint8_t *raw = malloc(ESBV_MAX_PACKET_BYTES);

	if (out_promote)
		*out_promote = 0;
	if (!br || !raw) {
		free(br);
		free(raw);
		snprintf(err_buf, err_cap, "out of memory");
		return -1;
	}
	br->fd = fd;

	uint8_t gh_buf[24];

	if (br_read_full(br, &s->stopping, gh_buf, sizeof(gh_buf), out_eof,
			 probe, out_promote, err_buf, err_cap) != 0) {
		free(br);
		free(raw);
		return -1;
	}

	struct esbv_pcap_global_hdr gh;

	if (esbv_pcap_parse_global_hdr(gh_buf, &gh) != 0) {
		snprintf(err_buf, err_cap, "invalid pcap magic");
		free(br);
		free(raw);
		return -1;
	}
	if (gh.linktype != ESBV_LINKTYPE_USER0) {
		snprintf(err_buf, err_cap, "unsupported pcap linktype %u (expected DLT_USER0=%u)",
			 gh.linktype, ESBV_LINKTYPE_USER0);
		free(br);
		free(raw);
		return -1;
	}

	set_connected(s, gh.linktype);
	fprintf(stderr, "[source] connected to %s (PCAP v%u.%u, linktype=%u)\n",
		s->status.address, gh.version_major, gh.version_minor, gh.linktype);

	double last_ts = 0.0;
	int64_t cached_now = 0;
	uint32_t now_tick = 0;
	struct timespec last_probe = { 0, 0 };

	if (probe)
		clock_gettime(CLOCK_MONOTONIC, &last_probe);

	while (!atomic_load(&s->stopping)) {
		if (probe && (now_tick & 15u) == 0) {
			struct timespec cur;

			clock_gettime(CLOCK_MONOTONIC, &cur);
			int64_t dms = (int64_t)(cur.tv_sec - last_probe.tv_sec) * 1000 +
				      (int64_t)(cur.tv_nsec - last_probe.tv_nsec) / 1000000;

			if (dms >= 500) {
				last_probe = cur;
				if (promote_probe_ready(probe)) {
					if (out_promote)
						*out_promote = 1;
					break;
				}
			}
		}
		uint8_t rh[16];

		if (br_read_full(br, &s->stopping, rh, sizeof(rh), out_eof,
				 probe, out_promote, err_buf, err_cap) != 0)
			break;

		uint32_t ts_sec = 0, ts_sub = 0, incl_len = 0;

		esbv_pcap_parse_rec_hdr(&gh, rh, &ts_sec, &ts_sub, &incl_len);
		if (incl_len > ESBV_MAX_PACKET_BYTES) {
			snprintf(err_buf, err_cap, "packet length %u exceeds max %u",
				 incl_len, ESBV_MAX_PACKET_BYTES);
			break;
		}
		if (incl_len > 0 &&
		    br_read_full(br, &s->stopping, raw, incl_len, out_eof,
				 probe, out_promote, err_buf, err_cap) != 0)
			break;

		struct esbv_packet pkt;

		if (esbv_parse_esb_frame(raw, incl_len, &pkt) != 0)
			continue;

		s->next_id++;
		pkt.id = s->next_id;
		pkt.ts_sec = ts_sec;
		if (gh.nanosec) {
			pkt.ts_usec = ts_sub / 1000u;
			pkt.timestamp = (double)ts_sec + (double)ts_sub / 1e9;
		} else {
			pkt.ts_usec = ts_sub;
			pkt.timestamp = (double)ts_sec + (double)ts_sub / 1e6;
		}

		if (paced) {
			if (last_ts > 0.0 && pkt.timestamp > last_ts) {
				double delta_ms = (pkt.timestamp - last_ts) * 1000.0;

				if (delta_ms > 0.5 && delta_ms < 250.0)
					sleep_interruptible_ms(&s->stopping, (int)delta_ms);
			}
			last_ts = pkt.timestamp;
			pkt.received_at_ms = esbv_now_utc_ms();
		} else {
			if ((now_tick & 31u) == 0 || br->pos >= br->len || cached_now == 0)
				cached_now = esbv_now_utc_ms();
			now_tick++;
			pkt.received_at_ms = cached_now;
		}

		if (s->on_packet)
			s->on_packet(s->cb_ctx, &pkt);
	}

	free(br);
	free(raw);
	return 0;
}

static void *source_thread(void *arg)
{
	struct esbv_source *s = arg;

	if (s->is_file) {
		while (!atomic_load(&s->stopping)) {
			int fd = open(s->pcap_file, O_RDONLY | O_CLOEXEC);

			if (fd < 0) {
				set_disconnected(s, strerror(errno), 0);
				fprintf(stderr, "[source] open pcap file %s failed: %s\n",
					s->pcap_file, strerror(errno));
				return NULL;
			}
			pthread_mutex_lock(&s->mu);
			s->active_fd = fd;
			pthread_mutex_unlock(&s->mu);

			int eof = 0;
			char err_buf[160] = "";

			consume_pcap_fd(s, fd, 1, NULL, NULL, &eof, err_buf, sizeof(err_buf));

			pthread_mutex_lock(&s->mu);
			s->active_fd = -1;
			pthread_mutex_unlock(&s->mu);
			close(fd);

			if (atomic_load(&s->stopping))
				return NULL;
			if (!eof && err_buf[0]) {
				set_disconnected(s, err_buf, 0);
				fprintf(stderr, "[source] pcap replay error: %s\n", err_buf);
				return NULL;
			}
			sleep_interruptible_ms(&s->stopping, 500);
		}
		return NULL;
	}

	int backoff_ms = 500;
	const int max_backoff_ms = 10000;
	int64_t remote_retry_after_ms = 0;

	while (!atomic_load(&s->stopping)) {
		char err_buf[160] = "";
		int fd = -1;
		int on_mesh = 0; /* 0 = local unix, 1 = local mesh unix, 2 = leader merged TCP */

		if (s->is_unix && s->auto_mesh_unix) {
			if (unix_sock_ready(s->mesh_sock)) {
				fd = dial_unix(s->mesh_sock, &s->stopping, err_buf, sizeof(err_buf));
				if (fd >= 0) {
					on_mesh = 1;
					pthread_mutex_lock(&s->mu);
					snprintf(s->status.mode, sizeof(s->status.mode), "unix");
					snprintf(s->status.address, sizeof(s->status.address),
						 "unix://%.240s", s->mesh_sock);
					pthread_mutex_unlock(&s->mu);
				}
			}
			if (fd < 0 && !atomic_load(&s->stopping) &&
			    mono_now_ms() >= remote_retry_after_ms) {
				char rem_ip[20];
				uint16_t rem_port = 0;

				if (read_mesh_merged_tcp(s->mesh_state_path, rem_ip, &rem_port)) {
					char rem_err[160] = "";

					fd = dial_tcp_ipv4(rem_ip, rem_port, &s->stopping, 1500,
							   rem_err, sizeof(rem_err));
					if (fd >= 0) {
						on_mesh = 2;
						pthread_mutex_lock(&s->mu);
						snprintf(s->status.mode, sizeof(s->status.mode), "tcp");
						snprintf(s->status.address, sizeof(s->status.address),
							 "tcp://%s:%u", rem_ip, (unsigned)rem_port);
						pthread_mutex_unlock(&s->mu);
					} else {
						remote_retry_after_ms = mono_now_ms() + REMOTE_TCP_COOLDOWN_MS;
					}
				}
			}
			if (fd < 0 && !atomic_load(&s->stopping)) {
				fd = dial_unix(s->local_sock, &s->stopping, err_buf, sizeof(err_buf));
				if (fd >= 0) {
					on_mesh = 0;
					pthread_mutex_lock(&s->mu);
					snprintf(s->status.mode, sizeof(s->status.mode), "unix");
					snprintf(s->status.address, sizeof(s->status.address),
						 "unix://%.240s", s->local_sock);
					pthread_mutex_unlock(&s->mu);
				}
			}
		} else {
			fd = s->is_unix
				? dial_unix(s->dial_addr, &s->stopping, err_buf, sizeof(err_buf))
				: dial_tcp(s->dial_addr, &s->stopping, err_buf, sizeof(err_buf));
		}

		if (fd < 0) {
			if (atomic_load(&s->stopping))
				return NULL;
			set_disconnected(s, err_buf[0] ? err_buf : "dial failed", 1);
			sleep_interruptible_ms(&s->stopping, backoff_ms);
			backoff_ms *= 2;
			if (backoff_ms > max_backoff_ms)
				backoff_ms = max_backoff_ms;
			continue;
		}

		backoff_ms = 500;
		pthread_mutex_lock(&s->mu);
		s->active_fd = fd;
		pthread_mutex_unlock(&s->mu);

		int eof = 0;
		int promote = 0;
		struct promote_probe probe_cfg = {
			.mesh_sock = s->mesh_sock,
			.mesh_state_path = s->mesh_state_path,
			.check_remote = (on_mesh == 0) ? 1 : 0,
			.remote_retry_after_ms = remote_retry_after_ms,
		};
		const struct promote_probe *probe_ptr =
			(s->auto_mesh_unix && on_mesh != 1) ? &probe_cfg : NULL;

		consume_pcap_fd(s, fd, 0, probe_ptr, &promote, &eof, err_buf, sizeof(err_buf));

		pthread_mutex_lock(&s->mu);
		s->active_fd = -1;
		pthread_mutex_unlock(&s->mu);
		close(fd);

		if (atomic_load(&s->stopping))
			return NULL;
		if (promote) {
			/* Seamless promotion: local /tmp/esb.sock -> /tmp/esb-mesh.sock or leader TCP relay */
			continue;
		}
		const char *msg = (!eof && err_buf[0]) ? err_buf : "upstream closed connection";

		set_disconnected(s, msg, 1);
		if (on_mesh && s->auto_mesh_unix) {
			if (on_mesh == 2)
				remote_retry_after_ms = mono_now_ms() + REMOTE_TCP_COOLDOWN_MS;
			/* Immediate fallback to local /tmp/esb.sock when mesh relay closes */
			continue;
		}
		sleep_interruptible_ms(&s->stopping, 1000);
	}
	return NULL;
}

struct esbv_source *esbv_source_new(const char *source_addr, const char *pcap_file,
				    esbv_packet_cb on_packet, void *cb_ctx)
{
	struct esbv_source *s = calloc(1, sizeof(*s));

	if (!s)
		return NULL;
	pthread_mutex_init(&s->mu, NULL);
	s->active_fd = -1;
	s->on_packet = on_packet;
	s->cb_ctx = cb_ctx;

	if (pcap_file && pcap_file[0]) {
		s->is_file = 1;
		snprintf(s->pcap_file, sizeof(s->pcap_file), "%s", pcap_file);
		snprintf(s->status.address, sizeof(s->status.address), "%s", pcap_file);
		snprintf(s->status.mode, sizeof(s->status.mode), "pcap_file");
	} else {
		const char *src = (source_addr && source_addr[0]) ? source_addr : "10.77.0.1:57014";

		snprintf(s->source_addr, sizeof(s->source_addr), "%s", src);
		snprintf(s->status.address, sizeof(s->status.address), "%s", src);
		if (strncmp(src, "unix://", 7) == 0) {
			s->is_unix = 1;
			snprintf(s->dial_addr, sizeof(s->dial_addr), "%s", src + 7);
			snprintf(s->status.mode, sizeof(s->status.mode), "unix");
		} else if (strncmp(src, "unix:", 5) == 0) {
			s->is_unix = 1;
			snprintf(s->dial_addr, sizeof(s->dial_addr), "%s", src + 5);
			snprintf(s->status.mode, sizeof(s->status.mode), "unix");
		} else {
			snprintf(s->dial_addr, sizeof(s->dial_addr), "%s", src);
			snprintf(s->status.mode, sizeof(s->status.mode), "tcp");
		}
		if (s->is_unix) {
			const char *env_mesh = getenv("W1700K_ESB_MESH_SOCK");
			const char *env_loc = getenv("W1700K_ESB_LOCAL_SOCK");
			const char *env_state = getenv("W1700K_MESH_STATE");
			const char *ms = (env_mesh && env_mesh[0]) ? env_mesh : "/tmp/esb-mesh.sock";
			const char *ls = (env_loc && env_loc[0]) ? env_loc : "/tmp/esb.sock";
			const char *st = (env_state && env_state[0]) ? env_state : "/run/w1700k-mesh/state.json";

			if (strcmp(s->dial_addr, ls) == 0 || strcmp(s->dial_addr, ms) == 0) {
				s->auto_mesh_unix = 1;
				snprintf(s->mesh_sock, sizeof(s->mesh_sock), "%s", ms);
				snprintf(s->local_sock, sizeof(s->local_sock), "%s", ls);
				snprintf(s->mesh_state_path, sizeof(s->mesh_state_path), "%s", st);
			}
		}
	}
	return s;
}

int esbv_source_start(struct esbv_source *s)
{
	if (!s || s->started)
		return -1;
	atomic_store(&s->stopping, 0);
	if (pthread_create(&s->thread, NULL, source_thread, s) != 0)
		return -1;
	s->started = 1;
	return 0;
}

void esbv_source_stop(struct esbv_source *s)
{
	if (!s)
		return;
	atomic_store(&s->stopping, 1);
	pthread_mutex_lock(&s->mu);
	if (s->active_fd >= 0 && !s->is_file)
		shutdown(s->active_fd, SHUT_RDWR);
	pthread_mutex_unlock(&s->mu);
	if (s->started) {
		pthread_join(s->thread, NULL);
		s->started = 0;
	}
}

void esbv_source_free(struct esbv_source *s)
{
	if (!s)
		return;
	esbv_source_stop(s);
	pthread_mutex_destroy(&s->mu);
	free(s);
}

void esbv_source_status(struct esbv_source *s, struct esbv_source_status *out)
{
	if (!out)
		return;
	memset(out, 0, sizeof(*out));
	if (!s)
		return;
	pthread_mutex_lock(&s->mu);
	*out = s->status;
	pthread_mutex_unlock(&s->mu);
}

void esbv_source_status_to_json(struct esbv_sbuf *b, const struct esbv_source_status *st)
{
	esbv_sbuf_puts(b, "{\"address\":");
	esbv_sbuf_json_str(b, st->address);
	esbv_sbuf_puts(b, ",\"mode\":");
	esbv_sbuf_json_str(b, st->mode);
	esbv_sbuf_printf(b, ",\"connected\":%s", st->connected ? "true" : "false");
	if (st->last_error[0]) {
		esbv_sbuf_puts(b, ",\"last_error\":");
		esbv_sbuf_json_str(b, st->last_error);
	}
	if (st->connected_at_ms > 0) {
		char iso[32];

		esbv_format_iso8601_ms(st->connected_at_ms, iso, sizeof(iso));
		esbv_sbuf_printf(b, ",\"connected_at\":\"%s\"", iso);
	}
	esbv_sbuf_printf(b, ",\"reconnects\":%d", st->reconnects);
	if (st->link_type != 0)
		esbv_sbuf_printf(b, ",\"link_type\":%u", st->link_type);
	esbv_sbuf_putc(b, '}');
}
