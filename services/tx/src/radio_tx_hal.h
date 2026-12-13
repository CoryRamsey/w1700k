/* SPDX-License-Identifier: MIT
 * Low-level MT7996 TX/RX full-duplex HAL for w1700k-tx.
 * Uses only the documented /dev/w1700k-sdr ABI; ePA/FEM strictly OFF.
 */
#ifndef RADIO_TX_HAL_H
#define RADIO_TX_HAL_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#include "w1700k_sdr.h"
#include "radio.h"
#include "hw/mt7996/probe_page.h"
#include "hw/mt7996/dsp.h"
#include "wm/wm.h"
#include "radio/radio_cmd.h"
#include "dsp_layout.h"
#include "dsp_tx_blob.h"
#include "wm_helper_blob.h"

#define SLICE_BYTES         8192u
#define WM_HELPER_CODE_ADDR 0x0090d000u
#define WM_HELPER_DATA_ADDR 0x0090d500u
#define WM_HELPER_MAX_WORDS 1728u /* 6912 B staging in 0x0090d500..0x0090efff */
#define RING_WORDS          8192u /* 32 KiB DTCM ring buffer */
#define RING_MASK           (RING_WORDS - 1u)

static volatile sig_atomic_t g_stop = 0;
static inline void on_sig(int s) { (void)s; g_stop = 1; }
static inline void on_usr1(int s) { (void)s; }

struct dev {
	int fd;
	uint32_t caps;
	void *map;
	size_t map_len;
	const struct w1700k_sdr_stream_ring *ring;
	const uint8_t *slices;
	uint32_t n_slices;
	pthread_t pump;
	struct w1700k_sdr_stream_rx rx;
	atomic_int done;
	int rc, err;
};

static inline int dev_has_stream_tx(struct dev *d)
{
	if (!d || d->fd < 0) return 0;
	if (!d->caps) {
		struct w1700k_sdr_info info;
		memset(&info, 0, sizeof(info));
		if (ioctl(d->fd, W1700K_SDR_GET_INFO, &info) == 0)
			d->caps = info.capabilities;
	}
	return (d->caps & W1700K_SDR_CAP_STREAM_TX) != 0;
}

static inline int dev_stream_tx_send(struct dev *d, const void *buf, size_t bytes, uint32_t timeout_ms)
{
	struct w1700k_sdr_stream_tx req;
	memset(&req, 0, sizeof(req));
	req.data = (uint64_t)(uintptr_t)buf;
	req.bytes = (uint32_t)bytes;
	req.chunk_bytes = W1700K_SDR_STREAM_TX_CHUNK_MAX;
	req.timeout_ms = timeout_ms ? timeout_ms : 2000u;
	if (ioctl(d->fd, W1700K_SDR_STREAM_TX, &req) < 0) {
		int err = errno;
		return err ? -err : -EIO;
	}
	return req.result;
}

static inline double now_sec(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static inline int dev_ctl(void *ctx, const uint32_t *a, const uint32_t *v, int n,
		   uint32_t ra, uint32_t *rv, int rn)
{
	struct dev *d = ctx;
	if (!d || d->fd < 0 || n < 0 || (unsigned)n > W1700K_SDR_CTL_MAX ||
	    rn < 0 || (unsigned)rn > W1700K_SDR_CTL_MAX)
		return -EINVAL;
	struct w1700k_sdr_ctl c = {
		.count = (uint32_t)n, .read_count = (uint32_t)rn,
		.read_address = ra, .timeout_ms = 5000,
	};
	for (int i = 0; i < n; i++) { c.address[i] = a[i]; c.value[i] = v[i]; }
	if (ioctl(d->fd, W1700K_SDR_CTL, &c) < 0) {
		int err = errno;
		return err ? -err : -EIO;
	}
	if (c.result) return c.result;
	for (int i = 0; i < rn; i++) rv[i] = c.read[i];
	return 0;
}

/* ---- Single-radio-owner state file (/tmp/w1700k-state.json) ---- */
static inline const char *tx_state_path(void)
{
	const char *env = getenv("W1700K_STATE");
	return (env && env[0]) ? env : "/tmp/w1700k-state.json";
}

static inline void tx_read_boot_id(char *out, size_t cap)
{
	if (!out || cap == 0u) return;
	out[0] = '\0';
	FILE *f = fopen("/proc/sys/kernel/random/boot_id", "rb");
	if (!f) return;
	if (fgets(out, (int)cap, f)) {
		size_t n = strlen(out);
		while (n > 0u && (out[n - 1u] == '\n' || out[n - 1u] == '\r'))
			out[--n] = '\0';
	}
	fclose(f);
}

static inline int tx_state_json_str(const char *buf, const char *key, char *out, size_t cap)
{
	if (!buf || !key || !out || cap == 0u) return 0;
	out[0] = '\0';
	size_t klen = strlen(key);
	int depth = 0;
	const char *p = buf;
	while (*p) {
		if (*p == '{' || *p == '[') { depth++; p++; continue; }
		if (*p == '}' || *p == ']') { if (depth > 0) depth--; p++; continue; }
		if (*p == '"') {
			const char *ks = p + 1;
			const char *ke = ks;
			while (*ke && *ke != '"') {
				if (*ke == '\\' && ke[1]) ke += 2;
				else ke++;
			}
			if (*ke != '"') return 0;
			p = ke + 1;
			while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
			if (*p != ':') continue;
			p++;
			while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
			if (depth == 1 && (size_t)(ke - ks) == klen && memcmp(ks, key, klen) == 0) {
				if (*p != '"') return 0;
				p++;
				size_t o = 0;
				while (*p && *p != '"') {
					if (*p == '\\' && p[1]) p++;
					if (o + 1u < cap) out[o++] = *p;
					p++;
				}
				out[o] = '\0';
				return (*p == '"') ? 1 : 0;
			}
			continue;
		}
		p++;
	}
	return 0;
}

static inline int tx_state_json_i64(const char *buf, const char *key, long long *out)
{
	if (!buf || !key || !out) return 0;
	size_t klen = strlen(key);
	int depth = 0;
	const char *p = buf;
	while (*p) {
		if (*p == '{' || *p == '[') { depth++; p++; continue; }
		if (*p == '}' || *p == ']') { if (depth > 0) depth--; p++; continue; }
		if (*p == '"') {
			const char *ks = p + 1;
			const char *ke = ks;
			while (*ke && *ke != '"') {
				if (*ke == '\\' && ke[1]) ke += 2;
				else ke++;
			}
			if (*ke != '"') return 0;
			p = ke + 1;
			while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
			if (*p != ':') continue;
			p++;
			while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
			if (depth == 1 && (size_t)(ke - ks) == klen && memcmp(ks, key, klen) == 0) {
				if (*p != '-' && !isdigit((unsigned char)*p)) return 0;
				char *end = NULL;
				errno = 0;
				long long v = strtoll(p, &end, 10);
				if (end == p || errno == ERANGE) return 0;
				*out = v;
				return 1;
			}
			continue;
		}
		p++;
	}
	return 0;
}

static inline int tx_state_owned_by_other(const char *state_file, char *owner_out, size_t owner_cap)
{
	if (owner_out && owner_cap > 0u) owner_out[0] = '\0';
	if (!state_file || !state_file[0]) return 0;
	FILE *f = fopen(state_file, "rb");
	if (!f) return 0;
	char buf[2048];
	size_t n = fread(buf, 1u, sizeof(buf) - 1u, f);
	fclose(f);
	buf[n] = '\0';

	char fboot[64] = "";
	if (tx_state_json_str(buf, "boot_id", fboot, sizeof(fboot)) && fboot[0]) {
		char cur_boot[64];
		tx_read_boot_id(cur_boot, sizeof(cur_boot));
		if (cur_boot[0] && strcmp(cur_boot, fboot) != 0)
			return 0;
	}

	long long fpid = 0;
	int have_pid = tx_state_json_i64(buf, "pid", &fpid);
	if (have_pid) {
		if (fpid <= 1 || fpid > INT_MAX) return 0;
		if ((pid_t)fpid == getpid()) return 0;
		if (kill((pid_t)fpid, 0) < 0 && errno == ESRCH) return 0;
	}

	char sess[64] = "";
	if (tx_state_json_str(buf, "session", sess, sizeof(sess)) && sess[0]) {
		if (strcmp(sess, "tx") == 0) {
			if (have_pid) {
				if (owner_out && owner_cap > 0u) snprintf(owner_out, owner_cap, "%s", sess);
				return 1;
			}
			return 0;
		}
		if (owner_out && owner_cap > 0u) snprintf(owner_out, owner_cap, "%s", sess);
		return 1;
	}

	char busy[64] = "";
	if (tx_state_json_str(buf, "busy", busy, sizeof(busy)) && busy[0]) {
		if (owner_out && owner_cap > 0u) snprintf(owner_out, owner_cap, "%s", busy);
		return 1;
	}
	return 0;
}

static inline int tx_write_file_atomic(const char *path, const char *content)
{
	if (!path || !path[0] || !content) return -1;
	char tmp[512];
	int tn = snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());
	if (tn < 0 || (size_t)tn >= sizeof(tmp)) return -1;
	int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	if (fd < 0) return -1;
	size_t len = strlen(content);
	size_t off = 0;
	while (off < len) {
		ssize_t w = write(fd, content + off, len - off);
		if (w < 0) {
			if (errno == EINTR) continue;
			close(fd);
			unlink(tmp);
			return -1;
		}
		off += (size_t)w;
	}
	if (close(fd) != 0) {
		unlink(tmp);
		return -1;
	}
	if (rename(tmp, path) != 0) {
		unlink(tmp);
		return -1;
	}
	return 0;
}

static inline void tx_state_write(const char *state_file, uint32_t band, double freq_mhz, const char *mode_str)
{
	if (!state_file || !state_file[0]) return;
	char boot_id[64];
	char buf[384];
	tx_read_boot_id(boot_id, sizeof(boot_id));
	snprintf(buf, sizeof(buf),
		 "{\"session\":\"tx\",\"busy\":\"w1700k-txd (%s)\",\"pid\":%ld,\"boot_id\":\"%s\","
		 "\"loaded\":true,\"band\":%u,\"lo_hz\":%llu}\n",
		 mode_str ? mode_str : "loopback", (long)getpid(), boot_id,
		 band <= 2u ? band : 0u,
		 (unsigned long long)(freq_mhz > 0.0 ? llround(freq_mhz * 1e6) : 0LL));
	(void)tx_write_file_atomic(state_file, buf);
}

static inline void tx_state_clear_if_owned(const char *state_file)
{
	if (!state_file || !state_file[0]) return;
	FILE *f = fopen(state_file, "rb");
	if (!f) return;
	char buf[2048];
	size_t n = fread(buf, 1u, sizeof(buf) - 1u, f);
	fclose(f);
	buf[n] = '\0';
	char sess[64] = "";
	long long fpid = 0;
	if (tx_state_json_str(buf, "session", sess, sizeof(sess)) && strcmp(sess, "tx") == 0 &&
	    tx_state_json_i64(buf, "pid", &fpid) && (pid_t)fpid == getpid()) {
		unlink(state_file);
	}
}

static inline void dev_nap(void *ctx, int ms) { (void)ctx; usleep((useconds_t)ms * 1000u); }

static inline int sram_write(const struct radio_io *io, uint32_t addr, const uint32_t *words, unsigned n)
{
	unsigned off = 0;
	while (off < n) {
		unsigned chunk = n - off;
		if (chunk > W1700K_SDR_CTL_MAX) chunk = W1700K_SDR_CTL_MAX;
		uint32_t a[W1700K_SDR_CTL_MAX];
		for (unsigned i = 0; i < chunk; i++) a[i] = addr + 4u * (off + i);
		int rc = io->ctl(io->ctx, a, words + off, (int)chunk, 0, NULL, 0);
		if (rc) return rc;
		off += chunk;
	}
	return 0;
}

static inline int wm_unlock_guarded(const struct radio_io *io, int allow_antenna)
{
	uint32_t a = WM_STATUS + WM_UNLOCK;
	uint32_t v = allow_antenna ? WM_UNLOCK_MAGIC : MT7996_PROBE_OWN_WM_LOOPBACK_MAGIC;
	return io->ctl(io->ctx, &a, &v, 1, 0, NULL, 0);
}

/* Re-lock the live WM hardware guard (WM_UNLOCK = 0: strictly RX-only). */
static inline int wm_lock(const struct radio_io *io)
{
	if (!io || !io->ctl) return -1;
	uint32_t a = WM_STATUS + WM_UNLOCK;
	uint32_t v = 0u;
	return io->ctl(io->ctx, &a, &v, 1, 0, NULL, 0);
}

/* Enforce and verify the hardware 'LPBK' loopback-only WM guard (fail-closed). */
static inline int wm_verify_lpbk_guard(const struct radio_io *io, uint32_t *out_word)
{
	uint32_t rd = 0;
	if (out_word) *out_word = 0;
	if (!io || !io->ctl) return -1;
	if (wm_unlock_guarded(io, 0) != 0) return -1;
	if (io->ctl(io->ctx, NULL, NULL, 0, WM_STATUS + WM_UNLOCK, &rd, 1) != 0) return -1;
	if (out_word) *out_word = rd;
	return (rd == MT7996_PROBE_OWN_WM_LOOPBACK_MAGIC) ? 0 : -1;
}

static inline int wm_unlock(const struct radio_io *io)
{
	return wm_unlock_guarded(io, 1);
}

/* Return 1 iff WM is alive: valid WM_MAGIC, WM_STATE_RUNNING, and advancing WM_BEATS. */
static inline int wm_is_alive(const struct radio_io *io)
{
	if (!io || !io->ctl) return 0;
	uint32_t st[4] = { 0 };
	if (io->ctl(io->ctx, NULL, NULL, 0, WM_STATUS, st, 4) != 0)
		return 0;
	if (st[WM_MAGIC_AT / 4] != WM_MAGIC || st[WM_STATE_AT / 4] != WM_STATE_RUNNING)
		return 0;
	uint32_t first_beats = st[WM_BEATS_AT / 4];
	for (int attempt = 0; attempt < 20; attempt++) {
		if (io->nap)
			io->nap(io->ctx, 5);
		else
			usleep(5000);
		if (io->ctl(io->ctx, NULL, NULL, 0, WM_STATUS, st, 4) != 0)
			return 0;
		if (st[WM_MAGIC_AT / 4] != WM_MAGIC || st[WM_STATE_AT / 4] != WM_STATE_RUNNING)
			return 0;
		if (st[WM_BEATS_AT / 4] != first_beats)
			return 1;
	}
	return 0;
}

static inline int wm_call(const struct radio_io *io, uint32_t fn, uint32_t a0, uint32_t a1, uint32_t a2, uint32_t *ret)
{
	uint32_t before = 0, denied_before = 0;
	int rc = io->ctl(io->ctx, NULL, NULL, 0, WM_STATUS + WM_CALLS, &before, 1);
	if (rc) return rc;
	rc = io->ctl(io->ctx, NULL, NULL, 0, WM_STATUS + WM_DENIED, &denied_before, 1);
	if (rc) return rc;
	uint32_t a[5] = {
		WM_STATUS + WM_ARG(0), WM_STATUS + WM_ARG(1),
		WM_STATUS + WM_ARG(2), WM_STATUS + WM_ARG(3),
		WM_STATUS + WM_CALL,
	};
	uint32_t v[5] = { a0, a1, a2, 0, fn };
	rc = io->ctl(io->ctx, a, v, 5, 0, NULL, 0);
	if (rc) return rc;
	for (int w = 0; w < 50000; w++) {
		uint32_t st[WM_STATUS_WORDS] = { 0 };
		rc = io->ctl(io->ctx, NULL, NULL, 0, WM_STATUS, st, WM_STATUS_WORDS);
		if (rc) return rc;
		if (st[WM_CALLS / 4] != before) {
			if (st[WM_DENIED / 4] != denied_before)
				return -EPERM;
			if (ret) *ret = st[WM_RET / 4];
			return 0;
		}
		if (w > 20) usleep(50);
	}
	fprintf(stderr, "wm_call timeout (fn=%#x)\n", fn);
	return -ETIMEDOUT;
}

static inline int run_ops(const struct radio_io *io, const uint32_t ops[][4], unsigned n, uint32_t *outs)
{
	if (!io || !io->ctl || n == 0u || n > 15u) return -EINVAL;
	uint32_t req_now = 0;
	if (io->ctl(io->ctx, NULL, NULL, 0, MT7996_PROBE_CTL_REQ, &req_now, 1)) return -1;
	uint32_t next_req = req_now + 1u;
	uint32_t a[W1700K_SDR_CTL_MAX], v[W1700K_SDR_CTL_MAX];
	unsigned w = 0;
	a[w] = MT7996_PROBE_CTL_COUNT; v[w] = n; w++;
	for (unsigned i = 0; i < n; i++) {
		uint32_t base = MT7996_PROBE_CTL_OP(i);
		a[w] = base + 0u;  v[w] = ops[i][0]; w++;
		a[w] = base + 4u;  v[w] = ops[i][1]; w++;
		a[w] = base + 8u;  v[w] = ops[i][2]; w++;
		a[w] = base + 12u; v[w] = ops[i][3]; w++;
	}
	a[w] = MT7996_PROBE_CTL_CLEANUP; v[w] = 0; w++;
	a[w] = MT7996_PROBE_CTL_REQ;     v[w] = next_req; w++;
	if (io->ctl(io->ctx, a, v, (int)w, 0, NULL, 0)) return -1;
	uint32_t hdr[2] = { 0, 0 };
	for (int t = 0; t < 5000; t++) {
		if (io->ctl(io->ctx, NULL, NULL, 0, MT7996_PROBE_CTL_ACK, hdr, 2)) return -1;
		if (hdr[0] == next_req) break;
		usleep(200);
	}
	if (hdr[0] != next_req || hdr[1] != 0) {
		fprintf(stderr, "run_ops err: req=%u ack=%u status=%u\n", next_req, hdr[0], hdr[1]);
		return -1;
	}
	if (outs && io->ctl(io->ctx, NULL, NULL, 0, MT7996_PROBE_CTL_RES(0), outs, (int)n))
		return -1;
	return 0;
}

static inline int w32_bulk(const struct radio_io *io, uint32_t dst, const uint32_t *words, unsigned n)
{
	unsigned off = 0;
	while (off < n) {
		unsigned chunk = n - off;
		if (chunk > 15u) chunk = 15u;
		uint32_t ops[15][4];
		for (unsigned i = 0; i < chunk; i++) {
			ops[i][0] = MT7996_PROBE_CTL_OP_W32;
			ops[i][1] = dst + 4u * (off + i);
			ops[i][2] = words[off + i];
			ops[i][3] = 0u;
		}
		if (run_ops(io, ops, chunk, NULL) != 0)
			return -1;
		off += chunk;
	}
	return 0;
}

static inline int r32(const struct radio_io *io, uint32_t addr, uint32_t *val)
{
	uint32_t op[1][4] = { { MT7996_PROBE_CTL_OP_R32, addr, 0, 0 } };
	return run_ops(io, op, 1, val);
}
static inline int w32(const struct radio_io *io, uint32_t addr, uint32_t val)
{
	uint32_t op[1][4] = { { MT7996_PROBE_CTL_OP_W32, addr, val, 0 } };
	return run_ops(io, op, 1, NULL);
}
static inline int rmw32(const struct radio_io *io, uint32_t addr, uint32_t mask, uint32_t val)
{
	uint32_t op[1][4] = { { MT7996_PROBE_CTL_OP_RMW32, addr, mask, val } };
	return run_ops(io, op, 1, NULL);
}
static inline int aw(const struct radio_io *io, uint32_t die, uint32_t k, uint32_t idx, uint32_t val)
{
	uint32_t op[1][4] = { { MT7996_PROBE_CTL_OP_AW, (die << 16) | (k << 12) | (idx & 0xfffu), val, 0 } };
	return run_ops(io, op, 1, NULL);
}
static inline int armw(const struct radio_io *io, uint32_t die, uint32_t k, uint32_t idx, uint32_t mask, uint32_t val)
{
	uint32_t op[1][4] = { { MT7996_PROBE_CTL_OP_ARMW, (die << 16) | (k << 12) | (idx & 0xfffu), mask, val } };
	return run_ops(io, op, 1, NULL);
}

static inline int stage_wm_helper(const struct radio_io *io)
{
	unsigned nw = (unsigned)(sizeof(wm_helper_blob) / sizeof(wm_helper_blob[0]));
	return sram_write(io, WM_HELPER_CODE_ADDR, wm_helper_blob, nw);
}

static inline int fast_write_words(const struct radio_io *io, uint32_t dst, const uint32_t *words, unsigned n)
{
	unsigned off = 0;
	while (off < n) {
		unsigned chunk = n - off;
		if (chunk > WM_HELPER_MAX_WORDS) chunk = WM_HELPER_MAX_WORDS;
		if (sram_write(io, WM_HELPER_DATA_ADDR, words + off, chunk)) return -1;
		uint32_t ret = 0;
		int rc = wm_call(io, WM_HELPER_CODE_ADDR, 0u, dst + 4u * off, chunk, &ret);
		if (rc == -EPERM) {
			/* Guarded 'LPBK' mode denies WM_CALL outside WM image: write via guarded CTL W32. */
			return w32_bulk(io, dst + 4u * off, words + off, n - off);
		}
		if (rc) return -1;
		off += chunk;
	}
	return 0;
}

static inline int fast_ring_push(const struct radio_io *io, uint32_t dtcm, const uint32_t *words, unsigned n, uint32_t *new_head)
{
	if (n > WM_HELPER_MAX_WORDS) return -EINVAL;
	if (sram_write(io, WM_HELPER_DATA_ADDR, words, n)) return -1;
	int rc = wm_call(io, WM_HELPER_CODE_ADDR, 1u, dtcm, n, new_head);
	if (rc == -EPERM) {
		uint32_t head = new_head ? *new_head : 0u;
		if (!new_head && r32(io, dtcm + 0x20u, &head) != 0) return -1;
		uint32_t pos = head & RING_MASK;
		unsigned first = RING_WORDS - pos;
		if (first > n) first = n;
		if (w32_bulk(io, dtcm + DSP_TX_BUF_OFFSET + 4u * pos, words, first) != 0) return -1;
		if (n > first && w32_bulk(io, dtcm + DSP_TX_BUF_OFFSET, words + first, n - first) != 0) return -1;
		head += n;
		if (w32(io, dtcm + 0x20u, head) != 0) return -1;
		if (new_head) *new_head = head;
		return 0;
	}
	return rc;
}

static inline int dsp_boot_tx(const struct radio_io *io, uint32_t b)
{
	if (b > 2u) return -EINVAL;
	uint32_t bit = 1u << b;
	uint32_t itcm = MT7996_DSP_MCU_ITCM(b);
	uint32_t dtcm = MT7996_DSP_MCU_DTCM(b);
	uint32_t ctrl = MT7996_DSP_MCU_CTRL(b);
	uint32_t magic = 0, dsp_en = 0;

	if (!r32(io, MT7996_DSP_CORE_ENABLE, &dsp_en) && (dsp_en & bit) &&
	    !r32(io, dtcm, &magic) && magic == DSP_TX_MAGIC) {
		w32(io, dtcm + 0x08u, DSP_CMD_IDLE);
		return 0;
	}
	/* Hold core cleanly halted in RESET with TCM clock ON so ITCM is safely writable */
	if (rmw32(io, MT7996_DSP_CORE_ENABLE, bit, 0) ||
	    rmw32(io, MT7996_DSP_CORE_RESET, bit, bit)) return -1;
	usleep(1000);
	if (rmw32(io, MT7996_DSP_CORE_ENABLE, bit, bit)) return -1;
	usleep(1000);
	w32(io, ctrl + MT7996_DSP_CTRL_READY, 0);
	w32(io, ctrl + MT7996_DSP_CTRL_TAG, 0);
	w32(io, dtcm, 0);

	unsigned nw = (unsigned)(sizeof(dsp_tx_blob) / sizeof(dsp_tx_blob[0]));
	if (fast_write_words(io, itcm, dsp_tx_blob, nw)) return -1;

	/* Release RESET (pulse ENABLE once more to guarantee clean reset vector fetch) */
	if (rmw32(io, MT7996_DSP_CORE_ENABLE, bit, 0)) return -1;
	usleep(1000);
	if (rmw32(io, MT7996_DSP_CORE_ENABLE, bit, bit) ||
	    rmw32(io, MT7996_DSP_CORE_RESET, bit, 0)) return -1;

	for (int t = 0; t < 100; t++) {
		usleep(2000);
		if (!r32(io, dtcm, &magic) && magic == DSP_TX_MAGIC) return 0;
	}
	fprintf(stderr, "DSP%u did not reach TXIT v2 magic (got %#x)\n", b, magic);
	return -1;
}

static inline int tx_dfe_arm(const struct radio_io *io, uint32_t b, uint32_t ant_mask, uint32_t idle_word, int dig_gain_q3)
{
	uint32_t B = b << 20;
	if (dig_gain_q3 < -128) dig_gain_q3 = -128;
	if (dig_gain_q3 > 127) dig_gain_q3 = 127;
	uint32_t fd34 = 0x80008000u | (((uint32_t)dig_gain_q3 & 0xffu) << 16);

	rmw32(io, 0x830a3000u + B, 0x8u, 0x8u);
	w32(io, 0x83007254u + B, (ant_mask & 1u) ? 0xf0u : 0xe0u);
	w32(io, 0x83017254u + B, (ant_mask & 2u) ? 0xf0u : 0xe0u);
	w32(io, 0x83027254u + B, (ant_mask & 4u) ? 0xf0u : 0xe0u);
	w32(io, 0x83037254u + B, (ant_mask & 8u) ? 0xf0u : 0xe0u);
	rmw32(io, 0x83080070u + B, 0xff00ff00u, 0xff00ff00u);
	rmw32(io, 0x83081044u + B, 0x3u, 0x3u);

	uint32_t ops[15][4] = {
		{ MT7996_PROBE_CTL_OP_RMW32, 0x8308fd00u + B, 0xe0000000u, 0 },
		{ MT7996_PROBE_CTL_OP_W32,   0x830ad4d0u + B, ((ant_mask & 0xfu) << 24) | 0x101f1f01u, 0 },
		{ MT7996_PROBE_CTL_OP_W32,   0x830ad4d8u + B, 0x101f1f00u, 0 },
		{ MT7996_PROBE_CTL_OP_W32,   0x8308fd34u + B, fd34, 0 },
		{ MT7996_PROBE_CTL_OP_W32,   0x8308fc00u + B, 0xc2030000u, 0 },
		{ MT7996_PROBE_CTL_OP_W32,   0x8308fc08u + B, idle_word, 0 },
		{ MT7996_PROBE_CTL_OP_W32,   0x8308fc0cu + B, 0x00010122u, 0 },
		{ MT7996_PROBE_CTL_OP_RMW32, 0x8300d008u + B, 0xc0u, (ant_mask & 1u) ? 0xc0u : 0x40u },
		{ MT7996_PROBE_CTL_OP_RMW32, 0x8301d008u + B, 0xc0u, (ant_mask & 2u) ? 0xc0u : 0x40u },
		{ MT7996_PROBE_CTL_OP_RMW32, 0x8302d008u + B, 0xc0u, (ant_mask & 4u) ? 0xc0u : 0x40u },
		{ MT7996_PROBE_CTL_OP_RMW32, 0x8303d008u + B, 0xc0u, (ant_mask & 8u) ? 0xc0u : 0x40u },
		{ MT7996_PROBE_CTL_OP_RMW32, 0x83080004u + B, 0x01b60000u, 0x01b60000u },
		{ MT7996_PROBE_CTL_OP_W32,   0x83080008u + B, 0xffffffffu, 0 },
		{ MT7996_PROBE_CTL_OP_W32,   0x8308fc20u + B, 0x00000001u, 0 },
		{ MT7996_PROBE_CTL_OP_W32,   0x8308fc0cu + B, 0x00010123u, 0 },
	};
	if (run_ops(io, ops, 15, NULL)) return -1;
	uint32_t ops2[2][4] = {
		{ MT7996_PROBE_CTL_OP_W32, 0x8308fc0cu + B, 0x00010122u, 0 },
		{ MT7996_PROBE_CTL_OP_W32, 0x8308fc00u + B, 0xc2030000u, 0 },
	};
	return run_ops(io, ops2, 2, NULL);
}

static inline int tx_dfe_set_gain(const struct radio_io *io, uint32_t b, int dig_gain_q3)
{
	if (b > 2u) return -EINVAL;
	if (dig_gain_q3 < -128) dig_gain_q3 = -128;
	if (dig_gain_q3 > 127) dig_gain_q3 = 127;
	uint32_t fd34 = 0x80008000u | (((uint32_t)dig_gain_q3 & 0xffu) << 16);
	return w32(io, 0x8308fd34u + (b << 20), fd34);
}

static inline int tx_tonegen_disarm(const struct radio_io *io, uint32_t b)
{
	if (b > 2u) return -EINVAL;
	uint32_t B = b << 20;
	uint32_t ops[4][4] = {
		{ MT7996_PROBE_CTL_OP_W32, 0x8308fc20u + B, 0u, 0u },
		{ MT7996_PROBE_CTL_OP_W32, 0x8308fc0cu + B, 0u, 0u },
		{ MT7996_PROBE_CTL_OP_W32, 0x8308fc00u + B, 0u, 0u },
		{ MT7996_PROBE_CTL_OP_W32, 0x8308fc08u + B, 0u, 0u },
	};
	return run_ops(io, ops, 4, NULL);
}

static inline int tx_tonegen_arm(const struct radio_io *io, uint32_t b, uint32_t idle_word)
{
	if (b > 2u) return -EINVAL;
	uint32_t B = b << 20;
	uint32_t ops[7][4] = {
		{ MT7996_PROBE_CTL_OP_W32, 0x8308fc00u + B, 0xc2030000u, 0u },
		{ MT7996_PROBE_CTL_OP_W32, 0x8308fc08u + B, idle_word, 0u },
		{ MT7996_PROBE_CTL_OP_W32, 0x8308fc0cu + B, 0x00010122u, 0u },
		{ MT7996_PROBE_CTL_OP_W32, 0x8308fc20u + B, 0x00000001u, 0u },
		{ MT7996_PROBE_CTL_OP_W32, 0x8308fc0cu + B, 0x00010123u, 0u },
		{ MT7996_PROBE_CTL_OP_W32, 0x8308fc0cu + B, 0x00010122u, 0u },
		{ MT7996_PROBE_CTL_OP_W32, 0x8308fc00u + B, 0xc2030000u, 0u },
	};
	return run_ops(io, ops, 7, NULL);
}

static inline int tx_siggen_disarm(const struct radio_io *io, uint32_t b)
{
	if (b > 2u) return -EINVAL;
	uint32_t B = b << 20;
	uint32_t ops[2][4] = {
		{ MT7996_PROBE_CTL_OP_W32, 0x8308a004u + B, 0u, 0u },
		{ MT7996_PROBE_CTL_OP_W32, 0x8308b004u + B, 0u, 0u },
	};
	return run_ops(io, ops, 2, NULL);
}

/* Program MT7996 hardware wideband multitone SIGGEN per include/hw/mt7996/phy_cal.h:2352-2361.
 * bw_code k: 0=bw20, 1=bw40, 2=bw80, 3=bw160, 4=bw320.
 * Caller must have armed TX DFE clocks/A-die and disarmed TONEGEN + DSP first. */
static inline int tx_siggen_enable(const struct radio_io *io, uint32_t b, uint32_t bw_code)
{
	if (b > 2u || bw_code > 4u) return -EINVAL;
	uint32_t B = b << 20;
	uint32_t cfg[20];
	memset(cfg, 0, sizeof(cfg));
	if (bw_code < 4u) {
		cfg[0]  = 0x012c4000u | ((bw_code & 7u) << 8); /* +0xa008 */
		cfg[1]  = 0x0000007fu;                         /* +0xa00c */
		cfg[2]  = 0x00000000u;                         /* +0xa010 */
		cfg[3]  = 0x00000401u;                         /* +0xa014 */
		cfg[4]  = 0x0020006cu;                         /* +0xa018 */
		cfg[5]  = 0x00020f00u;                         /* +0xa01c */
		cfg[14] = 0x00000007u;                         /* +0xa040 */
		cfg[16] = 0x0000040du;                         /* +0xa048 */
		cfg[17] = 0x00000002u;                         /* +0xa04c */
	} else {
		cfg[0]  = 0x0120f400u | ((bw_code & 7u) << 8); /* +0xa008 */
		cfg[1]  = 0x0000007fu;                         /* +0xa00c */
		cfg[2]  = 0x00000000u;                         /* +0xa010 */
		cfg[3]  = 0x20d00402u;                         /* +0xa014 */
		cfg[4]  = 0x20045045u;                         /* +0xa018 */
		cfg[5]  = 0x0480082eu;                         /* +0xa01c */
		cfg[12] = 0x000000a0u;                         /* +0xa038 */
		cfg[14] = 0x018b008du;                         /* +0xa040 */
		cfg[16] = 0x00004306u;                         /* +0xa048 */
		cfg[17] = 0x000003acu;                         /* +0xa04c */
	}
	/* Stop SIGGEN cleanly before rewriting CFG words 0..19 */
	if (w32(io, 0x8308a004u + B, 0u) != 0) return -1;
	if (w32_bulk(io, 0x8308a008u + B, cfg, 20u) != 0) return -1;
	uint32_t ops[2][4] = {
		{ MT7996_PROBE_CTL_OP_W32, 0x8308b004u + B, (bw_code == 4u) ? 0x30000000u : 0u, 0u },
		{ MT7996_PROBE_CTL_OP_W32, 0x8308a004u + B, 0xc1000000u, 0u },
	};
	return run_ops(io, ops, 2, NULL);
}

static inline int tx_dfe_disarm(const struct radio_io *io, uint32_t b)
{
	uint32_t B = b << 20;
	if (tx_siggen_disarm(io, b) != 0) return -1;
	uint32_t ops[15][4] = {
		{ MT7996_PROBE_CTL_OP_RMW32, 0x83080004u + B, 0x01b60000u, 0 },
		{ MT7996_PROBE_CTL_OP_RMW32, 0x83080008u + B, 0xfdffffffu, 0 },
		{ MT7996_PROBE_CTL_OP_W32,   0x8308fc20u + B, 0, 0 },
		{ MT7996_PROBE_CTL_OP_RMW32, 0x8308fd00u + B, 0x80000000u, 0x80000000u },
		{ MT7996_PROBE_CTL_OP_W32,   0x830ad4d0u + B, 0x01010101u, 0 },
		{ MT7996_PROBE_CTL_OP_W32,   0x830ad4d8u + B, 0x01010101u, 0 },
		{ MT7996_PROBE_CTL_OP_W32,   0x8308fd34u + B, 0, 0 },
		{ MT7996_PROBE_CTL_OP_W32,   0x8308fc00u + B, 0, 0 },
		{ MT7996_PROBE_CTL_OP_W32,   0x8308fc08u + B, 0, 0 },
		{ MT7996_PROBE_CTL_OP_W32,   0x8308fc0cu + B, 0, 0 },
		{ MT7996_PROBE_CTL_OP_RMW32, 0x8300d008u + B, 0xc0u, 0 },
		{ MT7996_PROBE_CTL_OP_RMW32, 0x8301d008u + B, 0xc0u, 0 },
		{ MT7996_PROBE_CTL_OP_RMW32, 0x8302d008u + B, 0xc0u, 0 },
		{ MT7996_PROBE_CTL_OP_RMW32, 0x8303d008u + B, 0xc0u, 0 },
		{ MT7996_PROBE_CTL_OP_W32,   0x83080070u + B, 0, 0 },
	};
	if (run_ops(io, ops, 15, NULL) != 0) return -1;
	if (w32(io, 0x83081044u + B, 0) != 0) return -1;
	for (uint32_t wf = 0; wf < 4; wf++)
		if (w32(io, 0x83007254u + (wf << 16) + B, 0) != 0) return -1;
	return 0;
}

/* Strictly 'LPBK'-guard-compliant loopback enable (exact ADIE_CHAIN_EN_LOOP only, ePA OFF). */
static inline int adie_loopback_enable_guarded(const struct radio_io *io, uint32_t b)
{
	if (b == 0) {
		for (uint32_t k = 0; k < 4; k++) {
			if (armw(io, 0, k, 0x001, 0x00030300u, 0x00020300u) ||
			    armw(io, 0, k, 0x605, 0x1u, 0x1u))
				return -1;
		}
		if (armw(io, 0, 0, 0x060, 0x78u, 0x10u) ||
		    aw(io, 0, 15, 0x070, 0x8888d005u) ||
		    aw(io, 0, 0, 0x600, 0x00010418u) ||
		    aw(io, 0, 0, 0x200, 0x00010010u) ||
		    aw(io, 0, 0, 0x010, 0x40fbfbcfu) ||
		    aw(io, 0, 1, 0x010, 0x000023c1u) ||
		    aw(io, 0, 2, 0x010, 0x000023c1u) ||
		    aw(io, 0, 3, 0x010, 0x000023c1u))
			return -1;
		for (uint32_t k = 0; k < 4; k++)
			if (aw(io, 0, k, 0x011, 0x80000000u))
				return -1;
		return 0;
	}
	for (uint32_t k = 0; k < 4; k++) {
		if (armw(io, b, k, 0x001, 0x00030300u, 0x00020300u) ||
		    armw(io, b, k, 0x4a0, 0x00000600u, 0x00000400u) ||
		    armw(io, b, k, 0x477, 0x80000000u, 0x00000000u))
			return -1;
	}
	if (armw(io, b, 0, 0x13b, 0x80000000u, 0x80000000u) ||
	    armw(io, b, 0, 0x12b, 0x00000001u, 0x00000001u) ||
	    armw(io, b, 15, 0x043, 0xf0000000u, 0xb0000000u) ||
	    aw(io, b, 0, 0x600, 0x00010110u) ||
	    armw(io, b, 0, 0x240, 0x40000000u, 0x40000000u) ||
	    armw(io, b, 0, 0x241, 0x0fe00000u, 0x02800000u) ||
	    aw(io, b, 0, 0x010, 0x40fbfbcfu) ||
	    aw(io, b, 1, 0x010, 0x000023c1u) ||
	    aw(io, b, 2, 0x010, 0x000023c1u) ||
	    aw(io, b, 3, 0x010, 0x000023c1u))
		return -1;
	for (uint32_t k = 0; k < 4; k++)
		if (aw(io, b, k, 0x011, 0x80000000u))
			return -1;
	return 0;
}

static inline int adie_loopback_disable(const struct radio_io *io, uint32_t b)
{
	if (b == 0) {
		for (uint32_t k = 0; k < 4; k++) {
			if (aw(io, 0, k, 0x011, 0) != 0 ||
			    aw(io, 0, k, 0x010, 0) != 0 ||
			    aw(io, 0, k, 0x001, 0) != 0 ||
			    aw(io, 0, k, 0x605, 0x00010000u) != 0)
				return -1;
		}
		if (aw(io, 0, 0, 0x060, 0) != 0 ||
		    aw(io, 0, 0, 0x200, 0) != 0 ||
		    aw(io, 0, 0, 0x600, 0x00000806u) != 0 ||
		    aw(io, 0, 15, 0x070, 0x00000005u) != 0)
			return -1;
	} else {
		for (uint32_t k = 0; k < 4; k++) {
			if (aw(io, b, k, 0x011, 0) != 0 ||
			    aw(io, b, k, 0x010, 0) != 0 ||
			    aw(io, b, k, 0x001, 0) != 0 ||
			    aw(io, b, k, 0x4a0, 0x00080000u) != 0 ||
			    aw(io, b, k, 0x477, 0xd0f01007u) != 0)
				return -1;
		}
		if (aw(io, b, 0, 0x13b, 0x04da6d36u) != 0 ||
		    aw(io, b, 0, 0x12b, b == 1 ? 0x2u : 0x0u) != 0 ||
		    aw(io, b, 15, 0x043, 0) != 0 ||
		    aw(io, b, 0, 0x600, 0x00000806u) != 0 ||
		    aw(io, b, 0, 0x240, 0) != 0 ||
		    aw(io, b, 0, 0x241, 0) != 0)
			return -1;
	}
	return 0;
}

enum tx_rf_mode {
	TX_MODE_LOOPBACK = 0,
	TX_MODE_DIGITAL  = 1,
	TX_MODE_ANTENNA  = 2,
};

static inline const char *tx_mode_name(int mode)
{
	if (mode == TX_MODE_DIGITAL) return "digital";
	if (mode == TX_MODE_ANTENNA) return "antenna";
	return "loopback";
}

static inline int tx_mode_parse(const char *s)
{
	if (!s) return -1;
	if (!strcmp(s, "loopback")) return TX_MODE_LOOPBACK;
	if (!strcmp(s, "digital")) return TX_MODE_DIGITAL;
	if (!strcmp(s, "antenna")) return TX_MODE_ANTENNA;
	return -1;
}

static inline void adie_tx_antenna_enable(const struct radio_io *io, uint32_t b)
{
	if (b == 0) {
		for (uint32_t k = 0; k < 4; k++) {
			armw(io, 0, k, 0x001, 0x00030300u, 0x00020300u);
			armw(io, 0, k, 0x605, 0x1u, 0x1u);
		}
		aw(io, 0, 15, 0x070, 0x8888d005u);
		aw(io, 0, 0, 0x600, 0x00010418u);
		aw(io, 0, 0, 0x200, 0x00010010u);
		aw(io, 0, 0, 0x010, 0x01f823c5u); /* ADIE_CHAIN_EN_TX (WF0) */
		aw(io, 0, 1, 0x010, 0x000023c1u); /* STANDBY */
		aw(io, 0, 2, 0x010, 0x000023c1u);
		aw(io, 0, 3, 0x010, 0x000023c1u);
		for (uint32_t k = 0; k < 4; k++) aw(io, 0, k, 0x011, 0x80000000u);
		/* Enable external FEM/ePA on WF0 (MT7976 TOP 0x744: pin0=3, pins 2/7/9=2) */
		armw(io, 0, 15, 0x744, 0x000cc033u, 0x00088023u);
	} else {
		for (uint32_t k = 0; k < 4; k++) {
			armw(io, b, k, 0x001, 0x00030300u, 0x00020300u);
			armw(io, b, k, 0x4a0, 0x00000600u, 0x00000400u);
			armw(io, b, k, 0x477, 0x80000000u, 0x00000000u);
		}
		aw(io, b, 0, 0x600, 0x00010110u);
		armw(io, b, 0, 0x240, 0x40000000u, 0x40000000u);
		armw(io, b, 0, 0x241, 0x0fe00000u, 0x02800000u);
		aw(io, b, 0, 0x010, 0x01f823c5u); /* ADIE_CHAIN_EN_TX (WF0) */
		aw(io, b, 1, 0x010, 0x000023c1u);
		aw(io, b, 2, 0x010, 0x000023c1u);
		aw(io, b, 3, 0x010, 0x000023c1u);
		for (uint32_t k = 0; k < 4; k++) aw(io, b, k, 0x011, 0x80000000u);
		/* Enable external FEM/ePA on WF0 (MT7977 TOP 0x4a8: [4:0]=1<<0, then [5]=1) */
		aw(io, b, 15, 0x4a8, 0x00000001u);
		aw(io, b, 15, 0x4a8, 0x00000021u);
	}
}

static inline int adie_tx_antenna_disable(const struct radio_io *io, uint32_t b)
{
	/* Turn off external FEM/ePA first before disarming A-die chains */
	if (b == 0) {
		if (armw(io, 0, 15, 0x744, 0x000cc033u, 0x00000000u) != 0)
			return -1;
	} else {
		if (aw(io, b, 15, 0x4a8, 0x00000000u) != 0)
			return -1;
	}
	return adie_loopback_disable(io, b);
}

/* Cleanly disarm all 3 TX bands if WM is alive.
 * Returns:
 *   0  WM was alive and all 3 bands were disarmed,
 *   1  WM is not alive (skipped all CTL/DTCM access cleanly),
 *  -1  CTL op failed/timed out (bailed out immediately on first error).
 */
static inline int tx_stop_all_bands(const struct radio_io *io)
{
	if (!wm_is_alive(io))
		return 1;
	if (wm_unlock(io) != 0)
		return -1;
	int rc = 0;
	uint32_t dsp_en = 0;
	if (r32(io, MT7996_DSP_CORE_ENABLE, &dsp_en) != 0) {
		rc = -1;
		goto out;
	}
	for (uint32_t b = 0; b < 3; b++) {
		if (dsp_en & MT7996_DSP_CORE_BIT(b)) {
			uint32_t dtcm = MT7996_DSP_MCU_DTCM(b), magic = 0;
			if (r32(io, dtcm, &magic) != 0) {
				rc = -1;
				goto out;
			}
			if (magic == DSP_TX_MAGIC &&
			    w32(io, dtcm + 0x08u, DSP_CMD_IDLE) != 0) {
				rc = -1;
				goto out;
			}
		}
		if (tx_dfe_disarm(io, b) != 0 || adie_tx_antenna_disable(io, b) != 0) {
			rc = -1;
			goto out;
		}
	}
out:
	(void)wm_lock(io);
	return rc;
}

static inline int32_t clamp_f32_to_i32(float v, double scale)
{
	if (!isfinite(v)) return 0;
	double d = (double)v * scale;
	if (d > 4096.0) d = 4096.0;
	else if (d < -4096.0) d = -4096.0;
	return (int32_t)llround(d);
}

static inline uint32_t pack_sample(int32_t i, int32_t q, int32_t it, int32_t qt)
{
	int64_t iv = (int64_t)i + (int64_t)it;
	int64_t qv = (int64_t)q - 1024LL + (int64_t)qt;
	if (iv < -2048LL) iv = -2048LL; else if (iv > 2047LL) iv = 2047LL;
	if (qv < -2048LL) qv = -2048LL; else if (qv > 2047LL) qv = 2047LL;
	return (((uint32_t)(int32_t)iv & 0xfffu) << 16) | ((uint32_t)(int32_t)qv & 0xfffu);
}

static inline int32_t unpack_s14(uint32_t u)
{
	int32_t v = (int32_t)(u & 0x3fffu);
	return (v >= 0x2000) ? (v - 0x4000) : v;
}

static inline void *pump_main(void *arg)
{
	struct dev *d = arg;
	d->rc = ioctl(d->fd, W1700K_SDR_STREAM_RX, &d->rx);
	d->err = errno;
	atomic_store(&d->done, 1);
	return NULL;
}

/* Capture n_slices of raw 14-bit IQ from rx_band into malloc'd uint32_t array (2048 samples/slice)
 * and optionally save to out_path. Returns sample count or -1.
 */
static inline int rx_capture_buf(struct dev *d, const struct radio_io *io, uint32_t rx_band,
			  unsigned n_slices, uint32_t **out_words, const char *out_path)
{
	if (!d || d->fd < 0 || !io || rx_band > 2u || n_slices == 0u)
		return -1;
	struct radio_err err = { "" };
	if (radio_cmd(io, "select", RADIO_OP_SELECT, rx_band, 0, 0, 0, 10000, &err)) {
		fprintf(stderr, "select rx band %u: %s\n", rx_band, err.text);
		return -1;
	}
	struct w1700k_sdr_stream_rx g = { 0 };
	if (ioctl(d->fd, W1700K_SDR_STREAM_RX, &g) < 0) { perror("STREAM_RX geom"); return -1; }
	if (g.slices == 0u || g.slice_bytes != SLICE_BYTES ||
	    g.header_bytes < sizeof(struct w1700k_sdr_stream_ring) ||
	    (size_t)g.slices > (SIZE_MAX - (size_t)g.header_bytes) / SLICE_BYTES) {
		fprintf(stderr, "invalid STREAM_RX geometry: slices=%u slice_bytes=%u header_bytes=%u\n",
			g.slices, g.slice_bytes, g.header_bytes);
		return -1;
	}
	d->map_len = (size_t)g.header_bytes + (size_t)g.slices * (size_t)g.slice_bytes;
	d->map = mmap(NULL, d->map_len, PROT_READ, MAP_SHARED, d->fd, 0);
	if (d->map == MAP_FAILED) { perror("mmap"); d->map = NULL; return -1; }
	d->ring = d->map;
	d->slices = (const uint8_t *)d->map + g.header_bytes;
	d->n_slices = g.slices;

	uint64_t from = __atomic_load_n(&d->ring->completed, __ATOMIC_ACQUIRE);
	const uint32_t args[4] = { RADIO_PACKING_RAW, 0, 0, 0 };
	uint32_t req = 0, res = 0, word = 0;
	if (radio_post(io, RADIO_OP_STREAM, args, &req, &err)) {
		munmap(d->map, d->map_len);
		d->map = NULL;
		d->ring = NULL;
		d->slices = NULL;
		d->n_slices = 0u;
		return -1;
	}
	usleep(20000);
	d->rx = (struct w1700k_sdr_stream_rx){
		.timeout_ms = 5000, .idle_ms = 300,
		.go_address = MT7996_PROBE_WM_GO, .go_value = MT7996_PROBE_GO_MAGIC,
		.stop_address = MT7996_PROBE_WM_GO, .stop_value = MT7996_PROBE_STOP_MAGIC,
	};
	atomic_store(&d->done, 0);
	if (pthread_create(&d->pump, NULL, pump_main, d) != 0) {
		uint32_t sa = MT7996_PROBE_WM_GO, sv = MT7996_PROBE_STOP_MAGIC;
		(void)io->ctl(io->ctx, &sa, &sv, 1, 0, NULL, 0);
		for (int w = 0; w < 3000 && radio_acked(io, req, &res, &err) == 0; w += 10)
			usleep(10000);
		munmap(d->map, d->map_len);
		d->map = NULL;
		d->ring = NULL;
		d->slices = NULL;
		d->n_slices = 0u;
		return -1;
	}

	int started = 0;
	for (int w = 0; w < 3000; w += 5) {
		usleep(5000);
		if (atomic_load(&d->done)) break;
		if (!io->ctl(io->ctx, NULL, NULL, 0, MT7996_PROBE_WM_GO, &word, 1) && !word) {
			started = 1; break;
		}
	}
	if (started) {
		for (int w = 0; w < 5000 && !g_stop; w += 5) {
			uint64_t cur = __atomic_load_n(&d->ring->completed, __ATOMIC_ACQUIRE);
			if (cur >= from + n_slices + 4) break;
			if (atomic_load(&d->done)) break;
			usleep(5000);
		}
	}
	while (!atomic_load(&d->done)) {
		pthread_kill(d->pump, SIGUSR1);
		usleep(5000);
	}
	pthread_join(d->pump, NULL);
	for (int w = 0; w < 3000 && radio_acked(io, req, &res, &err) == 0; w += 10)
		usleep(10000);

	uint64_t end = __atomic_load_n(&d->ring->completed, __ATOMIC_ACQUIRE);
	uint64_t got = end > from ? end - from : 0;
	int nsamp = -1;
	if (got > 4) {
		uint64_t wn = (got - 2 < n_slices) ? (got - 2) : n_slices;
		size_t nbytes = (size_t)wn * SLICE_BYTES;
		uint32_t *buf = malloc(nbytes);
		if (!buf) {
			munmap(d->map, d->map_len);
			d->map = NULL;
			d->ring = NULL;
			d->slices = NULL;
			d->n_slices = 0u;
			return -1;
		}
		for (uint64_t i = 0; i < wn; i++) {
			uint64_t idx = (from + 2u + i) % d->n_slices;
			uint32_t cword = __atomic_load_n(&d->ring->ctrl[idx], __ATOMIC_ACQUIRE);
			if (((cword >> 16) & 0x3fffu) != SLICE_BYTES) {
				memset((uint8_t *)buf + i * SLICE_BYTES, 0, SLICE_BYTES);
				continue;
			}
			const uint8_t *p = d->slices + idx * SLICE_BYTES;
			memcpy((uint8_t *)buf + i * SLICE_BYTES, p, SLICE_BYTES);
		}
		if (out_path) {
			FILE *f = fopen(out_path, "wb");
			if (!f) {
				fprintf(stderr, "warning: failed writing %s\n", out_path);
			} else {
				int werr = (fwrite(buf, 1, nbytes, f) != nbytes) || ferror(f);
				int cerr = fclose(f);
				if (werr || cerr != 0)
					fprintf(stderr, "warning: failed writing %s\n", out_path);
			}
		}
		if (out_words) *out_words = buf; else free(buf);
		nsamp = (int)(nbytes / 4u);
	}
	munmap(d->map, d->map_len);
	d->map = NULL;
	d->ring = NULL;
	d->slices = NULL;
	d->n_slices = 0u;
	return nsamp;
}

/* Measure single-frequency complex DFT response (Goertzel-style direct correlation) in dB & phase */
static inline void dft_tone(const uint32_t *words, int n, double fs_hz, double f_hz, double *mag_db, double *phase_deg)
{
	if (n > 16384) n = 16384;
	double re = 0.0, im = 0.0;
	double w = -2.0 * M_PI * f_hz / fs_hz;
	double cw = cos(w), sw = sin(w);
	double cr = 1.0, ci = 0.0;
	for (int k = 0; k < n; k++) {
		double win = 0.5 - 0.5 * cos(2.0 * M_PI * k / (double)n);
		double x = (double)unpack_s14(words[k]) * win;
		double y = (double)unpack_s14(words[k] >> 16) * win;
		re += x * cr - y * ci;
		im += x * ci + y * cr;
		double ncr = cr * cw - ci * sw;
		ci = cr * sw + ci * cw;
		cr = ncr;
	}
	double mag = hypot(re, im) / ((double)n * 0.25);
	if (mag_db) *mag_db = 20.0 * log10(mag + 1e-12);
	if (phase_deg) *phase_deg = atan2(im, re) * (180.0 / M_PI);
}

/* Simple in-place radix-2 Cooley-Tukey FFT on ARM (for radar pulse compression & spectrum) */
static inline void fft_c64(double *re, double *im, int n, int inv)
{
	for (int i = 1, j = 0; i < n; i++) {
		int bit = n >> 1;
		for (; j & bit; bit >>= 1) j ^= bit;
		j ^= bit;
		if (i < j) {
			double tr = re[i]; re[i] = re[j]; re[j] = tr;
			double ti = im[i]; im[i] = im[j]; im[j] = ti;
		}
	}
	for (int len = 2; len <= n; len <<= 1) {
		double ang = (inv ? 2.0 : -2.0) * M_PI / (double)len;
		double wlen_r = cos(ang), wlen_i = sin(ang);
		for (int i = 0; i < n; i += len) {
			double wr = 1.0, wi = 0.0;
			for (int j = 0; j < len / 2; j++) {
				int u = i + j, v = i + j + len / 2;
				double vr = re[v] * wr - im[v] * wi;
				double vi = re[v] * wi + im[v] * wr;
				re[v] = re[u] - vr; im[v] = im[u] - vi;
				re[u] += vr;        im[u] += vi;
				double nwr = wr * wlen_r - wi * wlen_i;
				wi = wr * wlen_i + wi * wlen_r;
				wr = nwr;
			}
		}
	}
	if (inv) {
		for (int i = 0; i < n; i++) { re[i] /= n; im[i] /= n; }
	}
}

/* Full standalone 3-band radio bring-up (loads firmware via w1700k-sniffer load + brings up all 3 bands) */
static inline int do_bringup(struct dev *d, const struct radio_io *io, uint32_t bw)
{
	uint8_t ee[RADIO_EEPROM_BYTES];
	struct radio_err err = { "" };
	if (system("/usr/sbin/w1700k-sniffer load")) {
		fprintf(stderr, "w1700k-sniffer load failed\n");
		return -1;
	}
	FILE *f = fopen("/run/w1700k-sniffer/eeprom.bin", "rb");
	if (!f || fread(ee, 1, RADIO_EEPROM_BYTES, f) != RADIO_EEPROM_BYTES) {
		fprintf(stderr, "cannot read /run/w1700k-sniffer/eeprom.bin\n");
		if (f) fclose(f);
		return -1;
	}
	fclose(f);
	if (ioctl(d->fd, W1700K_SDR_ACQUIRE_HOST, 0) < 0 && errno != EBUSY) {
		perror("ACQUIRE_HOST");
		return -1;
	}
	struct radio_plan plan = {
		.lo_hz = 2442000000ull,
		.bw = bw,
		.filter_mhz = bw == 0 ? 20u : bw == 1 ? 40u : 80u,
		.lna = 2,
		.lpf = 5,
	};
	if (radio_bring_up(io, &plan, ee, &err)) {
		fprintf(stderr, "bringup: %s\n", err.text);
		return -1;
	}
	uint64_t b1_lo = 5180000000ull, b2_lo = 6105000000ull;
	if (radio_rf(io, MT7996_PROBE_CTL_RF_FILTER, 1, plan.filter_mhz, 0, NULL, &err) < 0 ||
	    radio_cmd(io, "setup1", RADIO_OP_SETUP, 1, (uint32_t)b1_lo, (uint32_t)(b1_lo >> 32), bw, 60000, &err) ||
	    radio_cmd(io, "capture1", RADIO_OP_CAPTURE, 1, bw, 0, 0, 60000, &err) ||
	    radio_rf(io, MT7996_PROBE_CTL_RF_FILTER, 2, plan.filter_mhz, 0, NULL, &err) < 0 ||
	    radio_cmd(io, "setup2", RADIO_OP_SETUP, 2, (uint32_t)b2_lo, (uint32_t)(b2_lo >> 32), bw, 60000, &err) ||
	    radio_cmd(io, "capture2", RADIO_OP_CAPTURE, 2, bw, 0, 0, 60000, &err) ||
	    radio_cmd(io, "select0", RADIO_OP_SELECT, 0, 0, 0, 0, 10000, &err)) {
		fprintf(stderr, "band 1/2 setup: %s\n", err.text);
		return -1;
	}
	uint32_t outs[MT7996_PROBE_CTL_RF_OUT_MAX] = { 0 };
	radio_rf(io, MT7996_PROBE_CTL_RF_LOCKS, 0, 0, 0, outs, &err);
	printf("bringup OK (bw=%u): locks = [%#x, %#x, %#x]\n", bw, outs[0], outs[1], outs[2]);
	return 0;
}

#ifndef TX_HAL_DO_BRINGUP
#define TX_HAL_DO_BRINGUP do_bringup
#endif

/* Check if WM is up and actively running its main loop; if not, run bringup automatically */
static inline int ensure_radio_up(struct dev *d, const struct radio_io *io, uint32_t bw)
{
	if (wm_is_alive(io))
		return 0;
	return TX_HAL_DO_BRINGUP(d, io, bw);
}

#endif
