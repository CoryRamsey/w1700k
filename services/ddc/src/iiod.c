// SPDX-License-Identifier: MIT
/*
 * Pure-C11 IIOD (libiio v0.25 network backend, TCP :30431) server for w1700k-ddcd.
 *
 * Exposes an AD9361 / PlutoSDR-compatible IIO XML device model:
 *   - iio:device0 (ad9361-phy): RX_LO (altvoltage0 output), voltage0 input
 *     (sampling_frequency, rf_bandwidth, gain_control_mode, hardwaregain, rf_port_select),
 *     ensm_mode, xo_correction, and read-only w1700k_* telemetry attributes.
 *   - iio:device1 (cf-ad9361-lpc): voltage0 (I) & voltage1 (Q) le:s16/16>>0 scan elements
 *     fed non-blockingly by w1700k-ddcd's cascading half-band FIR DDC engine.
 *
 * Supports up to IIOD_MAX_CLIENTS (8) simultaneous TCP clients (e.g. concurrent libiio
 * Control + Buffer sockets) with zero external dependencies and zero radio-pump blocking.
 */
#define _GNU_SOURCE
#include "ddc.h"

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define IIOD_VERSION_STR "0.25.w1700k "	/* matches upstream "%u.%u.%-7.7s\n" (>= 8 B incl. '\n') */
#define IIOD_DEFAULT_TIMEOUT_MS 5000u
#define IIOD_POLL_SLICE_MS 100
#define IIOD_MAX_LINE 512u
#define IIOD_MAX_WRITE_LEN 4096u
#define IIOD_MAX_SAMPLES_COUNT 1048576u
#define IIOD_MAX_READBUF_BYTES (4u * 1024u * 1024u)
#define IIOD_XFER_SAMPLES 2048u		/* 8192 B max CS16 staging chunk */
#define IIOD_XFER_BYTES (IIOD_XFER_SAMPLES * 4u)
#define IIOD_RING_MASK (IIOD_RING_BYTES - 1u)

_Static_assert((IIOD_RING_BYTES & (IIOD_RING_BYTES - 1u)) == 0u, "IIOD_RING_BYTES must be power of 2");
_Static_assert((IIOD_RING_BYTES % 4u) == 0u, "IIOD_RING_BYTES must be multiple of 4");

/* ---- Monotonic time helpers ------------------------------------------------------------------ */

static uint64_t mono_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

static void mono_add_ms(struct timespec *out, uint32_t add_ms)
{
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	uint64_t sec = (uint64_t)now.tv_sec + (uint64_t)(add_ms / 1000u);
	uint64_t nsec = (uint64_t)now.tv_nsec + (uint64_t)(add_ms % 1000u) * 1000000ull;

	if (nsec >= 1000000000ull) {
		sec += 1ull;
		nsec -= 1000000000ull;
	}
	/* Clamp to prevent time_t overflow on 32-bit targets */
	if (sec > (uint64_t)INT64_MAX - 1ull)
		sec = (uint64_t)INT64_MAX - 1ull;
	out->tv_sec = (time_t)sec;
	out->tv_nsec = (long)nsec;
}

/* ---- MT7996 gain mapping helpers ------------------------------------------------------------- */

static void iiod_db_to_lna_lpf(double db, int *lna_out, int *lpf_out, double *actual_db_out)
{
	if (!isfinite(db) || db < 0.0)
		db = 0.0;
	if (db > 42.0)
		db = 42.0;
	int target = (int)llround(db);
	int lna = target / 6;

	if (lna > 4)
		lna = 4;
	int rem = target - lna * 6;
	int lpf = (rem + 1) / 2;

	if (lpf > 9)
		lpf = 9;
	if (lna_out)
		*lna_out = lna;
	if (lpf_out)
		*lpf_out = lpf;
	if (actual_db_out)
		*actual_db_out = (double)(lna * 6 + lpf * 2);
}

/* ---- Buffered socket reader & non-blocking poll sender --------------------------------------- */

struct iiod_client_ctx {
	struct ddc_app *app;
	int fd;
	int slot_id;
	uint32_t timeout_ms;
	uint8_t rx_buf[4096];
	size_t rx_pos;
	size_t rx_len;
	char write_buf[IIOD_MAX_WRITE_LEN + 1u];
	uint8_t xfer_buf[IIOD_XFER_BYTES];
};

static int iiod_wait_fd(struct ddc_app *app, int fd, short events, uint32_t timeout_ms, int wait_forever_if_idle)
{
	uint64_t start = mono_ms();

	for (;;) {
		if (atomic_load(&app->stopping))
			return -EINTR;
		int wait_ms = IIOD_POLL_SLICE_MS;

		if (!wait_forever_if_idle && timeout_ms > 0u) {
			uint64_t elapsed = mono_ms() - start;

			if (elapsed >= (uint64_t)timeout_ms)
				return -ETIMEDOUT;
			uint64_t rem = (uint64_t)timeout_ms - elapsed;

			if (rem < (uint64_t)wait_ms)
				wait_ms = (int)rem;
			if (wait_ms <= 0)
				wait_ms = 1;
		}
		struct pollfd pfd = { .fd = fd, .events = events };
		int r = poll(&pfd, 1, wait_ms);

		if (r > 0) {
			if (pfd.revents & (POLLERR | POLLNVAL))
				return -EIO;
			if (pfd.revents & (events | POLLHUP))
				return 0;
		} else if (r < 0) {
			if (errno == EINTR)
				continue;
			return -EIO;
		}
	}
}

static ssize_t iiod_rx_fill(struct iiod_client_ctx *cli, int idle_wait)
{
	for (;;) {
		int rc = iiod_wait_fd(cli->app, cli->fd, POLLIN, cli->timeout_ms, idle_wait);

		if (rc < 0)
			return rc;
		ssize_t n = recv(cli->fd, cli->rx_buf, sizeof(cli->rx_buf), MSG_DONTWAIT);

		if (n > 0) {
			cli->rx_pos = 0;
			cli->rx_len = (size_t)n;
			return n;
		}
		if (n == 0)
			return 0;
		if (errno == EINTR)
			continue;
		if (errno == EAGAIN || errno == EWOULDBLOCK)
			continue;
		return -EIO;
	}
}

/* Read one line terminated by '\n' (strips trailing '\r' and '\n').
 * Returns: 1 on line read, 0 on clean EOF before any bytes, -EMSGSIZE if line exceeds cap,
 * or other negative errno on timeout/error/stopping. */
static int iiod_read_line(struct iiod_client_ctx *cli, char *out, size_t cap)
{
	size_t n = 0;
	int started = 0;

	if (!out || cap < 2u)
		return -EINVAL;
	for (;;) {
		if (cli->rx_pos >= cli->rx_len) {
			ssize_t r = iiod_rx_fill(cli, !started);

			if (r == 0)
				return started ? -ECONNRESET : 0;
			if (r < 0)
				return (int)r;
		}
		while (cli->rx_pos < cli->rx_len) {
			uint8_t ch = cli->rx_buf[cli->rx_pos++];

			started = 1;
			if (ch == '\n') {
				if (n > 0u && out[n - 1u] == '\r')
					n--;
				out[n] = '\0';
				return 1;
			}
			if (ch == '\0')
				return -EINVAL;
			if (n + 1u >= cap)
				return -EMSGSIZE;
			out[n++] = (char)ch;
		}
	}
}

/* Read exact `want` raw bytes (handling buffered bytes + partial TCP reads).
 * Returns 0 on success, negative errno on EOF/timeout/stopping/error. */
static int iiod_read_exact(struct iiod_client_ctx *cli, uint8_t *dst, size_t want)
{
	size_t got = 0;

	while (got < want) {
		if (cli->rx_pos < cli->rx_len) {
			size_t avail = cli->rx_len - cli->rx_pos;
			size_t take = (want - got < avail) ? (want - got) : avail;

			memcpy(dst + got, cli->rx_buf + cli->rx_pos, take);
			cli->rx_pos += take;
			got += take;
			continue;
		}
		ssize_t r = iiod_rx_fill(cli, 0);

		if (r == 0)
			return -ECONNRESET;
		if (r < 0)
			return (int)r;
	}
	return 0;
}

static int iiod_send_all(struct iiod_client_ctx *cli, const void *buf, size_t len)
{
	const uint8_t *p = (const uint8_t *)buf;
	size_t sent = 0;

	while (sent < len) {
		ssize_t n = send(cli->fd, p + sent, len - sent, MSG_NOSIGNAL | MSG_DONTWAIT);

		if (n > 0) {
			sent += (size_t)n;
			continue;
		}
		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			int rc = iiod_wait_fd(cli->app, cli->fd, POLLOUT, cli->timeout_ms, 0);

			if (rc < 0)
				return rc;
			continue;
		}
		return -EIO;
	}
	return 0;
}

static int iiod_send_int(struct iiod_client_ctx *cli, ssize_t val)
{
	char tmp[32];
	int n = snprintf(tmp, sizeof(tmp), "%zd\n", val);

	if (n <= 0 || (size_t)n >= sizeof(tmp))
		return -EINVAL;
	return iiod_send_all(cli, tmp, (size_t)n);
}

static int iiod_send_str_payload(struct iiod_client_ctx *cli, const char *s)
{
	size_t slen = strlen(s);
	char hdr[32];
	int hn = snprintf(hdr, sizeof(hdr), "%zu\n", slen);

	if (hn <= 0 || (size_t)hn >= sizeof(hdr))
		return -EINVAL;
	if (iiod_send_all(cli, hdr, (size_t)hn) < 0)
		return -EIO;
	if (slen > 0u && iiod_send_all(cli, s, slen) < 0)
		return -EIO;
	return iiod_send_all(cli, "\n", 1u);
}

/* ---- Strict numeric / hex parsers ------------------------------------------------------------ */

static int parse_u64_strict(const char *s, uint64_t *out)
{
	if (!s || !isdigit((unsigned char)s[0]))
		return -EINVAL;
	char *end = NULL;

	errno = 0;
	unsigned long long v = strtoull(s, &end, 10);

	if (end == s || errno == ERANGE || *end != '\0')
		return -EINVAL;
	*out = (uint64_t)v;
	return 0;
}

static int parse_i64_strict(const char *s, int64_t *out)
{
	if (!s || (!isdigit((unsigned char)s[0]) && s[0] != '-' && s[0] != '+'))
		return -EINVAL;
	if ((s[0] == '-' || s[0] == '+') && !isdigit((unsigned char)s[1]))
		return -EINVAL;
	char *end = NULL;

	errno = 0;
	long long v = strtoll(s, &end, 10);

	if (end == s || errno == ERANGE || *end != '\0')
		return -EINVAL;
	*out = (int64_t)v;
	return 0;
}

static int parse_mask_hex_strict(const char *s, uint32_t *out)
{
	if (!s || !s[0])
		return -EINVAL;
	if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X'))
		s += 2;
	if (!s[0])
		return -EINVAL;
	size_t digits = 0;
	uint32_t val = 0;

	for (const char *p = s; *p; p++) {
		unsigned d;

		if (*p >= '0' && *p <= '9')
			d = (unsigned)(*p - '0');
		else if (*p >= 'a' && *p <= 'f')
			d = 10u + (unsigned)(*p - 'a');
		else if (*p >= 'A' && *p <= 'F')
			d = 10u + (unsigned)(*p - 'A');
		else
			return -EINVAL;
		if (digits >= 32u || val > (UINT32_MAX >> 4))
			return -EINVAL;
		val = (val << 4) | d;
		digits++;
	}
	*out = val;
	return 0;
}

/* Parse hardwaregain value: double with optional trailing whitespace and "dB"/"db". */
static int parse_gain_db(const char *s, double *out)
{
	if (!s || !s[0])
		return -EINVAL;
	while (*s && isspace((unsigned char)*s))
		s++;
	if (!isdigit((unsigned char)*s) && *s != '-' && *s != '+' && *s != '.')
		return -EINVAL;
	char *end = NULL;

	errno = 0;
	double v = strtod(s, &end);

	if (end == s || errno == ERANGE || !isfinite(v))
		return -EINVAL;
	while (*end && isspace((unsigned char)*end))
		end++;
	if (*end != '\0') {
		if ((end[0] == 'd' || end[0] == 'D') &&
		    (end[1] == 'b' || end[1] == 'B')) {
			end += 2;
			while (*end && isspace((unsigned char)*end))
				end++;
			if (*end != '\0')
				return -EINVAL;
		} else {
			return -EINVAL;
		}
	}
	*out = v;
	return 0;
}

/* ---- XML context description (libiio DTD compliant) ------------------------------------------ */

static const char IIOD_CONTEXT_XML[] =
	"<?xml version=\"1.0\" encoding=\"utf-8\"?>"
	"<!DOCTYPE context ["
	"<!ELEMENT context (device | context-attribute)*>"
	"<!ELEMENT context-attribute EMPTY>"
	"<!ELEMENT device (channel | attribute | debug-attribute | buffer-attribute)*>"
	"<!ELEMENT channel (scan-element?, attribute*)>"
	"<!ELEMENT attribute EMPTY>"
	"<!ELEMENT scan-element EMPTY>"
	"<!ELEMENT debug-attribute EMPTY>"
	"<!ELEMENT buffer-attribute EMPTY>"
	"<!ATTLIST context name CDATA #REQUIRED description CDATA #IMPLIED>"
	"<!ATTLIST context-attribute name CDATA #REQUIRED value CDATA #REQUIRED>"
	"<!ATTLIST device id CDATA #REQUIRED name CDATA #IMPLIED>"
	"<!ATTLIST channel id CDATA #REQUIRED type (input|output) #REQUIRED name CDATA #IMPLIED>"
	"<!ATTLIST scan-element index CDATA #REQUIRED format CDATA #REQUIRED scale CDATA #IMPLIED>"
	"<!ATTLIST attribute name CDATA #REQUIRED filename CDATA #IMPLIED>"
	"<!ATTLIST debug-attribute name CDATA #REQUIRED>"
	"<!ATTLIST buffer-attribute name CDATA #REQUIRED>"
	"]>"
	"<context name=\"xml\" description=\"W1700K Tri-Band SDR (MT7996 DDC IIOD)\">"
	"<context-attribute name=\"hw_model\" value=\"W1700K MT7996 SDR (AD9361/PlutoSDR IIOD compat)\"/>"
	"<context-attribute name=\"hw_vendor\" value=\"W1700K\"/>"
	"<context-attribute name=\"fw_version\" value=\"w1700k-ddcd\"/>"
	"<device id=\"iio:device0\" name=\"ad9361-phy\">"
	"<channel id=\"altvoltage0\" name=\"RX_LO\" type=\"output\">"
	"<attribute name=\"frequency\" filename=\"out_altvoltage0_RX_LO_frequency\"/>"
	"<attribute name=\"frequency_available\" filename=\"out_altvoltage0_RX_LO_frequency_available\"/>"
	"<attribute name=\"powerdown\" filename=\"out_altvoltage0_RX_LO_powerdown\"/>"
	"</channel>"
	"<channel id=\"altvoltage1\" name=\"TX_LO\" type=\"output\">"
	"<attribute name=\"frequency\" filename=\"out_altvoltage1_TX_LO_frequency\"/>"
	"<attribute name=\"frequency_available\" filename=\"out_altvoltage1_TX_LO_frequency_available\"/>"
	"<attribute name=\"powerdown\" filename=\"out_altvoltage1_TX_LO_powerdown\"/>"
	"</channel>"
	"<channel id=\"voltage0\" type=\"input\">"
	"<attribute name=\"sampling_frequency\" filename=\"in_voltage_sampling_frequency\"/>"
	"<attribute name=\"sampling_frequency_available\" filename=\"in_voltage_sampling_frequency_available\"/>"
	"<attribute name=\"rf_bandwidth\" filename=\"in_voltage_rf_bandwidth\"/>"
	"<attribute name=\"rf_bandwidth_available\" filename=\"in_voltage_rf_bandwidth_available\"/>"
	"<attribute name=\"gain_control_mode\" filename=\"in_voltage0_gain_control_mode\"/>"
	"<attribute name=\"gain_control_mode_available\" filename=\"in_voltage_gain_control_mode_available\"/>"
	"<attribute name=\"hardwaregain\" filename=\"in_voltage0_hardwaregain\"/>"
	"<attribute name=\"hardwaregain_available\" filename=\"in_voltage0_hardwaregain_available\"/>"
	"<attribute name=\"rf_port_select\" filename=\"in_voltage0_rf_port_select\"/>"
	"<attribute name=\"rf_port_select_available\" filename=\"in_voltage0_rf_port_select_available\"/>"
	"<attribute name=\"filter_fir_en\" filename=\"in_voltage_filter_fir_en\"/>"
	"<attribute name=\"quadrature_tracking_en\" filename=\"in_voltage_quadrature_tracking_en\"/>"
	"<attribute name=\"rf_dc_offset_tracking_en\" filename=\"in_voltage_rf_dc_offset_tracking_en\"/>"
	"<attribute name=\"bb_dc_offset_tracking_en\" filename=\"in_voltage_bb_dc_offset_tracking_en\"/>"
	"</channel>"
	"<attribute name=\"ensm_mode\"/>"
	"<attribute name=\"ensm_mode_available\"/>"
	"<attribute name=\"xo_correction\"/>"
	"<attribute name=\"filter_fir_en\"/>"
	"<attribute name=\"filter_fir_config\"/>"
	"<attribute name=\"rx_path_rates\"/>"
	"<attribute name=\"tx_path_rates\"/>"
	"<attribute name=\"w1700k_band\"/>"
	"<attribute name=\"w1700k_lo_hz\"/>"
	"<attribute name=\"w1700k_fs_in_hz\"/>"
	"<attribute name=\"w1700k_decim\"/>"
	"</device>"
	"<device id=\"iio:device1\" name=\"cf-ad9361-lpc\">"
	"<channel id=\"voltage0\" type=\"input\">"
	"<scan-element index=\"0\" format=\"le:s16/16&gt;&gt;0\"/>"
	"<attribute name=\"sampling_frequency\" filename=\"in_voltage_sampling_frequency\"/>"
	"</channel>"
	"<channel id=\"voltage1\" type=\"input\">"
	"<scan-element index=\"1\" format=\"le:s16/16&gt;&gt;0\"/>"
	"<attribute name=\"sampling_frequency\" filename=\"in_voltage_sampling_frequency\"/>"
	"</channel>"
	"<attribute name=\"sampling_frequency\"/>"
	"</device>"
	"<device id=\"iio:device2\" name=\"cf-ad9361-dds-core-lpc\">"
	"<channel id=\"voltage0\" type=\"output\">"
	"<scan-element index=\"0\" format=\"le:s16/16&gt;&gt;0\"/>"
	"<attribute name=\"sampling_frequency\" filename=\"out_voltage_sampling_frequency\"/>"
	"</channel>"
	"<channel id=\"voltage1\" type=\"output\">"
	"<scan-element index=\"1\" format=\"le:s16/16&gt;&gt;0\"/>"
	"<attribute name=\"sampling_frequency\" filename=\"out_voltage_sampling_frequency\"/>"
	"</channel>"
	"<attribute name=\"sampling_frequency\"/>"
	"</device>"
	"</context>";

static const char IIOD_HELP_TEXT[] =
	"Available commands:\n"
	"\n"
	"\tHELP\n"
	"\tVERSION\n"
	"\tPRINT\n"
	"\tTIMEOUT <timeout_ms>\n"
	"\tOPEN <device> <samples_count> <mask> [CYCLIC]\n"
	"\tCLOSE <device>\n"
	"\tREAD <device> [INPUT|OUTPUT <channel>] [DEBUG|BUFFER] <attribute>\n"
	"\tWRITE <device> [INPUT|OUTPUT <channel>] [DEBUG|BUFFER] <attribute> <bytes_count>\n"
	"\tREADBUF <device> <bytes_count>\n"
	"\tSET <device> BUFFERS_COUNT <count>\n"
	"\tGETTRIG <device>\n"
	"\tSETTRIG <device> [<trigger>]\n"
	"\tEXIT\n";

/* ---- Device / attribute routing (locked under app->cfg_lock) --------------------------------- */

enum iiod_dev_id {
	IIOD_DEV_UNKNOWN = -1,
	IIOD_DEV_PHY = 0,
	IIOD_DEV_RX_DMA = 1,
	IIOD_DEV_TX_DMA = 2
};

enum iiod_attr_scope {
	IIOD_SCOPE_DEV = 0,
	IIOD_SCOPE_DEBUG = 1,
	IIOD_SCOPE_BUFFER = 2,
	IIOD_SCOPE_INPUT = 3,
	IIOD_SCOPE_OUTPUT = 4
};

static enum iiod_dev_id match_dev(const char *s)
{
	if (!s)
		return IIOD_DEV_UNKNOWN;
	if (strcmp(s, "iio:device0") == 0 || strcmp(s, "ad9361-phy") == 0)
		return IIOD_DEV_PHY;
	if (strcmp(s, "iio:device1") == 0 || strcmp(s, "cf-ad9361-lpc") == 0)
		return IIOD_DEV_RX_DMA;
	if (strcmp(s, "iio:device2") == 0 || strcmp(s, "cf-ad9361-dds-core-lpc") == 0)
		return IIOD_DEV_TX_DMA;
	return IIOD_DEV_UNKNOWN;
}

static const char *gain_mode_name(enum iiod_gain_mode m)
{
	switch (m) {
	case IIOD_GAIN_FAST_ATTACK: return "fast_attack";
	case IIOD_GAIN_MANUAL:      return "manual";
	default:                    return "slow_attack";
	}
}

/* Caller holds app->cfg_lock. */
static void apply_sampling_frequency_locked(struct ddc_app *app, uint64_t req_hz)
{
	uint32_t clamped = (req_hz > (uint64_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)req_hz;
	unsigned decim = rtltcp_pick_decim(app->fs_in, clamped);

	app->iiod.decim = decim;
	app->iiod.sample_rate_hz = (uint32_t)llround(app->fs_in / (double)decim);
	if (app->iiod.rf_bandwidth_hz == 0u || (double)app->iiod.rf_bandwidth_hz > app->fs_in)
		app->iiod.rf_bandwidth_hz = app->iiod.sample_rate_hz;
	double eff_lo = app->radio_tune_pending ? app->radio_tune_lo_hz : app->lo_hz;
	double off = (double)app->iiod.center_hz - eff_lo;
	double max_off = app->fs_in * 0.45;

	if (off > max_off)
		off = max_off;
	if (off < -max_off)
		off = -max_off;
	ddc_dsp_init(&app->iiod.dsp, app->fs_in, off, decim, DDC_FMT_CS16);
}

/* Caller holds app->cfg_lock. */
static void apply_radio_gain_locked(struct ddc_app *app, int lna, int lpf)
{
	if (app->src_mode == DDC_SRC_RADIO) {
		app->radio_req_lna = lna;
		app->radio_req_lpf = lpf;
		app->radio_gain_pending = 1;
	} else {
		app->lna = lna;
		app->lpf = lpf;
	}
}

/* Returns 0 on success (value written to val_out), or negative errno. */
static int iiod_read_attr(struct ddc_app *app, const char *dev_s, enum iiod_attr_scope scope,
			  const char *chn_s, const char *attr, char *val_out, size_t cap)
{
	enum iiod_dev_id dev = match_dev(dev_s);

	if (dev == IIOD_DEV_UNKNOWN)
		return -ENOENT;
	if (scope == IIOD_SCOPE_DEBUG || scope == IIOD_SCOPE_BUFFER)
		return -ENOENT;

	int rc = -ENOENT;

	pthread_mutex_lock(&app->cfg_lock);
	struct iiod_state *iio = &app->iiod;
	double eff_lo = app->radio_tune_pending ? app->radio_tune_lo_hz : app->lo_hz;
	uint64_t fs_hz = (uint64_t)llround(app->fs_in);

	if (dev == IIOD_DEV_PHY) {
		if (scope == IIOD_SCOPE_DEV) {
			if (strcmp(attr, "ensm_mode") == 0) {
				snprintf(val_out, cap, "fdd");
				rc = 0;
			} else if (strcmp(attr, "ensm_mode_available") == 0) {
				snprintf(val_out, cap, "fdd");
				rc = 0;
			} else if (strcmp(attr, "xo_correction") == 0) {
				snprintf(val_out, cap, "%" PRId32, iio->xo_correction);
				rc = 0;
			} else if (strcmp(attr, "filter_fir_en") == 0) {
				snprintf(val_out, cap, "%d", iio->filter_fir_en ? 1 : 0);
				rc = 0;
			} else if (strcmp(attr, "filter_fir_config") == 0) {
				snprintf(val_out, cap, "FIR Rx: 0,0 Tx: 0,0");
				rc = 0;
			} else if (strcmp(attr, "rx_path_rates") == 0) {
				snprintf(val_out, cap,
					 "BBPLL:983040000 ADC:%" PRIu64 " R2:%" PRIu64 " R1:%" PRIu64
					 " RF:%" PRIu64 " RXSAMP:%" PRIu32,
					 fs_hz, (uint64_t)(fs_hz / 2u), (uint64_t)(fs_hz / 4u),
					 (uint64_t)(fs_hz / 8u), iio->sample_rate_hz);
				rc = 0;
			} else if (strcmp(attr, "tx_path_rates") == 0) {
				snprintf(val_out, cap,
					 "BBPLL:983040000 DAC:%" PRIu64 " T2:%" PRIu64 " T1:%" PRIu64
					 " TF:%" PRIu64 " TXSAMP:%" PRIu32,
					 fs_hz, (uint64_t)(fs_hz / 2u), (uint64_t)(fs_hz / 4u),
					 (uint64_t)(fs_hz / 8u), iio->sample_rate_hz);
				rc = 0;
			} else if (strcmp(attr, "w1700k_band") == 0) {
				snprintf(val_out, cap, "%d", app->band);
				rc = 0;
			} else if (strcmp(attr, "w1700k_lo_hz") == 0) {
				snprintf(val_out, cap, "%" PRIu64, (uint64_t)llround(eff_lo));
				rc = 0;
			} else if (strcmp(attr, "w1700k_fs_in_hz") == 0) {
				snprintf(val_out, cap, "%" PRIu64, fs_hz);
				rc = 0;
			} else if (strcmp(attr, "w1700k_decim") == 0) {
				snprintf(val_out, cap, "%u", iio->decim);
				rc = 0;
			}
		} else if (scope == IIOD_SCOPE_OUTPUT && chn_s &&
			   (strcmp(chn_s, "altvoltage0") == 0 || strcmp(chn_s, "RX_LO") == 0)) {
			if (strcmp(attr, "frequency") == 0) {
				snprintf(val_out, cap, "%" PRIu64, iio->center_hz);
				rc = 0;
			} else if (strcmp(attr, "frequency_available") == 0) {
				if (app->band == 0)
					snprintf(val_out, cap, "[2070000000 1 2750000000]");
				else
					snprintf(val_out, cap, "[4640000000 1 8000000000]");
				rc = 0;
			} else if (strcmp(attr, "powerdown") == 0) {
				snprintf(val_out, cap, "%d", iio->rx_lo_powerdown ? 1 : 0);
				rc = 0;
			}
		} else if (scope == IIOD_SCOPE_OUTPUT && chn_s &&
			   (strcmp(chn_s, "altvoltage1") == 0 || strcmp(chn_s, "TX_LO") == 0)) {
			if (strcmp(attr, "frequency") == 0) {
				snprintf(val_out, cap, "%" PRIu64,
					 iio->tx_lo_hz ? iio->tx_lo_hz : iio->center_hz);
				rc = 0;
			} else if (strcmp(attr, "frequency_available") == 0) {
				if (app->band == 0)
					snprintf(val_out, cap, "[2070000000 1 2750000000]");
				else
					snprintf(val_out, cap, "[4640000000 1 8000000000]");
				rc = 0;
			} else if (strcmp(attr, "powerdown") == 0) {
				snprintf(val_out, cap, "%d", iio->tx_lo_powerdown ? 1 : 0);
				rc = 0;
			}
		} else if (scope == IIOD_SCOPE_INPUT && chn_s && strcmp(chn_s, "voltage0") == 0) {
			if (strcmp(attr, "sampling_frequency") == 0) {
				snprintf(val_out, cap, "%" PRIu32, iio->sample_rate_hz);
				rc = 0;
			} else if (strcmp(attr, "sampling_frequency_available") == 0) {
				uint64_t min_fs = (uint64_t)llround(app->fs_in / 128.0);

				snprintf(val_out, cap, "[%" PRIu64 " 1 %" PRIu64 "]", min_fs, fs_hz);
				rc = 0;
			} else if (strcmp(attr, "rf_bandwidth") == 0) {
				snprintf(val_out, cap, "%" PRIu32, iio->rf_bandwidth_hz);
				rc = 0;
			} else if (strcmp(attr, "rf_bandwidth_available") == 0) {
				snprintf(val_out, cap, "[200000 1 %" PRIu64 "]", fs_hz);
				rc = 0;
			} else if (strcmp(attr, "gain_control_mode") == 0) {
				snprintf(val_out, cap, "%s", gain_mode_name(iio->gain_mode));
				rc = 0;
			} else if (strcmp(attr, "gain_control_mode_available") == 0) {
				snprintf(val_out, cap, "manual fast_attack slow_attack");
				rc = 0;
			} else if (strcmp(attr, "hardwaregain") == 0) {
				int gdb = (int)llround(isfinite(iio->gain_db) ? iio->gain_db : 0.0);

				if (gdb < 0)
					gdb = 0;
				if (gdb > 42)
					gdb = 42;
				snprintf(val_out, cap, "%d.000000", gdb);
				rc = 0;
			} else if (strcmp(attr, "hardwaregain_available") == 0) {
				snprintf(val_out, cap, "[0 2 42]");
				rc = 0;
			} else if (strcmp(attr, "rf_port_select") == 0) {
				snprintf(val_out, cap, "A_BALANCED");
				rc = 0;
			} else if (strcmp(attr, "rf_port_select_available") == 0) {
				snprintf(val_out, cap, "A_BALANCED");
				rc = 0;
			} else if (strcmp(attr, "filter_fir_en") == 0) {
				snprintf(val_out, cap, "%d", iio->filter_fir_en ? 1 : 0);
				rc = 0;
			} else if (strcmp(attr, "quadrature_tracking_en") == 0) {
				snprintf(val_out, cap, "%d", iio->quad_track_en ? 1 : 0);
				rc = 0;
			} else if (strcmp(attr, "rf_dc_offset_tracking_en") == 0) {
				snprintf(val_out, cap, "%d", iio->rf_dc_track_en ? 1 : 0);
				rc = 0;
			} else if (strcmp(attr, "bb_dc_offset_tracking_en") == 0) {
				snprintf(val_out, cap, "%d", iio->bb_dc_track_en ? 1 : 0);
				rc = 0;
			}
		}
	} else if (dev == IIOD_DEV_RX_DMA) {
		if (scope == IIOD_SCOPE_DEV && strcmp(attr, "sampling_frequency") == 0) {
			snprintf(val_out, cap, "%" PRIu32, iio->sample_rate_hz);
			rc = 0;
		} else if (scope == IIOD_SCOPE_INPUT && chn_s &&
			   (strcmp(chn_s, "voltage0") == 0 || strcmp(chn_s, "voltage1") == 0) &&
			   strcmp(attr, "sampling_frequency") == 0) {
			snprintf(val_out, cap, "%" PRIu32, iio->sample_rate_hz);
			rc = 0;
		}
	} else if (dev == IIOD_DEV_TX_DMA) {
		if ((scope == IIOD_SCOPE_DEV ||
		     (scope == IIOD_SCOPE_OUTPUT && chn_s &&
		      (strcmp(chn_s, "voltage0") == 0 || strcmp(chn_s, "voltage1") == 0))) &&
		    strcmp(attr, "sampling_frequency") == 0) {
			snprintf(val_out, cap, "%" PRIu32, iio->sample_rate_hz);
			rc = 0;
		}
	}

	pthread_mutex_unlock(&app->cfg_lock);
	return rc;
}

static int parse_bool_01(const char *val, int *out)
{
	if (strcmp(val, "0") == 0) {
		*out = 0;
		return 0;
	}
	if (strcmp(val, "1") == 0) {
		*out = 1;
		return 0;
	}
	return -EINVAL;
}

/* Returns 0 on success, or negative errno (-ENOENT, -EACCES, -EINVAL). */
static int iiod_write_attr(struct ddc_app *app, const char *dev_s, enum iiod_attr_scope scope,
			   const char *chn_s, const char *attr, const char *val)
{
	enum iiod_dev_id dev = match_dev(dev_s);

	if (dev == IIOD_DEV_UNKNOWN)
		return -ENOENT;
	if (scope == IIOD_SCOPE_DEBUG || scope == IIOD_SCOPE_BUFFER)
		return -ENOENT;

	int rc = -ENOENT;

	pthread_mutex_lock(&app->cfg_lock);
	struct iiod_state *iio = &app->iiod;

	if (dev == IIOD_DEV_PHY) {
		if (scope == IIOD_SCOPE_DEV) {
			if (strcmp(attr, "ensm_mode") == 0) {
				rc = (strcmp(val, "fdd") == 0) ? 0 : -EINVAL;
			} else if (strcmp(attr, "xo_correction") == 0) {
				int64_t xo = 0;

				if (parse_i64_strict(val, &xo) == 0 && xo >= -1000000 && xo <= 1000000) {
					iio->xo_correction = (int32_t)xo;
					rc = 0;
				} else {
					rc = -EINVAL;
				}
			} else if (strcmp(attr, "filter_fir_en") == 0) {
				int b = 0;

				rc = parse_bool_01(val, &b);
				if (rc == 0)
					iio->filter_fir_en = b;
			} else if (strcmp(attr, "filter_fir_config") == 0 ||
				   strcmp(attr, "rx_path_rates") == 0 ||
				   strcmp(attr, "tx_path_rates") == 0) {
				/* Stubs for libad9361 ad9361_set_bb_rate() compatibility. */
				rc = 0;
			} else if (strcmp(attr, "ensm_mode_available") == 0 ||
				   strcmp(attr, "w1700k_band") == 0 ||
				   strcmp(attr, "w1700k_lo_hz") == 0 ||
				   strcmp(attr, "w1700k_fs_in_hz") == 0 ||
				   strcmp(attr, "w1700k_decim") == 0) {
				rc = -EACCES;
			}
		} else if (scope == IIOD_SCOPE_OUTPUT && chn_s &&
			   (strcmp(chn_s, "altvoltage0") == 0 || strcmp(chn_s, "RX_LO") == 0)) {
			if (strcmp(attr, "frequency") == 0) {
				uint64_t req_hz = 0;

				if (parse_u64_strict(val, &req_hz) != 0 || req_hz == 0u) {
					rc = -EINVAL;
				} else {
					double req_d = (double)req_hz;
					double eff_lo = app->radio_tune_pending ? app->radio_tune_lo_hz : app->lo_hz;
					double offset = req_d - eff_lo;
					double max_off = app->fs_in * 0.45;

					if (fabs(offset) <= max_off) {
						iio->center_hz = req_hz;
						app->ddc_offset_hz = offset;
						ddc_dsp_init(&iio->dsp, app->fs_in, offset,
							     iio->decim ? iio->decim : 32u, DDC_FMT_CS16);
						atomic_store_explicit(&app->state_dirty, 1, memory_order_release);
						rc = 0;
					} else if (!app->rf_lo_pinned && ddc_valid_lo_for_band(app->band, req_d)) {
						if (app->src_mode == DDC_SRC_RADIO) {
							app->radio_tune_lo_hz = req_d;
							app->radio_tune_pending = 1;
						} else {
							app->lo_hz = req_d;
						}
						iio->center_hz = req_hz;
						app->ddc_offset_hz = 0.0;
						ddc_dsp_init(&iio->dsp, app->fs_in, 0.0,
							     iio->decim ? iio->decim : 32u, DDC_FMT_CS16);
						atomic_store_explicit(&app->state_dirty, 1, memory_order_release);
						rc = 0;
					} else {
						rc = -EINVAL;
					}
				}
			} else if (strcmp(attr, "powerdown") == 0) {
				int b = 0;

				rc = parse_bool_01(val, &b);
				if (rc == 0)
					iio->rx_lo_powerdown = b;
			} else if (strcmp(attr, "frequency_available") == 0) {
				rc = -EACCES;
			}
		} else if (scope == IIOD_SCOPE_OUTPUT && chn_s &&
			   (strcmp(chn_s, "altvoltage1") == 0 || strcmp(chn_s, "TX_LO") == 0)) {
			if (strcmp(attr, "frequency") == 0) {
				uint64_t req_hz = 0;

				if (parse_u64_strict(val, &req_hz) != 0 || req_hz == 0u) {
					rc = -EINVAL;
				} else {
					/* RX-only stub: store TX_LO without enabling any TX hardware. */
					iio->tx_lo_hz = req_hz;
					rc = 0;
				}
			} else if (strcmp(attr, "powerdown") == 0) {
				int b = 0;

				rc = parse_bool_01(val, &b);
				if (rc == 0)
					iio->tx_lo_powerdown = b;
			} else if (strcmp(attr, "frequency_available") == 0) {
				rc = -EACCES;
			}
		} else if (scope == IIOD_SCOPE_INPUT && chn_s && strcmp(chn_s, "voltage0") == 0) {
			if (strcmp(attr, "sampling_frequency") == 0) {
				uint64_t req_fs = 0;

				if (parse_u64_strict(val, &req_fs) != 0 || req_fs == 0u || req_fs > 320000000ull) {
					rc = -EINVAL;
				} else {
					apply_sampling_frequency_locked(app, req_fs);
					atomic_store_explicit(&app->state_dirty, 1, memory_order_release);
					rc = 0;
				}
			} else if (strcmp(attr, "rf_bandwidth") == 0) {
				uint64_t bw_hz = 0;

				if (parse_u64_strict(val, &bw_hz) != 0 || bw_hz < 200000ull || bw_hz > 320000000ull) {
					rc = -EINVAL;
				} else {
					uint64_t fs_hz = (uint64_t)llround(app->fs_in);

					if (bw_hz > fs_hz)
						bw_hz = fs_hz;
					iio->rf_bandwidth_hz = (uint32_t)bw_hz;
					rc = 0;
				}
			} else if (strcmp(attr, "gain_control_mode") == 0) {
				if (strcmp(val, "manual") == 0) {
					int lna = 0, lpf = 0;
					double actual = 0.0;

					iio->gain_mode = IIOD_GAIN_MANUAL;
					iiod_db_to_lna_lpf(iio->gain_db, &lna, &lpf, &actual);
					iio->gain_db = actual;
					apply_radio_gain_locked(app, lna, lpf);
					rc = 0;
				} else if (strcmp(val, "slow_attack") == 0) {
					iio->gain_mode = IIOD_GAIN_SLOW_ATTACK;
					apply_radio_gain_locked(app, -1, 0);
					rc = 0;
				} else if (strcmp(val, "fast_attack") == 0) {
					iio->gain_mode = IIOD_GAIN_FAST_ATTACK;
					apply_radio_gain_locked(app, -1, 0);
					rc = 0;
				} else {
					rc = -EINVAL;
				}
			} else if (strcmp(attr, "hardwaregain") == 0) {
				double db = 0.0;

				/* Accept PlutoSDR/AD9361 range incl. SDR++ default -1.0 dB; clamp to MT7996 [0, 42] dB. */
				if (parse_gain_db(val, &db) != 0 || db < -10.0 || db > 76.0) {
					rc = -EINVAL;
				} else {
					int lna = 0, lpf = 0;
					double actual = 0.0;

					iiod_db_to_lna_lpf(db, &lna, &lpf, &actual);
					iio->gain_db = actual;
					if (iio->gain_mode == IIOD_GAIN_MANUAL)
						apply_radio_gain_locked(app, lna, lpf);
					rc = 0;
				}
			} else if (strcmp(attr, "rf_port_select") == 0) {
				rc = (strcmp(val, "A_BALANCED") == 0) ? 0 : -EINVAL;
			} else if (strcmp(attr, "filter_fir_en") == 0) {
				int b = 0;

				rc = parse_bool_01(val, &b);
				if (rc == 0)
					iio->filter_fir_en = b;
			} else if (strcmp(attr, "quadrature_tracking_en") == 0) {
				int b = 0;

				rc = parse_bool_01(val, &b);
				if (rc == 0)
					iio->quad_track_en = b;
			} else if (strcmp(attr, "rf_dc_offset_tracking_en") == 0) {
				int b = 0;

				rc = parse_bool_01(val, &b);
				if (rc == 0)
					iio->rf_dc_track_en = b;
			} else if (strcmp(attr, "bb_dc_offset_tracking_en") == 0) {
				int b = 0;

				rc = parse_bool_01(val, &b);
				if (rc == 0)
					iio->bb_dc_track_en = b;
			} else if (strcmp(attr, "sampling_frequency_available") == 0 ||
				   strcmp(attr, "rf_bandwidth_available") == 0 ||
				   strcmp(attr, "gain_control_mode_available") == 0 ||
				   strcmp(attr, "hardwaregain_available") == 0 ||
				   strcmp(attr, "rf_port_select_available") == 0) {
				rc = -EACCES;
			}
		}
	} else if (dev == IIOD_DEV_RX_DMA) {
		if ((scope == IIOD_SCOPE_DEV ||
		     (scope == IIOD_SCOPE_INPUT && chn_s &&
		      (strcmp(chn_s, "voltage0") == 0 || strcmp(chn_s, "voltage1") == 0))) &&
		    strcmp(attr, "sampling_frequency") == 0) {
			uint64_t req_fs = 0;

			if (parse_u64_strict(val, &req_fs) != 0 || req_fs == 0u || req_fs > 320000000ull) {
				rc = -EINVAL;
			} else {
				apply_sampling_frequency_locked(app, req_fs);
				rc = 0;
			}
		}
	} else if (dev == IIOD_DEV_TX_DMA) {
		if ((scope == IIOD_SCOPE_DEV ||
		     (scope == IIOD_SCOPE_OUTPUT && chn_s &&
		      (strcmp(chn_s, "voltage0") == 0 || strcmp(chn_s, "voltage1") == 0))) &&
		    strcmp(attr, "sampling_frequency") == 0) {
			uint64_t req_fs = 0;

			rc = (parse_u64_strict(val, &req_fs) == 0 && req_fs > 0u && req_fs <= 320000000ull) ?
			     0 : -EINVAL;
		}
	}

	pthread_mutex_unlock(&app->cfg_lock);
	return rc;
}

/* ---- Buffer lifecycle & READBUF streaming ---------------------------------------------------- */

static void iiod_release_if_owner(struct ddc_app *app, int slot_id)
{
	struct iiod_state *iio = &app->iiod;

	pthread_mutex_lock(&iio->buf_lock);
	if (iio->buf_open && iio->buf_owner_slot == slot_id) {
		iio->buf_open = 0;
		iio->buf_owner_slot = -1;
		iio->buf_mask = 0u;
		iio->buf_samples_count = 0u;
		iio->ring_head = 0u;
		iio->ring_tail = 0u;
		iio->ring_used = 0u;
		atomic_store_explicit(&iio->streaming, 0, memory_order_release);
		pthread_cond_broadcast(&iio->buf_cond);
	}
	pthread_mutex_unlock(&iio->buf_lock);
}

static int handle_open(struct iiod_client_ctx *cli, char **tok, int ntok)
{
	/* OPEN <dev> <samples_count> <mask_hex> [CYCLIC] */
	if (ntok < 4 || ntok > 5)
		return iiod_send_int(cli, -EINVAL);
	enum iiod_dev_id dev = match_dev(tok[1]);

	if (dev == IIOD_DEV_UNKNOWN)
		return iiod_send_int(cli, -ENOENT);
	if (dev != IIOD_DEV_RX_DMA)
		return iiod_send_int(cli, -EINVAL);
	if (ntok == 5) {
		if (strcasecmp(tok[4], "CYCLIC") == 0)
			return iiod_send_int(cli, -EINVAL);
		return iiod_send_int(cli, -EINVAL);
	}
	uint64_t samples_count = 0;
	uint32_t mask = 0;

	if (parse_u64_strict(tok[2], &samples_count) != 0 ||
	    samples_count == 0u || samples_count > IIOD_MAX_SAMPLES_COUNT)
		return iiod_send_int(cli, -EINVAL);
	if (parse_mask_hex_strict(tok[3], &mask) != 0 || mask == 0u || (mask & ~0x3u) != 0u)
		return iiod_send_int(cli, -EINVAL);

	struct iiod_state *iio = &cli->app->iiod;

	/* Reset DSP filter state cleanly before activating streaming (strict lock order: cfg -> buf) */
	pthread_mutex_lock(&cli->app->cfg_lock);
	pthread_mutex_lock(&iio->buf_lock);
	if (iio->buf_open) {
		pthread_mutex_unlock(&iio->buf_lock);
		pthread_mutex_unlock(&cli->app->cfg_lock);
		return iiod_send_int(cli, -EBUSY);
	}
	if (!iio->ring) {
		pthread_mutex_unlock(&iio->buf_lock);
		pthread_mutex_unlock(&cli->app->cfg_lock);
		return iiod_send_int(cli, -ENOMEM);
	}
	ddc_dsp_reset(&iio->dsp);
	iio->buf_open = 1;
	iio->buf_owner_slot = cli->slot_id;
	iio->buf_mask = mask;
	iio->buf_samples_count = (size_t)samples_count;
	iio->ring_head = 0u;
	iio->ring_tail = 0u;
	iio->ring_used = 0u;
	atomic_store_explicit(&iio->streaming, 1, memory_order_release);
	pthread_cond_broadcast(&iio->buf_cond);
	pthread_mutex_unlock(&iio->buf_lock);
	pthread_mutex_unlock(&cli->app->cfg_lock);

	return iiod_send_int(cli, 0);
}

static int handle_close(struct iiod_client_ctx *cli, char **tok, int ntok)
{
	if (ntok != 2)
		return iiod_send_int(cli, -EINVAL);
	enum iiod_dev_id dev = match_dev(tok[1]);

	if (dev == IIOD_DEV_UNKNOWN)
		return iiod_send_int(cli, -ENOENT);
	if (dev != IIOD_DEV_RX_DMA)
		return iiod_send_int(cli, -EBADF);

	struct iiod_state *iio = &cli->app->iiod;
	int was_owner = 0;

	pthread_mutex_lock(&iio->buf_lock);
	if (iio->buf_open && iio->buf_owner_slot == cli->slot_id) {
		iio->buf_open = 0;
		iio->buf_owner_slot = -1;
		iio->buf_mask = 0u;
		iio->buf_samples_count = 0u;
		iio->ring_head = 0u;
		iio->ring_tail = 0u;
		iio->ring_used = 0u;
		atomic_store_explicit(&iio->streaming, 0, memory_order_release);
		pthread_cond_broadcast(&iio->buf_cond);
		was_owner = 1;
	}
	pthread_mutex_unlock(&iio->buf_lock);

	return iiod_send_int(cli, was_owner ? 0 : -EBADF);
}

static int handle_readbuf(struct iiod_client_ctx *cli, char **tok, int ntok)
{
	/* READBUF <dev> <bytes_count> */
	if (ntok != 3)
		return iiod_send_int(cli, -EINVAL);
	enum iiod_dev_id dev = match_dev(tok[1]);

	if (dev == IIOD_DEV_UNKNOWN)
		return iiod_send_int(cli, -ENOENT);
	if (dev != IIOD_DEV_RX_DMA)
		return iiod_send_int(cli, -EBADF);

	uint64_t req_bytes_u64 = 0;

	if (parse_u64_strict(tok[2], &req_bytes_u64) != 0 ||
	    req_bytes_u64 == 0u || req_bytes_u64 > IIOD_MAX_READBUF_BYTES)
		return iiod_send_int(cli, -EINVAL);

	struct iiod_state *iio = &cli->app->iiod;
	uint32_t mask = 0;
	int ok_open = 0;

	pthread_mutex_lock(&iio->buf_lock);
	if (iio->buf_open && iio->buf_owner_slot == cli->slot_id) {
		ok_open = 1;
		mask = iio->buf_mask;
	}
	pthread_mutex_unlock(&iio->buf_lock);

	if (!ok_open)
		return iiod_send_int(cli, -EBADF);

	const size_t sample_bytes = (mask == 0x3u) ? 4u : 2u;

	if ((req_bytes_u64 % (uint64_t)sample_bytes) != 0u)
		return iiod_send_int(cli, -EINVAL);

	const size_t total_bytes = (size_t)req_bytes_u64;
	size_t remaining = total_bytes;
	int header_sent = 0;

	while (remaining > 0u) {
		size_t take_samples = 0;
		uint64_t stall_start_ms = mono_ms();

		pthread_mutex_lock(&iio->buf_lock);
		while (iio->ring_used < 4u &&
		       iio->buf_open && iio->buf_owner_slot == cli->slot_id &&
		       !atomic_load(&cli->app->stopping)) {
			uint32_t slice_ms = IIOD_POLL_SLICE_MS;

			if (cli->timeout_ms > 0u) {
				uint64_t elapsed = mono_ms() - stall_start_ms;

				if (elapsed >= (uint64_t)cli->timeout_ms) {
					pthread_mutex_unlock(&iio->buf_lock);
					return header_sent ? -ETIMEDOUT : iiod_send_int(cli, -ETIMEDOUT);
				}
				uint64_t rem_ms = (uint64_t)cli->timeout_ms - elapsed;

				if (rem_ms < (uint64_t)slice_ms)
					slice_ms = (uint32_t)rem_ms;
				if (slice_ms == 0u)
					slice_ms = 1u;
			}
			struct timespec ts;

			mono_add_ms(&ts, slice_ms);
			(void)pthread_cond_timedwait(&iio->buf_cond, &iio->buf_lock, &ts);
			if (iio->ring_used < 4u) {
				struct pollfd cp = { .fd = cli->fd, .events = POLLIN | POLLRDHUP };

				if (poll(&cp, 1, 0) > 0 && (cp.revents & (POLLERR | POLLHUP | POLLRDHUP | POLLNVAL))) {
					pthread_mutex_unlock(&iio->buf_lock);
					return -ECONNRESET;
				}
			}
		}

		if (atomic_load(&cli->app->stopping)) {
			pthread_mutex_unlock(&iio->buf_lock);
			return header_sent ? -EINTR : iiod_send_int(cli, -EINTR);
		}
		if (!iio->buf_open || iio->buf_owner_slot != cli->slot_id) {
			pthread_mutex_unlock(&iio->buf_lock);
			return header_sent ? -EBADF : iiod_send_int(cli, -EBADF);
		}

		size_t avail_samples = iio->ring_used / 4u;
		size_t need_samples = remaining / sample_bytes;

		take_samples = avail_samples;
		if (take_samples > need_samples)
			take_samples = need_samples;
		if (take_samples > IIOD_XFER_SAMPLES)
			take_samples = IIOD_XFER_SAMPLES;

		/* Extract CS16 (0x3), I-only (0x1), or Q-only (0x2) from circular ring */
		size_t tail = iio->ring_tail;

		if (mask == 0x3u) {
			size_t bytes = take_samples * 4u;
			size_t first = IIOD_RING_BYTES - tail;

			if (first >= bytes) {
				memcpy(cli->xfer_buf, iio->ring + tail, bytes);
			} else {
				memcpy(cli->xfer_buf, iio->ring + tail, first);
				memcpy(cli->xfer_buf + first, iio->ring, bytes - first);
			}
			tail = (tail + bytes) & IIOD_RING_MASK;
		} else {
			size_t chan_off = (mask == 0x2u) ? 2u : 0u;

			for (size_t k = 0; k < take_samples; k++) {
				size_t idx = (tail + chan_off) & IIOD_RING_MASK;

				cli->xfer_buf[2u * k + 0u] = iio->ring[idx];
				cli->xfer_buf[2u * k + 1u] = iio->ring[(idx + 1u) & IIOD_RING_MASK];
				tail = (tail + 4u) & IIOD_RING_MASK;
			}
		}
		iio->ring_tail = tail;
		iio->ring_used -= take_samples * 4u;
		pthread_mutex_unlock(&iio->buf_lock);

		/* Emit ONE single chunk header for the entire READBUF request (matches upstream
		 * iiod/ops.c & Linux libiio network_get_buffer, avoiding multi-chunk TCP desync). */
		if (!header_sent) {
			char hdr[48];
			int hn = snprintf(hdr, sizeof(hdr), "%zu\n%08x\n", total_bytes, mask);

			if (hn <= 0 || (size_t)hn >= sizeof(hdr))
				return -EIO;
			if (iiod_send_all(cli, hdr, (size_t)hn) < 0)
				return -EIO;
			header_sent = 1;
		}
		size_t chunk_bytes = take_samples * sample_bytes;

		if (iiod_send_all(cli, cli->xfer_buf, chunk_bytes) < 0)
			return -EIO;

		atomic_fetch_add_explicit(&iio->bytes_tx, (uint64_t)chunk_bytes, memory_order_relaxed);
		remaining -= chunk_bytes;
	}
	return 0;
}

/* ---- Command parser & dispatcher ------------------------------------------------------------- */

static int tokenize_line(char *line, char **tok, int max_tok)
{
	int n = 0;
	char *p = line;

	while (*p && n < max_tok) {
		while (*p && (*p == ' ' || *p == '\t'))
			p++;
		if (!*p)
			break;
		tok[n++] = p;
		while (*p && *p != ' ' && *p != '\t')
			p++;
		if (*p)
			*p++ = '\0';
	}
	return n;
}

static int handle_read_cmd(struct iiod_client_ctx *cli, char **tok, int ntok)
{
	if (ntok < 2)
		return iiod_send_int(cli, -EINVAL);

	const char *dev_s = tok[1];
	enum iiod_attr_scope scope = IIOD_SCOPE_DEV;
	const char *chn_s = NULL;
	const char *attr = NULL;

	if (ntok == 2) {
		/* Bulk device attribute read probe (iio_device_attr_read_all) -> -ENOSYS fallback */
		return iiod_send_int(cli, -ENOSYS);
	} else if (ntok == 3) {
		if (strcmp(tok[2], "DEBUG") == 0 || strcmp(tok[2], "BUFFER") == 0)
			return iiod_send_int(cli, -ENOSYS);
		scope = IIOD_SCOPE_DEV;
		attr = tok[2];
	} else if (ntok == 4) {
		if (strcmp(tok[2], "DEBUG") == 0) {
			scope = IIOD_SCOPE_DEBUG;
			attr = tok[3];
		} else if (strcmp(tok[2], "BUFFER") == 0) {
			scope = IIOD_SCOPE_BUFFER;
			attr = tok[3];
		} else if (strcmp(tok[2], "INPUT") == 0 || strcmp(tok[2], "OUTPUT") == 0) {
			/* Bulk channel attribute read probe -> -ENOSYS fallback */
			return iiod_send_int(cli, -ENOSYS);
		} else {
			return iiod_send_int(cli, -EINVAL);
		}
	} else if (ntok == 5) {
		if (strcmp(tok[2], "INPUT") == 0)
			scope = IIOD_SCOPE_INPUT;
		else if (strcmp(tok[2], "OUTPUT") == 0)
			scope = IIOD_SCOPE_OUTPUT;
		else
			return iiod_send_int(cli, -EINVAL);
		chn_s = tok[3];
		attr = tok[4];
	} else {
		return iiod_send_int(cli, -EINVAL);
	}

	char val[128];
	int rc = iiod_read_attr(cli->app, dev_s, scope, chn_s, attr, val, sizeof(val));

	if (rc < 0)
		return iiod_send_int(cli, rc);
	return iiod_send_str_payload(cli, val);
}

/* Returns 0 to keep connection open, -1 to close connection (error or desync guard). */
static int handle_write_cmd(struct iiod_client_ctx *cli, char **tok, int ntok)
{
	/* Forms:
	 *   WRITE <dev> <attr> <len>                    (4)
	 *   WRITE <dev> DEBUG|BUFFER <attr> <len>       (5)
	 *   WRITE <dev> INPUT|OUTPUT <chn> <attr> <len> (6)
	 */
	if (ntok < 4 || ntok > 6) {
		(void)iiod_send_int(cli, -EINVAL);
		return -1;
	}

	/* Always parse <len> (final token) first so we can drain exact payload bytes and avoid desync */
	uint64_t wlen_u64 = 0;

	if (parse_u64_strict(tok[ntok - 1], &wlen_u64) != 0 || wlen_u64 > IIOD_MAX_WRITE_LEN) {
		(void)iiod_send_int(cli, -EINVAL);
		return -1;	/* Close connection so unconsumed payload cannot desync stream */
	}
	if (wlen_u64 == 0u)
		return iiod_send_int(cli, -EINVAL);	/* 0 payload bytes follow; safe to stay open */

	size_t wlen = (size_t)wlen_u64;

	if (iiod_read_exact(cli, (uint8_t *)cli->write_buf, wlen) < 0)
		return -1;
	cli->write_buf[wlen] = '\0';

	/* Validate syntax now that payload bytes are fully consumed */
	const char *dev_s = tok[1];
	enum iiod_attr_scope scope = IIOD_SCOPE_DEV;
	const char *chn_s = NULL;
	const char *attr = NULL;

	if (ntok == 4) {
		scope = IIOD_SCOPE_DEV;
		attr = tok[2];
	} else if (ntok == 5) {
		if (strcmp(tok[2], "DEBUG") == 0)
			scope = IIOD_SCOPE_DEBUG;
		else if (strcmp(tok[2], "BUFFER") == 0)
			scope = IIOD_SCOPE_BUFFER;
		else
			return iiod_send_int(cli, -EINVAL);
		attr = tok[3];
	} else {
		if (strcmp(tok[2], "INPUT") == 0)
			scope = IIOD_SCOPE_INPUT;
		else if (strcmp(tok[2], "OUTPUT") == 0)
			scope = IIOD_SCOPE_OUTPUT;
		else
			return iiod_send_int(cli, -EINVAL);
		chn_s = tok[3];
		attr = tok[4];
	}

	/* Trim trailing NULs (libiio sends strlen+1 with NUL), CR/LF, and outer whitespace */
	size_t eff_len = wlen;

	while (eff_len > 0u &&
	       (cli->write_buf[eff_len - 1u] == '\0' ||
		cli->write_buf[eff_len - 1u] == '\n' ||
		cli->write_buf[eff_len - 1u] == '\r' ||
		cli->write_buf[eff_len - 1u] == ' ' ||
		cli->write_buf[eff_len - 1u] == '\t')) {
		eff_len--;
	}
	cli->write_buf[eff_len] = '\0';

	/* Reject embedded NUL bytes inside value string */
	if (strlen(cli->write_buf) != eff_len)
		return iiod_send_int(cli, -EINVAL);

	const char *val = cli->write_buf;

	while (*val == ' ' || *val == '\t')
		val++;

	int rc = iiod_write_attr(cli->app, dev_s, scope, chn_s, attr, val);

	if (rc < 0)
		return iiod_send_int(cli, rc);
	return iiod_send_int(cli, (ssize_t)wlen);
}

static int handle_set_cmd(struct iiod_client_ctx *cli, char **tok, int ntok)
{
	/* SET <dev> BUFFERS_COUNT <n> */
	if (ntok != 4)
		return iiod_send_int(cli, -EINVAL);
	enum iiod_dev_id dev = match_dev(tok[1]);

	if (dev == IIOD_DEV_UNKNOWN)
		return iiod_send_int(cli, -ENOENT);
	if (dev != IIOD_DEV_RX_DMA || strcmp(tok[2], "BUFFERS_COUNT") != 0)
		return iiod_send_int(cli, -EINVAL);

	uint64_t cnt = 0;

	if (parse_u64_strict(tok[3], &cnt) != 0 || cnt == 0u || cnt > 64u)
		return iiod_send_int(cli, -EINVAL);

	struct iiod_state *iio = &cli->app->iiod;

	pthread_mutex_lock(&iio->buf_lock);
	iio->buf_count = (unsigned)cnt;
	pthread_mutex_unlock(&iio->buf_lock);
	return iiod_send_int(cli, 0);
}

/* ---- Per-client worker thread & accept loop -------------------------------------------------- */

static void *iiod_client_thread(void *arg)
{
	struct iiod_client_slot *slot = (struct iiod_client_slot *)arg;
	struct ddc_app *app = slot->app;
	struct iiod_state *iio = &app->iiod;

	struct iiod_client_ctx *cli = calloc(1, sizeof(*cli));

	if (cli) {
		cli->app = app;
		cli->fd = slot->fd;
		cli->slot_id = slot->slot_id;
		cli->timeout_ms = IIOD_DEFAULT_TIMEOUT_MS;

		char line[IIOD_MAX_LINE];

		while (!atomic_load(&app->stopping)) {
			int r = iiod_read_line(cli, line, sizeof(line));

			if (r == 0)
				break;	/* Clean peer EOF */
			if (r == -EMSGSIZE || r == -EINVAL) {
				(void)iiod_send_int(cli, -EINVAL);
				break;
			}
			if (r < 0)
				break;

			char *tok[8];
			int ntok = tokenize_line(line, tok, 8);

			if (ntok == 0)
				continue;	/* Ignore blank lines */

			atomic_fetch_add_explicit(&iio->cmds_rx, 1u, memory_order_relaxed);
			int io_rc = 0;

			if (strcmp(tok[0], "EXIT") == 0) {
				if (ntok != 1)
					io_rc = iiod_send_int(cli, -EINVAL);
				else
					break;
			} else if (strcmp(tok[0], "VERSION") == 0) {
				if (ntok != 1)
					io_rc = iiod_send_int(cli, -EINVAL);
				else
					io_rc = iiod_send_all(cli, IIOD_VERSION_STR "\n",
							      sizeof(IIOD_VERSION_STR));
			} else if (strcmp(tok[0], "HELP") == 0) {
				if (ntok != 1)
					io_rc = iiod_send_int(cli, -EINVAL);
				else
					io_rc = iiod_send_all(cli, IIOD_HELP_TEXT,
							      sizeof(IIOD_HELP_TEXT) - 1u);
			} else if (strcmp(tok[0], "TIMEOUT") == 0) {
				uint64_t ms = 0;

				if (ntok != 2 || parse_u64_strict(tok[1], &ms) != 0 || ms > (uint64_t)UINT32_MAX) {
					io_rc = iiod_send_int(cli, -EINVAL);
				} else {
					cli->timeout_ms = (uint32_t)ms;
					io_rc = iiod_send_int(cli, 0);
				}
			} else if (strcmp(tok[0], "PRINT") == 0) {
				if (ntok != 1)
					io_rc = iiod_send_int(cli, -EINVAL);
				else
					io_rc = iiod_send_str_payload(cli, IIOD_CONTEXT_XML);
			} else if (strcmp(tok[0], "ZPRINT") == 0) {
				/* Upstream libiio WITH_ZSTD=ON only falls back to PRINT on -EINVAL (-22). */
				io_rc = iiod_send_int(cli, -EINVAL);
			} else if (strcmp(tok[0], "READ") == 0) {
				io_rc = handle_read_cmd(cli, tok, ntok);
			} else if (strcmp(tok[0], "WRITE") == 0) {
				io_rc = handle_write_cmd(cli, tok, ntok);
			} else if (strcmp(tok[0], "OPEN") == 0) {
				io_rc = handle_open(cli, tok, ntok);
			} else if (strcmp(tok[0], "CLOSE") == 0) {
				io_rc = handle_close(cli, tok, ntok);
			} else if (strcmp(tok[0], "READBUF") == 0) {
				io_rc = handle_readbuf(cli, tok, ntok);
			} else if (strcmp(tok[0], "SET") == 0) {
				io_rc = handle_set_cmd(cli, tok, ntok);
			} else if (strcmp(tok[0], "GETTRIG") == 0) {
				if (ntok != 2)
					io_rc = iiod_send_int(cli, -EINVAL);
				else
					io_rc = iiod_send_int(cli, -ENOENT);
			} else if (strcmp(tok[0], "SETTRIG") == 0) {
				if (ntok < 2 || ntok > 3)
					io_rc = iiod_send_int(cli, -EINVAL);
				else if (match_dev(tok[1]) == IIOD_DEV_UNKNOWN)
					io_rc = iiod_send_int(cli, -ENOENT);
				else if (ntok == 2)
					io_rc = iiod_send_int(cli, 0);
				else
					io_rc = iiod_send_int(cli, -ENOENT);
			} else {
				io_rc = iiod_send_int(cli, -EINVAL);
			}

			if (io_rc < 0)
				break;
		}
		free(cli);
	}

	iiod_release_if_owner(app, slot->slot_id);
	atomic_fetch_sub_explicit(&iio->clients_connected, 1, memory_order_relaxed);

	pthread_mutex_lock(&iio->slots_lock);
	if (slot->fd >= 0) {
		close(slot->fd);
		slot->fd = -1;
	}
	slot->used = 2;		/* Finished; ready for accept_thr to pthread_join */
	pthread_mutex_unlock(&iio->slots_lock);
	return NULL;
}

static void iiod_reap_finished(struct iiod_state *iio)
{
	for (int i = 0; i < IIOD_MAX_CLIENTS; i++) {
		pthread_t thr;
		int do_join = 0;

		pthread_mutex_lock(&iio->slots_lock);
		if (iio->slots[i].used == 2) {
			thr = iio->slots[i].thr;
			do_join = 1;
		}
		pthread_mutex_unlock(&iio->slots_lock);

		if (do_join) {
			pthread_join(thr, NULL);
			pthread_mutex_lock(&iio->slots_lock);
			iio->slots[i].used = 0;
			iio->slots[i].fd = -1;
			pthread_mutex_unlock(&iio->slots_lock);
		}
	}
}

static void *iiod_accept_thread(void *arg)
{
	struct ddc_app *app = (struct ddc_app *)arg;
	struct iiod_state *iio = &app->iiod;
	int one = 1;

	while (!atomic_load(&app->stopping)) {
		iiod_reap_finished(iio);

		struct pollfd pfd = { .fd = iio->listen_fd, .events = POLLIN };
		int r = poll(&pfd, 1, IIOD_POLL_SLICE_MS);

		if (r <= 0)
			continue;

		for (;;) {
			int cfd = accept4(iio->listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);

			if (cfd < 0)
				break;

			iiod_reap_finished(iio);

			int idx = -1;

			pthread_mutex_lock(&iio->slots_lock);
			for (int i = 0; i < IIOD_MAX_CLIENTS; i++) {
				if (iio->slots[i].used == 0) {
					idx = i;
					iio->slots[i].used = 1;
					iio->slots[i].fd = cfd;
					iio->slots[i].slot_id = i;
					iio->slots[i].app = app;
					break;
				}
			}
			pthread_mutex_unlock(&iio->slots_lock);

			if (idx < 0) {
				close(cfd);
				continue;
			}
			setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
			int sndbuf = 262144;

			setsockopt(cfd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
			atomic_fetch_add_explicit(&iio->clients_connected, 1, memory_order_relaxed);
			if (pthread_create(&iio->slots[idx].thr, NULL, iiod_client_thread,
					   &iio->slots[idx]) != 0) {
				atomic_fetch_sub_explicit(&iio->clients_connected, 1, memory_order_relaxed);
				pthread_mutex_lock(&iio->slots_lock);
				iio->slots[idx].used = 0;
				iio->slots[idx].fd = -1;
				pthread_mutex_unlock(&iio->slots_lock);
				close(cfd);
			}
		}
	}

	/* Wake any blocked buffer reader and nudge active client sockets to exit promptly */
	pthread_mutex_lock(&iio->buf_lock);
	pthread_cond_broadcast(&iio->buf_cond);
	pthread_mutex_unlock(&iio->buf_lock);

	pthread_mutex_lock(&iio->slots_lock);
	for (int i = 0; i < IIOD_MAX_CLIENTS; i++) {
		if (iio->slots[i].used == 1 && iio->slots[i].fd >= 0)
			shutdown(iio->slots[i].fd, SHUT_RDWR);
	}
	pthread_mutex_unlock(&iio->slots_lock);

	/* Join every active/finished client thread cleanly */
	for (int i = 0; i < IIOD_MAX_CLIENTS; i++) {
		pthread_t thr;
		int do_join = 0;

		pthread_mutex_lock(&iio->slots_lock);
		if (iio->slots[i].used != 0) {
			thr = iio->slots[i].thr;
			do_join = 1;
		}
		pthread_mutex_unlock(&iio->slots_lock);

		if (do_join) {
			pthread_join(thr, NULL);
			pthread_mutex_lock(&iio->slots_lock);
			iio->slots[i].used = 0;
			iio->slots[i].fd = -1;
			pthread_mutex_unlock(&iio->slots_lock);
		}
	}
	return NULL;
}

/* ---- Public lifecycle & DSP ring feed -------------------------------------------------------- */

int iiod_init(struct ddc_app *app)
{
	struct iiod_state *iio = &app->iiod;

	memset(iio, 0, sizeof(*iio));
	iio->listen_fd = -1;
	iio->buf_owner_slot = -1;
	iio->buf_count = 4u;
	for (int i = 0; i < IIOD_MAX_CLIENTS; i++)
		iio->slots[i].fd = -1;

	if (pthread_mutex_init(&iio->buf_lock, NULL) != 0)
		return -1;
	pthread_condattr_t cattr;

	if (pthread_condattr_init(&cattr) != 0) {
		pthread_mutex_destroy(&iio->buf_lock);
		return -1;
	}
	(void)pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC);
	int rc = pthread_cond_init(&iio->buf_cond, &cattr);

	pthread_condattr_destroy(&cattr);
	if (rc != 0) {
		pthread_mutex_destroy(&iio->buf_lock);
		return -1;
	}
	iio->buf_lock_init = 1;

	if (pthread_mutex_init(&iio->slots_lock, NULL) != 0) {
		pthread_cond_destroy(&iio->buf_cond);
		pthread_mutex_destroy(&iio->buf_lock);
		iio->buf_lock_init = 0;
		return -1;
	}
	iio->slots_lock_init = 1;

	uint32_t init_rate = app->iiod_init_rate_hz ? app->iiod_init_rate_hz : 2500000u;
	unsigned def_decim = rtltcp_pick_decim(app->fs_in, init_rate);

	iio->center_hz = (uint64_t)llround(app->lo_hz + app->ddc_offset_hz);
	iio->tx_lo_hz = iio->center_hz;
	iio->tx_lo_powerdown = 1;
	iio->decim = def_decim;
	iio->sample_rate_hz = (uint32_t)llround(app->fs_in / (double)def_decim);
	iio->rf_bandwidth_hz = iio->sample_rate_hz;
	iio->gain_mode = (app->lna < 0) ? IIOD_GAIN_SLOW_ATTACK : IIOD_GAIN_MANUAL;
	iio->gain_db = (app->lna < 0) ? 24.0 : (double)(app->lna * 6 + app->lpf * 2);
	iio->quad_track_en = 1;
	iio->rf_dc_track_en = 1;
	iio->bb_dc_track_en = 1;
	ddc_dsp_init(&iio->dsp, app->fs_in, app->ddc_offset_hz, def_decim, DDC_FMT_CS16);
	atomic_store(&iio->streaming, 0);
	atomic_store(&iio->clients_connected, 0);
	return 0;
}

int iiod_start(struct ddc_app *app, int listen_fd, int bound_port)
{
	struct iiod_state *iio = &app->iiod;

	if (listen_fd < 0)
		return -1;
	if (!iio->ring) {
		iio->ring = malloc(IIOD_RING_BYTES);
		if (!iio->ring) {
			close(listen_fd);
			return -1;
		}
	}
	iio->listen_fd = listen_fd;
	iio->port = bound_port;
	if (pthread_create(&iio->accept_thr, NULL, iiod_accept_thread, app) != 0) {
		close(listen_fd);
		iio->listen_fd = -1;
		iio->port = 0;
		return -1;
	}
	iio->started = 1;
	return 0;
}

void iiod_stop(struct ddc_app *app)
{
	struct iiod_state *iio = &app->iiod;

	if (iio->buf_lock_init) {
		pthread_mutex_lock(&iio->buf_lock);
		pthread_cond_broadcast(&iio->buf_cond);
		pthread_mutex_unlock(&iio->buf_lock);
	}
	if (iio->started) {
		pthread_join(iio->accept_thr, NULL);
		iio->started = 0;
	}
	if (iio->listen_fd >= 0) {
		close(iio->listen_fd);
		iio->listen_fd = -1;
	}
}

void iiod_destroy(struct ddc_app *app)
{
	struct iiod_state *iio = &app->iiod;

	iiod_stop(app);
	free(iio->ring);
	iio->ring = NULL;
	if (iio->slots_lock_init) {
		pthread_mutex_destroy(&iio->slots_lock);
		iio->slots_lock_init = 0;
	}
	if (iio->buf_lock_init) {
		pthread_cond_destroy(&iio->buf_cond);
		pthread_mutex_destroy(&iio->buf_lock);
		iio->buf_lock_init = 0;
	}
}

void iiod_push_cs16(struct iiod_state *iio, const uint8_t *cs16_bytes, size_t n_bytes)
{
	if (!iio || !cs16_bytes)
		return;
	n_bytes &= ~(size_t)3u;
	if (n_bytes == 0u)
		return;

	pthread_mutex_lock(&iio->buf_lock);
	if (!iio->buf_open || !iio->ring) {
		pthread_mutex_unlock(&iio->buf_lock);
		return;
	}
	if (n_bytes > IIOD_RING_BYTES) {
		cs16_bytes += (n_bytes - IIOD_RING_BYTES);
		n_bytes = IIOD_RING_BYTES;
		atomic_fetch_add_explicit(&iio->drops, 1u, memory_order_relaxed);
	}
	size_t free_b = IIOD_RING_BYTES - iio->ring_used;

	if (n_bytes > free_b) {
		size_t drop = (n_bytes - free_b + 3u) & ~(size_t)3u;

		if (drop > iio->ring_used)
			drop = iio->ring_used;
		iio->ring_tail = (iio->ring_tail + drop) & IIOD_RING_MASK;
		iio->ring_used -= drop;
		atomic_fetch_add_explicit(&iio->drops, 1u, memory_order_relaxed);
	}
	size_t first = IIOD_RING_BYTES - iio->ring_head;

	if (first >= n_bytes) {
		memcpy(iio->ring + iio->ring_head, cs16_bytes, n_bytes);
	} else {
		memcpy(iio->ring + iio->ring_head, cs16_bytes, first);
		memcpy(iio->ring, cs16_bytes + first, n_bytes - first);
	}
	iio->ring_head = (iio->ring_head + n_bytes) & IIOD_RING_MASK;
	iio->ring_used += n_bytes;
	pthread_cond_signal(&iio->buf_cond);
	pthread_mutex_unlock(&iio->buf_lock);
}
