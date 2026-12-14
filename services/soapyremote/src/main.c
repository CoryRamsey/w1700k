/* SPDX-License-Identifier: MIT */
/*
 * w1700k-soapyremote: Pure-C11 high-performance SoapyRemote v0x000400 RPC daemon
 * for the W1700K MT7996 SDR (RX-only, zero C++/libSoapySDR runtime dependencies).
 */
#define _GNU_SOURCE
#include "ddc_decim.h"
#define SDR_STATE_IMPLEMENTATION
#include "sdr_state.h"
#include "soapy_conv.h"
#include "soapy_radio.h"
#include "soapy_rpc.h"
#include "soapy_ssdp.h"
#include "soapy_stream.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define SOAPY_MAX_CLIENTS 16
#define SOAPY_MAX_STREAMS_PER_CLIENT 4
#define SOAPY_SERVER_VERSION "0.5.2-w1700k"

struct soapy_server;

struct soapy_client {
	struct soapy_server *srv;
	int fd;
	bool used;
	bool thread_started;
	bool owns_device;
	bool log_forwarding;
	int next_stream_id;
	struct soapy_stream *streams[SOAPY_MAX_STREAMS_PER_CLIENT];
	pthread_t thr;
};

struct soapy_server {
	/* CLI / config */
	char bind_addr[64];
	int port;
	int bound_port;
	char port_file[256];
	char status_file[256];
	char state_file[256];
	char ctl_sock_path[256];
	char sdr_state_file[256];
	char sdr_lock_file[256];
	char server_uuid[64];
	char device_serial[32];
	enum soapy_sample_fmt native_fmt;
	int worker_cpu;
	bool ssdp_enabled;
	uint16_t ssdp_port;

	struct soapy_radio radio;
	struct soapy_ssdp ssdp;

	/* Exclusive device owner tracking & status serialization */
	pthread_mutex_t dev_lock;
	pthread_mutex_t status_lock;
	struct soapy_client *dev_owner;
	char last_stream_path[32];
	char cur_state[24];
	uint64_t prev_bytes_tx;
	uint64_t prev_stat_ms;
	uint64_t throughput_bps;

	/* Client table */
	pthread_mutex_t cli_lock;
	struct soapy_client clients[SOAPY_MAX_CLIENTS];

	int listen_fd;
	int ctl_fd;
	atomic_int stopping;
};

static struct soapy_server *g_srv;

static void on_sig(int sig)
{
	(void)sig;
	if (g_srv)
		atomic_store_explicit(&g_srv->stopping, 1, memory_order_release);
}

static void on_usr1(int sig)
{
	(void)sig;
}

static void log_msg(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	fputs("w1700k-soapyremote: ", stderr);
	vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
	va_end(ap);
}

static int64_t monotonic_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

static uint64_t fnv1a_update(uint64_t h, const void *data, size_t len)
{
	const uint8_t *p = (const uint8_t *)data;

	for (size_t i = 0; i < len; i++) {
		h ^= (uint64_t)p[i];
		h *= 1099511628211ULL;
	}
	return h;
}

static bool read_first_nonloop_mac(uint8_t mac_out[6])
{
	struct ifaddrs *list = NULL;

	if (getifaddrs(&list) != 0)
		return false;
	int sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);

	if (sock < 0) {
		freeifaddrs(list);
		return false;
	}
	bool found = false;

	for (struct ifaddrs *ifa = list; ifa != NULL && !found; ifa = ifa->ifa_next) {
		if (!ifa->ifa_name || (ifa->ifa_flags & IFF_LOOPBACK))
			continue;
		struct ifreq ifr;

		memset(&ifr, 0, sizeof(ifr));
		snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifa->ifa_name);
		if (ioctl(sock, SIOCGIFHWADDR, &ifr) != 0)
			continue;
		if (ifr.ifr_hwaddr.sa_family != ARPHRD_ETHER)
			continue;
		uint8_t nonzero = 0U;

		for (int i = 0; i < 6; i++) {
			mac_out[i] = (uint8_t)ifr.ifr_hwaddr.sa_data[i];
			nonzero |= mac_out[i];
		}
		if (nonzero != 0U)
			found = true;
	}
	close(sock);
	freeifaddrs(list);
	return found;
}

/* Derive stable runtime UUID + serial from unit identity (zero hardcoded MACs/serials). */
static void derive_server_identity(bool mock, char uuid_out[64], char serial_out[32])
{
	if (mock) {
		snprintf(serial_out, 32U, "w1700k-mock");
		snprintf(uuid_out, 64U, "77313730-306b-4d6f-836b-736f61707930");
		return;
	}
	uint64_t h1 = 14695981039346656037ULL;
	uint64_t h2 = 0x84222325cbf29ce4ULL;
	bool got_seed = false;

	FILE *f = fopen("/etc/machine-id", "r");

	if (f) {
		char mid[64];
		size_t n = fread(mid, 1U, sizeof(mid) - 1U, f);

		fclose(f);
		while (n > 0U && isspace((unsigned char)mid[n - 1U]))
			n--;
		if (n >= 8U) {
			h1 = fnv1a_update(h1, mid, n);
			h2 = fnv1a_update(h2, mid, n);
			got_seed = true;
		}
	}
	uint8_t mac[6];

	if (!got_seed && read_first_nonloop_mac(mac)) {
		h1 = fnv1a_update(h1, mac, sizeof(mac));
		h2 = fnv1a_update(h2, mac, sizeof(mac));
		got_seed = true;
	}
	char host[128] = "";

	if (gethostname(host, sizeof(host) - 1U) == 0 && host[0]) {
		host[sizeof(host) - 1U] = '\0';
		h1 = fnv1a_update(h1, host, strlen(host));
		h2 = fnv1a_update(h2, host, strlen(host));
		got_seed = true;
	}
	if (!got_seed) {
		snprintf(serial_out, 32U, "w1700k-0000");
		snprintf(uuid_out, 64U, "77313730-306b-4000-8000-000000000000");
		return;
	}
	/* Mix finalization tag so h1 and h2 are independent 64-bit halves. */
	h1 = fnv1a_update(h1, "w1700k-soapy-id1", 16U);
	h2 = fnv1a_update(h2, "w1700k-soapy-id2", 16U);

	uint32_t s32 = (uint32_t)(h1 ^ (h1 >> 32));

	snprintf(serial_out, 32U, "w1700k-%08x", (unsigned)s32);
	snprintf(uuid_out, 64U, "%08x-%04x-%04x-%04x-%012llx",
		 (unsigned)(h1 >> 32),
		 (unsigned)((h1 >> 16) & 0xffffU),
		 (unsigned)((h1 & 0x0fffU) | 0x4000U),
		 (unsigned)(((h2 >> 48) & 0x3fffU) | 0x8000U),
		 (unsigned long long)(h2 & 0xffffffffffffULL));
}

static void write_file_atomic(const char *path, const char *text)
{
	char tmp[PATH_MAX];

	if (!path || !path[0])
		return;
	int n = snprintf(tmp, sizeof(tmp), "%s.tmp", path);

	if (n <= 0 || (size_t)n >= sizeof(tmp))
		return;
	FILE *f = fopen(tmp, "w");

	if (!f)
		return;
	int err = (fputs(text, f) == EOF) || ferror(f);

	if (fclose(f) != 0 || err) {
		unlink(tmp);
		return;
	}
	(void)rename(tmp, path);
}

static void set_last_stream_path(struct soapy_server *srv, const char *path)
{
	pthread_mutex_lock(&srv->status_lock);
	snprintf(srv->last_stream_path, sizeof(srv->last_stream_path), "%s", path ? path : "idle");
	pthread_mutex_unlock(&srv->status_lock);
}

static void get_last_stream_path(struct soapy_server *srv, char out[32])
{
	pthread_mutex_lock(&srv->status_lock);
	snprintf(out, 32U, "%s", srv->last_stream_path[0] ? srv->last_stream_path : "idle");
	pthread_mutex_unlock(&srv->status_lock);
}

static void collect_stream_stats(struct soapy_server *srv, int *clients_out,
				 uint64_t *bytes_out, uint64_t *drops_out,
				 bool *any_active_out, const char **active_path_out)
{
	int ncli = 0;
	uint64_t bytes = 0, drops = 0;
	bool any_active = false;
	const char *apath = NULL;

	pthread_mutex_lock(&srv->cli_lock);
	for (int i = 0; i < SOAPY_MAX_CLIENTS; i++) {
		if (!srv->clients[i].used)
			continue;
		ncli++;
		for (int s = 0; s < SOAPY_MAX_STREAMS_PER_CLIENT; s++) {
			struct soapy_stream *st = srv->clients[i].streams[s];

			if (!st)
				continue;
			bytes += atomic_load_explicit(&st->bytes_tx, memory_order_relaxed);
			drops += atomic_load_explicit(&st->overflows, memory_order_relaxed);
			pthread_mutex_lock(&st->state_lock);
			if (st->active) {
				any_active = true;
				apath = soapy_stream_path_name(st->active_path);
			}
			pthread_mutex_unlock(&st->state_lock);
		}
	}
	pthread_mutex_unlock(&srv->cli_lock);
	if (clients_out)
		*clients_out = ncli;
	if (bytes_out)
		*bytes_out = bytes;
	if (drops_out)
		*drops_out = drops;
	if (any_active_out)
		*any_active_out = any_active;
	if (active_path_out)
		*active_path_out = apath;
}

static void write_radio_state_file(struct soapy_server *srv, bool active)
{
	if (!srv->state_file[0] || srv->radio.mock)
		return;
	if (!active) {
		FILE *f = fopen(srv->state_file, "rb");

		if (f) {
			char buf[512];
			size_t n = fread(buf, 1u, sizeof(buf) - 1u, f);

			fclose(f);
			buf[n] = '\0';
			if (strstr(buf, "\"soapyremote\""))
				unlink(srv->state_file);
		}
		return;
	}
	struct soapy_ddc_snapshot snap;
	char boot_id[64], buf[384];

	soapy_radio_get_ddc_snapshot(&srv->radio, &snap);
	sdr_state_read_boot_id(boot_id, sizeof(boot_id));
	snprintf(buf, sizeof(buf),
		 "{\"session\":\"soapyremote\",\"busy\":\"w1700k-soapyremoted (SoapyRemote)\","
		 "\"pid\":%ld,\"boot_id\":\"%s\",\"loaded\":true,"
		 "\"band\":%d,\"lo_hz\":%.0f,\"sample_rate\":%.0f}\n",
		 (long)getpid(), boot_id, snap.band, snap.rf_lo_hz, snap.rf_rate_hz);
	write_file_atomic(srv->state_file, buf);
}

static size_t format_status_json(struct soapy_server *srv, const char *state, char *buf, size_t cap)
{
	struct soapy_ddc_snapshot snap;
	char path[32];
	int ncli = 0;
	uint64_t bytes = 0, drops = 0;
	bool any_active = false;
	const char *apath = NULL;

	soapy_radio_get_ddc_snapshot(&srv->radio, &snap);
	collect_stream_stats(srv, &ncli, &bytes, &drops, &any_active, &apath);

	pthread_mutex_lock(&srv->dev_lock);
	bool has_owner = (srv->dev_owner != NULL);

	pthread_mutex_unlock(&srv->dev_lock);

	pthread_mutex_lock(&srv->status_lock);
	uint64_t now = sdr_state_now_ms();

	if (srv->prev_stat_ms > 0 && now > srv->prev_stat_ms && bytes >= srv->prev_bytes_tx) {
		uint64_t dt_ms = now - srv->prev_stat_ms;

		srv->throughput_bps = ((bytes - srv->prev_bytes_tx) * 8000ull) / dt_ms;
	}
	srv->prev_bytes_tx = bytes;
	srv->prev_stat_ms = now;
	uint64_t tp_bps = srv->throughput_bps;

	if (state && state[0]) {
		snprintf(srv->cur_state, sizeof(srv->cur_state), "%.23s", state);
	} else if (strcmp(srv->cur_state, "streaming") == 0 && !any_active) {
		snprintf(srv->cur_state, sizeof(srv->cur_state), "%s", has_owner ? "ready" : "idle");
		snprintf(srv->last_stream_path, sizeof(srv->last_stream_path), "idle");
	}
	if (any_active && apath)
		snprintf(srv->last_stream_path, sizeof(srv->last_stream_path), "%s", apath);
	const char *st_s = srv->cur_state[0] ? srv->cur_state : "ready";

	snprintf(path, sizeof(path), "%s", srv->last_stream_path[0] ? srv->last_stream_path : "idle");
	pthread_mutex_unlock(&srv->status_lock);

	char ctl_esc[320] = "";
	size_t w = 0;

	for (const char *p = srv->ctl_sock_path; *p && w + 2u < sizeof(ctl_esc); p++) {
		if (*p == '"' || *p == '\\')
			ctl_esc[w++] = '\\';
		ctl_esc[w++] = *p;
	}
	ctl_esc[w] = '\0';

	int n = snprintf(buf, cap,
			 "{\"state\":\"%s\",\"port\":%d,\"mock\":%s,\"band\":%d,"
			 "\"freq_hz\":%.0f,\"rate_hz\":%.0f,"
			 "\"rf_lo_hz\":%.0f,\"rf_rate_hz\":%.0f,"
			 "\"path\":\"%s\",\"ctl_sock\":\"%s\","
			 "\"clients\":%d,\"bytes_tx\":%" PRIu64 ",\"throughput_bps\":%" PRIu64 ",\"drops\":%" PRIu64 ","
			 "\"ddc\":{\"engaged\":%s,\"auto\":%s,\"bypassed\":false,"
			 "\"rf_lo_hz\":%.0f,\"offset_hz\":%.0f,\"center_hz\":%.0f,"
			 "\"out_rate_hz\":%.0f,\"decim\":%u,\"rf_lo_pinned\":%s}}\n",
			 st_s, srv->bound_port, srv->radio.mock ? "true" : "false", snap.band,
			 snap.center_hz, snap.out_rate_hz,
			 snap.rf_lo_hz, snap.rf_rate_hz,
			 path, ctl_esc,
			 ncli, bytes, tp_bps, drops,
			 snap.ddc_engaged ? "true" : "false",
			 snap.ddc_auto ? "true" : "false",
			 snap.rf_lo_hz, snap.ddc_offset_hz, snap.center_hz,
			 snap.out_rate_hz, snap.ddc_decim,
			 snap.rf_lo_pinned ? "true" : "false");

	/* Publish into unified /run/w1700k/sdr-state.json */
	{
		struct sdr_state_paths sp;
		struct sdr_live_state u;

		sdr_state_paths_resolve(&sp, srv->sdr_state_file, srv->sdr_lock_file);
		sdr_state_init_idle(&u);
		snprintf(u.state, sizeof(u.state), "%.23s",
			 strcmp(st_s, "idle") == 0 ? "ready" : st_s);
		u.active = 1;
		snprintf(u.tier, sizeof(u.tier), "soapyremote");
		snprintf(u.daemon, sizeof(u.daemon), "w1700k-soapyremoted");
		u.band = snap.band;
		u.rf_lo_hz = (uint64_t)llround(snap.rf_lo_hz);
		u.rf_rate_hz = (uint64_t)llround(snap.rf_rate_hz);
		u.filter_mhz = (int)llround(snap.bw_hz / 1e6);
		snprintf(u.gain_mode, sizeof(u.gain_mode), "%s", snap.agc ? "agc" : "manual");
		u.lna = snap.agc ? -1 : snap.lna;
		u.lpf = snap.agc ? 0 : snap.lpf;
		u.ddc.engaged = snap.ddc_engaged ? 1 : 0;
		u.ddc.auto_engaged = snap.ddc_auto ? 1 : 0;
		u.ddc.bypassed = 0;
		u.ddc.rf_lo_hz = u.rf_lo_hz;
		u.ddc.offset_hz = (int64_t)llround(snap.ddc_offset_hz);
		u.ddc.center_hz = (uint64_t)llround(snap.center_hz);
		u.ddc.out_rate_hz = (uint64_t)llround(snap.out_rate_hz);
		u.ddc.decim = snap.ddc_decim;
		u.ddc.rf_lo_pinned = snap.rf_lo_pinned ? 1 : 0;
		snprintf(u.endpoint.protocol, sizeof(u.endpoint.protocol), "soapyremote");
		u.endpoint.port = srv->bound_port;
		snprintf(u.endpoint.transport, sizeof(u.endpoint.transport), "%.31s", path);
		snprintf(u.endpoint.iface, sizeof(u.endpoint.iface), "%.31s", srv->radio.iface);
		u.clients = ncli;
		u.throughput_bps = tp_bps;
		u.bytes_tx = bytes;
		u.drops = drops;
		(void)sdr_state_daemon_publish(&sp, &u);
	}
	return (n > 0 && (size_t)n < cap) ? (size_t)n : 0u;
}

static void write_status_json(struct soapy_server *srv, const char *state)
{
	char buf[1536];

	if (format_status_json(srv, state, buf, sizeof(buf)) > 0 && srv->status_file[0])
		write_file_atomic(srv->status_file, buf);
}

static void client_close_all_streams(struct soapy_client *cli)
{
	struct soapy_server *srv = cli->srv;
	struct soapy_stream *to_free[SOAPY_MAX_STREAMS_PER_CLIENT];

	pthread_mutex_lock(&srv->cli_lock);
	for (int i = 0; i < SOAPY_MAX_STREAMS_PER_CLIENT; i++) {
		to_free[i] = cli->streams[i];
		cli->streams[i] = NULL;
	}
	pthread_mutex_unlock(&srv->cli_lock);

	for (int i = 0; i < SOAPY_MAX_STREAMS_PER_CLIENT; i++) {
		if (to_free[i])
			soapy_stream_destroy(to_free[i]);
	}
}

static struct soapy_stream *client_find_stream(struct soapy_client *cli, int stream_id)
{
	for (int i = 0; i < SOAPY_MAX_STREAMS_PER_CLIENT; i++) {
		if (cli->streams[i] && cli->streams[i]->id == stream_id)
			return cli->streams[i];
	}
	return NULL;
}

static bool client_release_device(struct soapy_client *cli)
{
	struct soapy_server *srv = cli->srv;
	bool released = false;

	client_close_all_streams(cli);
	pthread_mutex_lock(&srv->dev_lock);
	if (cli->owns_device && srv->dev_owner == cli) {
		soapy_radio_close(&srv->radio);
		soapy_radio_reset_session_ddc(&srv->radio);
		write_radio_state_file(srv, false);
		srv->dev_owner = NULL;
		cli->owns_device = false;
		set_last_stream_path(srv, "idle");
		released = true;
	}
	pthread_mutex_unlock(&srv->dev_lock);
	return released;
}

static int parse_u16_port(const char *s, uint16_t *out)
{
	if (!s || !*s) {
		*out = 0;
		return 0;
	}
	char *end = NULL;
	long v = strtol(s, &end, 10);

	if (!end || *end != '\0' || v < 0 || v > 65535)
		return -1;
	*out = (uint16_t)v;
	return 0;
}

static int check_rx_channel(int8_t dir, int32_t ch, struct soapy_packer *p)
{
	if (dir != SOAPY_SDR_RX) {
		soapy_pack_exception(p, "w1700k-soapyremote is RX-only (TX unsupported)");
		return -1;
	}
	if (ch != 0) {
		soapy_pack_exceptionf(p, "invalid RX channel %d (only channel 0 available)", ch);
		return -1;
	}
	return 0;
}

/* Dispatch a single unpacked RPC call. Returns true to continue session, false on HANGUP. */
static bool handle_rpc(struct soapy_client *cli, struct soapy_unpacker *u, struct soapy_packer *p)
{
	struct soapy_server *srv = cli->srv;
	int32_t call = -1;

	if (soapy_unpack_call(u, &call) != 0) {
		soapy_pack_exception(p, "malformed RPC call header");
		return true;
	}

	/* Calls >= GET_DRIVER_KEY require an open device (ClientHandler.cpp:97). */
	if (call >= SOAPY_REMOTE_GET_DRIVER_KEY && !cli->owns_device) {
		soapy_pack_exceptionf(p, "handleOnce(%d) FAIL: no device selected", call);
		return true;
	}

	char errbuf[256] = "";

	switch (call) {
	case SOAPY_REMOTE_FIND: {
		struct soapy_kwargs args;

		if (soapy_unpack_kwargs(u, &args) != 0) {
			soapy_pack_exception(p, "FIND: bad kwargs");
			break;
		}
		const char *drv = soapy_kwargs_find(&args, "driver");
		const char *ser = soapy_kwargs_find(&args, "serial");
		bool match = (!drv || !drv[0] || strcmp(drv, "w1700k") == 0) &&
			     (!ser || !ser[0] || strcmp(ser, srv->device_serial) == 0);

		soapy_kwargs_free(&args);
		if (!match) {
			soapy_pack_kwargs_list_begin(p, 0);
		} else {
			const char *keys[5] = { "driver", "hardware", "label", "serial", "remote:prot" };
			const char *vals[5] = {
				"w1700k",
				"W1700K",
				srv->radio.mock ? "W1700K SDR (mock)" : "W1700K SDR (MT7996)",
				srv->device_serial,
				"udp"
			};
			soapy_pack_kwargs_list_begin(p, 1);
			soapy_pack_kwargs_pairs(p, keys, vals, 5);
		}
	} break;

	case SOAPY_REMOTE_MAKE: {
		struct soapy_kwargs args;

		if (soapy_unpack_kwargs(u, &args) != 0) {
			soapy_pack_exception(p, "MAKE: bad kwargs");
			break;
		}
		const char *drv = soapy_kwargs_find(&args, "driver");
		const char *ser = soapy_kwargs_find(&args, "serial");

		if (drv && drv[0] && strcmp(drv, "w1700k") != 0) {
			soapy_pack_exceptionf(p, "MAKE: unknown driver '%s'", drv);
			soapy_kwargs_free(&args);
			break;
		}
		if (ser && ser[0] && strcmp(ser, srv->device_serial) != 0) {
			soapy_pack_exceptionf(p, "MAKE: unknown serial '%s'", ser);
			soapy_kwargs_free(&args);
			break;
		}
		soapy_kwargs_free(&args);

		pthread_mutex_lock(&srv->dev_lock);
		if (cli->owns_device) {
			pthread_mutex_unlock(&srv->dev_lock);
			soapy_pack_void(p);
			break;
		}
		if (srv->dev_owner != NULL) {
			pthread_mutex_unlock(&srv->dev_lock);
			soapy_pack_exception(p, "W1700K SDR busy: held by another client");
			break;
		}
		if (soapy_radio_open(&srv->radio, errbuf, sizeof(errbuf)) != 0) {
			pthread_mutex_unlock(&srv->dev_lock);
			soapy_pack_exception(p, errbuf[0] ? errbuf : "failed to open W1700K SDR");
			break;
		}
		write_radio_state_file(srv, true);
		srv->dev_owner = cli;
		cli->owns_device = true;
		pthread_mutex_unlock(&srv->dev_lock);
		write_status_json(srv, "ready");
		soapy_pack_void(p);
	} break;

	case SOAPY_REMOTE_UNMAKE: {
		if (client_release_device(cli))
			write_status_json(srv, "idle");
		soapy_pack_void(p);
	} break;

	case SOAPY_REMOTE_HANGUP: {
		soapy_pack_void(p);
		return false;
	}

	case SOAPY_REMOTE_GET_SERVER_ID: {
		soapy_pack_string(p, srv->server_uuid);
	} break;

	case SOAPY_REMOTE_START_LOG_FORWARDING: {
		cli->log_forwarding = true;
		soapy_pack_void(p);
	} break;

	case SOAPY_REMOTE_STOP_LOG_FORWARDING: {
		cli->log_forwarding = false;
		soapy_pack_void(p);
	} break;

	case SOAPY_REMOTE_GET_DRIVER_KEY: {
		soapy_pack_string(p, "w1700k");
	} break;

	case SOAPY_REMOTE_GET_HARDWARE_KEY: {
		soapy_pack_string(p, "W1700K");
	} break;

	case SOAPY_REMOTE_GET_HARDWARE_INFO: {
		const char *keys[6] = {
			"hardware", "chip", "serial", "mode", "kernel_export", "remote:version"
		};
		const char *vals[6] = {
			"W1700K",
			"MT7996",
			srv->device_serial,
			srv->radio.mock ? "mock" : "live",
			srv->radio.kernel_export_enable ? "auto" : "off",
			SOAPY_SERVER_VERSION
		};
		soapy_pack_kwargs_pairs(p, keys, vals, 6);
	} break;

	case SOAPY_REMOTE_SET_FRONTEND_MAPPING: {
		int8_t dir = 0;
		char *mapping = NULL;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_string(u, &mapping) != 0) {
			free(mapping);
			soapy_pack_exception(p, "SET_FRONTEND_MAPPING: bad args");
			break;
		}
		if (dir != SOAPY_SDR_RX) {
			free(mapping);
			soapy_pack_exception(p, "TX frontend mapping unsupported");
			break;
		}
		free(mapping);
		soapy_pack_void(p);
	} break;

	case SOAPY_REMOTE_GET_FRONTEND_MAPPING: {
		int8_t dir = 0;

		if (soapy_unpack_char(u, &dir) != 0) {
			soapy_pack_exception(p, "GET_FRONTEND_MAPPING: bad args");
			break;
		}
		soapy_pack_string(p, (dir == SOAPY_SDR_RX) ? "0" : "");
	} break;

	case SOAPY_REMOTE_GET_NUM_CHANNELS: {
		int8_t dir = 0;

		if (soapy_unpack_char(u, &dir) != 0) {
			soapy_pack_exception(p, "GET_NUM_CHANNELS: bad args");
			break;
		}
		soapy_pack_int32(p, (dir == SOAPY_SDR_RX) ? 1 : 0);
	} break;

	case SOAPY_REMOTE_GET_FULL_DUPLEX: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_FULL_DUPLEX: bad args");
			break;
		}
		soapy_pack_bool(p, false);
	} break;

	case SOAPY_REMOTE_GET_CHANNEL_INFO: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_CHANNEL_INFO: bad args");
			break;
		}
		if (dir != SOAPY_SDR_RX || ch != 0) {
			soapy_pack_kwargs_pairs(p, NULL, NULL, 0);
		} else {
			const char *keys[3] = { "antenna", "adc_bits", "direction" };
			const char *vals[3] = { soapy_radio_get_antenna(&srv->radio), "14", "RX" };

			soapy_pack_kwargs_pairs(p, keys, vals, 3);
		}
	} break;

	case SOAPY_REMOTE_GET_STREAM_FORMATS: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_STREAM_FORMATS: bad args");
			break;
		}
		if (dir != SOAPY_SDR_RX) {
			soapy_pack_string_list(p, NULL, 0);
		} else {
			const char *fmts[3] = { "CS16", "CS12", "CF32" };

			soapy_pack_string_list(p, fmts, 3);
		}
	} break;

	case SOAPY_REMOTE_GET_NATIVE_STREAM_FORMAT: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_NATIVE_STREAM_FORMAT: bad args");
			break;
		}
		if (check_rx_channel(dir, ch, p) != 0)
			break;
		if (srv->native_fmt == SOAPY_FMT_CS12) {
			soapy_pack_string(p, "CS12");
			soapy_pack_float64(p, 2048.0);
		} else {
			soapy_pack_string(p, "CS16");
			soapy_pack_float64(p, 32768.0);
		}
	} break;

	case SOAPY_REMOTE_GET_STREAM_ARGS_INFO: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_STREAM_ARGS_INFO: bad args");
			break;
		}
		/* Upstream SoapyRemote client appends remote:* args itself (Streaming.cpp:79-133). */
		soapy_pack_arg_info_list(p, NULL, 0);
	} break;

	case SOAPY_REMOTE_SETUP_STREAM:
	case SOAPY_REMOTE_SETUP_STREAM_BYPASS: {
		bool is_bypass = (call == SOAPY_REMOTE_SETUP_STREAM_BYPASS);
		int8_t dir = 0;
		char *fmt_str = NULL;
		size_t *chs = NULL;
		size_t n_chs = 0;
		struct soapy_kwargs args;
		char *cli_port_str = NULL;
		char *stat_port_str = NULL;

		memset(&args, 0, sizeof(args));
		int bad = soapy_unpack_char(u, &dir) ||
			  soapy_unpack_string(u, &fmt_str) ||
			  soapy_unpack_size_list(u, &chs, &n_chs) ||
			  soapy_unpack_kwargs(u, &args);
		if (!bad && !is_bypass) {
			bad = soapy_unpack_string(u, &cli_port_str) ||
			      soapy_unpack_string(u, &stat_port_str);
		}
		if (bad) {
			free(fmt_str);
			free(chs);
			soapy_kwargs_free(&args);
			free(cli_port_str);
			free(stat_port_str);
			soapy_pack_exception(p, "SETUP_STREAM: malformed arguments");
			break;
		}
		if (dir != SOAPY_SDR_RX) {
			free(fmt_str);
			free(chs);
			soapy_kwargs_free(&args);
			free(cli_port_str);
			free(stat_port_str);
			soapy_pack_exception(p, "SETUP_STREAM: TX is not supported (RX-only)");
			break;
		}
		if (n_chs > 1 || (n_chs == 1 && chs[0] != 0)) {
			free(fmt_str);
			free(chs);
			soapy_kwargs_free(&args);
			free(cli_port_str);
			free(stat_port_str);
			soapy_pack_exception(p, "SETUP_STREAM: only RX channel 0 is supported");
			break;
		}
		enum soapy_sample_fmt fmt = SOAPY_FMT_CS16;

		if (soapy_fmt_parse(fmt_str, &fmt) != 0) {
			soapy_pack_exceptionf(p, "SETUP_STREAM: unsupported format '%s'", fmt_str);
			free(fmt_str);
			free(chs);
			soapy_kwargs_free(&args);
			free(cli_port_str);
			free(stat_port_str);
			break;
		}

		const char *prot = soapy_kwargs_find(&args, "remote:prot");
		bool datagram = (!prot || !prot[0] || strcmp(prot, "udp") == 0);

		if (prot && prot[0] && strcmp(prot, "udp") != 0 &&
		    strcmp(prot, "tcp") != 0 && strcmp(prot, "none") != 0) {
			soapy_pack_exceptionf(p, "SETUP_STREAM: unsupported protocol '%s'", prot);
			free(fmt_str);
			free(chs);
			soapy_kwargs_free(&args);
			free(cli_port_str);
			free(stat_port_str);
			break;
		}

		size_t mtu = datagram ? SOAPY_REMOTE_DEFAULT_MTU : SOAPY_RPC_SOCKET_BUFFMAX;
		const char *mtu_s = soapy_kwargs_find(&args, "remote:mtu");

		if (mtu_s && mtu_s[0]) {
			double mv = strtod(mtu_s, NULL);

			if (isfinite(mv) && mv > 0.0 && mv <= 65500.0)
				mtu = (size_t)mv;
		}

		size_t window = SOAPY_REMOTE_DEFAULT_WINDOW;
		const char *win_s = soapy_kwargs_find(&args, "remote:window");

		if (win_s && win_s[0]) {
			double wv = strtod(win_s, NULL);

			if (isfinite(wv) && wv > 0.0 && wv <= 128e6)
				window = (size_t)wv;
		}

		double prio = 0.5;
		const char *prio_s = soapy_kwargs_find(&args, "remote:priority");

		if (prio_s && prio_s[0]) {
			double pv = strtod(prio_s, NULL);

			if (isfinite(pv))
				prio = pv;
		}

		uint16_t cli_port = 0, stat_port = 0;

		if (!is_bypass && datagram &&
		    (parse_u16_port(cli_port_str, &cli_port) != 0 ||
		     parse_u16_port(stat_port_str, &stat_port) != 0)) {
			soapy_pack_exception(p, "SETUP_STREAM: invalid client UDP ports");
			free(fmt_str);
			free(chs);
			soapy_kwargs_free(&args);
			free(cli_port_str);
			free(stat_port_str);
			break;
		}

		free(fmt_str);
		free(chs);
		soapy_kwargs_free(&args);
		free(cli_port_str);
		free(stat_port_str);

		int slot = -1;

		for (int i = 0; i < SOAPY_MAX_STREAMS_PER_CLIENT; i++) {
			if (!cli->streams[i]) {
				slot = i;
				break;
			}
		}
		if (slot < 0) {
			soapy_pack_exception(p, "SETUP_STREAM: too many active streams");
			break;
		}

		struct soapy_stream_opts sopts = {
			.fmt = fmt,
			.datagram_mode = datagram,
			.bypass_mode = is_bypass,
			.mtu = mtu,
			.window = window,
			.priority = prio,
			.client_data_port = cli_port,
			.client_status_port = stat_port,
			.rpc_fd = cli->fd,
			.rpc_version = u->remote_version,
		};
		int sid = cli->next_stream_id++;
		char srv_port_str[32] = "";
		struct soapy_stream *st = NULL;

		if (soapy_stream_create(&st, sid, &srv->radio, &sopts,
					srv_port_str, sizeof(srv_port_str),
					errbuf, sizeof(errbuf)) != 0) {
			soapy_pack_exception(p, errbuf[0] ? errbuf : "stream setup failed");
			break;
		}
		pthread_mutex_lock(&srv->cli_lock);
		cli->streams[slot] = st;
		pthread_mutex_unlock(&srv->cli_lock);
		soapy_pack_int32(p, sid);
		if (!is_bypass)
			soapy_pack_string(p, srv_port_str);
	} break;

	case SOAPY_REMOTE_CLOSE_STREAM: {
		int32_t sid = -1;

		if (soapy_unpack_int32(u, &sid) != 0) {
			soapy_pack_exception(p, "CLOSE_STREAM: bad args");
			break;
		}
		struct soapy_stream *to_close = NULL;

		pthread_mutex_lock(&srv->cli_lock);
		for (int i = 0; i < SOAPY_MAX_STREAMS_PER_CLIENT; i++) {
			if (cli->streams[i] && cli->streams[i]->id == sid) {
				to_close = cli->streams[i];
				cli->streams[i] = NULL;
				break;
			}
		}
		pthread_mutex_unlock(&srv->cli_lock);
		if (!to_close) {
			soapy_pack_exceptionf(p, "CLOSE_STREAM: unknown streamId %d", sid);
			break;
		}
		soapy_stream_destroy(to_close);
		set_last_stream_path(srv, "idle");
		write_status_json(srv, "ready");
		soapy_pack_void(p);
	} break;

	case SOAPY_REMOTE_ACTIVATE_STREAM: {
		int32_t sid = -1, flags = 0, num_elems = 0;
		int64_t time_ns = 0;

		if (soapy_unpack_int32(u, &sid) != 0 ||
		    soapy_unpack_int32(u, &flags) != 0 ||
		    soapy_unpack_int64(u, &time_ns) != 0 ||
		    soapy_unpack_int32(u, &num_elems) != 0) {
			soapy_pack_exception(p, "ACTIVATE_STREAM: bad args");
			break;
		}
		struct soapy_stream *st = client_find_stream(cli, sid);

		if (!st) {
			soapy_pack_exceptionf(p, "ACTIVATE_STREAM: unknown streamId %d", sid);
			break;
		}
		if (num_elems < 0)
			num_elems = 0;
		int rc = soapy_stream_activate(st, flags, time_ns, (size_t)num_elems,
					       errbuf, sizeof(errbuf));
		if (rc == 0) {
			set_last_stream_path(srv, soapy_stream_path_name(st->active_path));
			write_status_json(srv, "streaming");
		}
		soapy_pack_int32(p, rc);
	} break;

	case SOAPY_REMOTE_DEACTIVATE_STREAM: {
		int32_t sid = -1, flags = 0;
		int64_t time_ns = 0;

		if (soapy_unpack_int32(u, &sid) != 0 ||
		    soapy_unpack_int32(u, &flags) != 0 ||
		    soapy_unpack_int64(u, &time_ns) != 0) {
			soapy_pack_exception(p, "DEACTIVATE_STREAM: bad args");
			break;
		}
		struct soapy_stream *st = client_find_stream(cli, sid);

		if (!st) {
			soapy_pack_exceptionf(p, "DEACTIVATE_STREAM: unknown streamId %d", sid);
			break;
		}
		int rc = soapy_stream_deactivate(st, flags, time_ns);

		set_last_stream_path(srv, "idle");
		write_status_json(srv, "ready");
		soapy_pack_int32(p, rc);
	} break;

	case SOAPY_REMOTE_LIST_ANTENNAS: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "LIST_ANTENNAS: bad args");
			break;
		}
		if (dir != SOAPY_SDR_RX) {
			soapy_pack_string_list(p, NULL, 0);
		} else {
			const char *ants[3] = { "2.4G", "5G", "6G" };

			soapy_pack_string_list(p, ants, 3);
		}
	} break;

	case SOAPY_REMOTE_SET_ANTENNA: {
		int8_t dir = 0;
		int32_t ch = 0;
		char *name = NULL;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0 ||
		    soapy_unpack_string(u, &name) != 0) {
			free(name);
			soapy_pack_exception(p, "SET_ANTENNA: bad args");
			break;
		}
		if (check_rx_channel(dir, ch, p) != 0) {
			free(name);
			break;
		}
		int rc = soapy_radio_set_antenna(&srv->radio, name, errbuf, sizeof(errbuf));

		free(name);
		if (rc != 0)
			soapy_pack_exception(p, errbuf);
		else
			soapy_pack_void(p);
	} break;

	case SOAPY_REMOTE_GET_ANTENNA: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_ANTENNA: bad args");
			break;
		}
		if (check_rx_channel(dir, ch, p) != 0)
			break;
		soapy_pack_string(p, soapy_radio_get_antenna(&srv->radio));
	} break;

	case SOAPY_REMOTE_HAS_DC_OFFSET_MODE:
	case SOAPY_REMOTE_GET_DC_OFFSET_MODE:
	case SOAPY_REMOTE_HAS_DC_OFFSET:
	case SOAPY_REMOTE_HAS_IQ_BALANCE_MODE:
	case SOAPY_REMOTE_HAS_IQ_BALANCE_MODE_AUTO:
	case SOAPY_REMOTE_GET_IQ_BALANCE_MODE_AUTO:
	case SOAPY_REMOTE_HAS_FREQUENCY_CORRECTION: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "corrections query: bad args");
			break;
		}
		soapy_pack_bool(p, false);
	} break;

	case SOAPY_REMOTE_GET_FREQUENCY_CORRECTION: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_FREQUENCY_CORRECTION: bad args");
			break;
		}
		soapy_pack_float64(p, 0.0);
	} break;

	case SOAPY_REMOTE_GET_DC_OFFSET: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_DC_OFFSET: bad args");
			break;
		}
		soapy_pack_complex128(p, 0.0, 0.0);
	} break;

	case SOAPY_REMOTE_GET_IQ_BALANCE_MODE: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_IQ_BALANCE_MODE: bad args");
			break;
		}
		soapy_pack_complex128(p, 1.0, 0.0);
	} break;

	case SOAPY_REMOTE_LIST_GAINS: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "LIST_GAINS: bad args");
			break;
		}
		if (dir != SOAPY_SDR_RX) {
			soapy_pack_string_list(p, NULL, 0);
		} else {
			const char *gains[2] = { "LNA", "LPF" };

			soapy_pack_string_list(p, gains, 2);
		}
	} break;

	case SOAPY_REMOTE_HAS_GAIN_MODE: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "HAS_GAIN_MODE: bad args");
			break;
		}
		soapy_pack_bool(p, dir == SOAPY_SDR_RX && ch == 0);
	} break;

	case SOAPY_REMOTE_SET_GAIN_MODE: {
		int8_t dir = 0;
		int32_t ch = 0;
		bool automatic = false;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0 ||
		    soapy_unpack_bool(u, &automatic) != 0) {
			soapy_pack_exception(p, "SET_GAIN_MODE: bad args");
			break;
		}
		if (check_rx_channel(dir, ch, p) != 0)
			break;
		if (soapy_radio_set_gain_mode(&srv->radio, automatic, errbuf, sizeof(errbuf)) != 0)
			soapy_pack_exception(p, errbuf);
		else
			soapy_pack_void(p);
	} break;

	case SOAPY_REMOTE_GET_GAIN_MODE: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_GAIN_MODE: bad args");
			break;
		}
		soapy_pack_bool(p, (dir == SOAPY_SDR_RX) ? soapy_radio_get_gain_mode(&srv->radio) : false);
	} break;

	case SOAPY_REMOTE_SET_GAIN: {
		int8_t dir = 0;
		int32_t ch = 0;
		double val = 0.0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0 ||
		    soapy_unpack_float64(u, &val) != 0) {
			soapy_pack_exception(p, "SET_GAIN: bad args");
			break;
		}
		if (check_rx_channel(dir, ch, p) != 0)
			break;
		if (soapy_radio_set_gain(&srv->radio, val, errbuf, sizeof(errbuf)) != 0)
			soapy_pack_exception(p, errbuf);
		else
			soapy_pack_void(p);
	} break;

	case SOAPY_REMOTE_SET_GAIN_ELEMENT: {
		int8_t dir = 0;
		int32_t ch = 0;
		char *name = NULL;
		double val = 0.0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0 ||
		    soapy_unpack_string(u, &name) != 0 || soapy_unpack_float64(u, &val) != 0) {
			free(name);
			soapy_pack_exception(p, "SET_GAIN_ELEMENT: bad args");
			break;
		}
		if (check_rx_channel(dir, ch, p) != 0) {
			free(name);
			break;
		}
		int rc = soapy_radio_set_gain_elem(&srv->radio, name, val, errbuf, sizeof(errbuf));

		free(name);
		if (rc != 0)
			soapy_pack_exception(p, errbuf);
		else
			soapy_pack_void(p);
	} break;

	case SOAPY_REMOTE_GET_GAIN: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_GAIN: bad args");
			break;
		}
		if (check_rx_channel(dir, ch, p) != 0)
			break;
		soapy_pack_float64(p, soapy_radio_get_gain(&srv->radio));
	} break;

	case SOAPY_REMOTE_GET_GAIN_ELEMENT: {
		int8_t dir = 0;
		int32_t ch = 0;
		char *name = NULL;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0 ||
		    soapy_unpack_string(u, &name) != 0) {
			free(name);
			soapy_pack_exception(p, "GET_GAIN_ELEMENT: bad args");
			break;
		}
		if (check_rx_channel(dir, ch, p) != 0) {
			free(name);
			break;
		}
		double v = soapy_radio_get_gain_elem(&srv->radio, name);

		free(name);
		soapy_pack_float64(p, v);
	} break;

	case SOAPY_REMOTE_GET_GAIN_RANGE: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_GAIN_RANGE: bad args");
			break;
		}
		struct soapy_range r = (dir == SOAPY_SDR_RX) ?
				       (struct soapy_range){ 0.0, 42.0, 2.0 } :
				       (struct soapy_range){ 0.0, 0.0, 0.0 };
		soapy_pack_range(p, &r);
	} break;

	case SOAPY_REMOTE_GET_GAIN_RANGE_ELEMENT: {
		int8_t dir = 0;
		int32_t ch = 0;
		char *name = NULL;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0 ||
		    soapy_unpack_string(u, &name) != 0) {
			free(name);
			soapy_pack_exception(p, "GET_GAIN_RANGE_ELEMENT: bad args");
			break;
		}
		struct soapy_range r = { 0.0, 0.0, 0.0 };

		if (dir == SOAPY_SDR_RX && name) {
			if (strcmp(name, "LNA") == 0)
				r = (struct soapy_range){ 0.0, 24.0, 6.0 };
			else if (strcmp(name, "LPF") == 0)
				r = (struct soapy_range){ 0.0, 18.0, 2.0 };
		}
		free(name);
		soapy_pack_range(p, &r);
	} break;

	case SOAPY_REMOTE_SET_FREQUENCY: {
		int8_t dir = 0;
		int32_t ch = 0;
		double val = 0.0;
		struct soapy_kwargs args;

		memset(&args, 0, sizeof(args));
		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0 ||
		    soapy_unpack_float64(u, &val) != 0 || soapy_unpack_kwargs(u, &args) != 0) {
			soapy_kwargs_free(&args);
			soapy_pack_exception(p, "SET_FREQUENCY: bad args");
			break;
		}
		soapy_kwargs_free(&args);
		if (check_rx_channel(dir, ch, p) != 0)
			break;
		if (soapy_radio_set_freq(&srv->radio, val, errbuf, sizeof(errbuf)) != 0)
			soapy_pack_exception(p, errbuf);
		else {
			write_status_json(srv, NULL);
			soapy_pack_void(p);
		}
	} break;

	case SOAPY_REMOTE_SET_FREQUENCY_COMPONENT: {
		int8_t dir = 0;
		int32_t ch = 0;
		char *name = NULL;
		double val = 0.0;
		struct soapy_kwargs args;

		memset(&args, 0, sizeof(args));
		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0 ||
		    soapy_unpack_string(u, &name) != 0 || soapy_unpack_float64(u, &val) != 0 ||
		    soapy_unpack_kwargs(u, &args) != 0) {
			free(name);
			soapy_kwargs_free(&args);
			soapy_pack_exception(p, "SET_FREQUENCY_COMPONENT: bad args");
			break;
		}
		soapy_kwargs_free(&args);
		if (check_rx_channel(dir, ch, p) != 0) {
			free(name);
			break;
		}
		int rc = -1;

		if (strcmp(name, "RF") == 0) {
			rc = soapy_radio_set_rf_lo(&srv->radio, val, errbuf, sizeof(errbuf));
		} else if (strcmp(name, "BB") == 0) {
			rc = soapy_radio_set_ddc_offset(&srv->radio, val, errbuf, sizeof(errbuf));
		} else {
			soapy_pack_exceptionf(p, "unknown frequency component '%s'", name);
			free(name);
			break;
		}
		free(name);
		if (rc != 0)
			soapy_pack_exception(p, errbuf);
		else {
			write_status_json(srv, NULL);
			soapy_pack_void(p);
		}
	} break;

	case SOAPY_REMOTE_GET_FREQUENCY: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_FREQUENCY: bad args");
			break;
		}
		if (check_rx_channel(dir, ch, p) != 0)
			break;
		soapy_pack_float64(p, soapy_radio_get_freq(&srv->radio));
	} break;

	case SOAPY_REMOTE_GET_FREQUENCY_COMPONENT: {
		int8_t dir = 0;
		int32_t ch = 0;
		char *name = NULL;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0 ||
		    soapy_unpack_string(u, &name) != 0) {
			free(name);
			soapy_pack_exception(p, "GET_FREQUENCY_COMPONENT: bad args");
			break;
		}
		if (check_rx_channel(dir, ch, p) != 0) {
			free(name);
			break;
		}
		double v = 0.0;

		if (name && strcmp(name, "RF") == 0)
			v = soapy_radio_get_rf_lo(&srv->radio);
		else if (name && strcmp(name, "BB") == 0)
			v = soapy_radio_get_ddc_offset(&srv->radio);
		free(name);
		soapy_pack_float64(p, v);
	} break;

	case SOAPY_REMOTE_LIST_FREQUENCIES: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "LIST_FREQUENCIES: bad args");
			break;
		}
		const char *comps[2] = { "RF", "BB" };

		soapy_pack_string_list(p, (dir == SOAPY_SDR_RX) ? comps : NULL, (dir == SOAPY_SDR_RX) ? 2 : 0);
	} break;

	case SOAPY_REMOTE_GET_FREQUENCY_RANGE: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_FREQUENCY_RANGE: bad args");
			break;
		}
		const struct soapy_range ranges[2] = {
			{ 2080.7e6, 2748.0e6, 0.0 },
			{ 4646.6e6, 7576.2e6, 0.0 }
		};
		soapy_pack_range_list(p, (dir == SOAPY_SDR_RX) ? ranges : NULL,
				      (dir == SOAPY_SDR_RX) ? 2 : 0);
	} break;

	case SOAPY_REMOTE_GET_FREQUENCY_RANGE_COMPONENT: {
		int8_t dir = 0;
		int32_t ch = 0;
		char *name = NULL;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0 ||
		    soapy_unpack_string(u, &name) != 0) {
			free(name);
			soapy_pack_exception(p, "GET_FREQUENCY_RANGE_COMPONENT: bad args");
			break;
		}
		bool is_rf = (dir == SOAPY_SDR_RX && name && strcmp(name, "RF") == 0);
		bool is_bb = (dir == SOAPY_SDR_RX && name && strcmp(name, "BB") == 0);

		free(name);
		if (is_bb) {
			const struct soapy_range bb_range = { -72.0e6, 72.0e6, 0.0 };

			soapy_pack_range_list(p, &bb_range, 1);
		} else {
			const struct soapy_range ranges[2] = {
				{ 2080.7e6, 2748.0e6, 0.0 },
				{ 4646.6e6, 7576.2e6, 0.0 }
			};
			soapy_pack_range_list(p, is_rf ? ranges : NULL, is_rf ? 2 : 0);
		}
	} break;

	case SOAPY_REMOTE_GET_FREQUENCY_ARGS_INFO: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_FREQUENCY_ARGS_INFO: bad args");
			break;
		}
		soapy_pack_arg_info_list(p, NULL, 0);
	} break;

	case SOAPY_REMOTE_SET_SAMPLE_RATE: {
		int8_t dir = 0;
		int32_t ch = 0;
		double rate = 0.0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0 ||
		    soapy_unpack_float64(u, &rate) != 0) {
			soapy_pack_exception(p, "SET_SAMPLE_RATE: bad args");
			break;
		}
		if (check_rx_channel(dir, ch, p) != 0)
			break;
		if (soapy_radio_set_rate(&srv->radio, rate, errbuf, sizeof(errbuf)) != 0)
			soapy_pack_exception(p, errbuf);
		else {
			write_status_json(srv, NULL);
			soapy_pack_void(p);
		}
	} break;

	case SOAPY_REMOTE_GET_SAMPLE_RATE: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_SAMPLE_RATE: bad args");
			break;
		}
		if (check_rx_channel(dir, ch, p) != 0)
			break;
		soapy_pack_float64(p, soapy_radio_get_rate(&srv->radio));
	} break;

	case SOAPY_REMOTE_LIST_SAMPLE_RATES: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "LIST_SAMPLE_RATES: bad args");
			break;
		}
		const double rates[9] = {
			1.25e6, 2.5e6, 5e6, 10e6, 20e6,
			40e6, 80e6, 160e6, 320e6
		};

		soapy_pack_float64_list(p, (dir == SOAPY_SDR_RX) ? rates : NULL,
					(dir == SOAPY_SDR_RX) ? 9 : 0);
	} break;

	case SOAPY_REMOTE_GET_SAMPLE_RATE_RANGE: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_SAMPLE_RATE_RANGE: bad args");
			break;
		}
		const struct soapy_range rs[9] = {
			{ 1.25e6, 1.25e6, 0.0 },
			{ 2.5e6, 2.5e6, 0.0 },
			{ 5e6, 5e6, 0.0 },
			{ 10e6, 10e6, 0.0 },
			{ 20e6, 20e6, 0.0 },
			{ 40e6, 40e6, 0.0 },
			{ 80e6, 80e6, 0.0 },
			{ 160e6, 160e6, 0.0 },
			{ 320e6, 320e6, 0.0 }
		};
		soapy_pack_range_list(p, (dir == SOAPY_SDR_RX) ? rs : NULL,
				      (dir == SOAPY_SDR_RX) ? 9 : 0);
	} break;

	case SOAPY_REMOTE_SET_BANDWIDTH: {
		int8_t dir = 0;
		int32_t ch = 0;
		double bw = 0.0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0 ||
		    soapy_unpack_float64(u, &bw) != 0) {
			soapy_pack_exception(p, "SET_BANDWIDTH: bad args");
			break;
		}
		if (check_rx_channel(dir, ch, p) != 0)
			break;
		if (soapy_radio_set_bw(&srv->radio, bw, errbuf, sizeof(errbuf)) != 0)
			soapy_pack_exception(p, errbuf);
		else
			soapy_pack_void(p);
	} break;

	case SOAPY_REMOTE_GET_BANDWIDTH: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_BANDWIDTH: bad args");
			break;
		}
		if (check_rx_channel(dir, ch, p) != 0)
			break;
		soapy_pack_float64(p, soapy_radio_get_bw(&srv->radio));
	} break;

	case SOAPY_REMOTE_LIST_BANDWIDTHS: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "LIST_BANDWIDTHS: bad args");
			break;
		}
		const double bws[5] = { 20e6, 40e6, 80e6, 160e6, 320e6 };

		soapy_pack_float64_list(p, (dir == SOAPY_SDR_RX) ? bws : NULL,
					(dir == SOAPY_SDR_RX) ? 5 : 0);
	} break;

	case SOAPY_REMOTE_GET_BANDWIDTH_RANGE: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_BANDWIDTH_RANGE: bad args");
			break;
		}
		const struct soapy_range rs[5] = {
			{ 20e6, 20e6, 0.0 },
			{ 40e6, 40e6, 0.0 },
			{ 80e6, 80e6, 0.0 },
			{ 160e6, 160e6, 0.0 },
			{ 320e6, 320e6, 0.0 }
		};
		soapy_pack_range_list(p, (dir == SOAPY_SDR_RX) ? rs : NULL,
				      (dir == SOAPY_SDR_RX) ? 5 : 0);
	} break;

	case SOAPY_REMOTE_GET_MASTER_CLOCK_RATE: {
		soapy_pack_float64(p, 160e6);
	} break;

	case SOAPY_REMOTE_GET_MASTER_CLOCK_RATES: {
		const struct soapy_range r = { 160e6, 160e6, 0.0 };

		soapy_pack_range_list(p, &r, 1);
	} break;

	case SOAPY_REMOTE_LIST_CLOCK_SOURCES: {
		const char *srcs[1] = { "internal" };

		soapy_pack_string_list(p, srcs, 1);
	} break;

	case SOAPY_REMOTE_GET_CLOCK_SOURCE: {
		soapy_pack_string(p, "internal");
	} break;

	case SOAPY_REMOTE_LIST_TIME_SOURCES: {
		const char *srcs[1] = { "monotonic" };

		soapy_pack_string_list(p, srcs, 1);
	} break;

	case SOAPY_REMOTE_GET_TIME_SOURCE: {
		soapy_pack_string(p, "monotonic");
	} break;

	case SOAPY_REMOTE_HAS_HARDWARE_TIME: {
		char *what = NULL;

		if (soapy_unpack_string(u, &what) != 0) {
			free(what);
			soapy_pack_exception(p, "HAS_HARDWARE_TIME: bad args");
			break;
		}
		bool has = (!what || !what[0] || strcmp(what, "monotonic") == 0);

		free(what);
		soapy_pack_bool(p, has);
	} break;

	case SOAPY_REMOTE_GET_HARDWARE_TIME: {
		char *what = NULL;

		if (soapy_unpack_string(u, &what) != 0) {
			free(what);
			soapy_pack_exception(p, "GET_HARDWARE_TIME: bad args");
			break;
		}
		free(what);
		soapy_pack_int64(p, monotonic_ns());
	} break;

	case SOAPY_REMOTE_LIST_SENSORS: {
		const char *sensors[6] = {
			"locked", "stream_path", "ddc_engaged", "ddc_decim", "ddc_offset_hz", "rf_lo_hz"
		};

		soapy_pack_string_list(p, sensors, 6);
	} break;

	case SOAPY_REMOTE_LIST_CHANNEL_SENSORS: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "LIST_CHANNEL_SENSORS: bad args");
			break;
		}
		soapy_pack_string_list(p, NULL, 0);
	} break;

	case SOAPY_REMOTE_GET_SENSOR_INFO: {
		char *name = NULL;

		if (soapy_unpack_string(u, &name) != 0) {
			free(name);
			soapy_pack_exception(p, "GET_SENSOR_INFO: bad args");
			break;
		}
		struct soapy_arg_info ai;

		memset(&ai, 0, sizeof(ai));
		if (name && strcmp(name, "locked") == 0) {
			ai.key = "locked";
			ai.value = srv->radio.synth_locked ? "true" : "false";
			ai.name = "Synthesizer Lock";
			ai.description = "RF synthesizer lock status";
			ai.type = SOAPY_ARG_BOOL;
		} else {
			char spath[32];

			get_last_stream_path(srv, spath);
			ai.key = "stream_path";
			ai.value = spath;
			ai.name = "Stream Path";
			ai.description = "Active IQ transport path (kernel_export, userspace_udp, userspace_tcp, mock)";
			ai.type = SOAPY_ARG_STRING;
			free(name);
			soapy_pack_arg_info(p, &ai);
			break;
		}
		free(name);
		soapy_pack_arg_info(p, &ai);
	} break;

	case SOAPY_REMOTE_READ_SENSOR: {
		char *name = NULL;

		if (soapy_unpack_string(u, &name) != 0) {
			free(name);
			soapy_pack_exception(p, "READ_SENSOR: bad args");
			break;
		}
		if (name && strcmp(name, "locked") == 0)
			soapy_pack_string(p, srv->radio.synth_locked ? "true" : "false");
		else if (name && strcmp(name, "stream_path") == 0) {
			char spath[32];

			get_last_stream_path(srv, spath);
			soapy_pack_string(p, spath);
		} else if (name && strcmp(name, "ddc_engaged") == 0) {
			soapy_pack_string(p, soapy_radio_ddc_engaged(&srv->radio) ? "true" : "false");
		} else if (name && strcmp(name, "ddc_decim") == 0) {
			struct soapy_ddc_snapshot sn;
			char vbuf[32];

			soapy_radio_get_ddc_snapshot(&srv->radio, &sn);
			snprintf(vbuf, sizeof(vbuf), "%u", sn.ddc_decim);
			soapy_pack_string(p, vbuf);
		} else if (name && strcmp(name, "ddc_offset_hz") == 0) {
			char vbuf[32];

			snprintf(vbuf, sizeof(vbuf), "%.0f", soapy_radio_get_ddc_offset(&srv->radio));
			soapy_pack_string(p, vbuf);
		} else if (name && strcmp(name, "rf_lo_hz") == 0) {
			char vbuf[32];

			snprintf(vbuf, sizeof(vbuf), "%.0f", soapy_radio_get_rf_lo(&srv->radio));
			soapy_pack_string(p, vbuf);
		} else
			soapy_pack_exceptionf(p, "unknown sensor '%s'", name ? name : "");
		free(name);
	} break;

	case SOAPY_REMOTE_GET_SETTING_INFO: {
		static const char *const nf_opts[2] = { "CS16", "CS12" };
		struct soapy_arg_info infos[3];

		memset(infos, 0, sizeof(infos));
		infos[0].key = "kernel_export";
		infos[0].value = srv->radio.kernel_export_enable ? "true" : "false";
		infos[0].name = "Kernel UDP Export";
		infos[0].description = "Enable kernel export.c SoapyRemote UDP/CS12 offload when supported";
		infos[0].type = SOAPY_ARG_BOOL;

		infos[1].key = "native_format";
		infos[1].value = soapy_fmt_name(srv->native_fmt);
		infos[1].name = "Native Stream Format";
		infos[1].description = "Advertised native format (CS16 or CS12)";
		infos[1].type = SOAPY_ARG_STRING;
		infos[1].options = nf_opts;
		infos[1].num_options = 2;

		char tone_buf[32];

		snprintf(tone_buf, sizeof(tone_buf), "%.0f", srv->radio.mock_tone_hz);
		infos[2].key = "mock_tone_hz";
		infos[2].value = tone_buf;
		infos[2].name = "Mock Tone Frequency";
		infos[2].description = "Synthetic CW tone offset in Hz (--mock mode)";
		infos[2].units = "Hz";
		infos[2].type = SOAPY_ARG_FLOAT;

		soapy_pack_arg_info_list(p, infos, 3);
	} break;

	case SOAPY_REMOTE_WRITE_SETTING: {
		char *key = NULL, *val = NULL;

		if (soapy_unpack_string(u, &key) != 0 || soapy_unpack_string(u, &val) != 0) {
			free(key);
			free(val);
			soapy_pack_exception(p, "WRITE_SETTING: bad args");
			break;
		}
		if (strcmp(key, "kernel_export") == 0) {
			bool en = (strcmp(val, "true") == 0 || strcmp(val, "1") == 0 || strcmp(val, "on") == 0);

			pthread_mutex_lock(&srv->radio.lock);
			srv->radio.kernel_export_enable = en;
			pthread_mutex_unlock(&srv->radio.lock);
			soapy_pack_void(p);
		} else if (strcmp(key, "native_format") == 0) {
			if (strcmp(val, "CS12") == 0) {
				srv->native_fmt = SOAPY_FMT_CS12;
				soapy_pack_void(p);
			} else if (strcmp(val, "CS16") == 0) {
				srv->native_fmt = SOAPY_FMT_CS16;
				soapy_pack_void(p);
			} else {
				soapy_pack_exceptionf(p, "native_format must be CS16 or CS12");
			}
		} else if (strcmp(key, "mock_tone_hz") == 0) {
			char *end = NULL;

			errno = 0;
			double hz = strtod(val, &end);

			while (end && isspace((unsigned char)*end))
				end++;
			if (end && end != val && *end == '\0' && errno != ERANGE && isfinite(hz)) {
				srv->radio.mock_tone_hz = hz;
				soapy_pack_void(p);
			} else {
				soapy_pack_exception(p, "invalid mock_tone_hz");
			}
		} else if (strcmp(key, "ddc_offset_hz") == 0) {
			char *end = NULL;

			errno = 0;
			double hz = strtod(val, &end);

			while (end && isspace((unsigned char)*end))
				end++;
			if (!end || end == val || *end != '\0' || errno == ERANGE || !isfinite(hz))
				soapy_pack_exception(p, "invalid ddc_offset_hz");
			else if (soapy_radio_set_ddc_offset(&srv->radio, hz, errbuf, sizeof(errbuf)) != 0)
				soapy_pack_exception(p, errbuf);
			else {
				write_status_json(srv, NULL);
				soapy_pack_void(p);
			}
		} else if (strcmp(key, "rf_lo_hz") == 0) {
			char *end = NULL;

			errno = 0;
			double hz = strtod(val, &end);

			while (end && isspace((unsigned char)*end))
				end++;
			if (!end || end == val || *end != '\0' || errno == ERANGE || !isfinite(hz))
				soapy_pack_exception(p, "invalid rf_lo_hz");
			else if (soapy_radio_set_rf_lo(&srv->radio, hz, errbuf, sizeof(errbuf)) != 0)
				soapy_pack_exception(p, errbuf);
			else {
				write_status_json(srv, NULL);
				soapy_pack_void(p);
			}
		} else if (strcmp(key, "rf_lo_pinned") == 0) {
			bool pin = (strcmp(val, "true") == 0 || strcmp(val, "1") == 0 || strcmp(val, "on") == 0);

			soapy_radio_set_rf_lo_pinned(&srv->radio, pin);
			write_status_json(srv, NULL);
			soapy_pack_void(p);
		} else {
			soapy_pack_exceptionf(p, "unknown setting '%s'", key);
		}
		free(key);
		free(val);
	} break;

	case SOAPY_REMOTE_READ_SETTING: {
		char *key = NULL;

		if (soapy_unpack_string(u, &key) != 0) {
			free(key);
			soapy_pack_exception(p, "READ_SETTING: bad args");
			break;
		}
		if (strcmp(key, "kernel_export") == 0) {
			soapy_pack_string(p, srv->radio.kernel_export_enable ? "true" : "false");
		} else if (strcmp(key, "native_format") == 0) {
			soapy_pack_string(p, soapy_fmt_name(srv->native_fmt));
		} else if (strcmp(key, "mock_tone_hz") == 0) {
			char buf[32];

			snprintf(buf, sizeof(buf), "%.0f", srv->radio.mock_tone_hz);
			soapy_pack_string(p, buf);
		} else if (strcmp(key, "ddc_offset_hz") == 0) {
			char buf[32];

			snprintf(buf, sizeof(buf), "%.0f", soapy_radio_get_ddc_offset(&srv->radio));
			soapy_pack_string(p, buf);
		} else if (strcmp(key, "rf_lo_hz") == 0) {
			char buf[32];

			snprintf(buf, sizeof(buf), "%.0f", soapy_radio_get_rf_lo(&srv->radio));
			soapy_pack_string(p, buf);
		} else if (strcmp(key, "rf_lo_pinned") == 0) {
			soapy_pack_string(p, soapy_radio_get_rf_lo_pinned(&srv->radio) ? "true" : "false");
		} else {
			soapy_pack_exceptionf(p, "unknown setting '%s'", key);
		}
		free(key);
	} break;

	case SOAPY_REMOTE_WRITE_CHANNEL_SETTING: {
		int8_t dir = 0;
		int32_t ch = 0;
		char *key = NULL, *val = NULL;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0 ||
		    soapy_unpack_string(u, &key) != 0 || soapy_unpack_string(u, &val) != 0) {
			free(key);
			free(val);
			soapy_pack_exception(p, "WRITE_CHANNEL_SETTING: bad args");
			break;
		}
		free(key);
		free(val);
		/* Match upstream SoapySDR::Device default no-op so SDRangel applySettings succeeds. */
		soapy_pack_void(p);
	} break;

	case SOAPY_REMOTE_READ_CHANNEL_SETTING: {
		int8_t dir = 0;
		int32_t ch = 0;
		char *key = NULL;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0 ||
		    soapy_unpack_string(u, &key) != 0) {
			free(key);
			soapy_pack_exception(p, "READ_CHANNEL_SETTING: bad args");
			break;
		}
		free(key);
		soapy_pack_string(p, "");
	} break;

	case SOAPY_REMOTE_GET_CHANNEL_SETTING_INFO: {
		int8_t dir = 0;
		int32_t ch = 0;

		if (soapy_unpack_char(u, &dir) != 0 || soapy_unpack_int32(u, &ch) != 0) {
			soapy_pack_exception(p, "GET_CHANNEL_SETTING_INFO: bad args");
			break;
		}
		soapy_pack_arg_info_list(p, NULL, 0);
	} break;

	case SOAPY_REMOTE_LIST_GPIO_BANKS:
	case SOAPY_REMOTE_LIST_REGISTER_INTERFACES:
	case SOAPY_REMOTE_LIST_UARTS: {
		soapy_pack_string_list(p, NULL, 0);
	} break;

	default: {
		soapy_pack_exceptionf(p, "SoapyClientHandler::handleOnce(%d) unsupported call", call);
	} break;
	}
	return true;
}

static void *client_thread_main(void *arg)
{
	struct soapy_client *cli = (struct soapy_client *)arg;
	struct soapy_server *srv = cli->srv;
	struct soapy_packer packer;

	soapy_packer_init(&packer, SOAPY_RPC_VERSION);

	while (!atomic_load_explicit(&srv->stopping, memory_order_acquire)) {
		struct pollfd pfd = { .fd = cli->fd, .events = POLLIN, .revents = 0 };
		int pr = poll(&pfd, 1, 100);

		if (pr < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (pr == 0)
			continue;
		if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))
			break;

		struct soapy_unpacker unpacker;
		int rc = soapy_unpacker_recv(&unpacker, cli->fd);

		if (rc == -1)
			break;	/* EOF / peer closed */
		if (rc != 0) {
			soapy_packer_reset(&packer, SOAPY_RPC_VERSION);
			soapy_pack_exception(&packer, "malformed SoapyRPC packet");
			(void)soapy_packer_send(&packer, cli->fd);
			break;
		}
		soapy_packer_reset(&packer, unpacker.remote_version);
		bool keep = handle_rpc(cli, &unpacker, &packer);

		soapy_unpacker_free(&unpacker);
		if (soapy_packer_send(&packer, cli->fd) != 0)
			break;
		if (!keep)
			break;
	}

	soapy_packer_free(&packer);
	if (client_release_device(cli))
		write_status_json(srv, "idle");

	pthread_mutex_lock(&srv->cli_lock);
	if (cli->fd >= 0) {
		close(cli->fd);
		cli->fd = -1;
	}
	cli->used = false;
	pthread_mutex_unlock(&srv->cli_lock);
	return NULL;
}

static int open_listen_socket(const char *bind_addr, int port, int *bound_port_out)
{
	struct addrinfo hints, *res = NULL;
	char port_str[16];

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_flags = AI_PASSIVE;
	snprintf(port_str, sizeof(port_str), "%d", port);

	const char *node = (bind_addr && bind_addr[0] && strcmp(bind_addr, "0.0.0.0") != 0) ?
			   bind_addr : NULL;
	if (bind_addr && strcmp(bind_addr, "0.0.0.0") == 0)
		hints.ai_family = AF_INET;
	int gai = getaddrinfo(node, port_str, &hints, &res);

	if (gai != 0 || !res) {
		log_msg("getaddrinfo(%s:%s): %s", bind_addr, port_str, gai_strerror(gai));
		return -1;
	}
	int fd = -1;

	for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
		fd = socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC, ai->ai_protocol);
		if (fd < 0)
			continue;
		int one = 1;

		(void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
		if (bind(fd, ai->ai_addr, ai->ai_addrlen) == 0 && listen(fd, 32) == 0)
			break;
		close(fd);
		fd = -1;
	}
	freeaddrinfo(res);
	if (fd < 0)
		return -1;

	struct sockaddr_storage ss;
	socklen_t slen = sizeof(ss);

	if (getsockname(fd, (struct sockaddr *)&ss, &slen) == 0) {
		if (ss.ss_family == AF_INET)
			*bound_port_out = ntohs(((struct sockaddr_in *)&ss)->sin_port);
		else if (ss.ss_family == AF_INET6)
			*bound_port_out = ntohs(((struct sockaddr_in6 *)&ss)->sin6_port);
	}
	return fd;
}

static int open_ctl_unix_socket(const char *path)
{
	if (!path || !path[0])
		return -1;
	size_t plen = strlen(path);

	if (plen >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
		log_msg("ctl-sock path too long: %s", path);
		return -1;
	}
	sdr_mkdir_parents(path);
	(void)unlink(path);
	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (fd < 0)
		return -1;
	struct sockaddr_un un;

	memset(&un, 0, sizeof(un));
	un.sun_family = AF_UNIX;
	memcpy(un.sun_path, path, plen + 1u);
	if (bind(fd, (const struct sockaddr *)&un, sizeof(un)) != 0 ||
	    chmod(path, 0600) != 0 ||
	    listen(fd, 8) != 0) {
		close(fd);
		(void)unlink(path);
		return -1;
	}
	return fd;
}

static int ctl_json_dbl(const char *obj, const char *key, double *out)
{
	const char *p = sdr_jfind(obj, key);

	if (!p || (*p != '-' && !isdigit((unsigned char)*p)))
		return 0;
	char *end = NULL;

	errno = 0;
	double v = strtod(p, &end);

	if (end == p || errno == ERANGE || !isfinite(v))
		return 0;
	if (*end && !isspace((unsigned char)*end) && *end != ',' && *end != '}')
		return 0;
	*out = v;
	return 1;
}

static void handle_ctl_client(struct soapy_server *srv, int cfd)
{
	struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };

	(void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	(void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

	char req[2048];
	size_t used = 0;

	while (used + 1u < sizeof(req)) {
		ssize_t r = recv(cfd, req + used, sizeof(req) - 1u - used, 0);

		if (r <= 0)
			break;
		used += (size_t)r;
		if (memchr(req, '\n', used) != NULL)
			break;
	}
	req[used] = '\0';

	char cmd[32] = "";
	char resp[1600];
	size_t rlen = 0;

	if (!sdr_jstr(req, "cmd", cmd, sizeof(cmd)) || strcmp(cmd, "status") == 0) {
		rlen = format_status_json(srv, NULL, resp, sizeof(resp));
	} else if (strcmp(cmd, "tune") == 0) {
		char errbuf[192] = "";
		int rc = 0;
		int64_t iv = 0;
		double dv = 0.0;
		int bv = 0;

		if (sdr_jbool(req, "rf_lo_pinned", &bv))
			soapy_radio_set_rf_lo_pinned(&srv->radio, bv != 0);
		if (sdr_ji64(req, "band", &iv) && iv >= 0 && iv <= 2) {
			static const char *const ants[3] = { "2.4G", "5G", "6G" };

			rc = soapy_radio_set_antenna(&srv->radio, ants[iv], errbuf, sizeof(errbuf));
		}
		int have_off = 0;

		if (rc == 0 && ctl_json_dbl(req, "rf_lo_hz", &dv))
			rc = soapy_radio_set_rf_lo(&srv->radio, dv, errbuf, sizeof(errbuf));
		if (rc == 0 && ctl_json_dbl(req, "rate_hz", &dv))
			rc = soapy_radio_set_rate(&srv->radio, dv, errbuf, sizeof(errbuf));
		if (rc == 0 && ctl_json_dbl(req, "offset_hz", &dv)) {
			have_off = 1;
			rc = soapy_radio_set_ddc_offset(&srv->radio, dv, errbuf, sizeof(errbuf));
		} else if (rc == 0 && ctl_json_dbl(req, "ddc_offset_hz", &dv)) {
			have_off = 1;
			rc = soapy_radio_set_ddc_offset(&srv->radio, dv, errbuf, sizeof(errbuf));
		}
		if (rc == 0 && !have_off && ctl_json_dbl(req, "center_hz", &dv))
			rc = soapy_radio_set_freq(&srv->radio, dv, errbuf, sizeof(errbuf));

		if (rc != 0) {
			char eesc[256] = "";
			size_t ew = 0;

			for (const char *ep = errbuf; *ep && ew + 2u < sizeof(eesc); ep++) {
				if (*ep == '"' || *ep == '\\')
					eesc[ew++] = '\\';
				eesc[ew++] = *ep;
			}
			eesc[ew] = '\0';
			int n = snprintf(resp, sizeof(resp), "{\"ok\":false,\"error\":\"%s\"}\n", eesc);

			rlen = (n > 0 && (size_t)n < sizeof(resp)) ? (size_t)n : 0u;
		} else {
			write_status_json(srv, NULL);
			struct soapy_ddc_snapshot sn;

			soapy_radio_get_ddc_snapshot(&srv->radio, &sn);
			int n = snprintf(resp, sizeof(resp),
					 "{\"ok\":true,\"band\":%d,\"rf_lo_hz\":%.0f,\"rf_rate_hz\":%.0f,"
					 "\"offset_hz\":%.0f,\"center_hz\":%.0f,\"out_rate_hz\":%.0f,"
					 "\"decim\":%u,\"ddc_engaged\":%s,\"rf_lo_pinned\":%s}\n",
					 sn.band, sn.rf_lo_hz, sn.rf_rate_hz,
					 sn.ddc_offset_hz, sn.center_hz, sn.out_rate_hz,
					 sn.ddc_decim, sn.ddc_engaged ? "true" : "false",
					 sn.rf_lo_pinned ? "true" : "false");

			rlen = (n > 0 && (size_t)n < sizeof(resp)) ? (size_t)n : 0u;
		}
	} else {
		int n = snprintf(resp, sizeof(resp), "{\"ok\":false,\"error\":\"unknown cmd\"}\n");

		rlen = (n > 0) ? (size_t)n : 0u;
	}

	size_t off = 0;

	while (off < rlen) {
		ssize_t w = send(cfd, resp + off, rlen - off, MSG_NOSIGNAL);

		if (w <= 0)
			break;
		off += (size_t)w;
	}
	close(cfd);
}

static void usage(void)
{
	fprintf(stderr,
		"usage: w1700k-soapyremote [options]\n"
		"  --bind ADDR               TCP bind address (default 0.0.0.0)\n"
		"  --port PORT               TCP RPC port (default 55132; 0 = ephemeral)\n"
		"  --iface IFACE             Ethernet interface for kernel export offload\n"
		"  --device PATH             SDR char device (default /dev/w1700k-sdr)\n"
		"  --mock                    Run without hardware using deterministic CW+noise IQ\n"
		"  --mock-tone-hz HZ         Mock CW tone offset in Hz (default 1000000)\n"
		"  --band 0|1|2              Initial RF band (default 0 = 2.4 GHz)\n"
		"  --rf-lo HZ                Initial RF LO frequency in Hz\n"
		"  --ddc-offset HZ           Initial DDC NCO offset in Hz\n"
		"  --rate HZ                 Initial sample rate in Hz (<=20e6 auto-engages DDC)\n"
		"  --rf-lo-pinned            Pin wideband RF LO (tune via DDC offset only)\n"
		"  --native-format cs16|cs12 Advertised native stream format (default cs16)\n"
		"  --kernel-export           Enable kernel export.c SoapyRemote offload (default on)\n"
		"  --no-kernel-export        Disable kernel export.c offload (userspace only)\n"
		"  --kernel-export-raw-cs16  Allow zero-copy kernel raw CS16 offload\n"
		"  --cpu N                   Pin hardware pump thread to CPU N\n"
		"  --load CMD                Optional firmware load command on cold start\n"
		"  --eeprom PATH             Optional EEPROM calibration file path\n"
		"  --port-file PATH          Write bound TCP port to PATH after listen\n"
		"  --status PATH             Write JSON status to PATH\n"
		"  --state PATH              Optional radio state file path\n"
		"  --ctl-sock PATH           Optional AF_UNIX 0600 control socket for live tune\n"
		"  --sdr-state PATH          Unified SDR state JSON file (default /run/w1700k/sdr-state.json)\n"
		"  --sdr-lock PATH           Unified SDR flock file (default /run/w1700k/sdr.lock)\n"
		"  --ssdp-port PORT          UDP port for SSDP discovery (default 1900; 0 = disabled)\n"
		"  --no-ssdp                 Disable SSDP auto-discovery responder\n");
}

int main(int argc, char **argv)
{
	struct soapy_server srv;
	struct soapy_radio_cfg rcfg;

	memset(&srv, 0, sizeof(srv));
	memset(&rcfg, 0, sizeof(rcfg));
	snprintf(srv.bind_addr, sizeof(srv.bind_addr), "0.0.0.0");
	srv.port = SOAPY_REMOTE_DEFAULT_PORT;
	srv.native_fmt = SOAPY_FMT_CS16;
	srv.listen_fd = -1;
	srv.ctl_fd = -1;
	srv.ssdp.fd = -1;
	srv.ssdp_enabled = true;
	srv.ssdp_port = SOAPY_SSDP_DEFAULT_PORT;
	srv.worker_cpu = -1;
	snprintf(srv.cur_state, sizeof(srv.cur_state), "idle");

	rcfg.dev_path = "/dev/w1700k-sdr";
	rcfg.pump_cpu = -1;
	rcfg.kernel_export_enable = true;
	rcfg.kernel_export_raw_cs16 = false;
	rcfg.mock_tone_hz = 1000000.0;

	for (int i = 1; i < argc; i++) {
		const char *a = argv[i];

		if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
			usage();
			return 0;
		} else if (strcmp(a, "--bind") == 0 && i + 1 < argc) {
			snprintf(srv.bind_addr, sizeof(srv.bind_addr), "%s", argv[++i]);
		} else if (strcmp(a, "--port") == 0 && i + 1 < argc) {
			srv.port = atoi(argv[++i]);
			if (srv.port < 0 || srv.port > 65535) {
				log_msg("invalid --port");
				return 2;
			}
		} else if (strcmp(a, "--iface") == 0 && i + 1 < argc) {
			rcfg.iface = argv[++i];
		} else if (strcmp(a, "--device") == 0 && i + 1 < argc) {
			rcfg.dev_path = argv[++i];
		} else if (strcmp(a, "--mock") == 0) {
			rcfg.mock = true;
		} else if (strcmp(a, "--mock-tone-hz") == 0 && i + 1 < argc) {
			rcfg.mock_tone_hz = strtod(argv[++i], NULL);
		} else if (strcmp(a, "--band") == 0 && i + 1 < argc) {
			rcfg.init_band = atoi(argv[++i]);
		} else if (strcmp(a, "--rf-lo") == 0 && i + 1 < argc) {
			rcfg.init_rf_lo_hz = strtod(argv[++i], NULL);
		} else if (strcmp(a, "--ddc-offset") == 0 && i + 1 < argc) {
			rcfg.init_ddc_offset_hz = strtod(argv[++i], NULL);
		} else if (strcmp(a, "--rate") == 0 && i + 1 < argc) {
			rcfg.init_rate_hz = strtod(argv[++i], NULL);
		} else if (strcmp(a, "--rf-lo-pinned") == 0) {
			rcfg.init_rf_lo_pinned = true;
		} else if (strcmp(a, "--native-format") == 0 && i + 1 < argc) {
			const char *nf = argv[++i];

			if (strcasecmp(nf, "cs12") == 0)
				srv.native_fmt = SOAPY_FMT_CS12;
			else if (strcasecmp(nf, "cs16") == 0)
				srv.native_fmt = SOAPY_FMT_CS16;
			else {
				log_msg("invalid --native-format (expected cs16 or cs12)");
				return 2;
			}
		} else if (strcmp(a, "--kernel-export") == 0) {
			rcfg.kernel_export_enable = true;
		} else if (strcmp(a, "--no-kernel-export") == 0) {
			rcfg.kernel_export_enable = false;
		} else if (strcmp(a, "--kernel-export-raw-cs16") == 0) {
			rcfg.kernel_export_raw_cs16 = true;
		} else if (strcmp(a, "--cpu") == 0 && i + 1 < argc) {
			char *end = NULL;
			long v = strtol(argv[++i], &end, 10);

			if (!end || *end != '\0' || v < 0 || v >= CPU_SETSIZE) {
				log_msg("invalid --cpu (must be 0..%d)", CPU_SETSIZE - 1);
				return 2;
			}
			rcfg.pump_cpu = (int)v;
		} else if (strcmp(a, "--load") == 0 && i + 1 < argc) {
			rcfg.load_cmd = argv[++i];
		} else if (strcmp(a, "--eeprom") == 0 && i + 1 < argc) {
			rcfg.eeprom_path = argv[++i];
		} else if (strcmp(a, "--port-file") == 0 && i + 1 < argc) {
			snprintf(srv.port_file, sizeof(srv.port_file), "%s", argv[++i]);
		} else if (strcmp(a, "--status") == 0 && i + 1 < argc) {
			snprintf(srv.status_file, sizeof(srv.status_file), "%s", argv[++i]);
		} else if (strcmp(a, "--state") == 0 && i + 1 < argc) {
			snprintf(srv.state_file, sizeof(srv.state_file), "%s", argv[++i]);
		} else if (strcmp(a, "--ctl-sock") == 0 && i + 1 < argc) {
			snprintf(srv.ctl_sock_path, sizeof(srv.ctl_sock_path), "%s", argv[++i]);
		} else if (strcmp(a, "--sdr-state") == 0 && i + 1 < argc) {
			snprintf(srv.sdr_state_file, sizeof(srv.sdr_state_file), "%s", argv[++i]);
		} else if (strcmp(a, "--sdr-lock") == 0 && i + 1 < argc) {
			snprintf(srv.sdr_lock_file, sizeof(srv.sdr_lock_file), "%s", argv[++i]);
		} else if (strcmp(a, "--ssdp-port") == 0 && i + 1 < argc) {
			int sp = atoi(argv[++i]);

			if (sp < 0 || sp > 65535) {
				log_msg("invalid --ssdp-port");
				return 2;
			}
			srv.ssdp_port = (uint16_t)sp;
			srv.ssdp_enabled = (sp > 0);
		} else if (strcmp(a, "--no-ssdp") == 0) {
			srv.ssdp_enabled = false;
			srv.ssdp_port = 0U;
		} else {
			log_msg("unknown option: %s", a);
			usage();
			return 2;
		}
	}

	signal(SIGPIPE, SIG_IGN);
	{
		struct sigaction sa;

		memset(&sa, 0, sizeof(sa));
		sa.sa_handler = on_sig;
		sigaction(SIGINT, &sa, NULL);
		sigaction(SIGTERM, &sa, NULL);
		sa.sa_handler = on_usr1;
		sigaction(SIGUSR1, &sa, NULL);
	}

	pthread_mutex_init(&srv.dev_lock, NULL);
	pthread_mutex_init(&srv.status_lock, NULL);
	pthread_mutex_init(&srv.cli_lock, NULL);
	for (int i = 0; i < SOAPY_MAX_CLIENTS; i++)
		srv.clients[i].fd = -1;
	derive_server_identity(rcfg.mock, srv.server_uuid, srv.device_serial);
	soapy_radio_init(&srv.radio, &rcfg);
	g_srv = &srv;

	srv.listen_fd = open_listen_socket(srv.bind_addr, srv.port, &srv.bound_port);
	if (srv.listen_fd < 0) {
		log_msg("failed to listen on %s:%d", srv.bind_addr, srv.port);
		soapy_radio_destroy(&srv.radio);
		return 1;
	}
	if (srv.ssdp_enabled && srv.ssdp_port > 0U) {
		char ssdp_err[128] = "";

		if (soapy_ssdp_init(&srv.ssdp, srv.bind_addr, srv.bound_port,
				    srv.ssdp_port, srv.server_uuid, sdr_state_now_ms(),
				    ssdp_err, sizeof(ssdp_err)) != 0) {
			log_msg("warning: SSDP disabled (%s)", ssdp_err);
		}
	}
	if (srv.port_file[0]) {
		char pbuf[32];

		snprintf(pbuf, sizeof(pbuf), "%d\n", srv.bound_port);
		write_file_atomic(srv.port_file, pbuf);
	}
	if (srv.ctl_sock_path[0]) {
		srv.ctl_fd = open_ctl_unix_socket(srv.ctl_sock_path);
		if (srv.ctl_fd < 0)
			log_msg("warning: failed to bind ctl-sock %s: %s", srv.ctl_sock_path, strerror(errno));
	}
	write_status_json(&srv, "idle");
	log_msg("listening on %s:%d (mode=%s, native=%s, kernel_export=%s)",
		srv.bind_addr, srv.bound_port, srv.radio.mock ? "mock" : "live",
		soapy_fmt_name(srv.native_fmt),
		srv.radio.kernel_export_enable ? "auto" : "off");

	uint64_t last_stat_ms = sdr_state_now_ms();

	while (!atomic_load_explicit(&srv.stopping, memory_order_acquire)) {
		struct pollfd pfds[3];
		nfds_t nfds = 0;
		int idx_listen = -1, idx_ctl = -1, idx_ssdp = -1;

		idx_listen = (int)nfds;
		pfds[nfds++] = (struct pollfd){ .fd = srv.listen_fd, .events = POLLIN, .revents = 0 };
		if (srv.ctl_fd >= 0) {
			idx_ctl = (int)nfds;
			pfds[nfds++] = (struct pollfd){ .fd = srv.ctl_fd, .events = POLLIN, .revents = 0 };
		}
		if (srv.ssdp.fd >= 0) {
			idx_ssdp = (int)nfds;
			pfds[nfds++] = (struct pollfd){ .fd = srv.ssdp.fd, .events = POLLIN, .revents = 0 };
		}
		int pr = poll(pfds, nfds, 200);
		uint64_t now_m = sdr_state_now_ms();

		soapy_ssdp_tick(&srv.ssdp, now_m);
		if (now_m - last_stat_ms >= 1000ull) {
			write_status_json(&srv, NULL);
			last_stat_ms = now_m;
		}
		if (pr < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (pr == 0)
			continue;
		if (idx_ssdp >= 0 && (pfds[idx_ssdp].revents & POLLIN))
			soapy_ssdp_poll_read(&srv.ssdp, now_m);
		if (idx_ctl >= 0 && (pfds[idx_ctl].revents & POLLIN)) {
			for (;;) {
				int ufd = accept4(srv.ctl_fd, NULL, NULL, SOCK_CLOEXEC);

				if (ufd < 0)
					break;
				handle_ctl_client(&srv, ufd);
			}
		}
		if (!(pfds[idx_listen].revents & POLLIN))
			continue;
		int cfd = accept4(srv.listen_fd, NULL, NULL, SOCK_CLOEXEC);

		if (cfd < 0) {
			if (errno == EINTR || errno == EAGAIN)
				continue;
			continue;
		}
		int one = 1;
		int ka_idle = 15, ka_intvl = 5, ka_cnt = 3;
		struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };

		(void)setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
		(void)setsockopt(cfd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
		(void)setsockopt(cfd, IPPROTO_TCP, TCP_KEEPIDLE, &ka_idle, sizeof(ka_idle));
		(void)setsockopt(cfd, IPPROTO_TCP, TCP_KEEPINTVL, &ka_intvl, sizeof(ka_intvl));
		(void)setsockopt(cfd, IPPROTO_TCP, TCP_KEEPCNT, &ka_cnt, sizeof(ka_cnt));
		(void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
		(void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

		struct soapy_client *slot = NULL;
		pthread_t old_thr;
		bool need_join = false;

		pthread_mutex_lock(&srv.cli_lock);
		for (int i = 0; i < SOAPY_MAX_CLIENTS; i++) {
			if (!srv.clients[i].used) {
				slot = &srv.clients[i];
				if (slot->thread_started) {
					old_thr = slot->thr;
					slot->thread_started = false;
					need_join = true;
				}
				memset(slot, 0, sizeof(*slot));
				slot->srv = &srv;
				slot->fd = cfd;
				slot->used = true;
				break;
			}
		}
		pthread_mutex_unlock(&srv.cli_lock);
		if (need_join)
			pthread_join(old_thr, NULL);

		if (!slot) {
			log_msg("max clients (%d) reached; dropping connection", SOAPY_MAX_CLIENTS);
			close(cfd);
			continue;
		}
		if (pthread_create(&slot->thr, NULL, client_thread_main, slot) != 0) {
			pthread_mutex_lock(&srv.cli_lock);
			slot->fd = -1;
			slot->used = false;
			pthread_mutex_unlock(&srv.cli_lock);
			close(cfd);
		} else {
			pthread_mutex_lock(&srv.cli_lock);
			slot->thread_started = true;
			pthread_mutex_unlock(&srv.cli_lock);
		}
	}

	/* Graceful shutdown: announce SSDP byebye, wake blocked client I/O, join threads. */
	soapy_ssdp_close(&srv.ssdp);
	if (srv.ctl_fd >= 0) {
		close(srv.ctl_fd);
		srv.ctl_fd = -1;
	}
	if (srv.ctl_sock_path[0])
		(void)unlink(srv.ctl_sock_path);
	close(srv.listen_fd);
	srv.listen_fd = -1;
	pthread_mutex_lock(&srv.cli_lock);
	for (int i = 0; i < SOAPY_MAX_CLIENTS; i++) {
		if (srv.clients[i].used && srv.clients[i].fd >= 0)
			shutdown(srv.clients[i].fd, SHUT_RDWR);
	}
	pthread_mutex_unlock(&srv.cli_lock);

	for (int i = 0; i < SOAPY_MAX_CLIENTS; i++) {
		pthread_t thr;
		bool join_it = false;

		pthread_mutex_lock(&srv.cli_lock);
		if (srv.clients[i].thread_started) {
			thr = srv.clients[i].thr;
			srv.clients[i].thread_started = false;
			join_it = true;
		}
		pthread_mutex_unlock(&srv.cli_lock);
		if (join_it)
			pthread_join(thr, NULL);
	}
	soapy_radio_destroy(&srv.radio);
	write_radio_state_file(&srv, false);
	{
		struct sdr_state_paths sp;

		sdr_state_paths_resolve(&sp, srv.sdr_state_file, srv.sdr_lock_file);
		(void)sdr_state_daemon_release(&sp, "soapyremote");
	}
	pthread_mutex_destroy(&srv.cli_lock);
	pthread_mutex_destroy(&srv.status_lock);
	pthread_mutex_destroy(&srv.dev_lock);
	g_srv = NULL;
	return 0;
}
