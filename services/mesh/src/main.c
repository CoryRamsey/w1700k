// SPDX-License-Identifier: MIT
/*
 * w1700k-meshd — Single-thread poll() Multi-Unit Mesh Coordination Daemon (T3-01).
 *
 * - Zero-config LAN UDP multicast + optional unicast static-peer discovery & gossip
 * - HMAC-SHA256 authenticated pairing & control with sliding-window replay defense
 * - Deterministic leader election & failover writing /run/w1700k-mesh/leader.state
 *   for w1700k-netd floating w1700k.local / w1700k ownership
 * - Leader-coordinated RF role partitioning respecting single /dev/w1700k-sdr owner
 * - Local HTTP/1.1 JSON API (127.0.0.1:57024) + /run/w1700k-mesh/state.json
 */
#define _GNU_SOURCE
#include "mesh.h"
#include "partition.h"
#include "federate.h"
#include "coord.h"
#include "tdoa.h"
#include "geoloc.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <float.h>
#include <ifaddrs.h>
#include <math.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <limits.h>
#include <time.h>
#include <unistd.h>

#define HTTP_CLIENTS_MAX 16
#define SSE_CLIENTS_MAX 4
#define HTTP_REQ_MAX 8192
#define HTTP_TDOA_REQ_MAX 131072u
#define SSE_BUF_MAX 8192
#define ESB_RELAY_UNIX_MAX 4
#define ESB_RELAY_TCP_MAX 4
#define ESB_RELAY_CLIENTS_MAX (ESB_RELAY_UNIX_MAX + ESB_RELAY_TCP_MAX)
#define ESB_RELAY_OUTBUF_CAP 65536u
#define ESB_IN_BUF_CAP 16384u
#define ESB_SOCK_BUF_BYTES (2 * 1024 * 1024)
#define STATE_JSON_CAP 32768
#define NET_STATE_BUF_CAP 8192
#define ROLE_TIMEOUT_MS 15000u
#define ROLE_GRACE_MS 15000u
#define PART_REBALANCE_DEBOUNCE_MS 2000u
#define PART_REBALANCE_COOLDOWN_MS 10000u
#define SSE_STALL_TIMEOUT_MS 15000u
#define ESB_RELAY_STALL_MS 15000u
#define ESB_RELAY_TCP_STALL_MS 5000u
#define ESB_RELAY_TCP_PORT_DEFAULT 57026u
#define ESB_HTTP_PORT_DEFAULT 57015u
#define ESB_CTRL_TIMEOUT_MS 1500u
#define ESB_CTRL_RETRY_COOLDOWN_MS 2000u
#define MESH_ESB_UDP_V1_SIZE 100u
#define MESH_ESB_UDP_SIZE 108u
#define MESH_ESB_UDP_V3_HDR_SIZE 28u
#define MESH_ESB_UDP_V3_ENTRY_HDR 22u
#define MESH_ESB_UDP_V3_MAX_PKTS 24u
#define MESH_ESB_UDP_V3_MAX_BODY 1380u
#define MESH_ESB_UDP_V3_MAX_SIZE (MESH_ESB_UDP_V3_HDR_SIZE + MESH_ESB_UDP_V3_MAX_BODY + MESH_HMAC_LEN)
#define MESH_ESB_BATCH_FLUSH_MS 2u
#define MESH_RADAR_UDP_SIZE 104u
#define MESH_RADAR_MODE_UDP_SIZE 64u
#define MESH_ESB_DIV_UDP_SIZE 80u
#define MESH_ESB_FOCUS_UDP_SIZE 100u
#define ESB_ACTIVE_WINDOW_MS 10000u

struct mesh_lan_iface {
	int ifindex;
	uint32_t ip_be;		/* network byte order */
	uint32_t mask_be;	/* network byte order */
	uint32_t bcast_be;	/* network byte order; 0 for /31 or /32 */
	unsigned flags;
	int mcast_joined;
};

struct static_peer {
	uint32_t ip;
	uint16_t port;
};

struct http_cli {
	int fd;
	char req[HTTP_REQ_MAX];
	char *req_dyn;
	size_t req_dyn_cap;
	size_t req_len;
	uint64_t start_ms;
	uint8_t *resp;
	size_t resp_len;
	size_t resp_sent;
	int sending;
	int is_sse;
	char sse_buf[SSE_BUF_MAX];
	size_t sse_len;
	uint64_t last_tx_ms;
};

struct role_job {
	int active;
	pid_t pid;
	uint64_t deadline_ms;
	char role[MESH_ROLE_MAX];
};

struct local_part_sig {
	int valid;
	char svc[MESH_ROLE_MAX];
	uint8_t slots;
	int band_mask;
	int band_id;
	int lo_mhz;
	int lo_khz;
	int filter_mhz;
	int chan_start;
	int chan_end;
	char mode[24];
};

struct mesh_esb_focus {
	int active;
	uint32_t gen;
	char origin_id[MESH_NODE_ID_MAX];
	char target_addr[12];
	uint64_t ch_lo;
	uint64_t ch_hi;
	uint32_t lo_khz;
	uint16_t filter_mhz;
};

enum esb_ctrl_state {
	ESB_CTRL_IDLE = 0,
	ESB_CTRL_CONNECTING = 1,
	ESB_CTRL_WRITING = 2,
	ESB_CTRL_READING = 3
};

struct esb_ctrl_http {
	int fd;
	enum esb_ctrl_state state;
	uint64_t start_ms;
	uint64_t retry_after_ms;
	uint32_t desired_gen;
	uint32_t inflight_gen;
	uint32_t applied_gen;
	char desired_body[512];
	char req_buf[1024];
	size_t req_len;
	size_t req_sent;
	char resp_buf[256];
	size_t resp_len;
};

struct mesh_daemon {
	struct mesh_cluster cl;

	/* Paths & config */
	char conf_path[256];
	char run_dir[256];
	char override_file[320];
	char leader_file[320];
	char state_file[320];
	char key_file[320];
	char fallback_key_file[256];
	char net_state_file[256];
	char radio_state_file[256];
	char gps_status_file[256];
	char radar_status_file[256];
	char esb_status_file[256];
	char role_script[256];
	char http_port_file[256];
	char serial_file[256];

	char udp_bind[32];
	uint16_t udp_port;
	char mcast_addr[32];
	uint32_t mcast_ip;
	int use_mcast;
	int use_bcast;
	struct mesh_lan_iface lan_ifaces[MESH_MAX_LAN_IFACES];
	int lan_iface_count;
	int mcast_err_logged;

	char http_listen[32];
	uint16_t http_port;
	uint16_t http_bound_port;

	int explicit_node_id;
	int explicit_mac;
	int explicit_adv_ip;
	int explicit_trust;
	int explicit_temp;
	int explicit_gps;
	int explicit_active_svc;
	int explicit_esb_sock;
	int explicit_esb_tcp_port;

	struct static_peer static_peers[MESH_MAX_STATIC_PEERS];
	int static_peer_count;

	/* T3-02/T3-03 coordination, federation, band partitioning & precision geolocation */
	struct mesh_federate fed;
	struct mesh_coord coord;
	struct mesh_geoloc_mgr geoloc;
	struct mesh_partition_plan part_plan;
	struct mesh_esb_diversity_cfg esb_div;
	char part_role_filter[MESH_ROLE_MAX];

	/* Optional ESB merged PCAP Unix relay (/tmp/esb-mesh.sock) + TCP relay (:57026) + local /tmp/esb.sock client */
	char esb_sock_path[108];
	int esb_sock_fd;
	uint16_t esb_tcp_port;
	uint16_t esb_tcp_bound_port;
	uint16_t leader_esb_relay_port;
	int esb_tcp_fd;
	int esb_cli_fds[ESB_RELAY_CLIENTS_MAX];
	uint64_t esb_cli_stall_ms[ESB_RELAY_CLIENTS_MAX];
	uint8_t esb_cli_out[ESB_RELAY_CLIENTS_MAX][ESB_RELAY_OUTBUF_CAP];
	size_t esb_cli_out_off[ESB_RELAY_CLIENTS_MAX];
	size_t esb_cli_out_len[ESB_RELAY_CLIENTS_MAX];

	char esb_in_sock_path[108];
	int esb_in_fd;
	int esb_in_hdr_done;
	uint8_t esb_in_buf[ESB_IN_BUF_CAP];
	size_t esb_in_len;
	uint64_t esb_in_next_conn_ms;
	uint64_t esb_last_activity_ms;
	uint64_t esb_udp_seq;
	uint64_t radar_udp_seq;
	uint64_t rmode_udp_seq;
	uint64_t esb_div_udp_seq;
	uint64_t esb_focus_udp_seq;

	/* W17E v3 outbound UDP batching buffer (follower -> leader) */
	uint8_t esb_tx_batch[MESH_ESB_UDP_V3_MAX_SIZE];
	size_t esb_tx_body_len;
	uint8_t esb_tx_count;
	uint32_t esb_tx_leader_ip;
	uint16_t esb_tx_leader_port;
	uint64_t esb_tx_first_ms;
	uint64_t esb_batches_tx;
	uint64_t esb_batches_rx;

	/* Fleet-wide ESB focus sync (leader <-> local esbd, leader -> followers via W17F) */
	uint16_t esb_http_port;
	struct mesh_esb_focus esb_focus;
	int esb_status_snap_valid;
	struct mesh_esb_focus esb_status_snap;
	uint32_t esb_focus_synced_gen;
	char esb_focus_synced_leader[MESH_NODE_ID_MAX];
	uint64_t esb_focus_synced_epoch;
	struct esb_ctrl_http esb_ctrl;

	uint64_t last_radar_tx_ms;

	/* Runtime handles */
	int udp_fd;
	int http_fd;
	struct http_cli clients[HTTP_CLIENTS_MAX];
	struct role_job rjob;

	/* Grace window holding active_svc/assigned_role while inittab spawns/restarts a role */
	uint32_t role_grace_ms;
	uint64_t role_grace_until_ms;
	char role_grace_svc[MESH_ROLE_MAX];

	/* Automatic partition-change rebalance tracking (debounced & cooldown-limited) */
	uint32_t rebalance_debounce_ms;
	uint32_t rebalance_cooldown_ms;
	struct local_part_sig on_disk_part;	/* local slice last flushed to state.json */
	struct local_part_sig applied_part;	/* slice currently applied by local daemon */
	struct local_part_sig pending_part;	/* candidate changed slice waiting for debounce */
	uint64_t pending_part_since_ms;		/* 0 when no pending change */
	uint64_t last_rebalance_ms;		/* 0 or monotonic ms of last rebalance trigger */

	uint64_t last_beacon_ms;
	uint64_t last_telemetry_ms;
	uint64_t last_state_write_ms;
	uint64_t last_sse_ping_ms;

	char state_buf[STATE_JSON_CAP];
	char api_buf[STATE_JSON_CAP];
	char ext_buf[8192];
	char net_buf[NET_STATE_BUF_CAP];
};

static volatile sig_atomic_t stopping;

static void on_signal(int sig)
{
	(void)sig;
	stopping = 1;
}

static uint64_t now_ms(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return (uint64_t)t.tv_sec * 1000ull + (uint64_t)t.tv_nsec / 1000000ull;
}

static void say(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	fputs("w1700k-meshd: ", stderr);
	vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
	va_end(ap);
}

static void ensure_dir(const char *path)
{
	if (!path || !path[0])
		return;
	if (mkdir(path, 0755) == 0 || errno == EEXIST)
		return;
	char tmp[320];

	snprintf(tmp, sizeof(tmp), "%s", path);
	for (char *p = tmp + 1; *p; p++) {
		if (*p == '/') {
			*p = '\0';
			(void)mkdir(tmp, 0755);
			*p = '/';
		}
	}
	(void)mkdir(tmp, 0755);
}

/* ---- Minimal strict JSON field extractors ---------------------------------------------------- */

static const char *json_find_val(const char *body, const char *key)
{
	if (!body || !key)
		return NULL;
	size_t klen = strlen(key);
	const char *p = body;

	while (*p && isspace((unsigned char)*p))
		p++;
	if (*p != '{')
		return NULL;
	int depth = 0;

	while (*p) {
		if (*p == '"') {
			const char *s = p + 1;
			const char *e = s;

			while (*e && *e != '"') {
				if (*e == '\\' && e[1])
					e += 2;
				else
					e++;
			}
			if (*e != '"')
				return NULL;
			const char *after = e + 1;

			while (*after && isspace((unsigned char)*after))
				after++;
			if (depth == 1 && *after == ':' && (size_t)(e - s) == klen &&
			    memcmp(s, key, klen) == 0) {
				after++;
				while (*after && isspace((unsigned char)*after))
					after++;
				return after;
			}
			p = e + 1;
			continue;
		}
		if (*p == '{' || *p == '[')
			depth++;
		else if (*p == '}' || *p == ']') {
			depth--;
			if (depth <= 0)
				break;
		}
		p++;
	}
	return NULL;
}

static int json_get_str(const char *body, const char *key, char *out, size_t cap)
{
	const char *p = json_find_val(body, key);

	if (!p || *p != '"' || cap == 0)
		return 0;
	p++;
	size_t i = 0;

	while (*p && *p != '"' && i + 1 < cap) {
		if (*p == '\\')
			return 0;
		out[i++] = *p++;
	}
	out[i] = '\0';
	return *p == '"';
}

static int json_get_bool(const char *body, const char *key, int *out)
{
	const char *p = json_find_val(body, key);

	if (!p || !out)
		return 0;
	if (strncmp(p, "true", 4) == 0 &&
	    (!p[4] || isspace((unsigned char)p[4]) || p[4] == ',' || p[4] == '}')) {
		*out = 1;
		return 1;
	}
	if (strncmp(p, "false", 5) == 0 &&
	    (!p[5] || isspace((unsigned char)p[5]) || p[5] == ',' || p[5] == '}')) {
		*out = 0;
		return 1;
	}
	return 0;
}

static int json_get_i64(const char *body, const char *key, int64_t *out)
{
	const char *p = json_find_val(body, key);

	if (!p || !out)
		return 0;
	if (*p != '-' && !isdigit((unsigned char)*p))
		return 0;
	char *end = NULL;

	errno = 0;
	long long v = strtoll(p, &end, 10);

	if (end == p || errno == ERANGE)
		return 0;
	if (*end && !isspace((unsigned char)*end) && *end != ',' && *end != '}')
		return 0;
	*out = (int64_t)v;
	return 1;
}

static int json_get_f64(const char *body, const char *key, double *out)
{
	const char *p = json_find_val(body, key);

	if (!p || !out)
		return 0;
	if (*p != '-' && !isdigit((unsigned char)*p))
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

static int json_get_i8_array(const char *body, const char *key, int8_t *out, int max_n, int *cnt_out)
{
	const char *p = json_find_val(body, key);

	if (!p || *p != '[' || !out || max_n <= 0 || !cnt_out)
		return 0;
	p++;
	int n = 0;

	while (*p) {
		while (*p && isspace((unsigned char)*p))
			p++;
		if (*p == ']') {
			*cnt_out = n;
			return n > 0;
		}
		char *end = NULL;

		errno = 0;
		long v = strtol(p, &end, 10);

		if (end == p || errno == ERANGE)
			return 0;
		if (v < -128)
			v = -128;
		if (v > 127)
			v = 127;
		if (n < max_n)
			out[n++] = (int8_t)v;
		p = end;
		while (*p && isspace((unsigned char)*p))
			p++;
		if (*p == ',') {
			p++;
			continue;
		}
		if (*p == ']') {
			*cnt_out = n;
			return n > 0;
		}
		return 0;
	}
	return 0;
}

static int query_get_param(const char *query, const char *key, char *out, size_t cap)
{
	if (!query || !query[0] || !key || !out || cap == 0)
		return 0;
	size_t klen = strlen(key);
	const char *p = (query[0] == '?') ? query + 1 : query;

	while (*p) {
		const char *amp = strchr(p, '&');
		size_t seg = amp ? (size_t)(amp - p) : strlen(p);

		if (seg > klen && memcmp(p, key, klen) == 0 && p[klen] == '=') {
			const char *v = p + klen + 1;
			size_t vlen = seg - klen - 1;

			if (vlen >= cap)
				vlen = cap - 1;
			memcpy(out, v, vlen);
			out[vlen] = '\0';
			return 1;
		}
		if (!amp)
			break;
		p = amp + 1;
	}
	return 0;
}

/* ---- Key file loading & saving --------------------------------------------------------------- */

static int load_key_file(const char *path, uint8_t out[MESH_KEY_LEN])
{
	if (!path || !path[0])
		return -1;
	FILE *f = fopen(path, "rb");

	if (!f)
		return -1;
	char buf[128];
	size_t n = fread(buf, 1, sizeof(buf) - 1, f);

	fclose(f);
	buf[n] = '\0';
	while (n > 0 && isspace((unsigned char)buf[n - 1]))
		buf[--n] = '\0';
	char *p = buf;

	while (*p && isspace((unsigned char)*p))
		p++;
	int rc = mesh_hex_decode(p, out, MESH_KEY_LEN);

	mesh_secure_zero(buf, sizeof(buf));
	return rc;
}

static int save_key_file(const char *path, const uint8_t key[MESH_KEY_LEN])
{
	char hex[MESH_KEY_LEN * 2 + 2];

	mesh_hex_encode(key, MESH_KEY_LEN, hex, sizeof(hex));
	size_t l = strlen(hex);

	if (l + 2 <= sizeof(hex)) {
		hex[l] = '\n';
		hex[l + 1] = '\0';
	}
	int rc = mesh_write_file_atomic(path, hex, 0600);

	mesh_secure_zero(hex, sizeof(hex));
	return rc;
}

static void init_cluster_key(struct mesh_daemon *d)
{
	uint8_t key[MESH_KEY_LEN];

	if (load_key_file(d->key_file, key) == 0) {
		mesh_cluster_set_key(&d->cl, key);
		mesh_secure_zero(key, sizeof(key));
		return;
	}
	if (load_key_file("/durable/w1700k/mesh.key", key) == 0 ||
	    load_key_file(d->fallback_key_file, key) == 0) {
		mesh_cluster_set_key(&d->cl, key);
		(void)save_key_file(d->key_file, key);
		mesh_secure_zero(key, sizeof(key));
		return;
	}
	/* Standalone auto-generated 256-bit key so unpaired LAN traffic cannot inject commands */
	if (mesh_random_bytes(key, sizeof(key)) != 0) {
		/* Deterministic fallback only if /dev/urandom unavailable */
		uint64_t seed = now_ms() ^ ((uint64_t)getpid() << 32);

		mesh_sha256((const uint8_t *)&seed, sizeof(seed), key);
	}
	mesh_cluster_set_key(&d->cl, key);
	(void)save_key_file(d->key_file, key);
	mesh_secure_zero(key, sizeof(key));
}

/* ---- Local MAC, IP, uptime & active radio service telemetry ---------------------------------- */

static int parse_mac_str(const char *s, uint8_t out[6])
{
	unsigned b[6];

	if (!s || sscanf(s, "%2x:%2x:%2x:%2x:%2x:%2x",
			 &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6)
		return -1;
	for (int i = 0; i < 6; i++)
		out[i] = (uint8_t)b[i];
	return 0;
}

static int mac_is_valid_local(const uint8_t mac[6])
{
	if (mac[0] & 0x01u)
		return 0;
	return (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) != 0;
}

static int read_iface_mac_file(const char *ifname, uint8_t out[6])
{
	if (!ifname || !ifname[0] || strlen(ifname) > 64)
		return -1;
	char path[128], buf[32];
	int pn = snprintf(path, sizeof(path), "/sys/class/net/%.64s/address", ifname);

	if (pn < 0 || (size_t)pn >= sizeof(path))
		return -1;
	FILE *f = fopen(path, "r");

	if (!f)
		return -1;
	int ok = (fgets(buf, sizeof(buf), f) != NULL &&
		  parse_mac_str(buf, out) == 0 &&
		  mac_is_valid_local(out));

	fclose(f);
	return ok ? 0 : -1;
}

static int read_sysfs_mac(uint8_t out[6])
{
	static const char *const ifaces[] = { "eth1", "lan3", "eth2", "lan4", "eth0" };

	for (size_t i = 0; i < sizeof(ifaces) / sizeof(ifaces[0]); i++) {
		if (read_iface_mac_file(ifaces[i], out) == 0)
			return 0;
	}

	/* Fall back to scanning /sys/class/net for any non-loopback NIC */
	DIR *dir = opendir("/sys/class/net");

	if (dir) {
		struct dirent *de;

		while ((de = readdir(dir)) != NULL) {
			if (de->d_name[0] == '.' || strcmp(de->d_name, "lo") == 0)
				continue;
			if (read_iface_mac_file(de->d_name, out) == 0) {
				closedir(dir);
				return 0;
			}
		}
		closedir(dir);
	}

	/* Final fallback: random locally-administered unicast MAC (never static collision) */
	if (mesh_random_bytes(out, 6) != 0) {
		uint64_t seed[2] = { now_ms(), (uint64_t)getpid() };
		uint8_t hash[32];

		mesh_sha256((const uint8_t *)seed, sizeof(seed), hash);
		memcpy(out, hash, 6);
	}
	out[0] = (uint8_t)((out[0] & 0xfeu) | 0x02u);
	if (!mac_is_valid_local(out))
		out[5] = 0x01u;
	return 0;
}

/* Fallback for physical W1700K units: scan /proc/mtd for "calibration", open /dev/mtdXro
 * strictly O_RDONLY (zero NAND writes), read up to 2048 B (0x800), and parse serial_number=. */
static void read_mtd_calibration_serial(char *out, size_t cap)
{
	if (!out || cap == 0)
		return;
	out[0] = '\0';
	const char *env_proc = getenv("W1700K_PROC_MTD");
	const char *env_dir = getenv("W1700K_MTD_DIR");
	const char *proc_mtd = (env_proc && env_proc[0]) ? env_proc : "/proc/mtd";
	const char *mtd_dir = (env_dir && env_dir[0]) ? env_dir : "/dev";
	FILE *f = fopen(proc_mtd, "r");

	if (!f)
		return;
	char line[256];
	char mtd_name[16] = "";

	while (fgets(line, sizeof(line), f)) {
		if (strncmp(line, "mtd", 3) != 0 || !isdigit((unsigned char)line[3]))
			continue;
		const char *p = line + 3;

		while (isdigit((unsigned char)*p))
			p++;
		if (*p != ':' || (size_t)(p - line) >= sizeof(mtd_name))
			continue;
		const char *q = strchr(p, '"');

		if (!q)
			continue;
		size_t qlen = strlen(q);

		while (qlen > 0 && (q[qlen - 1] == '\n' || q[qlen - 1] == '\r' || q[qlen - 1] == ' '))
			qlen--;
		if (qlen == 13 && memcmp(q, "\"calibration\"", 13) == 0) {
			size_t nlen = (size_t)(p - line);

			memcpy(mtd_name, line, nlen);
			mtd_name[nlen] = '\0';
			break;
		}
	}
	fclose(f);
	if (!mtd_name[0])
		return;

	char dev_path[512];
	int dn = snprintf(dev_path, sizeof(dev_path), "%s/%sro", mtd_dir, mtd_name);

	if (dn <= 0 || (size_t)dn >= sizeof(dev_path))
		return;
	int fd = open(dev_path, O_RDONLY | O_CLOEXEC);

	if (fd < 0)
		return;
	uint8_t buf[2049];
	size_t total = 0;

	while (total < 2048u) {
		ssize_t r = read(fd, buf + total, 2048u - total);

		if (r < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (r == 0)
			break;
		total += (size_t)r;
	}
	close(fd);
	buf[total] = '\0';

	size_t i = 0;

	while (i < total) {
		while (i < total && (buf[i] == '\r' || buf[i] == '\n' || buf[i] == '\0' ||
				     buf[i] == ' ' || buf[i] == '\t' || buf[i] == 0xffu))
			i++;
		size_t ls = i;

		while (i < total && buf[i] != '\r' && buf[i] != '\n' &&
		       buf[i] != '\0' && buf[i] != 0xffu)
			i++;
		size_t llen = i - ls;

		if (llen > 14u && memcmp(buf + ls, "serial_number=", 14u) == 0) {
			char tmp[64];
			size_t vlen = llen - 14u;

			if (vlen >= sizeof(tmp))
				vlen = sizeof(tmp) - 1u;
			memcpy(tmp, buf + ls + 14u, vlen);
			tmp[vlen] = '\0';
			mesh_sanitize_serial(tmp, out, cap);
			if (out[0])
				return;
		}
	}
}

static void read_unit_serial(const char *path, char *out, size_t cap)
{
	if (!out || cap == 0)
		return;
	out[0] = '\0';
	if (path && path[0]) {
		FILE *f = fopen(path, "rb");

		if (f) {
			char raw[64];
			size_t n = fread(raw, 1, sizeof(raw) - 1, f);

			fclose(f);
			raw[n] = '\0';
			/* Device-tree string properties are NUL-terminated; mesh_sanitize_serial trims/sanitizes. */
			mesh_sanitize_serial(raw, out, cap);
			if (out[0])
				return;
		}
	}
	read_mtd_calibration_serial(out, cap);
}

static int ip_shares_online_peer_subnet(const struct mesh_daemon *d,
					uint32_t ip_ho, uint32_t mask_ho)
{
	if (!d || ip_ho == 0 || mask_ho == 0 || mask_ho == 0xffffffffu)
		return 0;
	for (int i = 0; i < MESH_MAX_PEERS; i++) {
		const struct mesh_peer *p = &d->cl.peers[i];

		if (!p->in_use || !p->online || p->ip == 0)
			continue;
		if ((p->ip & mask_ho) == (ip_ho & mask_ho))
			return 1;
	}
	return 0;
}

static uint32_t prefix_to_mask_ho(int64_t prefix)
{
	if (prefix <= 0)
		return 0u;
	if (prefix >= 32)
		return 0xffffffffu;
	return ~((1u << (32u - (unsigned)prefix)) - 1u);
}

static int state_rank_for_own_ip(const char *st)
{
	if (!st || !st[0])
		return 5;
	if (strcmp(st, "dhcp") == 0)
		return 30;
	if (strcmp(st, "static") == 0)
		return 20;
	if (strcmp(st, "fallback") == 0)
		return 10;
	return 5;
}

/* Parse /run/w1700k-net/state.json "interfaces":[...] cleanly into best own_ip.
 * Returns 1 if a complete "interfaces" array was parsed (*best_ip_out may be 0 if all null),
 * or 0 if the file was unavailable or malformed. */
static int select_ip_from_net_state(struct mesh_daemon *d, uint32_t *best_ip_out)
{
	*best_ip_out = 0;
	if (!d->net_state_file[0])
		return 0;
	FILE *nf = fopen(d->net_state_file, "rb");

	if (!nf)
		return 0;
	size_t n = fread(d->net_buf, 1, sizeof(d->net_buf) - 1, nf);

	fclose(nf);
	d->net_buf[n] = '\0';

	const char *arr = json_find_val(d->net_buf, "interfaces");

	if (!arr || *arr != '[')
		return 0;

	const char *p = arr + 1;
	int best_score = -1;
	uint32_t best_ip = 0;
	int closed = 0;

	while (*p) {
		while (*p && (isspace((unsigned char)*p) || *p == ','))
			p++;
		if (*p == ']') {
			closed = 1;
			break;
		}
		if (*p != '{')
			break;

		/* Find matching '}' of this interface object respecting quoted strings */
		const char *obj_start = p;
		int depth = 0;
		int in_str = 0;

		while (*p) {
			if (in_str) {
				if (*p == '\\' && p[1])
					p += 2;
				else {
					if (*p == '"')
						in_str = 0;
					p++;
				}
				continue;
			}
			if (*p == '"') {
				in_str = 1;
			} else if (*p == '{') {
				depth++;
			} else if (*p == '}') {
				depth--;
				if (depth == 0) {
					p++;
					break;
				}
			}
			p++;
		}
		if (depth != 0)
			break;

		size_t obj_len = (size_t)(p - obj_start);

		if (obj_len >= 1024)
			continue;

		char obj[1024];

		memcpy(obj, obj_start, obj_len);
		obj[obj_len] = '\0';

		char ip_s[24] = "";
		char st_s[24] = "";
		int64_t prefix = 24;
		uint32_t ip = 0;

		if (!json_get_str(obj, "ip", ip_s, sizeof(ip_s)) ||
		    mesh_parse_ipv4(ip_s, &ip) != 0 ||
		    !mesh_ipv4_is_valid_unicast(ip))
			continue;

		(void)json_get_str(obj, "state", st_s, sizeof(st_s));
		(void)json_get_i64(obj, "prefix", &prefix);
		if (prefix < 1 || prefix > 32)
			prefix = 24;

		uint32_t mask_ho = prefix_to_mask_ho(prefix);
		int score = state_rank_for_own_ip(st_s);

		if (ip_shares_online_peer_subnet(d, ip, mask_ho))
			score += 100;
		if (score > best_score) {
			best_score = score;
			best_ip = ip;
		}
	}

	if (!closed)
		return 0;
	*best_ip_out = best_ip;
	return 1;
}

static uint32_t select_ip_from_lan_ifaces(const struct mesh_daemon *d)
{
	int best_score = -1;
	uint32_t best_ip = 0;

	for (int i = 0; i < d->lan_iface_count; i++) {
		uint32_t ip_ho = ntohl(d->lan_ifaces[i].ip_be);
		uint32_t mask_ho = ntohl(d->lan_ifaces[i].mask_be);

		if (!mesh_ipv4_is_valid_unicast(ip_ho))
			continue;
		int score = 0;

		if (ip_shares_online_peer_subnet(d, ip_ho, mask_ho))
			score += 100;
		if (!mesh_ipv4_is_fallback_lan(ip_ho) && (ip_ho & 0xffff0000u) != 0xa9fe0000u)
			score += 30;
		if (mesh_ipv4_is_private_lan(ip_ho))
			score += 10;
		if (score > best_score) {
			best_score = score;
			best_ip = ip_ho;
		}
	}
	return best_ip;
}

static int session_name_valid(const char *s)
{
	if (!s || !s[0])
		return 0;
	for (const char *p = s; *p; p++) {
		unsigned char c = (unsigned char)*p;

		if (!isalnum(c) && c != '-' && c != '_' && c != '+')
			return 0;
	}
	return 1;
}

static void read_local_boot_id(char *out, size_t cap)
{
	if (!out || cap == 0)
		return;
	out[0] = '\0';
	FILE *f = fopen("/proc/sys/kernel/random/boot_id", "rb");

	if (!f)
		return;
	size_t n = fread(out, 1, cap - 1, f);

	fclose(f);
	out[n] = '\0';
	while (n > 0 && isspace((unsigned char)out[n - 1]))
		out[--n] = '\0';
}

static int svc_to_rebalance_target(const char *svc, char *out, size_t cap)
{
	if (!svc || !svc[0] || !out || cap == 0)
		return 0;
	out[0] = '\0';
	if (strcmp(svc, "esb") == 0 || strcmp(svc, "esb-video") == 0) {
		snprintf(out, cap, "esb");
		return 1;
	}
	if (strcmp(svc, "sniffer") == 0 || strcmp(svc, "sniffer+sigwatch") == 0) {
		snprintf(out, cap, "sniffer");
		return 1;
	}
	if (strcmp(svc, "droneid") == 0 ||
	    strcmp(svc, "fpv") == 0 ||
	    strcmp(svc, "spectrum") == 0 ||
	    strcmp(svc, "elrs") == 0 ||
	    strcmp(svc, "radar") == 0 ||
	    strcmp(svc, "auracast") == 0 ||
	    strcmp(svc, "ism") == 0) {
		snprintf(out, cap, "%s", svc);
		return 1;
	}
	return 0;
}

static void part_sig_from_bp(const struct mesh_band_partition *bp, struct local_part_sig *out)
{
	memset(out, 0, sizeof(*out));
	if (!bp)
		return;
	out->valid = 1;
	snprintf(out->svc, sizeof(out->svc), "%s", bp->role);
	out->slots = bp->slot_count;
	out->band_mask = bp->band_mask;
	out->band_id = bp->band_id;
	out->lo_mhz = bp->lo_mhz;
	out->lo_khz = bp->lo_khz;
	out->filter_mhz = bp->filter_mhz;
	out->chan_start = bp->chan_start;
	out->chan_end = bp->chan_end;
	snprintf(out->mode, sizeof(out->mode), "%s", bp->band_mode);
}

static void part_sig_unpartitioned(const char *canon_svc, struct local_part_sig *out)
{
	memset(out, 0, sizeof(*out));
	if (!canon_svc || !canon_svc[0])
		return;
	out->valid = 1;
	snprintf(out->svc, sizeof(out->svc), "%s", canon_svc);
	out->slots = 1;
	if (strcmp(canon_svc, "elrs") == 0) {
		/* Match fill_elrs_slot(slot=0, count=1) standalone defaults so joining a cluster
		 * on slot 0 (same 2437.9 MHz / 160 MHz filter) never restarts w1700k-elrsd. */
		out->band_mask = MESH_BAND_2G4;
		out->band_id = 0;
		out->lo_khz = 2437900;
		out->lo_mhz = 2437;
		out->filter_mhz = 160;
		out->chan_start = -1;
		out->chan_end = -1;
		snprintf(out->mode, sizeof(out->mode), "wide");
	}
}

static int part_sig_equal(const struct local_part_sig *a, const struct local_part_sig *b)
{
	if (!a || !b || !a->valid || !b->valid)
		return 0;
	if (strcmp(a->svc, b->svc) != 0)
		return 0;
	if (a->slots <= 1 && b->slots <= 1)
		return 1;
	if (strcmp(a->svc, "elrs") == 0) {
		/* For elrs-div, compare effective RF tuning parameters only: cluster membership
		 * count (slots 1<->2<->3) and cosmetic mode labels ("wide"<->"elrs-div") must
		 * not restart a running w1700k-elrsd when its actual RF band, LO, filter, and
		 * channel span are unchanged. */
		return a->band_mask == b->band_mask &&
		       a->band_id == b->band_id &&
		       a->lo_mhz == b->lo_mhz &&
		       a->lo_khz == b->lo_khz &&
		       a->filter_mhz == b->filter_mhz &&
		       a->chan_start == b->chan_start &&
		       a->chan_end == b->chan_end;
	}
	return a->slots == b->slots &&
	       a->band_mask == b->band_mask &&
	       a->band_id == b->band_id &&
	       a->lo_mhz == b->lo_mhz &&
	       a->lo_khz == b->lo_khz &&
	       a->filter_mhz == b->filter_mhz &&
	       a->chan_start == b->chan_start &&
	       a->chan_end == b->chan_end &&
	       strcmp(a->mode, b->mode) == 0;
}

static void sync_on_disk_part(struct mesh_daemon *d)
{
	const struct mesh_band_partition *bp =
		mesh_partition_find_node(&d->part_plan, d->cl.node_id);

	if (bp && d->coord.policy.auto_partition)
		part_sig_from_bp(bp, &d->on_disk_part);
	else
		memset(&d->on_disk_part, 0, sizeof(d->on_disk_part));
}

static int refresh_radio_state(struct mesh_daemon *d, uint64_t now)
{
	if (d->explicit_active_svc || !d->radio_state_file[0] || d->rjob.active)
		return 0;
	char next_svc[MESH_ROLE_MAX] = "idle";
	FILE *rf = fopen(d->radio_state_file, "rb");

	if (rf) {
		char rbuf[1024];
		size_t n = fread(rbuf, 1, sizeof(rbuf) - 1, rf);

		fclose(rf);
		rbuf[n] = '\0';
		int alive = 1;
		char fboot[64] = "";

		if (json_get_str(rbuf, "boot_id", fboot, sizeof(fboot)) && fboot[0]) {
			char cur_boot[64];

			read_local_boot_id(cur_boot, sizeof(cur_boot));
			if (cur_boot[0] && strcmp(cur_boot, fboot) != 0)
				alive = 0;
		}
		int64_t fpid = 0;

		if (alive && json_get_i64(rbuf, "pid", &fpid)) {
			if (fpid <= 1 || fpid > INT_MAX)
				alive = 0;
			else if (kill((pid_t)fpid, 0) < 0 && errno == ESRCH)
				alive = 0;
		}
		char sess[MESH_ROLE_MAX] = "";

		if (alive && json_get_str(rbuf, "session", sess, sizeof(sess)) &&
		    session_name_valid(sess))
			snprintf(next_svc, sizeof(next_svc), "%s", sess);
	}
	if (strcmp(next_svc, "idle") == 0) {
		/* Hold active_svc & assigned_role during inittab startup/rebalance grace window */
		if (d->role_grace_until_ms > 0 && now < d->role_grace_until_ms)
			return 0;
		d->role_grace_until_ms = 0;
		d->role_grace_svc[0] = '\0';
	} else {
		/* Live daemon wrote radio_state_file: clear grace early so manual stops clear immediately */
		d->role_grace_until_ms = 0;
		d->role_grace_svc[0] = '\0';
	}
	if (strcmp(d->cl.active_svc, next_svc) != 0) {
		snprintf(d->cl.active_svc, sizeof(d->cl.active_svc), "%s", next_svc);
		if (strcmp(next_svc, "idle") == 0) {
			if (!d->cl.pending_role_apply)
				d->cl.assigned_role[0] = '\0';
			memset(&d->applied_part, 0, sizeof(d->applied_part));
			d->pending_part_since_ms = 0;
		} else {
			char canon[MESH_ROLE_MAX] = "";

			if (svc_to_rebalance_target(next_svc, canon, sizeof(canon))) {
				if (!d->applied_part.valid ||
				    strcmp(d->applied_part.svc, canon) != 0) {
					if (d->on_disk_part.valid &&
					    strcmp(d->on_disk_part.svc, canon) == 0)
						d->applied_part = d->on_disk_part;
					else
						part_sig_unpartitioned(canon, &d->applied_part);
					d->pending_part_since_ms = 0;
				}
			} else {
				memset(&d->applied_part, 0, sizeof(d->applied_part));
				d->pending_part_since_ms = 0;
			}
		}
		d->cl.state_json_dirty = 1;
		return 1;
	}
	return 0;
}

static int refresh_local_gps_status(struct mesh_daemon *d)
{
	int changed = 0;
	int rtk_base = 0;

	if (!d->gps_status_file[0])
		goto apply_rtk;

	FILE *f = fopen(d->gps_status_file, "r");

	if (!f)
		goto apply_rtk;

	size_t n = fread(d->net_buf, 1, sizeof(d->net_buf) - 1, f);

	fclose(f);
	d->net_buf[n] = '\0';
	if (n == 0)
		goto apply_rtk;

	/* Populate local GPS fix unless overridden via --lat/--lon */
	if (!d->explicit_gps) {
		int fix_ok = 0;
		double lat = 0.0, lon = 0.0;
		const char *fix_obj = json_find_val(d->net_buf, "fix");

		if (fix_obj && *fix_obj == '{') {
			int valid = 0;

			if (json_get_bool(fix_obj, "valid", &valid) && valid &&
			    json_get_f64(fix_obj, "lat", &lat) &&
			    json_get_f64(fix_obj, "lon", &lon) &&
			    lat >= -90.0 && lat <= 90.0 && lon >= -180.0 && lon <= 180.0)
				fix_ok = 1;
		} else {
			int have_fix = 0;
			char st_s[32] = "";

			(void)json_get_bool(d->net_buf, "have_fix", &have_fix);
			if (!have_fix && json_get_str(d->net_buf, "state", st_s, sizeof(st_s)) &&
			    strcmp(st_s, "fix") == 0)
				have_fix = 1;
			if (have_fix &&
			    json_get_f64(d->net_buf, "lat", &lat) &&
			    json_get_f64(d->net_buf, "lon", &lon) &&
			    lat >= -90.0 && lat <= 90.0 && lon >= -180.0 && lon <= 180.0)
				fix_ok = 1;
		}
		if (fix_ok) {
			if (!d->cl.has_gps || fabs(d->cl.lat - lat) > 1e-6 || fabs(d->cl.lon - lon) > 1e-6) {
				d->cl.has_gps = 1;
				d->cl.lat = lat;
				d->cl.lon = lon;
				d->cl.state_json_dirty = 1;
				changed = 1;
			}
		}
	}

	/* Detect whether local w1700k-gpsd is actively running & configured for RTCM3 Base output.
	 * Never advertise MESH_FLAG_RTK_BASE when AG3352Q is off/disconnected/error/stopped. */
	char gps_state[32] = "";
	int gps_down = 0;

	if (json_get_str(d->net_buf, "state", gps_state, sizeof(gps_state))) {
		if (strcmp(gps_state, "off") == 0 ||
		    strcmp(gps_state, "error") == 0 ||
		    strcmp(gps_state, "busy") == 0 ||
		    strcmp(gps_state, "disconnected") == 0 ||
		    strcmp(gps_state, "stopped") == 0 ||
		    strcmp(gps_state, "not running") == 0 ||
		    strcmp(gps_state, "closed") == 0 ||
		    strcmp(gps_state, "starting") == 0)
			gps_down = 1;
	}
	if (gps_down)
		goto apply_rtk;

	const char *ctrl_obj = json_find_val(d->net_buf, "control");
	const char *src = (ctrl_obj && *ctrl_obj == '{') ? ctrl_obj : d->net_buf;
	char mode_s[32] = "";
	int64_t hw_rtcm_mode = -2;
	int64_t hw_rtcm_1005 = -1;

	if (json_get_str(src, "mode", mode_s, sizeof(mode_s)) && strcmp(mode_s, "rtk_base") == 0)
		rtk_base = 1;
	else if (src != d->net_buf &&
		 json_get_str(d->net_buf, "mode", mode_s, sizeof(mode_s)) &&
		 strcmp(mode_s, "rtk_base") == 0)
		rtk_base = 1;

	if (!json_get_i64(src, "hw_rtcm_1005", &hw_rtcm_1005) && src != d->net_buf)
		(void)json_get_i64(d->net_buf, "hw_rtcm_1005", &hw_rtcm_1005);
	if (!json_get_i64(src, "hw_rtcm_mode", &hw_rtcm_mode) && src != d->net_buf)
		(void)json_get_i64(d->net_buf, "hw_rtcm_mode", &hw_rtcm_mode);

	if (hw_rtcm_1005 == 1)
		rtk_base = 1;
	else if (hw_rtcm_mode >= 0 && strstr(d->net_buf, "\"type\":1005") != NULL)
		rtk_base = 1;

apply_rtk:
	if (d->cl.rtk_base_active != rtk_base) {
		d->cl.rtk_base_active = rtk_base;
		d->cl.state_json_dirty = 1;
		changed = 1;
	}
	return changed;
}

static int refresh_local_telemetry(struct mesh_daemon *d, uint64_t now)
{
	int changed = 0;

	/* Uptime */
	FILE *uf = fopen("/proc/uptime", "r");

	if (uf) {
		double up = 0.0;

		if (fscanf(uf, "%lf", &up) == 1 && up >= 0.0)
			d->cl.uptime_s = (uint32_t)up;
		fclose(uf);
	}

	/* Own IPv4 from /run/w1700k-net/state.json (falling back to lan_ifaces[])
	 * unless pinned via --advertise-ip */
	if (!d->explicit_adv_ip) {
		uint32_t best_ip = 0;
		int parsed = select_ip_from_net_state(d, &best_ip);

		if (!parsed)
			best_ip = select_ip_from_lan_ifaces(d);

		if (best_ip != d->cl.own_ip) {
			d->cl.own_ip = best_ip;
			if (d->cl.is_leader)
				d->cl.leader_ip = best_ip;
			d->cl.state_json_dirty = 1;
			changed = 1;
		} else if (d->cl.is_leader && d->cl.leader_ip != d->cl.own_ip) {
			d->cl.leader_ip = d->cl.own_ip;
			d->cl.state_json_dirty = 1;
		}
	}

	/* Active radio service from /tmp/w1700k-state.json (clears to "idle" when absent/empty) */
	if (refresh_radio_state(d, now))
		changed = 1;

	/* Local GPS fix & RTCM3 base status from /run/w1700k-gpsview/status.json */
	if (refresh_local_gps_status(d))
		changed = 1;

	/* Local board temperature (millidegrees C -> C) unless explicitly overridden */
	if (!d->explicit_temp) {
		static const char *const tpaths[] = {
			"/sys/class/hwmon/hwmon0/temp1_input",
			"/sys/class/thermal/thermal_zone0/temp",
		};
		for (size_t i = 0; i < sizeof(tpaths) / sizeof(tpaths[0]); i++) {
			FILE *tf = fopen(tpaths[i], "r");

			if (!tf)
				continue;
			long mv = 0;

			if (fscanf(tf, "%ld", &mv) == 1) {
				long tc = (mv > 1000 || mv < -1000) ? (mv / 1000) : mv;

				if (tc >= -40 && tc <= 125) {
					d->cl.has_temp = 1;
					d->cl.temp_c = (int8_t)tc;
				}
				fclose(tf);
				break;
			}
			fclose(tf);
		}
	}
	return changed;
}

/* ---- Config & static peers parser ------------------------------------------------------------ */

static int add_static_peer_str(struct mesh_daemon *d, const char *spec)
{
	if (!spec || !spec[0] || d->static_peer_count >= MESH_MAX_STATIC_PEERS)
		return -1;
	char buf[64];

	snprintf(buf, sizeof(buf), "%s", spec);
	char *colon = strchr(buf, ':');
	uint16_t port = d->udp_port ? d->udp_port : MESH_UDP_PORT_DEFAULT;

	if (colon) {
		*colon = '\0';
		long p = strtol(colon + 1, NULL, 10);

		if (p <= 0 || p > 65535)
			return -1;
		port = (uint16_t)p;
	}
	uint32_t ip = 0;

	if (mesh_parse_ipv4(buf, &ip) != 0)
		return -1;
	d->static_peers[d->static_peer_count].ip = ip;
	d->static_peers[d->static_peer_count].port = port;
	d->static_peer_count++;
	return 0;
}

static void parse_peers_csv(struct mesh_daemon *d, const char *csv)
{
	if (!csv || !csv[0])
		return;
	char copy[512];

	snprintf(copy, sizeof(copy), "%s", csv);
	char *save = NULL;

	for (char *tok = strtok_r(copy, ", \t", &save); tok; tok = strtok_r(NULL, ", \t", &save))
		(void)add_static_peer_str(d, tok);
}

static void load_mesh_conf(struct mesh_daemon *d, const char *path)
{
	FILE *f = fopen(path, "r");

	if (!f)
		return;
	char line[256];

	while (fgets(line, sizeof(line), f)) {
		size_t n = strlen(line);

		while (n > 0 && isspace((unsigned char)line[n - 1]))
			line[--n] = '\0';
		char *p = line;

		while (*p && isspace((unsigned char)*p))
			p++;
		if (!*p || *p == '#')
			continue;
		char *eq = strchr(p, '=');

		if (!eq)
			continue;
		*eq = '\0';
		char *k = p;
		char *v = eq + 1;

		/* Strip optional quotes */
		size_t vn = strlen(v);

		if (vn >= 2 && ((v[0] == '"' && v[vn - 1] == '"') ||
				(v[0] == '\'' && v[vn - 1] == '\''))) {
			v[vn - 1] = '\0';
			v++;
		}
		if (strcmp(k, "MESH_TRUST") == 0) {
			if (strcmp(v, "open") == 0)
				d->cl.trust_mode = MESH_TRUST_OPEN;
			else if (strcmp(v, "paired") == 0)
				d->cl.trust_mode = MESH_TRUST_PAIRED;
		} else if (strcmp(k, "MESH_UDP_PORT") == 0) {
			long pv = strtol(v, NULL, 10);

			if (pv > 0 && pv <= 65535)
				d->udp_port = (uint16_t)pv;
		} else if (strcmp(k, "MESH_HTTP_PORT") == 0) {
			long pv = strtol(v, NULL, 10);

			if (pv >= 0 && pv <= 65535)
				d->http_port = (uint16_t)pv;
		} else if (strcmp(k, "MESH_ESB_RELAY_PORT") == 0) {
			long pv = strtol(v, NULL, 10);

			if (pv >= 0 && pv <= 65535)
				d->esb_tcp_port = (uint16_t)pv;
		} else if (strcmp(k, "MESH_ESB_HTTP_PORT") == 0) {
			long pv = strtol(v, NULL, 10);

			if (pv > 0 && pv <= 65535)
				d->esb_http_port = (uint16_t)pv;
		} else if (strcmp(k, "MESH_MCAST_ADDR") == 0 && v[0]) {
			snprintf(d->mcast_addr, sizeof(d->mcast_addr), "%s", v);
		} else if (strcmp(k, "MESH_PEERS") == 0 && v[0]) {
			parse_peers_csv(d, v);
		} else if (strcmp(k, "MESH_PRIO") == 0) {
			long pr = strtol(v, NULL, 10);

			if (pr >= 1 && pr <= 65535)
				d->cl.base_prio = (uint16_t)pr;
		} else if (strcmp(k, "MESH_ALIAS") == 0 && v[0]) {
			snprintf(d->cl.floating_alias, sizeof(d->cl.floating_alias), "%.32s", v);
		} else if (strcmp(k, "MESH_BEACON_MS") == 0) {
			long ms = strtol(v, NULL, 10);

			if (ms >= 100 && ms <= 60000)
				d->cl.beacon_ms = (uint32_t)ms;
		} else if (strcmp(k, "MESH_LEASE_MS") == 0) {
			long ms = strtol(v, NULL, 10);

			if (ms >= 300 && ms <= 300000)
				d->cl.lease_ms = (uint32_t)ms;
		}
	}
	fclose(f);
}

/* ---- UDP networking -------------------------------------------------------------------------- */

static int is_loopback_bind(const struct mesh_daemon *d)
{
	uint32_t ip = 0;

	if (!d || !d->udp_bind[0])
		return 0;
	if (mesh_parse_ipv4(d->udp_bind, &ip) != 0)
		return 0;
	return (ip & 0xff000000u) == 0x7f000000u;
}

static void log_mcast_error_once(struct mesh_daemon *d, const char *op, int err)
{
	if (!d || err == ENOPROTOOPT || d->mcast_err_logged)
		return;
	say("warning: multicast %s failed (%s); continuing with broadcast/unicast",
	    op, strerror(err));
	d->mcast_err_logged = 1;
}

static void set_sock_bufs(int fd, int sz)
{
	if (fd < 0 || sz <= 0)
		return;
#ifdef SO_RCVBUFFORCE
	if (setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &sz, sizeof(sz)) != 0)
#endif
		(void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
#ifdef SO_SNDBUFFORCE
	if (setsockopt(fd, SOL_SOCKET, SO_SNDBUFFORCE, &sz, sizeof(sz)) != 0)
#endif
		(void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz));
}

static int open_udp_socket(struct mesh_daemon *d)
{
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (fd < 0)
		return -1;
	int one = 1;

	set_sock_bufs(fd, ESB_SOCK_BUF_BYTES);
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
	setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif
	if (d->use_bcast)
		setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one));
	setsockopt(fd, IPPROTO_IP, IP_PKTINFO, &one, sizeof(one));

	struct sockaddr_in sa;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(d->udp_port);
	if (inet_pton(AF_INET, d->udp_bind, &sa.sin_addr) != 1)
		sa.sin_addr.s_addr = htonl(INADDR_ANY);

	if (bind(fd, (const struct sockaddr *)&sa, sizeof(sa)) != 0) {
		close(fd);
		return -1;
	}

	/* Read back bound port if ephemeral */
	socklen_t slen = sizeof(sa);

	if (getsockname(fd, (struct sockaddr *)&sa, &slen) == 0) {
		d->udp_port = ntohs(sa.sin_port);
		d->cl.mesh_port = d->udp_port;
	}

	if (d->use_mcast && d->mcast_ip != 0 && !is_loopback_bind(d)) {
		unsigned char ttl = 1;
		unsigned char loop = 1;

		if (setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl)) != 0)
			log_mcast_error_once(d, "IP_MULTICAST_TTL", errno);
		if (setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof(loop)) != 0)
			log_mcast_error_once(d, "IP_MULTICAST_LOOP", errno);
	}
	return fd;
}

static void send_udp_to(struct mesh_daemon *d, uint32_t ip, uint16_t port,
			const uint8_t raw[MESH_PACKET_SIZE])
{
	if (d->udp_fd < 0 || ip == 0 || port == 0)
		return;
	struct sockaddr_in dst;

	memset(&dst, 0, sizeof(dst));
	dst.sin_family = AF_INET;
	dst.sin_port = htons(port);
	dst.sin_addr.s_addr = htonl(ip);
	(void)sendto(d->udp_fd, raw, MESH_PACKET_SIZE, MSG_NOSIGNAL,
		     (const struct sockaddr *)&dst, sizeof(dst));
}

static int send_udp_if(struct mesh_daemon *d, int ifindex, uint32_t src_ip_be,
		       uint32_t dst_ip_ho, uint16_t port,
		       const uint8_t *raw, size_t raw_len)
{
	if (!d || d->udp_fd < 0 || ifindex <= 0 || dst_ip_ho == 0 || port == 0 ||
	    !raw || raw_len == 0)
		return -1;

	struct sockaddr_in sa;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(port);
	sa.sin_addr.s_addr = htonl(dst_ip_ho);

	struct iovec iov = { .iov_base = (void *)raw, .iov_len = raw_len };
	union {
		struct cmsghdr align;
		uint8_t buf[CMSG_SPACE(sizeof(struct in_pktinfo))];
	} ctrl;
	struct msghdr msg;

	memset(&msg, 0, sizeof(msg));
	memset(&ctrl, 0, sizeof(ctrl));
	msg.msg_name = &sa;
	msg.msg_namelen = sizeof(sa);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = ctrl.buf;
	msg.msg_controllen = sizeof(ctrl.buf);

	struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);

	cm->cmsg_level = IPPROTO_IP;
	cm->cmsg_type = IP_PKTINFO;
	cm->cmsg_len = CMSG_LEN(sizeof(struct in_pktinfo));

	struct in_pktinfo pi;

	memset(&pi, 0, sizeof(pi));
	pi.ipi_ifindex = ifindex;
	pi.ipi_spec_dst.s_addr = src_ip_be;
	memcpy(CMSG_DATA(cm), &pi, sizeof(pi));

	ssize_t n = sendmsg(d->udp_fd, &msg, MSG_NOSIGNAL);

	return (n == (ssize_t)raw_len) ? 0 : -1;
}

static int lan_ifaces_has_mcast_ifindex(const struct mesh_lan_iface *arr, int n, int ifindex)
{
	for (int i = 0; i < n; i++) {
		if (arr[i].ifindex == ifindex && (arr[i].flags & IFF_MULTICAST))
			return 1;
	}
	return 0;
}

static int lan_ifaces_was_mcast_joined(const struct mesh_lan_iface *arr, int n, int ifindex)
{
	for (int i = 0; i < n; i++) {
		if (arr[i].ifindex == ifindex && arr[i].mcast_joined)
			return 1;
	}
	return 0;
}

/* Enumerate all active non-loopback AF_INET interfaces (eth1, eth2, lan3, lan4, br-lan, ...),
 * maintain leak-free per-ifindex multicast memberships via struct ip_mreqn, sync local subnets
 * into d->cl for same-subnet open-trust checks, and return 1 if any new interface/IP appeared. */
static int refresh_lan_ifaces(struct mesh_daemon *d)
{
	if (!d || is_loopback_bind(d))
		return 0;

	struct ifaddrs *ifaddr = NULL;

	if (getifaddrs(&ifaddr) != 0 || !ifaddr)
		return 0;

	struct mesh_lan_iface next[MESH_MAX_LAN_IFACES];
	int next_count = 0;

	for (struct ifaddrs *ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
		if (!ifa->ifa_name || !ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET)
			continue;
		if (!(ifa->ifa_flags & IFF_UP) || (ifa->ifa_flags & IFF_LOOPBACK))
			continue;

		const struct sockaddr_in *sin = (const struct sockaddr_in *)ifa->ifa_addr;
		uint32_t ip_be = sin->sin_addr.s_addr;
		uint32_t ip_ho = ntohl(ip_be);

		if (!mesh_ipv4_is_valid_unicast(ip_ho) || (ip_ho & 0xff000000u) == 0x7f000000u)
			continue;

		int ifindex = (int)if_nametoindex(ifa->ifa_name);

		if (ifindex <= 0)
			continue;

		uint32_t mask_be = 0;

		if (ifa->ifa_netmask && ifa->ifa_netmask->sa_family == AF_INET)
			mask_be = ((const struct sockaddr_in *)ifa->ifa_netmask)->sin_addr.s_addr;
		uint32_t mask_ho = ntohl(mask_be);

		/* Compute subnet directed broadcast; skip /31, /32, and P2P links */
		uint32_t bcast_be = 0;

		if (!(ifa->ifa_flags & IFF_POINTOPOINT) &&
		    mask_ho != 0xfffffffeu && mask_ho != 0xffffffffu) {
			if ((ifa->ifa_flags & IFF_BROADCAST) &&
			    ifa->ifa_broadaddr && ifa->ifa_broadaddr->sa_family == AF_INET) {
				uint32_t b_be = ((const struct sockaddr_in *)ifa->ifa_broadaddr)->sin_addr.s_addr;
				uint32_t b_ho = ntohl(b_be);

				if (b_ho != 0 && b_ho != 0xffffffffu && b_ho != ip_ho)
					bcast_be = b_be;
			}
			if (bcast_be == 0 && mask_ho != 0)
				bcast_be = ip_be | ~mask_be;
		}

		int dup = 0;

		for (int j = 0; j < next_count; j++) {
			if (next[j].ifindex == ifindex && next[j].ip_be == ip_be) {
				dup = 1;
				break;
			}
		}
		if (dup || next_count >= MESH_MAX_LAN_IFACES)
			continue;

		struct mesh_lan_iface entry;

		memset(&entry, 0, sizeof(entry));
		entry.ifindex = ifindex;
		entry.ip_be = ip_be;
		entry.mask_be = mask_be;
		entry.bcast_be = bcast_be;
		entry.flags = ifa->ifa_flags;
		entry.mcast_joined = 0;

		/* Keep non-link-local primary IPs ahead of 169.254/16 aliases for the same ifindex */
		int is_ll = ((ip_ho & 0xffff0000u) == 0xa9fe0000u);
		int insert_at = next_count;

		if (!is_ll) {
			for (int j = 0; j < next_count; j++) {
				if (next[j].ifindex == ifindex &&
				    ((ntohl(next[j].ip_be) & 0xffff0000u) == 0xa9fe0000u)) {
					insert_at = j;
					break;
				}
			}
		}
		if (insert_at < next_count)
			memmove(&next[insert_at + 1], &next[insert_at],
				(size_t)(next_count - insert_at) * sizeof(next[0]));
		next[insert_at] = entry;
		next_count++;
	}
	freeifaddrs(ifaddr);

	/* Drop multicast memberships for removed ifindexes (deduplicated per ifindex) */
	if (d->udp_fd >= 0 && d->use_mcast && d->mcast_ip != 0) {
		int dropped[MESH_MAX_LAN_IFACES];
		int dropped_n = 0;

		for (int i = 0; i < d->lan_iface_count; i++) {
			const struct mesh_lan_iface *old = &d->lan_ifaces[i];

			if (!old->mcast_joined)
				continue;
			if (lan_ifaces_has_mcast_ifindex(next, next_count, old->ifindex))
				continue;
			int already = 0;

			for (int j = 0; j < dropped_n; j++) {
				if (dropped[j] == old->ifindex) {
					already = 1;
					break;
				}
			}
			if (already)
				continue;
			struct ip_mreqn mreq;

			memset(&mreq, 0, sizeof(mreq));
			mreq.imr_multiaddr.s_addr = htonl(d->mcast_ip);
			mreq.imr_address.s_addr = htonl(INADDR_ANY);
			mreq.imr_ifindex = old->ifindex;
			(void)setsockopt(d->udp_fd, IPPROTO_IP, IP_DROP_MEMBERSHIP,
					 &mreq, sizeof(mreq));
			if (dropped_n < MESH_MAX_LAN_IFACES)
				dropped[dropped_n++] = old->ifindex;
		}

		/* Join multicast only for newly appearing ifindexes via struct ip_mreqn */
		for (int i = 0; i < next_count; i++) {
			struct mesh_lan_iface *cur = &next[i];

			if (!(cur->flags & IFF_MULTICAST))
				continue;
			if (lan_ifaces_was_mcast_joined(d->lan_ifaces, d->lan_iface_count, cur->ifindex) ||
			    lan_ifaces_was_mcast_joined(next, i, cur->ifindex)) {
				cur->mcast_joined = 1;
				continue;
			}
			struct ip_mreqn mreq;

			memset(&mreq, 0, sizeof(mreq));
			mreq.imr_multiaddr.s_addr = htonl(d->mcast_ip);
			mreq.imr_address.s_addr = htonl(INADDR_ANY);
			mreq.imr_ifindex = cur->ifindex;
			if (setsockopt(d->udp_fd, IPPROTO_IP, IP_ADD_MEMBERSHIP,
				       &mreq, sizeof(mreq)) == 0 ||
			    errno == EADDRINUSE) {
				cur->mcast_joined = 1;
			} else {
				log_mcast_error_once(d, "IP_ADD_MEMBERSHIP", errno);
			}
		}
	}

	/* Detect whether any new (ifindex, ip_be) appeared (e.g., DHCP lease after slow PHY link-up) */
	int new_iface_or_ip = 0;

	for (int i = 0; i < next_count; i++) {
		int seen = 0;

		for (int j = 0; j < d->lan_iface_count; j++) {
			if (d->lan_ifaces[j].ifindex == next[i].ifindex &&
			    d->lan_ifaces[j].ip_be == next[i].ip_be) {
				seen = 1;
				break;
			}
		}
		if (!seen) {
			new_iface_or_ip = 1;
			break;
		}
	}

	if (next_count > 0)
		memcpy(d->lan_ifaces, next, (size_t)next_count * sizeof(next[0]));
	d->lan_iface_count = next_count;

	/* Sync active local LAN subnets into cluster state for open-trust same-subnet check */
	struct mesh_local_subnet subs[MESH_MAX_LAN_IFACES];
	int sub_count = 0;

	for (int i = 0; i < next_count; i++) {
		uint32_t mask_ho = ntohl(next[i].mask_be);

		if (mask_ho == 0 || mask_ho == 0xffffffffu)
			continue;
		subs[sub_count].ip = ntohl(next[i].ip_be);
		subs[sub_count].mask = mask_ho;
		sub_count++;
	}
	mesh_cluster_set_local_subnets(&d->cl, subs, sub_count);

	return new_iface_or_ip;
}

static void broadcast_packet(struct mesh_daemon *d, const struct mesh_packet *pkt)
{
	uint8_t raw[MESH_PACKET_SIZE];

	if (mesh_packet_encode(pkt, d->cl.has_key ? d->cl.key : NULL,
			       d->cl.has_key, raw) != 0)
		return;

	int mcast_sent_if[MESH_MAX_LAN_IFACES];
	int mcast_sent_n = 0;
	int lim_bcast_sent_if[MESH_MAX_LAN_IFACES];
	int lim_bcast_sent_n = 0;

	if (d->lan_iface_count > 0) {
		for (int i = 0; i < d->lan_iface_count; i++) {
			const struct mesh_lan_iface *lif = &d->lan_ifaces[i];

			/* 1. Per-interface Multicast via struct ip_mreqn (quiet on CONFIG_IP_MULTICAST=n) */
			if (d->use_mcast && d->mcast_ip != 0 && (lif->flags & IFF_MULTICAST)) {
				int already = 0;

				for (int j = 0; j < mcast_sent_n; j++) {
					if (mcast_sent_if[j] == lif->ifindex) {
						already = 1;
						break;
					}
				}
				if (!already) {
					struct ip_mreqn mreq;

					memset(&mreq, 0, sizeof(mreq));
					mreq.imr_ifindex = lif->ifindex;
					mreq.imr_address.s_addr = lif->ip_be;
					if (setsockopt(d->udp_fd, IPPROTO_IP, IP_MULTICAST_IF,
						       &mreq, sizeof(mreq)) == 0) {
						send_udp_to(d, d->mcast_ip, d->udp_port, raw);
					} else {
						log_mcast_error_once(d, "IP_MULTICAST_IF", errno);
					}
					if (mcast_sent_n < MESH_MAX_LAN_IFACES)
						mcast_sent_if[mcast_sent_n++] = lif->ifindex;
				}
			}

			/* 2. Per-interface Subnet Directed Broadcast via IP_PKTINFO */
			if (d->use_bcast && lif->bcast_be != 0) {
				(void)send_udp_if(d, lif->ifindex, lif->ip_be,
						  ntohl(lif->bcast_be), d->udp_port,
						  raw, sizeof(raw));
			}

			/* 3. Per-interface Limited Broadcast (255.255.255.255) via IP_PKTINFO */
			if (d->use_bcast && (lif->flags & IFF_BROADCAST)) {
				int already = 0;

				for (int j = 0; j < lim_bcast_sent_n; j++) {
					if (lim_bcast_sent_if[j] == lif->ifindex) {
						already = 1;
						break;
					}
				}
				if (!already) {
					(void)send_udp_if(d, lif->ifindex, lif->ip_be,
							  0xffffffffu, d->udp_port,
							  raw, sizeof(raw));
					if (lim_bcast_sent_n < MESH_MAX_LAN_IFACES)
						lim_bcast_sent_if[lim_bcast_sent_n++] = lif->ifindex;
				}
			}
		}
	} else if (d->use_mcast && d->mcast_ip != 0 && !is_loopback_bind(d)) {
		send_udp_to(d, d->mcast_ip, d->udp_port, raw);
	}

	for (int i = 0; i < d->static_peer_count; i++)
		send_udp_to(d, d->static_peers[i].ip, d->static_peers[i].port, raw);

	/* Also unicast to any discovered peer whose ip:port isn't already in static_peers */
	for (int i = 0; i < MESH_MAX_PEERS; i++) {
		const struct mesh_peer *p = &d->cl.peers[i];

		if (!p->in_use || !p->online || p->ip == 0 || p->mesh_port == 0)
			continue;
		int dup = 0;

		for (int j = 0; j < d->static_peer_count; j++) {
			if (d->static_peers[j].ip == p->ip &&
			    d->static_peers[j].port == p->mesh_port) {
				dup = 1;
				break;
			}
		}
		if (!dup)
			send_udp_to(d, p->ip, p->mesh_port, raw);
	}
}

static void send_beacon(struct mesh_daemon *d, uint64_t now)
{
	struct mesh_packet pkt;

	mesh_cluster_build_beacon(&d->cl, now, &pkt);
	broadcast_packet(d, &pkt);
	d->last_beacon_ms = now;
}

static void dispatch_pending_peer_roles(struct mesh_daemon *d, uint64_t now)
{
	if (!d->cl.is_leader || (!d->cl.has_key && d->cl.trust_mode != MESH_TRUST_OPEN))
		return;
	for (int i = 0; i < MESH_MAX_PEERS; i++) {
		struct mesh_peer *p = &d->cl.peers[i];

		if (!p->in_use || !p->paired || !p->online || !p->desired_role[0])
			continue;
		if (strcmp(p->assigned_role, p->desired_role) == 0) {
			p->desired_role[0] = '\0';
			continue;
		}
		if (p->desired_role_sent_ms == 0 || now >= p->desired_role_sent_ms + 1000u) {
			struct mesh_packet pkt;
			uint8_t raw[MESH_PACKET_SIZE];

			if (mesh_cluster_build_role_assign(&d->cl, p->node_id, p->desired_role, &pkt) == 0 &&
			    mesh_packet_encode(&pkt, d->cl.has_key ? d->cl.key : NULL,
					       d->cl.has_key, raw) == 0) {
				send_udp_to(d, p->ip, p->mesh_port ? p->mesh_port : d->udp_port, raw);
				p->desired_role_sent_ms = now;
			}
		}
	}
}

static void flush_runtime_files(struct mesh_daemon *d, uint64_t now);
static int compute_partition_plan(struct mesh_daemon *d, const char *role_filter,
				  struct mesh_partition_plan *out);
static void handle_esb_udp_rx(struct mesh_daemon *d, const uint8_t *buf, size_t len,
			      uint32_t src_ip, uint64_t now);
static void handle_radar_udp_rx(struct mesh_daemon *d, const uint8_t *buf, size_t len,
				uint32_t src_ip, uint64_t now);
static void handle_radar_mode_udp_rx(struct mesh_daemon *d, const uint8_t *buf, size_t len,
				     uint32_t src_ip, uint64_t now);
static void broadcast_radar_mode_udp(struct mesh_daemon *d);
static void handle_esb_div_udp_rx(struct mesh_daemon *d, const uint8_t *buf, size_t len,
				  uint32_t src_ip, uint64_t now);
static void broadcast_esb_div_udp(struct mesh_daemon *d);
static void handle_esb_focus_udp_rx(struct mesh_daemon *d, const uint8_t *buf, size_t len,
				    uint32_t src_ip, uint64_t now);
static void broadcast_esb_focus_udp(struct mesh_daemon *d);
static void flush_esb_udp_batch(struct mesh_daemon *d);

static void handle_udp_rx(struct mesh_daemon *d, uint64_t now)
{
	uint8_t buf[2048];

	for (int iter = 0; iter < 512; iter++) {
		struct sockaddr_in src;
		socklen_t slen = sizeof(src);
		ssize_t n = recvfrom(d->udp_fd, buf, sizeof(buf), 0,
				     (struct sockaddr *)&src, &slen);

		if (n <= 0)
			break;
		uint32_t src_ip = ntohl(src.sin_addr.s_addr);
		uint16_t src_port = ntohs(src.sin_port);

		if ((size_t)n >= 8u &&
		    buf[0] == 'W' && buf[1] == '1' && buf[2] == '7' && buf[3] == 'E' &&
		    ((size_t)n == MESH_ESB_UDP_SIZE || (size_t)n == MESH_ESB_UDP_V1_SIZE ||
		     (buf[4] == 3u &&
		      (size_t)n >= MESH_ESB_UDP_V3_HDR_SIZE + MESH_ESB_UDP_V3_ENTRY_HDR + MESH_HMAC_LEN &&
		      (size_t)n <= MESH_ESB_UDP_V3_MAX_SIZE))) {
			handle_esb_udp_rx(d, buf, (size_t)n, src_ip, now);
			continue;
		}
		if ((size_t)n == MESH_RADAR_UDP_SIZE &&
		    buf[0] == 'W' && buf[1] == '1' && buf[2] == '7' && buf[3] == 'R') {
			handle_radar_udp_rx(d, buf, (size_t)n, src_ip, now);
			continue;
		}
		if ((size_t)n == MESH_RADAR_MODE_UDP_SIZE &&
		    buf[0] == 'W' && buf[1] == '1' && buf[2] == '7' && buf[3] == 'M') {
			handle_radar_mode_udp_rx(d, buf, (size_t)n, src_ip, now);
			continue;
		}
		if ((size_t)n == MESH_ESB_DIV_UDP_SIZE &&
		    buf[0] == 'W' && buf[1] == '1' && buf[2] == '7' && buf[3] == 'D') {
			handle_esb_div_udp_rx(d, buf, (size_t)n, src_ip, now);
			continue;
		}
		if ((size_t)n == MESH_ESB_FOCUS_UDP_SIZE &&
		    buf[0] == 'W' && buf[1] == '1' && buf[2] == '7' && buf[3] == 'F') {
			handle_esb_focus_udp_rx(d, buf, (size_t)n, src_ip, now);
			continue;
		}
		if ((size_t)n != MESH_PACKET_SIZE && (size_t)n != MESH_PACKET_V1_SIZE)
			continue;
		int was_leader = d->cl.is_leader;
		int want_ack = 0;
		struct mesh_packet ack;

		(void)mesh_cluster_on_packet(&d->cl, buf, (size_t)n, src_ip, src_port,
					     now, &want_ack, &ack);
		if (was_leader != d->cl.is_leader)
			flush_esb_udp_batch(d);
		if (!was_leader && d->cl.is_leader)
			send_beacon(d, now);
		if (want_ack && (d->cl.has_key || d->cl.trust_mode == MESH_TRUST_OPEN)) {
			uint8_t raw_ack[MESH_PACKET_SIZE];

			if (mesh_packet_encode(&ack, d->cl.has_key ? d->cl.key : NULL,
					       d->cl.has_key, raw_ack) == 0)
				send_udp_to(d, src_ip, src_port, raw_ack);
		}
	}
}

/* ---- Non-blocking local role apply / rebalance job (fork/execv) ------------------------------ */

static void start_role_job(struct mesh_daemon *d, const char *role, int rebalance, uint64_t now)
{
	if (!role || !mesh_role_valid(role))
		return;
	if (!d->role_script[0] || access(d->role_script, X_OK) != 0)
		return;
	if (d->rjob.active)
		return;

	char prev_canon[MESH_ROLE_MAX] = "";
	char next_canon[MESH_ROLE_MAX] = "";
	int had_prev_part = svc_to_rebalance_target(d->cl.active_svc, prev_canon, sizeof(prev_canon));
	int has_next_part = svc_to_rebalance_target(role, next_canon, sizeof(next_canon));
	int svc_changed = (strcmp(d->cl.active_svc, role) != 0);

	/* Flush state.json synchronously BEFORE fork/exec so w1700k-mesh-slice immediately
	 * observes the updated partitions[] when inittab respawns the daemon. */
	if (!rebalance)
		snprintf(d->cl.active_svc, sizeof(d->cl.active_svc), "%s", role);
	if (strcmp(role, "idle") == 0) {
		d->role_grace_until_ms = 0;
		d->role_grace_svc[0] = '\0';
		memset(&d->applied_part, 0, sizeof(d->applied_part));
		d->pending_part_since_ms = 0;
	} else {
		d->role_grace_until_ms = now + d->role_grace_ms;
		snprintf(d->role_grace_svc, sizeof(d->role_grace_svc), "%s",
			 rebalance ? d->cl.active_svc : role);
	}
	d->cl.state_json_dirty = 1;
	flush_runtime_files(d, now);

	if (strcmp(role, "idle") != 0) {
		if (rebalance || !had_prev_part || !has_next_part ||
		    strcmp(prev_canon, next_canon) != 0) {
			const struct mesh_band_partition *bp =
				mesh_partition_find_node(&d->part_plan, d->cl.node_id);

			if (bp && has_next_part)
				part_sig_from_bp(bp, &d->applied_part);
			else
				memset(&d->applied_part, 0, sizeof(d->applied_part));
			d->pending_part_since_ms = 0;
		}
	}
	if (!rebalance && svc_changed)
		send_beacon(d, now);

	pid_t pid = fork();

	if (pid < 0)
		return;
	if (pid == 0) {
		setpgid(0, 0);
		signal(SIGPIPE, SIG_DFL);
		signal(SIGINT, SIG_DFL);
		signal(SIGTERM, SIG_DFL);
		int dn = open("/dev/null", O_RDWR);

		if (dn >= 0) {
			dup2(dn, STDIN_FILENO);
			dup2(dn, STDOUT_FILENO);
			dup2(dn, STDERR_FILENO);
			if (dn > 2)
				close(dn);
		}
		char *argv[4] = {
			d->role_script,
			rebalance ? "rebalance" : "apply-role",
			(char *)role,
			NULL
		};

		execv(d->role_script, argv);
		_exit(127);
	}
	(void)setpgid(pid, pid);
	d->rjob.active = 1;
	d->rjob.pid = pid;
	d->rjob.deadline_ms = now + ROLE_TIMEOUT_MS;
	snprintf(d->rjob.role, sizeof(d->rjob.role), "%s", role);
}

static void step_role_job(struct mesh_daemon *d, uint64_t now)
{
	if (!d->rjob.active) {
		if (d->cl.pending_role_apply) {
			char role[MESH_ROLE_MAX];

			snprintf(role, sizeof(role), "%s", d->cl.pending_role);
			d->cl.pending_role_apply = 0;
			start_role_job(d, role, 0, now);
		}
		return;
	}
	int st = 0;
	pid_t w = waitpid(d->rjob.pid, &st, WNOHANG);

	if (w == d->rjob.pid) {
		d->rjob.active = 0;
		d->rjob.pid = -1;
		if (strcmp(d->rjob.role, "idle") != 0 && d->role_grace_until_ms > 0)
			d->role_grace_until_ms = now + d->role_grace_ms;
	} else if (now >= d->rjob.deadline_ms) {
		kill(-d->rjob.pid, SIGKILL);
		while (waitpid(d->rjob.pid, &st, 0) < 0 && errno == EINTR)
			;
		d->rjob.active = 0;
		d->rjob.pid = -1;
	}
}

static void step_partition_rebalance(struct mesh_daemon *d, uint64_t now)
{
	if (!d->coord.policy.auto_partition) {
		d->pending_part_since_ms = 0;
		return;
	}
	if (!d->role_script[0] || access(d->role_script, X_OK) != 0)
		return;
	if (d->rjob.active || d->cl.pending_role_apply)
		return;

	char reb_svc[MESH_ROLE_MAX] = "";

	if (!svc_to_rebalance_target(d->cl.active_svc, reb_svc, sizeof(reb_svc))) {
		d->pending_part_since_ms = 0;
		return;
	}

	(void)compute_partition_plan(d, d->part_role_filter, &d->part_plan);
	const struct mesh_band_partition *bp =
		mesh_partition_find_node(&d->part_plan, d->cl.node_id);

	if (!bp) {
		d->pending_part_since_ms = 0;
		return;
	}

	struct local_part_sig cur;

	part_sig_from_bp(bp, &cur);
	if (!d->applied_part.valid || strcmp(d->applied_part.svc, cur.svc) != 0)
		part_sig_unpartitioned(cur.svc, &d->applied_part);

	if (part_sig_equal(&cur, &d->applied_part)) {
		d->applied_part = cur;
		d->pending_part_since_ms = 0;
		return;
	}

	/* Material slice change: debounce before restarting running daemon */
	if (d->pending_part_since_ms == 0 || !part_sig_equal(&cur, &d->pending_part)) {
		d->pending_part = cur;
		d->pending_part_since_ms = now ? now : 1u;
		return;
	}
	if (now < d->pending_part_since_ms + d->rebalance_debounce_ms)
		return;
	if (d->last_rebalance_ms > 0 && now < d->last_rebalance_ms + d->rebalance_cooldown_ms)
		return;

	d->pending_part_since_ms = 0;
	d->last_rebalance_ms = now ? now : 1u;
	start_role_job(d, reb_svc, 1, now);
}

/* ---- Local HTTP/1.1 JSON API ----------------------------------------------------------------- */

static int open_http_listener(struct mesh_daemon *d)
{
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (fd < 0)
		return -1;
	int one = 1;

	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	struct sockaddr_in sa;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(d->http_port);
	if (inet_pton(AF_INET, d->http_listen, &sa.sin_addr) != 1)
		sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	if (bind(fd, (const struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(fd, 16) != 0) {
		close(fd);
		return -1;
	}
	socklen_t slen = sizeof(sa);

	if (getsockname(fd, (struct sockaddr *)&sa, &slen) == 0)
		d->http_bound_port = ntohs(sa.sin_port);
	if (d->http_port_file[0]) {
		char pbuf[32];

		snprintf(pbuf, sizeof(pbuf), "%u\n", (unsigned)d->http_bound_port);
		(void)mesh_write_file_atomic(d->http_port_file, pbuf, 0644);
	}
	return fd;
}

static void close_http_cli(struct http_cli *c)
{
	if (c->fd >= 0)
		close(c->fd);
	if (c->req_dyn) {
		mesh_secure_zero(c->req_dyn, c->req_dyn_cap);
		free(c->req_dyn);
	}
	if (c->resp) {
		mesh_secure_zero(c->resp, c->resp_len);
		free(c->resp);
	}
	mesh_secure_zero(c->req, sizeof(c->req));
	memset(c, 0, sizeof(*c));
	c->fd = -1;
}

static void send_http_json(struct http_cli *c, int code, const char *status,
			   const char *body, size_t blen)
{
	char hdr[384];
	int hlen = snprintf(hdr, sizeof(hdr),
			    "HTTP/1.1 %d %s\r\n"
			    "Content-Type: application/json\r\n"
			    "Content-Length: %zu\r\n"
			    "Cache-Control: no-cache\r\n"
			    "Connection: close\r\n\r\n",
			    code, status, blen);

	if (hlen < 0 || (size_t)hlen >= sizeof(hdr)) {
		c->sending = 1;
		return;
	}
	uint8_t *buf = malloc((size_t)hlen + blen);

	if (!buf) {
		c->sending = 1;
		return;
	}
	memcpy(buf, hdr, (size_t)hlen);
	if (blen > 0)
		memcpy(buf + hlen, body, blen);
	free(c->resp);
	c->resp = buf;
	c->resp_len = (size_t)hlen + blen;
	c->resp_sent = 0;
	c->sending = 1;
}

static void send_http_json_str(struct http_cli *c, int code, const char *status, const char *body)
{
	send_http_json(c, code, status, body, body ? strlen(body) : 0);
}

static void sse_queue(struct http_cli *c, const char *data, size_t len)
{
	if (!c || !c->is_sse || c->fd < 0 || !data || len == 0)
		return;
	/* Never wipe an in-flight SSE buffer mid-event; drop new event on overflow */
	if (len > sizeof(c->sse_buf) || c->sse_len + len > sizeof(c->sse_buf))
		return;
	if (c->sse_len == 0)
		c->last_tx_ms = now_ms();
	memcpy(c->sse_buf + c->sse_len, data, len);
	c->sse_len += len;
}

static void sse_broadcast(struct mesh_daemon *d, const char *event_name, const char *json_data)
{
	if (!d || !event_name || !json_data)
		return;
	int any = 0;

	for (int i = 0; i < HTTP_CLIENTS_MAX; i++) {
		if (d->clients[i].fd >= 0 && d->clients[i].is_sse) {
			any = 1;
			break;
		}
	}
	if (!any)
		return;
	int n = snprintf(d->ext_buf, sizeof(d->ext_buf), "event: %s\ndata: %s\n\n",
			 event_name, json_data);

	if (n <= 0 || (size_t)n >= sizeof(d->ext_buf))
		return;
	for (int i = 0; i < HTTP_CLIENTS_MAX; i++) {
		if (d->clients[i].fd >= 0 && d->clients[i].is_sse)
			sse_queue(&d->clients[i], d->ext_buf, (size_t)n);
	}
}

static void start_sse_client(struct http_cli *c)
{
	static const char hdr[] =
		"HTTP/1.1 200 OK\r\n"
		"Content-Type: text/event-stream\r\n"
		"Cache-Control: no-cache\r\n"
		"Connection: keep-alive\r\n\r\n"
		": connected\n\n";

	c->is_sse = 1;
	c->sending = 0;
	c->sse_len = 0;
	c->last_tx_ms = now_ms();
	sse_queue(c, hdr, sizeof(hdr) - 1);
}

/* ---- Local Unix (/tmp/esb-mesh.sock) + Leader TCP (:57026) ESB merged PCAP relay ------------- */

static int esb_relay_client_count(const struct mesh_daemon *d)
{
	int n = 0;

	for (int i = 0; i < ESB_RELAY_CLIENTS_MAX; i++) {
		if (d->esb_cli_fds[i] >= 0)
			n++;
	}
	return n;
}

static int esb_relay_tcp_client_count(const struct mesh_daemon *d)
{
	int n = 0;

	for (int i = ESB_RELAY_UNIX_MAX; i < ESB_RELAY_CLIENTS_MAX; i++) {
		if (d->esb_cli_fds[i] >= 0)
			n++;
	}
	return n;
}

static void esb_relay_close_cli(struct mesh_daemon *d, int slot)
{
	if (!d || slot < 0 || slot >= ESB_RELAY_CLIENTS_MAX)
		return;
	if (d->esb_cli_fds[slot] >= 0) {
		close(d->esb_cli_fds[slot]);
		d->esb_cli_fds[slot] = -1;
	}
	d->esb_cli_stall_ms[slot] = 0;
	d->esb_cli_out_off[slot] = 0;
	d->esb_cli_out_len[slot] = 0;
}

static void esb_relay_unix_close(struct mesh_daemon *d)
{
	for (int i = 0; i < ESB_RELAY_UNIX_MAX; i++)
		esb_relay_close_cli(d, i);
	if (d->esb_sock_fd >= 0) {
		close(d->esb_sock_fd);
		d->esb_sock_fd = -1;
		if (d->esb_sock_path[0])
			unlink(d->esb_sock_path);
	}
}

static void esb_relay_tcp_close(struct mesh_daemon *d)
{
	for (int i = ESB_RELAY_UNIX_MAX; i < ESB_RELAY_CLIENTS_MAX; i++)
		esb_relay_close_cli(d, i);
	if (d->esb_tcp_fd >= 0) {
		close(d->esb_tcp_fd);
		d->esb_tcp_fd = -1;
	}
	d->esb_tcp_bound_port = 0;
}

static void esb_relay_close(struct mesh_daemon *d)
{
	esb_relay_unix_close(d);
	esb_relay_tcp_close(d);
}

static void esb_relay_open(struct mesh_daemon *d, const char *path)
{
	if (!d || !path || !path[0] || strlen(path) >= sizeof(d->esb_sock_path))
		return;
	if (d->esb_sock_fd >= 0 && strcmp(d->esb_sock_path, path) == 0)
		return;
	esb_relay_unix_close(d);

	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (fd < 0)
		return;
	struct sockaddr_un sun;

	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", path);
	unlink(path);
	mode_t old_um = umask(0077);
	int brc = bind(fd, (const struct sockaddr *)&sun, sizeof(sun));

	umask(old_um);
	if (brc != 0 || listen(fd, 4) != 0) {
		close(fd);
		return;
	}
	chmod(path, 0600);
	d->esb_sock_fd = fd;
	if (path != d->esb_sock_path)
		snprintf(d->esb_sock_path, sizeof(d->esb_sock_path), "%s", path);
}

static void esb_relay_tcp_open(struct mesh_daemon *d)
{
	if (!d || d->esb_tcp_port == 0)
		return;
	if (d->esb_tcp_fd >= 0)
		return;

	int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (fd < 0)
		return;
	int one = 1;

	(void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

	struct sockaddr_in sin;

	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_port = htons(d->esb_tcp_port);
	if (strcmp(d->udp_bind, "127.0.0.1") == 0)
		sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	else
		sin.sin_addr.s_addr = htonl(INADDR_ANY);

	if (bind(fd, (const struct sockaddr *)&sin, sizeof(sin)) != 0 ||
	    listen(fd, 8) != 0) {
		close(fd);
		return;
	}
	struct sockaddr_in bound;
	socklen_t blen = sizeof(bound);

	if (getsockname(fd, (struct sockaddr *)&bound, &blen) == 0)
		d->esb_tcp_bound_port = ntohs(bound.sin_port);
	else
		d->esb_tcp_bound_port = d->esb_tcp_port;
	d->esb_tcp_fd = fd;
}

static int compute_partition_plan(struct mesh_daemon *d, const char *role_filter,
				  struct mesh_partition_plan *out)
{
	struct mesh_radar_part_cfg rcfg = {
		.mode = d->geoloc.radar_mode,
		.band = d->geoloc.radar_target_band,
		.channel = d->geoloc.radar_target_channel,
	};

	return mesh_partition_compute_full(&d->cl, d->coord.policy.auto_partition,
					   role_filter, &rcfg, &d->esb_div, out);
}

static int esb_partition_is_multi(const struct mesh_daemon *d)
{
	if (!d || !d->part_plan.enabled)
		return 0;
	int esb_cnt = 0;

	for (int i = 0; i < d->part_plan.count; i++) {
		if (strcmp(d->part_plan.items[i].role, "esb") == 0 &&
		    d->part_plan.items[i].slot_count >= 2)
			esb_cnt++;
	}
	return esb_cnt >= 2;
}

static void format_merged_tcp_endpoint(const struct mesh_daemon *d, char *out, size_t cap)
{
	if (!out || cap == 0)
		return;
	out[0] = '\0';
	if (!d)
		return;
	char ip_s[20];

	if (d->cl.is_leader) {
		if (d->esb_tcp_fd >= 0 && d->esb_tcp_bound_port > 0 && d->cl.own_ip != 0) {
			mesh_format_ipv4(d->cl.own_ip, ip_s, sizeof(ip_s));
			snprintf(out, cap, "%s:%u", ip_s, (unsigned)d->esb_tcp_bound_port);
		}
		return;
	}
	if (esb_partition_is_multi(d) && d->cl.leader_ip != 0) {
		uint16_t port = d->leader_esb_relay_port ? d->leader_esb_relay_port : d->esb_tcp_port;

		if (port > 0) {
			mesh_format_ipv4(d->cl.leader_ip, ip_s, sizeof(ip_s));
			snprintf(out, cap, "%s:%u", ip_s, (unsigned)port);
		}
	}
}

static void esb_relay_sync(struct mesh_daemon *d)
{
	/* Expose explicit --esb-mesh-sock immediately (test/operator override), OR
	 * expose /tmp/esb-mesh.sock on leader ONLY when actively relaying a partitioned
	 * multi-node ESB cluster (never an empty dead socket). */
	uint64_t now = now_ms();
	int active_relay = (d->cl.is_leader && esb_partition_is_multi(d) &&
			    (d->esb_in_fd >= 0 ||
			     (d->esb_last_activity_ms > 0 &&
			      now <= d->esb_last_activity_ms + ESB_ACTIVE_WINDOW_MS)));

	if (d->explicit_esb_sock) {
		if (d->esb_sock_fd < 0 && d->esb_sock_path[0])
			esb_relay_open(d, d->esb_sock_path);
	} else if (active_relay) {
		if (d->esb_sock_fd < 0)
			esb_relay_open(d, "/tmp/esb-mesh.sock");
	} else if (d->esb_sock_fd >= 0) {
		esb_relay_unix_close(d);
		d->esb_sock_path[0] = '\0';
	}

	/* Read-only TCP merged ESB PCAP relay on leader while multi-node ESB is active
	 * (or when explicitly requested via --esb-relay-port on leader). */
	int want_tcp = (d->cl.is_leader && d->esb_tcp_port > 0 &&
			(active_relay || (d->explicit_esb_tcp_port &&
					  (esb_partition_is_multi(d) || d->explicit_esb_sock))));

	if (want_tcp) {
		if (d->esb_tcp_fd < 0)
			esb_relay_tcp_open(d);
	} else if (d->esb_tcp_fd >= 0) {
		esb_relay_tcp_close(d);
	}
}

static void esb_relay_accept_from(struct mesh_daemon *d, int listen_fd, int is_tcp)
{
	if (listen_fd < 0)
		return;
	int slot_lo = is_tcp ? ESB_RELAY_UNIX_MAX : 0;
	int slot_hi = is_tcp ? ESB_RELAY_CLIENTS_MAX : ESB_RELAY_UNIX_MAX;
	uint64_t now = now_ms();

	for (;;) {
		int fd = accept4(listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);

		if (fd < 0)
			return;
		int slot = -1;

		for (int i = slot_lo; i < slot_hi; i++) {
			if (d->esb_cli_fds[i] < 0) {
				slot = i;
				break;
			}
		}
		if (slot < 0) {
			close(fd);
			continue;
		}
		set_sock_bufs(fd, ESB_SOCK_BUF_BYTES);
		if (is_tcp) {
			int one = 1;

			(void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
			(void)setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
		}
		uint8_t gh[24];

		mesh_fed_esb_pcap_global_hdr(gh);
		ssize_t w = send(fd, gh, sizeof(gh), MSG_NOSIGNAL);

		d->esb_cli_out_off[slot] = 0;
		d->esb_cli_out_len[slot] = 0;
		d->esb_cli_stall_ms[slot] = 0;
		if (w == (ssize_t)sizeof(gh)) {
			d->esb_cli_fds[slot] = fd;
		} else if (w > 0 && w < (ssize_t)sizeof(gh)) {
			size_t rem = sizeof(gh) - (size_t)w;

			memcpy(d->esb_cli_out[slot], gh + w, rem);
			d->esb_cli_out_len[slot] = rem;
			d->esb_cli_stall_ms[slot] = now ? now : 1u;
			d->esb_cli_fds[slot] = fd;
		} else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
			memcpy(d->esb_cli_out[slot], gh, sizeof(gh));
			d->esb_cli_out_len[slot] = sizeof(gh);
			d->esb_cli_stall_ms[slot] = now ? now : 1u;
			d->esb_cli_fds[slot] = fd;
		} else {
			close(fd);
			continue;
		}
	}
}

static void esb_relay_accept(struct mesh_daemon *d)
{
	esb_relay_accept_from(d, d->esb_sock_fd, 0);
}

static void esb_relay_tcp_accept(struct mesh_daemon *d)
{
	esb_relay_accept_from(d, d->esb_tcp_fd, 1);
}

static void esb_relay_flush_cli(struct mesh_daemon *d, int slot, uint64_t now)
{
	if (!d || slot < 0 || slot >= ESB_RELAY_CLIENTS_MAX)
		return;
	int fd = d->esb_cli_fds[slot];

	if (fd < 0)
		return;
	uint64_t stall_lim = (slot >= ESB_RELAY_UNIX_MAX) ? ESB_RELAY_TCP_STALL_MS : ESB_RELAY_STALL_MS;

	while (d->esb_cli_out_len[slot] > 0) {
		ssize_t w = send(fd, d->esb_cli_out[slot] + d->esb_cli_out_off[slot],
				 d->esb_cli_out_len[slot], MSG_NOSIGNAL);

		if (w > 0) {
			d->esb_cli_out_off[slot] += (size_t)w;
			d->esb_cli_out_len[slot] -= (size_t)w;
			d->esb_cli_stall_ms[slot] = 0;
			if (d->esb_cli_out_len[slot] == 0)
				d->esb_cli_out_off[slot] = 0;
			continue;
		}
		if (w < 0 && errno == EINTR)
			continue;
		if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			if (d->esb_cli_stall_ms[slot] == 0)
				d->esb_cli_stall_ms[slot] = now ? now : 1u;
			else if (now >= d->esb_cli_stall_ms[slot] + stall_lim)
				esb_relay_close_cli(d, slot);
			return;
		}
		esb_relay_close_cli(d, slot);
		return;
	}
}

static void esb_relay_emit(struct mesh_daemon *d, const struct mesh_esb_pkt *pkt)
{
	if (!d || !pkt || (d->esb_sock_fd < 0 && d->esb_tcp_fd < 0))
		return;
	uint8_t rec[16 + 18 + MESH_ESB_PAYLOAD_MAX];
	int rlen = mesh_fed_esb_pcap_record(pkt, rec, sizeof(rec));

	if (rlen <= 0)
		return;
	d->fed.esb_relayed_out++;
	uint64_t now = now_ms();

	for (int i = 0; i < ESB_RELAY_CLIENTS_MAX; i++) {
		int fd = d->esb_cli_fds[i];

		if (fd < 0)
			continue;
		uint64_t stall_lim = (i >= ESB_RELAY_UNIX_MAX) ? ESB_RELAY_TCP_STALL_MS : ESB_RELAY_STALL_MS;

		if (d->esb_cli_out_len[i] > 0) {
			esb_relay_flush_cli(d, i, now);
			fd = d->esb_cli_fds[i];
			if (fd < 0)
				continue;
		}
		if (d->esb_cli_out_len[i] == 0) {
			ssize_t w = send(fd, rec, (size_t)rlen, MSG_NOSIGNAL);

			if (w == (ssize_t)rlen) {
				d->esb_cli_stall_ms[i] = 0;
				continue;
			}
			if (w > 0 && w < (ssize_t)rlen) {
				/* Preserve PCAP record framing: buffer unsent tail for POLLOUT drain */
				size_t rem = (size_t)rlen - (size_t)w;

				memcpy(d->esb_cli_out[i], rec + w, rem);
				d->esb_cli_out_off[i] = 0;
				d->esb_cli_out_len[i] = rem;
				d->esb_cli_stall_ms[i] = now ? now : 1u;
				continue;
			}
			if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
				memcpy(d->esb_cli_out[i], rec, (size_t)rlen);
				d->esb_cli_out_off[i] = 0;
				d->esb_cli_out_len[i] = (size_t)rlen;
				if (d->esb_cli_stall_ms[i] == 0)
					d->esb_cli_stall_ms[i] = now ? now : 1u;
				continue;
			}
			esb_relay_close_cli(d, i);
			continue;
		}
		/* Backlog active: compact if needed and queue whole record without breaking framing */
		size_t off = d->esb_cli_out_off[i];
		size_t len = d->esb_cli_out_len[i];

		if (off > 0 && off + len + (size_t)rlen > ESB_RELAY_OUTBUF_CAP) {
			memmove(d->esb_cli_out[i], d->esb_cli_out[i] + off, len);
			d->esb_cli_out_off[i] = 0;
			off = 0;
		}
		if (off + len + (size_t)rlen <= ESB_RELAY_OUTBUF_CAP) {
			memcpy(d->esb_cli_out[i] + off + len, rec, (size_t)rlen);
			d->esb_cli_out_len[i] = len + (size_t)rlen;
		} else if (i >= ESB_RELAY_UNIX_MAX ||
			   (d->esb_cli_stall_ms[i] > 0 &&
			    now >= d->esb_cli_stall_ms[i] + stall_lim)) {
			/* Evict overflowed slow TCP client (or stalled Unix client) without stalling meshd */
			esb_relay_close_cli(d, i);
		}
	}
}

/* ---- Local /tmp/esb.sock PCAP client + authenticated UDP ESB & Radar telemetry --------------- */

static uint16_t mesh_get_le16(const uint8_t *p)
{
	return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t mesh_get_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void mesh_put_be32_u(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)((v >> 16) & 0xffu);
	p[2] = (uint8_t)((v >> 8) & 0xffu);
	p[3] = (uint8_t)(v & 0xffu);
}

static uint32_t mesh_get_be32_u(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void mesh_put_f32_be(uint8_t *p, float v)
{
	uint32_t u = 0;

	memcpy(&u, &v, sizeof(u));
	mesh_put_be32_u(p, u);
}

static float mesh_get_f32_be(const uint8_t *p)
{
	uint32_t u = mesh_get_be32_u(p);
	float v = 0.0f;

	memcpy(&v, &u, sizeof(v));
	return v;
}

static void send_udp_raw(struct mesh_daemon *d, uint32_t ip, uint16_t port,
			 const uint8_t *raw, size_t len)
{
	if (d->udp_fd < 0 || ip == 0 || port == 0 || !raw || len == 0)
		return;
	struct sockaddr_in dst;

	memset(&dst, 0, sizeof(dst));
	dst.sin_family = AF_INET;
	dst.sin_port = htons(port);
	dst.sin_addr.s_addr = htonl(ip);
	(void)sendto(d->udp_fd, raw, len, MSG_NOSIGNAL,
		     (const struct sockaddr *)&dst, sizeof(dst));
}

static int f64_to_f32_safe(double v, float *out)
{
	if (!out || !isfinite(v) || fabs(v) > (double)FLT_MAX)
		return 0;
	*out = (float)v;
	return 1;
}

static struct mesh_peer *verify_peer_udp_auth(struct mesh_daemon *d,
					      const char *node_id,
					      uint32_t src_ip,
					      uint8_t flags,
					      const uint8_t *raw,
					      size_t auth_len,
					      const uint8_t *hmac_ptr)
{
	if (!d || !node_id || !mesh_node_id_valid(node_id))
		return NULL;
	struct mesh_peer *peer = NULL;

	for (int i = 0; i < MESH_MAX_PEERS; i++) {
		struct mesh_peer *p = &d->cl.peers[i];

		if (p->in_use && p->paired && p->online &&
		    strcmp(p->node_id, node_id) == 0) {
			peer = p;
			break;
		}
	}
	if (!peer)
		return NULL;
	if (peer->ip == 0 || peer->ip != src_ip)
		return NULL;

	int need_hmac = (d->cl.trust_mode == MESH_TRUST_PAIRED || peer->hmac_authed);

	if (need_hmac) {
		if (!d->cl.has_key || !(flags & MESH_FLAG_AUTH))
			return NULL;
		uint8_t exp[MESH_HMAC_LEN];

		mesh_hmac_sha256(d->cl.key, MESH_KEY_LEN, raw, auth_len, exp);
		int diff = mesh_ct_memcmp(exp, hmac_ptr, MESH_HMAC_LEN);

		mesh_secure_zero(exp, sizeof(exp));
		if (diff != 0)
			return NULL;
	} else {
		if (!(flags & MESH_FLAG_OPEN_TRUST))
			return NULL;
	}
	return peer;
}

static void esb_tx_batch_reset(struct mesh_daemon *d)
{
	if (!d)
		return;
	d->esb_tx_count = 0;
	d->esb_tx_body_len = 0;
	d->esb_tx_first_ms = 0;
	d->esb_tx_leader_ip = 0;
	d->esb_tx_leader_port = 0;
}

static void flush_esb_udp_batch(struct mesh_daemon *d)
{
	if (!d || d->esb_tx_count == 0)
		return;
	if (d->cl.is_leader || d->esb_tx_leader_ip == 0 || d->esb_tx_leader_port == 0 ||
	    d->esb_tx_body_len > MESH_ESB_UDP_V3_MAX_BODY) {
		esb_tx_batch_reset(d);
		return;
	}
	uint8_t *frame = d->esb_tx_batch;
	size_t body_len = d->esb_tx_body_len;

	memset(frame, 0, MESH_ESB_UDP_V3_HDR_SIZE);
	frame[0] = 'W';
	frame[1] = '1';
	frame[2] = '7';
	frame[3] = 'E';
	frame[4] = 3u;
	uint8_t fl = (d->cl.trust_mode == MESH_TRUST_OPEN) ? MESH_FLAG_OPEN_TRUST : 0u;

	if (d->cl.has_key)
		fl |= MESH_FLAG_AUTH;
	frame[5] = fl;
	frame[6] = d->esb_tx_count;
	frame[7] = 0u;
	size_t nlen = strnlen(d->cl.node_id, 8);

	memcpy(frame + 8, d->cl.node_id, nlen);
	uint64_t seq = ++d->esb_udp_seq;

	mesh_put_be32_u(frame + 16, (uint32_t)(seq >> 32));
	mesh_put_be32_u(frame + 20, (uint32_t)(seq & 0xffffffffu));
	frame[24] = (uint8_t)(body_len >> 8);
	frame[25] = (uint8_t)(body_len & 0xffu);
	frame[26] = 0u;
	frame[27] = 0u;

	size_t auth_len = MESH_ESB_UDP_V3_HDR_SIZE + body_len;

	if (d->cl.has_key)
		mesh_hmac_sha256(d->cl.key, MESH_KEY_LEN, frame, auth_len, frame + auth_len);
	else
		memset(frame + auth_len, 0, MESH_HMAC_LEN);

	send_udp_raw(d, d->esb_tx_leader_ip, d->esb_tx_leader_port,
		     frame, auth_len + MESH_HMAC_LEN);
	d->fed.esb_relayed_out += (uint64_t)d->esb_tx_count;
	d->esb_batches_tx++;
	esb_tx_batch_reset(d);
}

static void esb_in_close(struct mesh_daemon *d, uint64_t now)
{
	flush_esb_udp_batch(d);
	if (d->esb_in_fd >= 0) {
		close(d->esb_in_fd);
		d->esb_in_fd = -1;
	}
	d->esb_in_hdr_done = 0;
	d->esb_in_len = 0;
	d->esb_in_next_conn_ms = now + 500u;
}

static void queue_esb_udp_to_leader(struct mesh_daemon *d, const struct mesh_esb_pkt *pkt, uint64_t now)
{
	if (!d || !pkt || d->cl.is_leader || !d->cl.leader_id[0]) {
		esb_tx_batch_reset(d);
		return;
	}
	const struct mesh_peer *leader = NULL;

	for (int i = 0; i < MESH_MAX_PEERS; i++) {
		const struct mesh_peer *p = &d->cl.peers[i];

		if (p->in_use && p->paired && p->online &&
		    strcmp(p->node_id, d->cl.leader_id) == 0) {
			leader = p;
			break;
		}
	}
	if (!leader || leader->ip == 0) {
		esb_tx_batch_reset(d);
		return;
	}
	uint16_t dport = leader->mesh_port ? leader->mesh_port : d->udp_port;
	uint8_t addr_b[5] = { 0 };
	size_t alen = strlen(pkt->addr_hex) / 2u;

	if (alen < 2u || alen > 5u)
		return;
	if (mesh_hex_decode(pkt->addr_hex, addr_b, alen) != 0)
		return;
	uint8_t plen = pkt->payload_len <= MESH_ESB_PAYLOAD_MAX ? pkt->payload_len : MESH_ESB_PAYLOAD_MAX;
	size_t elen = MESH_ESB_UDP_V3_ENTRY_HDR + (size_t)plen;

	if (d->esb_tx_count > 0 &&
	    (leader->ip != d->esb_tx_leader_ip || dport != d->esb_tx_leader_port ||
	     d->esb_tx_count >= MESH_ESB_UDP_V3_MAX_PKTS ||
	     d->esb_tx_body_len + elen > MESH_ESB_UDP_V3_MAX_BODY)) {
		flush_esb_udp_batch(d);
	}
	if (d->esb_tx_count == 0) {
		d->esb_tx_leader_ip = leader->ip;
		d->esb_tx_leader_port = dport;
		d->esb_tx_first_ms = now;
	}

	uint8_t *ent = d->esb_tx_batch + MESH_ESB_UDP_V3_HDR_SIZE + d->esb_tx_body_len;

	ent[0] = pkt->channel;
	ent[1] = pkt->pid;
	ent[2] = (uint8_t)alen;
	ent[3] = plen;
	memcpy(ent + 4, addr_b, 5);
	ent[9] = (uint8_t)pkt->rssi_dbm;
	ent[10] = pkt->flags;
	ent[11] = pkt->rate_code <= 2u ? pkt->rate_code : 2u;
	ent[12] = (uint8_t)(pkt->crc & 0xffu);
	ent[13] = (uint8_t)(pkt->crc >> 8);
	mesh_put_be32_u(ent + 14, (uint32_t)(pkt->rf_ts_us >> 32));
	mesh_put_be32_u(ent + 18, (uint32_t)(pkt->rf_ts_us & 0xffffffffu));
	if (plen > 0)
		memcpy(ent + 22, pkt->payload, plen);

	d->esb_tx_body_len += elen;
	d->esb_tx_count++;

	if (d->esb_tx_count >= MESH_ESB_UDP_V3_MAX_PKTS ||
	    d->esb_tx_body_len + MESH_ESB_UDP_V3_ENTRY_HDR > MESH_ESB_UDP_V3_MAX_BODY) {
		flush_esb_udp_batch(d);
	}
}

static void flush_runtime_files(struct mesh_daemon *d, uint64_t now);
static int compute_partition_plan(struct mesh_daemon *d, const char *role_filter,
				  struct mesh_partition_plan *out);

static void handle_esb_udp_v3_rx(struct mesh_daemon *d, const uint8_t *buf, size_t len,
				 uint32_t src_ip, uint64_t now)
{
	if (!d || !buf || buf[4] != 3u ||
	    len < MESH_ESB_UDP_V3_HDR_SIZE + MESH_ESB_UDP_V3_ENTRY_HDR + MESH_HMAC_LEN ||
	    len > MESH_ESB_UDP_V3_MAX_SIZE)
		return;
	uint8_t count = buf[6];
	size_t body_len = (size_t)(((uint16_t)buf[24] << 8) | (uint16_t)buf[25]);

	if (count == 0u || count > MESH_ESB_UDP_V3_MAX_PKTS ||
	    body_len > MESH_ESB_UDP_V3_MAX_BODY ||
	    MESH_ESB_UDP_V3_HDR_SIZE + body_len + MESH_HMAC_LEN != len)
		return;

	char nid[MESH_NODE_ID_MAX];
	size_t n = 0;

	while (n < 8u && buf[8 + n] != '\0') {
		nid[n] = (char)buf[8 + n];
		n++;
	}
	nid[n] = '\0';

	size_t auth_len = MESH_ESB_UDP_V3_HDR_SIZE + body_len;
	struct mesh_peer *peer = verify_peer_udp_auth(d, nid, src_ip, buf[5],
						      buf, auth_len, buf + auth_len);

	if (!peer)
		return;
	uint64_t seq = ((uint64_t)mesh_get_be32_u(buf + 16) << 32) |
		       (uint64_t)mesh_get_be32_u(buf + 20);

	if (mesh_replay_check(&peer->esb_replay, seq) != 0)
		return;

	/* Pass 1: strict size_t structural validation of every entry before ingest */
	const uint8_t *body = buf + MESH_ESB_UDP_V3_HDR_SIZE;
	size_t off = 0;

	for (uint8_t k = 0; k < count; k++) {
		if (off + MESH_ESB_UDP_V3_ENTRY_HDR > body_len)
			return;
		uint8_t ch = body[off + 0];
		uint8_t alen = body[off + 2];
		uint8_t plen = body[off + 3];

		if (ch > 125u || alen < 2u || alen > 5u || plen > MESH_ESB_PAYLOAD_MAX)
			return;
		if (off + MESH_ESB_UDP_V3_ENTRY_HDR + (size_t)plen > body_len)
			return;
		off += MESH_ESB_UDP_V3_ENTRY_HDR + (size_t)plen;
	}
	if (off != body_len)
		return;

	if (now > peer->last_seen_ms)
		peer->last_seen_ms = now;
	if (!d->cl.is_leader)
		return;
	d->esb_last_activity_ms = now;
	d->esb_batches_rx++;
	if (d->esb_sock_fd < 0)
		esb_relay_sync(d);

	/* Pass 2: ingest & relay each validated ESB packet */
	off = 0;
	for (uint8_t k = 0; k < count; k++) {
		const uint8_t *ent = body + off;
		uint8_t alen = ent[2];
		uint8_t plen = ent[3];
		struct mesh_esb_pkt pkt;

		memset(&pkt, 0, sizeof(pkt));
		snprintf(pkt.node_id, sizeof(pkt.node_id), "%s", nid);
		mesh_hex_encode(ent + 4, alen, pkt.addr_hex, sizeof(pkt.addr_hex));
		for (char *p = pkt.addr_hex; *p; p++)
			*p = (char)toupper((unsigned char)*p);
		pkt.channel = ent[0];
		pkt.pid = ent[1];
		pkt.rssi_dbm = (int8_t)ent[9];
		pkt.flags = ent[10];
		pkt.rate_code = ent[11] <= 2u ? ent[11] : 2u;
		pkt.crc = mesh_get_le16(ent + 12);
		pkt.rf_ts_us = ((uint64_t)mesh_get_be32_u(ent + 14) << 32) |
			       (uint64_t)mesh_get_be32_u(ent + 18);
		pkt.payload_len = plen;
		if (plen > 0)
			memcpy(pkt.payload, ent + 22, plen);
		pkt.ts_ms = now;

		struct mesh_esb_pkt best;
		int rc = mesh_fed_ingest_esb_ex(&d->fed, &pkt, 0, &best);

		if (rc == 1)
			esb_relay_emit(d, &best);
		off += MESH_ESB_UDP_V3_ENTRY_HDR + (size_t)plen;
	}
}

static void handle_esb_udp_rx(struct mesh_daemon *d, const uint8_t *buf, size_t len,
			      uint32_t src_ip, uint64_t now)
{
	if (!d || !buf || len < 8u)
		return;
	if (buf[4] == 3u) {
		handle_esb_udp_v3_rx(d, buf, len, src_ip, now);
		return;
	}
	size_t auth_len = 0;
	uint64_t rf_ts_us = 0;

	if (len == MESH_ESB_UDP_SIZE && buf[4] == 2u) {
		auth_len = 76u;
		rf_ts_us = ((uint64_t)mesh_get_be32_u(buf + 68) << 32) |
			   (uint64_t)mesh_get_be32_u(buf + 72);
	} else if (len == MESH_ESB_UDP_V1_SIZE && buf[4] == 1u) {
		auth_len = 68u;
	} else {
		return;
	}
	char nid[MESH_NODE_ID_MAX];
	size_t n = 0;

	while (n < 8u && buf[8 + n] != '\0') {
		nid[n] = (char)buf[8 + n];
		n++;
	}
	nid[n] = '\0';

	struct mesh_peer *peer = verify_peer_udp_auth(d, nid, src_ip, buf[5],
						      buf, auth_len, buf + auth_len);

	if (!peer)
		return;
	uint64_t seq = ((uint64_t)mesh_get_be32_u(buf + 28) << 32) |
		       (uint64_t)mesh_get_be32_u(buf + 32);

	if (mesh_replay_check(&peer->esb_replay, seq) != 0)
		return;

	uint8_t channel = buf[6];
	uint8_t pid = buf[7];
	uint8_t alen = buf[21];
	uint8_t plen = buf[25];

	if (channel > 125u || alen < 2u || alen > 5u || plen > MESH_ESB_PAYLOAD_MAX)
		return;
	if (now > peer->last_seen_ms)
		peer->last_seen_ms = now;

	struct mesh_esb_pkt pkt;

	memset(&pkt, 0, sizeof(pkt));
	snprintf(pkt.node_id, sizeof(pkt.node_id), "%s", nid);
	mesh_hex_encode(buf + 16, alen, pkt.addr_hex, sizeof(pkt.addr_hex));
	for (char *p = pkt.addr_hex; *p; p++)
		*p = (char)toupper((unsigned char)*p);
	pkt.channel = channel;
	pkt.pid = pid;
	pkt.rssi_dbm = (int8_t)buf[22];
	pkt.flags = buf[23];
	pkt.rate_code = buf[24] <= 2u ? buf[24] : 2u;
	pkt.crc = mesh_get_le16(buf + 26);
	pkt.payload_len = plen;
	if (plen > 0)
		memcpy(pkt.payload, buf + 36, plen);
	pkt.ts_ms = now;
	pkt.rf_ts_us = rf_ts_us;

	if (!d->cl.is_leader)
		return;
	d->esb_last_activity_ms = now;
	if (d->esb_sock_fd < 0)
		esb_relay_sync(d);

	struct mesh_esb_pkt best;
	int rc = mesh_fed_ingest_esb_ex(&d->fed, &pkt, 0, &best);

	if (rc == 1)
		esb_relay_emit(d, &best);
}

static void esb_in_step(struct mesh_daemon *d, uint64_t now)
{
	if (!d || !d->esb_in_sock_path[0] || !esb_partition_is_multi(d)) {
		if (d && d->esb_in_fd >= 0)
			esb_in_close(d, now);
		return;
	}
	if (d->esb_in_fd >= 0)
		return;
	if (now < d->esb_in_next_conn_ms)
		return;

	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (fd < 0) {
		d->esb_in_next_conn_ms = now + 1000u;
		return;
	}
	set_sock_bufs(fd, ESB_SOCK_BUF_BYTES);
	struct sockaddr_un sun;

	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", d->esb_in_sock_path);
	int rc = connect(fd, (const struct sockaddr *)&sun, sizeof(sun));

	if (rc == 0 || (rc < 0 && errno == EINPROGRESS)) {
		d->esb_in_fd = fd;
		d->esb_in_hdr_done = 0;
		d->esb_in_len = 0;
		if (d->cl.is_leader)
			esb_relay_sync(d);
	} else {
		close(fd);
		d->esb_in_next_conn_ms = now + 500u;
	}
}

static void esb_in_on_readable(struct mesh_daemon *d, uint64_t now)
{
	if (!d || d->esb_in_fd < 0)
		return;
	for (int iter = 0; iter < 16; iter++) {
		if (d->esb_in_len < sizeof(d->esb_in_buf)) {
			ssize_t n = recv(d->esb_in_fd, d->esb_in_buf + d->esb_in_len,
					 sizeof(d->esb_in_buf) - d->esb_in_len, MSG_DONTWAIT);

			if (n > 0) {
				d->esb_in_len += (size_t)n;
			} else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
				esb_in_close(d, now);
				return;
			} else if (d->esb_in_len == 0) {
				break;
			}
		}

		size_t pos = 0;
		int progressed = 0;

		if (!d->esb_in_hdr_done) {
			if (d->esb_in_len < 24u)
				break;
			uint32_t magic = mesh_get_le32(d->esb_in_buf);
			uint32_t dlt = mesh_get_le32(d->esb_in_buf + 20);

			if (magic != 0xa1b2c3d4u || dlt != 147u) {
				esb_in_close(d, now);
				return;
			}
			pos = 24u;
			d->esb_in_hdr_done = 1;
			progressed = 1;
		}

		while (d->esb_in_len - pos >= 16u) {
			const uint8_t *rec = d->esb_in_buf + pos;
			uint32_t ts_sec = mesh_get_le32(rec + 0);
			uint32_t ts_usec = mesh_get_le32(rec + 4);
			uint32_t incl = mesh_get_le32(rec + 8);

			if (incl < 18u || incl > 18u + MESH_ESB_PAYLOAD_MAX) {
				esb_in_close(d, now);
				return;
			}
			size_t rec_len = 16u + (size_t)incl;

			if (d->esb_in_len - pos < rec_len)
				break;

			if (ts_usec >= 1000000u)
				ts_usec = 999999u;
			uint64_t rf_ts_us = (ts_sec > 0u || ts_usec > 0u)
					    ? ((uint64_t)ts_sec * 1000000ull + (uint64_t)ts_usec)
					    : 0ull;

			const uint8_t *h = rec + 16;
			uint8_t ver = h[0];
			uint8_t ch = h[1];
			uint8_t alen = h[2];
			uint8_t fl = h[3];
			uint8_t pid = h[4];
			int8_t rssi = (int8_t)h[5];
			uint8_t rate = h[7];
			uint16_t crc = mesh_get_le16(h + 8);
			uint16_t plen_hdr = mesh_get_le16(h + 10);
			size_t avail_pay = (size_t)incl - 18u;
			size_t plen = plen_hdr < avail_pay ? (size_t)plen_hdr : avail_pay;

			if (plen > MESH_ESB_PAYLOAD_MAX)
				plen = MESH_ESB_PAYLOAD_MAX;

			if (ver == 1u && ch <= 125u && alen >= 2u && alen <= 5u) {
				struct mesh_esb_pkt pkt;

				memset(&pkt, 0, sizeof(pkt));
				snprintf(pkt.node_id, sizeof(pkt.node_id), "%s", d->cl.node_id);
				mesh_hex_encode(h + 12, alen, pkt.addr_hex, sizeof(pkt.addr_hex));
				for (char *p = pkt.addr_hex; *p; p++)
					*p = (char)toupper((unsigned char)*p);
				pkt.channel = ch;
				pkt.pid = pid;
				pkt.crc = crc;
				pkt.rssi_dbm = rssi;
				pkt.flags = fl;
				pkt.rate_code = rate <= 2u ? rate : 2u;
				pkt.payload_len = (uint8_t)plen;
				if (plen > 0)
					memcpy(pkt.payload, h + 18, plen);
				pkt.ts_ms = now;
				pkt.rf_ts_us = rf_ts_us;

				d->esb_last_activity_ms = now;
				if (d->cl.is_leader) {
					if (d->esb_sock_fd < 0)
						esb_relay_sync(d);
					struct mesh_esb_pkt best;
					int rc = mesh_fed_ingest_esb_ex(&d->fed, &pkt, 1, &best);

					if (rc == 1)
						esb_relay_emit(d, &best);
				} else {
					(void)mesh_fed_ingest_esb_ex(&d->fed, &pkt, 1, NULL);
					queue_esb_udp_to_leader(d, &pkt, now);
				}
			}

			pos += rec_len;
			progressed = 1;
		}
		if (pos > 0) {
			d->esb_in_len -= pos;
			if (d->esb_in_len > 0)
				memmove(d->esb_in_buf, d->esb_in_buf + pos, d->esb_in_len);
		}
		if (!progressed)
			break;
	}
}

static void broadcast_radar_obs_udp(struct mesh_daemon *d, const struct mesh_radar_obs *obs)
{
	if (!d || !obs)
		return;
	uint8_t frame[MESH_RADAR_UDP_SIZE];

	memset(frame, 0, sizeof(frame));
	frame[0] = 'W';
	frame[1] = '1';
	frame[2] = '7';
	frame[3] = 'R';
	frame[4] = 1u;
	uint8_t fl = (d->cl.trust_mode == MESH_TRUST_OPEN) ? MESH_FLAG_OPEN_TRUST : 0u;

	if (d->cl.has_key)
		fl |= MESH_FLAG_AUTH;
	int valid_pos = obs->has_pos && isfinite(obs->lat) && isfinite(obs->lon) &&
			obs->lat >= -90.0 && obs->lat <= 90.0 &&
			obs->lon >= -180.0 && obs->lon <= 180.0;

	if (obs->aoa_valid)
		fl |= (1u << 4);
	if (obs->mirror_ambiguous)
		fl |= (1u << 5);
	if (valid_pos)
		fl |= (1u << 6);
	frame[5] = fl;
	frame[6] = (uint8_t)(obs->band & 0xff);
	frame[7] = (uint8_t)(obs->channel & 0xff);
	size_t nlen = strnlen(obs->node_id, 8);

	memcpy(frame + 8, obs->node_id, nlen);
	size_t slen = strnlen(obs->state, 16);

	memcpy(frame + 16, obs->state, slen);
	mesh_put_f32_be(frame + 32, obs->doppler_hz);
	mesh_put_f32_be(frame + 36, obs->vel_mps);
	mesh_put_f32_be(frame + 40, obs->score);
	mesh_put_f32_be(frame + 44, obs->range_m);
	mesh_put_f32_be(frame + 48, obs->bearing_deg);
	mesh_put_f32_be(frame + 52, obs->aoa_conf);
	int32_t lat_e6 = valid_pos ? (int32_t)(obs->lat * 1e6 + (obs->lat >= 0.0 ? 0.5 : -0.5)) : 0;
	int32_t lon_e6 = valid_pos ? (int32_t)(obs->lon * 1e6 + (obs->lon >= 0.0 ? 0.5 : -0.5)) : 0;

	mesh_put_be32_u(frame + 56, (uint32_t)lat_e6);
	mesh_put_be32_u(frame + 60, (uint32_t)lon_e6);
	uint64_t seq = ++d->radar_udp_seq;

	mesh_put_be32_u(frame + 64, (uint32_t)(seq >> 32));
	mesh_put_be32_u(frame + 68, (uint32_t)(seq & 0xffffffffu));
	if (d->cl.has_key)
		mesh_hmac_sha256(d->cl.key, MESH_KEY_LEN, frame, 72u, frame + 72u);

	for (int i = 0; i < MESH_MAX_PEERS; i++) {
		const struct mesh_peer *p = &d->cl.peers[i];

		if (!p->in_use || !p->paired || !p->online || p->ip == 0)
			continue;
		send_udp_raw(d, p->ip, p->mesh_port ? p->mesh_port : d->udp_port,
			     frame, sizeof(frame));
	}
}

static void handle_radar_udp_rx(struct mesh_daemon *d, const uint8_t *buf, size_t len,
				uint32_t src_ip, uint64_t now)
{
	if (!d || !buf || len != MESH_RADAR_UDP_SIZE || buf[4] != 1u)
		return;
	char nid[MESH_NODE_ID_MAX];
	size_t n = 0;

	while (n < 8u && buf[8 + n] != '\0') {
		nid[n] = (char)buf[8 + n];
		n++;
	}
	nid[n] = '\0';

	struct mesh_peer *peer = verify_peer_udp_auth(d, nid, src_ip, buf[5], buf, 72u, buf + 72u);

	if (!peer)
		return;
	uint64_t seq = ((uint64_t)mesh_get_be32_u(buf + 64) << 32) |
		       (uint64_t)mesh_get_be32_u(buf + 68);

	if (mesh_replay_check(&peer->radar_replay, seq) != 0)
		return;
	if (now > peer->last_seen_ms)
		peer->last_seen_ms = now;

	struct mesh_radar_obs obs;

	memset(&obs, 0, sizeof(obs));
	snprintf(obs.node_id, sizeof(obs.node_id), "%s", nid);
	obs.band = (int)buf[6];
	obs.channel = (int)buf[7];
	size_t sl = 0;

	while (sl < 16u && buf[16 + sl] != '\0' && buf[16 + sl] >= 0x20u && buf[16 + sl] < 0x7fu) {
		obs.state[sl] = (char)buf[16 + sl];
		sl++;
	}
	obs.state[sl] = '\0';
	obs.doppler_hz = mesh_get_f32_be(buf + 32);
	obs.vel_mps = mesh_get_f32_be(buf + 36);
	obs.score = mesh_get_f32_be(buf + 40);
	obs.range_m = mesh_get_f32_be(buf + 44);
	obs.bearing_deg = mesh_get_f32_be(buf + 48);
	obs.aoa_conf = mesh_get_f32_be(buf + 52);
	obs.aoa_valid = (buf[5] & (1u << 4)) ? 1 : 0;
	obs.mirror_ambiguous = (buf[5] & (1u << 5)) ? 1 : 0;
	if (buf[5] & (1u << 6)) {
		obs.has_pos = 1;
		obs.lat = (double)(int32_t)mesh_get_be32_u(buf + 56) / 1e6;
		obs.lon = (double)(int32_t)mesh_get_be32_u(buf + 60) / 1e6;
	}
	obs.ts_ms = now;
	(void)mesh_geoloc_ingest_radar(&d->geoloc, &d->cl, &obs);
}

static void broadcast_radar_mode_udp(struct mesh_daemon *d)
{
	if (!d || !d->cl.is_leader)
		return;
	uint8_t frame[MESH_RADAR_MODE_UDP_SIZE];

	memset(frame, 0, sizeof(frame));
	frame[0] = 'W';
	frame[1] = '1';
	frame[2] = '7';
	frame[3] = 'M';
	frame[4] = 1u;
	uint8_t fl = (d->cl.trust_mode == MESH_TRUST_OPEN) ? MESH_FLAG_OPEN_TRUST : 0u;

	if (d->cl.has_key)
		fl |= MESH_FLAG_AUTH;
	frame[5] = fl;
	frame[6] = (d->geoloc.radar_mode == MESH_RADAR_MODE_MULTISTATIC) ? 1u : 0u;
	frame[7] = (uint8_t)(d->geoloc.radar_target_band & 0xff);
	size_t nlen = strnlen(d->cl.node_id, 8);

	memcpy(frame + 8, d->cl.node_id, nlen);
	frame[16] = (uint8_t)(d->geoloc.radar_target_channel & 0xff);
	mesh_put_be32_u(frame + 20, (uint32_t)(d->cl.epoch & 0xffffffffu));
	uint64_t seq = ++d->rmode_udp_seq;

	mesh_put_be32_u(frame + 24, (uint32_t)(seq >> 32));
	mesh_put_be32_u(frame + 28, (uint32_t)(seq & 0xffffffffu));
	if (d->cl.has_key)
		mesh_hmac_sha256(d->cl.key, MESH_KEY_LEN, frame, 32u, frame + 32u);

	for (int i = 0; i < MESH_MAX_PEERS; i++) {
		const struct mesh_peer *p = &d->cl.peers[i];

		if (!p->in_use || !p->paired || !p->online || p->ip == 0)
			continue;
		send_udp_raw(d, p->ip, p->mesh_port ? p->mesh_port : d->udp_port,
			     frame, sizeof(frame));
	}
}

static void handle_radar_mode_udp_rx(struct mesh_daemon *d, const uint8_t *buf, size_t len,
				     uint32_t src_ip, uint64_t now)
{
	if (!d || !buf || len != MESH_RADAR_MODE_UDP_SIZE || buf[4] != 1u)
		return;
	if (d->cl.is_leader)
		return;
	char nid[MESH_NODE_ID_MAX];
	size_t n = 0;

	while (n < 8u && buf[8 + n] != '\0') {
		nid[n] = (char)buf[8 + n];
		n++;
	}
	nid[n] = '\0';

	struct mesh_peer *peer = verify_peer_udp_auth(d, nid, src_ip, buf[5],
						      buf, 32u, buf + 32u);

	if (!peer || !d->cl.leader_id[0] || strcmp(peer->node_id, d->cl.leader_id) != 0)
		return;
	uint32_t pkt_epoch = mesh_get_be32_u(buf + 20);

	if (pkt_epoch != (uint32_t)(d->cl.epoch & 0xffffffffu))
		return;
	uint64_t seq = ((uint64_t)mesh_get_be32_u(buf + 24) << 32) |
		       (uint64_t)mesh_get_be32_u(buf + 28);

	if (mesh_replay_check(&peer->rmode_replay, seq) != 0)
		return;
	if (buf[6] > 1u || buf[7] > 2u || buf[16] < 1u || buf[16] > 233u)
		return;
	if (now > peer->last_seen_ms)
		peer->last_seen_ms = now;

	enum mesh_radar_part_mode rm = (buf[6] == 1u) ? MESH_RADAR_MODE_MULTISTATIC :
							MESH_RADAR_MODE_DUAL_BAND;
	int band = (int)buf[7];
	int ch = (int)buf[16];

	if (d->geoloc.radar_mode == rm &&
	    d->geoloc.radar_target_band == band &&
	    d->geoloc.radar_target_channel == ch)
		return;
	if (mesh_geoloc_set_radar_mode(&d->geoloc, rm, band, ch) == 0) {
		(void)compute_partition_plan(d, d->part_role_filter, &d->part_plan);
		d->cl.state_json_dirty = 1;
		flush_runtime_files(d, now);
	}
}

static void broadcast_esb_div_udp(struct mesh_daemon *d)
{
	if (!d || !d->cl.is_leader)
		return;
	uint8_t frame[MESH_ESB_DIV_UDP_SIZE];

	memset(frame, 0, sizeof(frame));
	frame[0] = 'W';
	frame[1] = '1';
	frame[2] = '7';
	frame[3] = 'D';
	frame[4] = 1u;
	uint8_t fl = (d->cl.trust_mode == MESH_TRUST_OPEN) ? MESH_FLAG_OPEN_TRUST : 0u;

	if (d->cl.has_key)
		fl |= MESH_FLAG_AUTH;
	frame[5] = fl;
	frame[6] = d->esb_div.enabled ? 1u : 0u;
	frame[7] = (uint8_t)(d->esb_div.chan_start & 0xff);
	size_t nlen = strnlen(d->cl.node_id, 8);

	memcpy(frame + 8, d->cl.node_id, nlen);
	frame[16] = (uint8_t)(d->esb_div.chan_end & 0xff);
	uint16_t lo_u = (uint16_t)(d->esb_div.lo_mhz & 0xffff);
	uint16_t flt_u = (uint16_t)(d->esb_div.filter_mhz & 0xffff);

	frame[18] = (uint8_t)(lo_u >> 8);
	frame[19] = (uint8_t)(lo_u & 0xffu);
	frame[20] = (uint8_t)(flt_u >> 8);
	frame[21] = (uint8_t)(flt_u & 0xffu);
	size_t alen = strnlen(d->esb_div.target_addr, 10);

	if (alen > 0)
		memcpy(frame + 22, d->esb_div.target_addr, alen);
	mesh_put_be32_u(frame + 36, (uint32_t)(d->cl.epoch & 0xffffffffu));
	uint64_t seq = ++d->esb_div_udp_seq;

	mesh_put_be32_u(frame + 40, (uint32_t)(seq >> 32));
	mesh_put_be32_u(frame + 44, (uint32_t)(seq & 0xffffffffu));
	if (d->cl.has_key)
		mesh_hmac_sha256(d->cl.key, MESH_KEY_LEN, frame, 48u, frame + 48u);

	for (int i = 0; i < MESH_MAX_PEERS; i++) {
		const struct mesh_peer *p = &d->cl.peers[i];

		if (!p->in_use || !p->paired || !p->online || p->ip == 0)
			continue;
		send_udp_raw(d, p->ip, p->mesh_port ? p->mesh_port : d->udp_port,
			     frame, sizeof(frame));
	}
}

static void handle_esb_div_udp_rx(struct mesh_daemon *d, const uint8_t *buf, size_t len,
				  uint32_t src_ip, uint64_t now)
{
	if (!d || !buf || len != MESH_ESB_DIV_UDP_SIZE || buf[4] != 1u)
		return;
	if (d->cl.is_leader)
		return;
	char nid[MESH_NODE_ID_MAX];
	size_t n = 0;

	while (n < 8u && buf[8 + n] != '\0') {
		nid[n] = (char)buf[8 + n];
		n++;
	}
	nid[n] = '\0';

	struct mesh_peer *peer = verify_peer_udp_auth(d, nid, src_ip, buf[5],
						      buf, 48u, buf + 48u);

	if (!peer || !d->cl.leader_id[0] || strcmp(peer->node_id, d->cl.leader_id) != 0)
		return;
	uint32_t pkt_epoch = mesh_get_be32_u(buf + 36);

	if (pkt_epoch != (uint32_t)(d->cl.epoch & 0xffffffffu))
		return;
	uint64_t seq = ((uint64_t)mesh_get_be32_u(buf + 40) << 32) |
		       (uint64_t)mesh_get_be32_u(buf + 44);

	if (mesh_replay_check(&peer->esb_div_replay, seq) != 0)
		return;
	if (buf[6] > 1u)
		return;
	if (now > peer->last_seen_ms)
		peer->last_seen_ms = now;

	struct mesh_esb_diversity_cfg cfg;

	memset(&cfg, 0, sizeof(cfg));
	if (buf[6] == 1u) {
		cfg.enabled = 1;
		cfg.chan_start = (int)buf[7];
		cfg.chan_end = (int)buf[16];
		cfg.lo_mhz = (int)(((uint16_t)buf[18] << 8) | (uint16_t)buf[19]);
		cfg.filter_mhz = (int)(((uint16_t)buf[20] << 8) | (uint16_t)buf[21]);
		size_t a = 0;

		while (a < 10u && buf[22 + a] != '\0') {
			cfg.target_addr[a] = (char)tolower((unsigned char)buf[22 + a]);
			a++;
		}
		cfg.target_addr[a] = '\0';
		if (mesh_esb_diversity_valid(&cfg) != 0)
			return;
	}

	if (d->esb_div.enabled == cfg.enabled &&
	    d->esb_div.lo_mhz == cfg.lo_mhz &&
	    d->esb_div.filter_mhz == cfg.filter_mhz &&
	    d->esb_div.chan_start == cfg.chan_start &&
	    d->esb_div.chan_end == cfg.chan_end &&
	    strcmp(d->esb_div.target_addr, cfg.target_addr) == 0)
		return;

	d->esb_div = cfg;
	(void)compute_partition_plan(d, d->part_role_filter, &d->part_plan);
	d->cl.state_json_dirty = 1;
	flush_runtime_files(d, now);
}

static int format_esb_diversity_json(struct mesh_daemon *d, int include_plan,
				     char *buf, size_t cap)
{
	if (!d || !buf || cap < 128)
		return -1;
	int n;

	if (!include_plan) {
		n = snprintf(buf, cap,
			     "{\"enabled\":%s,\"lo_mhz\":%d,\"filter_mhz\":%d,"
			     "\"chan_start\":%d,\"chan_end\":%d,\"target_addr\":\"%s\"}",
			     d->esb_div.enabled ? "true" : "false",
			     d->esb_div.lo_mhz, d->esb_div.filter_mhz,
			     d->esb_div.chan_start, d->esb_div.chan_end,
			     d->esb_div.target_addr);
		return (n > 0 && (size_t)n < cap) ? n : -1;
	}

	struct mesh_partition_plan plan;

	(void)compute_partition_plan(d, "esb", &plan);
	n = snprintf(buf, cap,
		     "{\"ok\":true,\"enabled\":%s,\"lo_mhz\":%d,\"filter_mhz\":%d,"
		     "\"chan_start\":%d,\"chan_end\":%d,\"target_addr\":\"%s\",\"partitions\":",
		     d->esb_div.enabled ? "true" : "false",
		     d->esb_div.lo_mhz, d->esb_div.filter_mhz,
		     d->esb_div.chan_start, d->esb_div.chan_end,
		     d->esb_div.target_addr);
	if (n <= 0 || (size_t)n >= cap)
		return -1;
	size_t pos = (size_t)n;
	int alen = mesh_partition_format_array_json(&plan, buf + pos, cap - pos);

	if (alen < 0 || pos + (size_t)alen + 3 > cap)
		return -1;
	pos += (size_t)alen;
	buf[pos++] = '}';
	buf[pos++] = '\n';
	buf[pos] = '\0';
	return (int)pos;
}

/* ---- Fleet-wide ESB Focus Sync (W17F UDP + non-blocking local /api/control POST) ------------- */

#define ESB_CH_HI_MASK ((1ull << 62) - 1ull)

static int esb_focus_addr_valid(const char *s, char norm[12])
{
	if (!norm)
		return -1;
	if (!s || !s[0]) {
		norm[0] = '\0';
		return 0;
	}
	size_t len = strlen(s);

	if (len < 2u || len > 10u || (len & 1u) != 0u)
		return -1;
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];

		if (!isxdigit(c))
			return -1;
		norm[i] = (char)tolower(c);
	}
	norm[len] = '\0';
	return 0;
}

static int esb_focus_parse_channels_str(const char *spec, uint64_t *lo_out, uint64_t *hi_out)
{
	uint64_t lo = 0, hi = 0;

	if (!lo_out || !hi_out)
		return -1;
	if (!spec || !spec[0]) {
		*lo_out = 0;
		*hi_out = 0;
		return 0;
	}
	const char *p = spec;

	while (*p) {
		if (!isdigit((unsigned char)*p))
			return -1;
		char *end = NULL;
		long a = strtol(p, &end, 10), b = a;

		if (end == p || a < 0 || a > 125)
			return -1;
		p = end;
		if (*p == '-') {
			p++;
			if (!isdigit((unsigned char)*p))
				return -1;
			b = strtol(p, &end, 10);
			if (end == p || b < a || b > 125)
				return -1;
			p = end;
		}
		for (long c = a; c <= b; c++) {
			if (c < 64)
				lo |= 1ull << (unsigned)c;
			else
				hi |= 1ull << (unsigned)(c - 64);
		}
		if (*p == ',') {
			if (!p[1])
				return -1;
			p++;
		} else if (*p) {
			return -1;
		}
	}
	*lo_out = lo;
	*hi_out = hi & ESB_CH_HI_MASK;
	return 0;
}

static int esb_focus_parse_channels_arr(const char *arr, uint64_t *lo_out, uint64_t *hi_out)
{
	if (!arr || *arr != '[' || !lo_out || !hi_out)
		return -1;
	uint64_t lo = 0, hi = 0;
	const char *p = arr + 1;

	while (*p) {
		while (*p && isspace((unsigned char)*p))
			p++;
		if (*p == ']') {
			*lo_out = lo;
			*hi_out = hi & ESB_CH_HI_MASK;
			return 0;
		}
		if (!isdigit((unsigned char)*p))
			return -1;
		char *end = NULL;
		long c = strtol(p, &end, 10);

		if (end == p || c < 0 || c > 125)
			return -1;
		if (c < 64)
			lo |= 1ull << (unsigned)c;
		else
			hi |= 1ull << (unsigned)(c - 64);
		p = end;
		while (*p && isspace((unsigned char)*p))
			p++;
		if (*p == ',') {
			p++;
			continue;
		}
		if (*p == ']') {
			*lo_out = lo;
			*hi_out = hi & ESB_CH_HI_MASK;
			return 0;
		}
		return -1;
	}
	return -1;
}

static void esb_focus_format_channels_range(uint64_t lo, uint64_t hi, char *out, size_t cap)
{
	if (!out || cap == 0)
		return;
	out[0] = '\0';
	hi &= ESB_CH_HI_MASK;
	size_t pos = 0;
	int first = 1;
	int c = 0;

	while (c <= 125) {
		int set = (c < 64) ? (int)((lo >> c) & 1ull) : (int)((hi >> (c - 64)) & 1ull);

		if (!set) {
			c++;
			continue;
		}
		int s = c;

		while (c + 1 <= 125) {
			int nc = c + 1;
			int nset = (nc < 64) ? (int)((lo >> nc) & 1ull) : (int)((hi >> (nc - 64)) & 1ull);

			if (!nset)
				break;
			c = nc;
		}
		int n;

		if (s == c)
			n = snprintf(out + pos, cap - pos, "%s%d", first ? "" : ",", s);
		else
			n = snprintf(out + pos, cap - pos, "%s%d-%d", first ? "" : ",", s, c);
		if (n <= 0 || pos + (size_t)n >= cap)
			break;
		pos += (size_t)n;
		first = 0;
		c++;
	}
}

static int esb_focus_same_target(const struct mesh_esb_focus *a, const struct mesh_esb_focus *b)
{
	if (!a || !b)
		return 0;
	if (!a->active && !b->active)
		return 1;
	return a->active == b->active &&
	       strcmp(a->target_addr, b->target_addr) == 0 &&
	       a->ch_lo == b->ch_lo &&
	       (a->ch_hi & ESB_CH_HI_MASK) == (b->ch_hi & ESB_CH_HI_MASK);
}

static int format_esb_focus_json(const struct mesh_esb_focus *f, int include_ok,
				 char *buf, size_t cap)
{
	if (!f || !buf || cap < 128)
		return -1;
	int n = snprintf(buf, cap,
			 "%s\"active\":%s,\"gen\":%u,\"origin\":\"%.15s\","
			 "\"target_addr\":\"%.10s\",\"lo_khz\":%u,\"filter_mhz\":%u,\"channels\":[",
			 include_ok ? "{\"ok\":true," : "{",
			 f->active ? "true" : "false",
			 (unsigned)f->gen,
			 f->origin_id,
			 f->target_addr,
			 (unsigned)f->lo_khz,
			 (unsigned)f->filter_mhz);

	if (n <= 0 || (size_t)n >= cap)
		return -1;
	size_t pos = (size_t)n;
	int first = 1;

	if (f->active) {
		uint64_t lo = f->ch_lo;
		uint64_t hi = f->ch_hi & ESB_CH_HI_MASK;

		for (int c = 0; c <= 125; c++) {
			int set = (c < 64) ? (int)((lo >> c) & 1ull) : (int)((hi >> (c - 64)) & 1ull);

			if (!set)
				continue;
			int r = snprintf(buf + pos, cap - pos, "%s%d", first ? "" : ",", c);

			if (r <= 0 || pos + (size_t)r >= cap)
				return -1;
			pos += (size_t)r;
			first = 0;
		}
	}
	if (pos + (include_ok ? 4u : 3u) > cap)
		return -1;
	buf[pos++] = ']';
	buf[pos++] = '}';
	if (include_ok)
		buf[pos++] = '\n';
	buf[pos] = '\0';
	return (int)pos;
}

static void esb_ctrl_close(struct mesh_daemon *d)
{
	if (!d)
		return;
	if (d->esb_ctrl.fd >= 0) {
		close(d->esb_ctrl.fd);
		d->esb_ctrl.fd = -1;
	}
	d->esb_ctrl.state = ESB_CTRL_IDLE;
	d->esb_ctrl.req_len = 0;
	d->esb_ctrl.req_sent = 0;
	d->esb_ctrl.resp_len = 0;
	d->esb_ctrl.inflight_gen = 0;
}

static void esb_ctrl_start(struct mesh_daemon *d, uint64_t now)
{
	if (!d || d->esb_ctrl.fd >= 0 || d->esb_ctrl.desired_gen == 0 ||
	    d->esb_ctrl.applied_gen == d->esb_ctrl.desired_gen ||
	    d->esb_http_port == 0)
		return;

	size_t blen = strlen(d->esb_ctrl.desired_body);
	int rlen = snprintf(d->esb_ctrl.req_buf, sizeof(d->esb_ctrl.req_buf),
			    "POST /api/control HTTP/1.1\r\n"
			    "Host: 127.0.0.1:%u\r\n"
			    "Content-Type: application/json\r\n"
			    "Connection: close\r\n"
			    "Content-Length: %zu\r\n"
			    "\r\n%s",
			    (unsigned)d->esb_http_port, blen, d->esb_ctrl.desired_body);

	if (rlen <= 0 || (size_t)rlen >= sizeof(d->esb_ctrl.req_buf)) {
		d->esb_ctrl.retry_after_ms = now + ESB_CTRL_RETRY_COOLDOWN_MS;
		return;
	}

	int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (fd < 0) {
		d->esb_ctrl.retry_after_ms = now + ESB_CTRL_RETRY_COOLDOWN_MS;
		return;
	}
	struct sockaddr_in sin;

	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_port = htons(d->esb_http_port);
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

	int rc = connect(fd, (const struct sockaddr *)&sin, sizeof(sin));

	if (rc < 0 && errno != EINPROGRESS) {
		close(fd);
		d->esb_ctrl.retry_after_ms = now + ESB_CTRL_RETRY_COOLDOWN_MS;
		return;
	}
	d->esb_ctrl.fd = fd;
	d->esb_ctrl.state = (rc == 0) ? ESB_CTRL_WRITING : ESB_CTRL_CONNECTING;
	d->esb_ctrl.start_ms = now;
	d->esb_ctrl.req_len = (size_t)rlen;
	d->esb_ctrl.req_sent = 0;
	d->esb_ctrl.resp_len = 0;
	d->esb_ctrl.inflight_gen = d->esb_ctrl.desired_gen;
}

static void esb_ctrl_on_event(struct mesh_daemon *d, short revents, uint64_t now)
{
	if (!d || d->esb_ctrl.fd < 0)
		return;
	struct esb_ctrl_http *c = &d->esb_ctrl;

	if (c->state == ESB_CTRL_CONNECTING) {
		int so_err = 0;
		socklen_t sl = sizeof(so_err);

		if (getsockopt(c->fd, SOL_SOCKET, SO_ERROR, &so_err, &sl) != 0 || so_err != 0) {
			esb_ctrl_close(d);
			c->retry_after_ms = now + ESB_CTRL_RETRY_COOLDOWN_MS;
			return;
		}
		c->state = ESB_CTRL_WRITING;
	}

	if (c->state == ESB_CTRL_WRITING) {
		while (c->req_sent < c->req_len) {
			ssize_t w = send(c->fd, c->req_buf + c->req_sent,
					 c->req_len - c->req_sent, MSG_NOSIGNAL);

			if (w > 0) {
				c->req_sent += (size_t)w;
				continue;
			}
			if (w < 0 && errno == EINTR)
				continue;
			if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
				return;
			esb_ctrl_close(d);
			c->retry_after_ms = now + ESB_CTRL_RETRY_COOLDOWN_MS;
			return;
		}
		c->state = ESB_CTRL_READING;
	}

	if (c->state == ESB_CTRL_READING && (revents & (POLLIN | POLLHUP | POLLERR))) {
		for (;;) {
			if (c->resp_len + 1 >= sizeof(c->resp_buf))
				break;
			ssize_t r = recv(c->fd, c->resp_buf + c->resp_len,
					 sizeof(c->resp_buf) - 1 - c->resp_len, MSG_DONTWAIT);

			if (r > 0) {
				c->resp_len += (size_t)r;
				c->resp_buf[c->resp_len] = '\0';
				if (strstr(c->resp_buf, "\r\n\r\n") != NULL)
					break;
				continue;
			}
			if (r == 0)
				break;
			if (errno == EINTR)
				continue;
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				return;
			esb_ctrl_close(d);
			c->retry_after_ms = now + ESB_CTRL_RETRY_COOLDOWN_MS;
			return;
		}
		int ok_2xx = (c->resp_len >= 12u &&
			      strncmp(c->resp_buf, "HTTP/1.", 7) == 0 &&
			      c->resp_buf[8] == ' ' && c->resp_buf[9] == '2');
		uint32_t done_gen = c->inflight_gen;

		esb_ctrl_close(d);
		if (ok_2xx) {
			c->applied_gen = done_gen;
			c->retry_after_ms = 0;
		} else {
			c->retry_after_ms = now + ESB_CTRL_RETRY_COOLDOWN_MS;
		}
	}
}

static void esb_ctrl_step(struct mesh_daemon *d, uint64_t now)
{
	if (!d)
		return;
	if (d->esb_ctrl.fd >= 0) {
		if (now >= d->esb_ctrl.start_ms + ESB_CTRL_TIMEOUT_MS) {
			esb_ctrl_close(d);
			d->esb_ctrl.retry_after_ms = now + ESB_CTRL_RETRY_COOLDOWN_MS;
		}
		return;
	}
	if (d->esb_ctrl.desired_gen != 0 &&
	    d->esb_ctrl.applied_gen != d->esb_ctrl.desired_gen &&
	    now >= d->esb_ctrl.retry_after_ms) {
		esb_ctrl_start(d, now);
	}
}

static void esb_ctrl_schedule(struct mesh_daemon *d,
			      const struct mesh_esb_focus *f, uint64_t now)
{
	if (!d || !f)
		return;
	char ch_spec[256] = "";

	if (f->active)
		esb_focus_format_channels_range(f->ch_lo, f->ch_hi, ch_spec, sizeof(ch_spec));
	int n = snprintf(d->esb_ctrl.desired_body, sizeof(d->esb_ctrl.desired_body),
			 "{\"focus_addr\":\"%.10s\",\"focus_channels\":\"%.240s\"}",
			 f->active ? f->target_addr : "",
			 f->active ? ch_spec : "");

	if (n <= 0 || (size_t)n >= sizeof(d->esb_ctrl.desired_body))
		return;
	/* Monotonic internal ticket (skipping 0) so leader failovers or local focus never collide on applied_gen */
	uint32_t ticket = d->esb_ctrl.desired_gen + 1u;

	if (ticket == 0u)
		ticket = 1u;
	d->esb_ctrl.desired_gen = ticket;
	d->esb_ctrl.retry_after_ms = 0;
	if (d->esb_ctrl.fd >= 0 && d->esb_ctrl.inflight_gen != ticket)
		esb_ctrl_close(d);
	esb_ctrl_step(d, now);
}

static void broadcast_esb_focus_udp(struct mesh_daemon *d)
{
	if (!d || !d->cl.is_leader)
		return;
	uint8_t frame[MESH_ESB_FOCUS_UDP_SIZE];

	memset(frame, 0, sizeof(frame));
	frame[0] = 'W';
	frame[1] = '1';
	frame[2] = '7';
	frame[3] = 'F';
	frame[4] = 1u;
	uint8_t fl = (d->cl.trust_mode == MESH_TRUST_OPEN) ? MESH_FLAG_OPEN_TRUST : 0u;

	if (d->cl.has_key)
		fl |= MESH_FLAG_AUTH;
	frame[5] = fl;
	frame[6] = d->esb_focus.active ? 1u : 0u;
	frame[7] = 0u;
	size_t nlen = strnlen(d->cl.node_id, 8);

	memcpy(frame + 8, d->cl.node_id, nlen);
	size_t alen = strnlen(d->esb_focus.target_addr, 10);

	if (d->esb_focus.active && alen > 0)
		memcpy(frame + 16, d->esb_focus.target_addr, alen);
	uint64_t ch_lo = d->esb_focus.active ? d->esb_focus.ch_lo : 0ull;
	uint64_t ch_hi = d->esb_focus.active ? (d->esb_focus.ch_hi & ESB_CH_HI_MASK) : 0ull;

	mesh_put_be32_u(frame + 28, (uint32_t)(ch_lo >> 32));
	mesh_put_be32_u(frame + 32, (uint32_t)(ch_lo & 0xffffffffu));
	mesh_put_be32_u(frame + 36, (uint32_t)(ch_hi >> 32));
	mesh_put_be32_u(frame + 40, (uint32_t)(ch_hi & 0xffffffffu));
	mesh_put_be32_u(frame + 44, d->esb_focus.gen);
	mesh_put_be32_u(frame + 48, (uint32_t)(d->cl.epoch & 0xffffffffu));
	mesh_put_be32_u(frame + 52, d->esb_focus.active ? d->esb_focus.lo_khz : 0u);
	uint16_t flt_u = d->esb_focus.active ? d->esb_focus.filter_mhz : 0u;

	frame[56] = (uint8_t)(flt_u >> 8);
	frame[57] = (uint8_t)(flt_u & 0xffu);
	uint16_t rport = (d->esb_tcp_fd >= 0) ? d->esb_tcp_bound_port : 0u;

	frame[58] = (uint8_t)(rport >> 8);
	frame[59] = (uint8_t)(rport & 0xffu);
	uint64_t seq = ++d->esb_focus_udp_seq;

	mesh_put_be32_u(frame + 60, (uint32_t)(seq >> 32));
	mesh_put_be32_u(frame + 64, (uint32_t)(seq & 0xffffffffu));
	if (d->cl.has_key)
		mesh_hmac_sha256(d->cl.key, MESH_KEY_LEN, frame, 68u, frame + 68u);

	for (int i = 0; i < MESH_MAX_PEERS; i++) {
		const struct mesh_peer *p = &d->cl.peers[i];

		if (!p->in_use || !p->paired || !p->online || p->ip == 0)
			continue;
		send_udp_raw(d, p->ip, p->mesh_port ? p->mesh_port : d->udp_port,
			     frame, sizeof(frame));
	}
}

static void handle_esb_focus_udp_rx(struct mesh_daemon *d, const uint8_t *buf, size_t len,
				    uint32_t src_ip, uint64_t now)
{
	if (!d || !buf || len != MESH_ESB_FOCUS_UDP_SIZE || buf[4] != 1u)
		return;
	if (d->cl.is_leader)
		return;
	char nid[MESH_NODE_ID_MAX];
	size_t n = 0;

	while (n < 8u && buf[8 + n] != '\0') {
		nid[n] = (char)buf[8 + n];
		n++;
	}
	nid[n] = '\0';

	struct mesh_peer *peer = verify_peer_udp_auth(d, nid, src_ip, buf[5],
						      buf, 68u, buf + 68u);

	if (!peer || !d->cl.leader_id[0] || strcmp(peer->node_id, d->cl.leader_id) != 0)
		return;
	uint32_t pkt_epoch = mesh_get_be32_u(buf + 48);

	if (pkt_epoch != (uint32_t)(d->cl.epoch & 0xffffffffu))
		return;
	uint64_t seq = ((uint64_t)mesh_get_be32_u(buf + 60) << 32) |
		       (uint64_t)mesh_get_be32_u(buf + 64);

	if (mesh_replay_check(&peer->esb_focus_replay, seq) != 0)
		return;
	if (buf[6] > 1u)
		return;
	if (now > peer->last_seen_ms)
		peer->last_seen_ms = now;

	/* Learn leader's live TCP merged ESB relay port */
	uint16_t rx_rport = (uint16_t)(((uint16_t)buf[58] << 8) | (uint16_t)buf[59]);

	if (rx_rport != d->leader_esb_relay_port) {
		d->leader_esb_relay_port = rx_rport;
		d->cl.state_json_dirty = 1;
	}

	uint32_t gen = mesh_get_be32_u(buf + 44);

	if (gen == 0u)
		return;

	if (strcmp(d->esb_focus_synced_leader, nid) != 0 ||
	    d->esb_focus_synced_epoch != d->cl.epoch) {
		snprintf(d->esb_focus_synced_leader, sizeof(d->esb_focus_synced_leader), "%s", nid);
		d->esb_focus_synced_epoch = d->cl.epoch;
		d->esb_focus_synced_gen = 0u;
	}
	if (gen <= d->esb_focus_synced_gen)
		return;

	struct mesh_esb_focus nf;

	memset(&nf, 0, sizeof(nf));
	nf.active = (buf[6] == 1u);
	nf.gen = gen;
	snprintf(nf.origin_id, sizeof(nf.origin_id), "%s", nid);
	if (nf.active) {
		char raw_addr[12];
		size_t a = 0;

		while (a < 10u && buf[16 + a] != '\0') {
			raw_addr[a] = (char)buf[16 + a];
			a++;
		}
		raw_addr[a] = '\0';
		if (esb_focus_addr_valid(raw_addr, nf.target_addr) != 0)
			return;
		nf.ch_lo = ((uint64_t)mesh_get_be32_u(buf + 28) << 32) |
			   (uint64_t)mesh_get_be32_u(buf + 32);
		nf.ch_hi = (((uint64_t)mesh_get_be32_u(buf + 36) << 32) |
			    (uint64_t)mesh_get_be32_u(buf + 40)) & ESB_CH_HI_MASK;
		nf.lo_khz = mesh_get_be32_u(buf + 52);
		uint16_t flt = (uint16_t)(((uint16_t)buf[56] << 8) | (uint16_t)buf[57]);

		if (flt == 0 || flt == 20 || flt == 40 || flt == 80 || flt == 160 || flt == 320)
			nf.filter_mhz = flt;
	}

	d->esb_focus = nf;
	d->esb_focus_synced_gen = gen;
	d->cl.state_json_dirty = 1;
	esb_ctrl_schedule(d, &d->esb_focus, now);
	flush_runtime_files(d, now);
}

static void refresh_local_esb_focus(struct mesh_daemon *d, uint64_t now)
{
	if (!d || !d->cl.is_leader || !d->esb_status_file[0])
		return;
	FILE *f = fopen(d->esb_status_file, "rb");

	if (!f)
		return;
	char *buf = malloc(16384u);

	if (!buf) {
		fclose(f);
		return;
	}
	size_t n = fread(buf, 1, 16383u, f);

	fclose(f);
	if (n == 0) {
		free(buf);
		return;
	}
	buf[n] = '\0';

	const char *fv = json_find_val(buf, "focus");

	if (!fv || *fv != '{') {
		free(buf);
		return;
	}

	/* Extract the "focus":{...} object slice safely */
	int depth = 0, in_str = 0, esc = 0;
	const char *p = fv;

	while (*p) {
		if (in_str) {
			if (esc)
				esc = 0;
			else if (*p == '\\')
				esc = 1;
			else if (*p == '"')
				in_str = 0;
		} else {
			if (*p == '"')
				in_str = 1;
			else if (*p == '{')
				depth++;
			else if (*p == '}') {
				depth--;
				if (depth == 0) {
					p++;
					break;
				}
			}
		}
		p++;
	}
	if (depth != 0) {
		free(buf);
		return;
	}
	size_t flen = (size_t)(p - fv);

	if (flen >= 1024u) {
		free(buf);
		return;
	}
	char fobj[1024];

	memcpy(fobj, fv, flen);
	fobj[flen] = '\0';
	free(buf);

	int active = 0;

	if (!json_get_bool(fobj, "active", &active))
		return;

	struct mesh_esb_focus cur;

	memset(&cur, 0, sizeof(cur));
	cur.active = active ? 1 : 0;
	if (cur.active) {
		char raw_addr[32] = "";

		if (json_get_str(fobj, "addr", raw_addr, sizeof(raw_addr))) {
			if (esb_focus_addr_valid(raw_addr, cur.target_addr) != 0)
				return;
		}
		const char *cv = json_find_val(fobj, "channels");

		if (cv && *cv == '[') {
			if (esb_focus_parse_channels_arr(cv, &cur.ch_lo, &cur.ch_hi) != 0)
				return;
		}
	}

	if (!d->esb_status_snap_valid) {
		d->esb_status_snap = cur;
		d->esb_status_snap_valid = 1;
		if (cur.active && d->esb_focus.gen == 0u) {
			d->esb_focus = cur;
			d->esb_focus.gen = 1u;
			snprintf(d->esb_focus.origin_id, sizeof(d->esb_focus.origin_id),
				 "%s", d->cl.node_id);
			d->cl.state_json_dirty = 1;
			broadcast_esb_focus_udp(d);
		}
		return;
	}

	if (esb_focus_same_target(&cur, &d->esb_status_snap))
		return;

	/* status.json changed vs previous snapshot -> adopt if different from current leader focus */
	d->esb_status_snap = cur;
	if (esb_focus_same_target(&cur, &d->esb_focus))
		return;

	uint32_t next_gen = d->esb_focus.gen + 1u;

	if (next_gen == 0u)
		next_gen = 1u;
	d->esb_focus = cur;
	d->esb_focus.gen = next_gen;
	snprintf(d->esb_focus.origin_id, sizeof(d->esb_focus.origin_id), "%s", d->cl.node_id);
	d->cl.state_json_dirty = 1;
	broadcast_esb_focus_udp(d);
	flush_runtime_files(d, now);
}

static void refresh_local_radar_status(struct mesh_daemon *d, uint64_t now)
{
	if (!d || !d->radar_status_file[0] || strcmp(d->cl.active_svc, "radar") != 0)
		return;
	FILE *f = fopen(d->radar_status_file, "rb");

	if (!f)
		return;
	struct stat st;

	if (fstat(fileno(f), &st) == 0) {
		time_t cur_t = time(NULL);

		if (cur_t > st.st_mtime &&
		    (uint64_t)(cur_t - st.st_mtime) * 1000u > MESH_RADAR_STALE_MS) {
			fclose(f);
			return;
		}
	}
	size_t n = fread(d->api_buf, 1, sizeof(d->api_buf) - 1, f);

	fclose(f);
	d->api_buf[n] = '\0';
	if (n == 0)
		return;

	char top_state[32] = "";

	if (json_get_str(d->api_buf, "state", top_state, sizeof(top_state))) {
		if (strcmp(top_state, "stopped") == 0 ||
		    strcmp(top_state, "not running") == 0 ||
		    strcmp(top_state, "error") == 0 ||
		    strcmp(top_state, "off") == 0 ||
		    strcmp(top_state, "starting") == 0 ||
		    strcmp(top_state, "loading") == 0 ||
		    strcmp(top_state, "radio-busy") == 0 ||
		    strcmp(top_state, "load-error") == 0)
			return;
	}

	struct mesh_radar_obs obs;

	memset(&obs, 0, sizeof(obs));
	snprintf(obs.node_id, sizeof(obs.node_id), "%s", d->cl.node_id);
	obs.band = 1;
	obs.channel = 36;
	snprintf(obs.state, sizeof(obs.state), "still");

	const char *cfg_obj = json_find_val(d->api_buf, "config");
	const char *frame_obj = json_find_val(d->api_buf, "frame");
	const char *aoa_obj = json_find_val(d->api_buf, "aoa");
	int64_t iv = 0;
	double fv = 0.0;
	int bv = 0;

	if (cfg_obj && *cfg_obj == '{') {
		if (json_get_i64(cfg_obj, "band", &iv) && iv >= 0 && iv <= 2)
			obs.band = (int)iv;
		if (json_get_i64(cfg_obj, "channel", &iv) && iv >= 0 && iv <= 233)
			obs.channel = (int)iv;
	}
	if (frame_obj && *frame_obj == '{') {
		if (json_get_i64(frame_obj, "band", &iv) && iv >= 0 && iv <= 2)
			obs.band = (int)iv;
		if (json_get_i64(frame_obj, "channel", &iv) && iv >= 0 && iv <= 233)
			obs.channel = (int)iv;
		(void)json_get_str(frame_obj, "state", obs.state, sizeof(obs.state));
		if (json_get_f64(frame_obj, "peak_doppler_hz", &fv))
			(void)f64_to_f32_safe(fv, &obs.doppler_hz);
		if (json_get_f64(frame_obj, "peak_vel_ms", &fv))
			(void)f64_to_f32_safe(fv, &obs.vel_mps);
		if (json_get_f64(frame_obj, "motion_score", &fv))
			(void)f64_to_f32_safe(fv, &obs.score);
		if (json_get_f64(frame_obj, "range_m", &fv))
			(void)f64_to_f32_safe(fv, &obs.range_m);
		if (json_get_bool(frame_obj, "aoa_valid", &bv))
			obs.aoa_valid = bv;
		if (json_get_bool(frame_obj, "mirror_ambiguous", &bv))
			obs.mirror_ambiguous = bv;
		if (json_get_f64(frame_obj, "bearing_deg", &fv))
			(void)f64_to_f32_safe(fv, &obs.bearing_deg);
		if (json_get_f64(frame_obj, "coherence", &fv) && fv >= 0.0 && fv <= 1.0)
			(void)f64_to_f32_safe(fv, &obs.aoa_conf);
	}
	if (aoa_obj && *aoa_obj == '{') {
		if (!obs.aoa_valid && json_get_bool(aoa_obj, "valid", &bv))
			obs.aoa_valid = bv;
		if (json_get_bool(aoa_obj, "mirror_ambiguous", &bv))
			obs.mirror_ambiguous = bv;
		if (obs.bearing_deg == 0.0f && json_get_f64(aoa_obj, "bearing_deg", &fv))
			(void)f64_to_f32_safe(fv, &obs.bearing_deg);
		if (obs.aoa_conf == 0.0f && json_get_f64(aoa_obj, "coherence", &fv) &&
		    fv >= 0.0 && fv <= 1.0)
			(void)f64_to_f32_safe(fv, &obs.aoa_conf);
	}
	if (d->cl.has_gps) {
		obs.has_pos = 1;
		obs.lat = d->cl.lat;
		obs.lon = d->cl.lon;
	}
	obs.ts_ms = now;

	if (mesh_geoloc_ingest_radar(&d->geoloc, &d->cl, &obs) >= 0) {
		broadcast_radar_obs_udp(d, &obs);
		d->last_radar_tx_ms = now;
	}
}

static int gps_coord_valid(double lat, double lon)
{
	return isfinite(lat) && isfinite(lon) &&
	       lat >= -90.0 && lat <= 90.0 &&
	       lon >= -180.0 && lon <= 180.0;
}

/* Iterate next {...} object inside a JSON array; returns pointer right after '}' or NULL when done/malformed.
 * Sets *obj_start and *obj_len to the exact object slice. */
static const char *json_next_obj(const char *p, const char **obj_start, size_t *obj_len)
{
	if (!p || !obj_start || !obj_len)
		return NULL;
	while (*p && (isspace((unsigned char)*p) || *p == ','))
		p++;
	if (*p != '{')
		return NULL;
	const char *start = p;
	int depth = 0;
	int in_str = 0;

	while (*p) {
		if (in_str) {
			if (*p == '\\' && p[1])
				p += 2;
			else {
				if (*p == '"')
					in_str = 0;
				p++;
			}
			continue;
		}
		if (*p == '"')
			in_str = 1;
		else if (*p == '{')
			depth++;
		else if (*p == '}') {
			depth--;
			if (depth == 0) {
				p++;
				*obj_start = start;
				*obj_len = (size_t)(p - start);
				return p;
			}
		}
		p++;
	}
	return NULL;
}

static int parse_aoa_obj(const char *obj, const struct mesh_cluster *cl, uint64_t now,
			 struct mesh_aoa_obs *out)
{
	memset(out, 0, sizeof(*out));
	if (json_find_val(obj, "node_id") != NULL) {
		if (!json_get_str(obj, "node_id", out->node_id, sizeof(out->node_id)))
			return -1;
	} else {
		snprintf(out->node_id, sizeof(out->node_id), "%s", cl->node_id);
	}
	if (!mesh_node_id_valid(out->node_id))
		return -1;
	double bearing = 0.0, heading = 0.0, coh = 0.9, lat = 0.0, lon = 0.0;
	int mirror = 1;
	int64_t ts = (int64_t)now;

	if (!json_get_f64(obj, "bearing_deg", &bearing) ||
	    !isfinite(bearing) || fabs(bearing) > 360.0)
		return -1;
	if (json_find_val(obj, "heading_deg") != NULL) {
		if (!json_get_f64(obj, "heading_deg", &heading) ||
		    !isfinite(heading) || fabs(heading) > 360.0)
			return -1;
	}
	if (json_find_val(obj, "coherence") != NULL) {
		if (!json_get_f64(obj, "coherence", &coh) ||
		    !isfinite(coh) || coh < 0.0 || coh > 1.0)
			return -1;
	}
	if (json_find_val(obj, "mirror_ambiguous") != NULL) {
		if (!json_get_bool(obj, "mirror_ambiguous", &mirror))
			return -1;
	}
	if (json_find_val(obj, "ts_ms") != NULL) {
		if (!json_get_i64(obj, "ts_ms", &ts) || ts < 0)
			return -1;
	}

	int has_lat_key = (json_find_val(obj, "lat") != NULL);
	int has_lon_key = (json_find_val(obj, "lon") != NULL);

	if (has_lat_key || has_lon_key) {
		if (!has_lat_key || !has_lon_key ||
		    !json_get_f64(obj, "lat", &lat) ||
		    !json_get_f64(obj, "lon", &lon) ||
		    !gps_coord_valid(lat, lon))
			return -1;
		out->lat = lat;
		out->lon = lon;
	}
	out->bearing_deg = bearing;
	out->heading_deg = heading;
	out->coherence = (float)coh;
	out->mirror_ambiguous = mirror ? 1 : 0;
	out->ts_ms = (uint64_t)ts;
	return 0;
}

static void handle_tdoa_post(struct mesh_daemon *d, struct http_cli *c,
			     const char *body, uint64_t now)
{
	char cat[16] = "sigwatch";
	char key[48] = "";
	char label[48] = "";
	char fmt_s[16] = "";
	double fs_hz = 160e6;
	double ref_lat = 0.0, ref_lon = 0.0;

	if (json_find_val(body, "category") != NULL &&
	    !json_get_str(body, "category", cat, sizeof(cat))) {
		send_http_json_str(c, 400, "Bad Request",
				   "{\"ok\":false,\"error\":\"invalid category\"}\n");
		return;
	}
	if (!json_get_str(body, "key", key, sizeof(key)) || !key[0]) {
		send_http_json_str(c, 400, "Bad Request",
				   "{\"ok\":false,\"error\":\"missing key\"}\n");
		return;
	}
	if (json_find_val(body, "label") != NULL &&
	    !json_get_str(body, "label", label, sizeof(label))) {
		send_http_json_str(c, 400, "Bad Request",
				   "{\"ok\":false,\"error\":\"invalid label\"}\n");
		return;
	}
	if (json_find_val(body, "fs_hz") != NULL) {
		if (!json_get_f64(body, "fs_hz", &fs_hz) ||
		    !isfinite(fs_hz) || fs_hz < 1e5 || fs_hz > 1e9) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"fs_hz out of range\"}\n");
			return;
		}
	}

	enum mesh_tdoa_iq_fmt iq_fmt = MESH_TDOA_IQ_NONE;

	if (json_find_val(body, "iq_fmt") != NULL) {
		if (!json_get_str(body, "iq_fmt", fmt_s, sizeof(fmt_s))) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"invalid iq_fmt\"}\n");
			return;
		}
		if (strcmp(fmt_s, "cs16") == 0)
			iq_fmt = MESH_TDOA_IQ_CS16;
		else if (strcmp(fmt_s, "cf32") == 0)
			iq_fmt = MESH_TDOA_IQ_CF32;
		else {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"iq_fmt must be cs16 or cf32\"}\n");
			return;
		}
	}

	struct mesh_tdoa_req *req = calloc(1, sizeof(*req));
	float *ref_iq_bufs[MESH_TDOA_MAX_NODES];
	float *tgt_iq_bufs[MESH_TDOA_MAX_NODES];
	uint8_t *raw_scratch = NULL;
	char *b64_scratch = NULL;
	char *obj_scratch = NULL;

	memset(ref_iq_bufs, 0, sizeof(ref_iq_bufs));
	memset(tgt_iq_bufs, 0, sizeof(tgt_iq_bufs));
	if (!req) {
		send_http_json_str(c, 503, "Service Unavailable", "{\"ok\":false,\"error\":\"oom\"}\n");
		return;
	}

	req->fs_hz = fs_hz;
	int has_rlat_key = (json_find_val(body, "ref_lat") != NULL);
	int has_rlon_key = (json_find_val(body, "ref_lon") != NULL);

	if (has_rlat_key || has_rlon_key) {
		if (!has_rlat_key || !has_rlon_key ||
		    !json_get_f64(body, "ref_lat", &ref_lat) ||
		    !json_get_f64(body, "ref_lon", &ref_lon) ||
		    !gps_coord_valid(ref_lat, ref_lon)) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"invalid ref_lat/ref_lon\"}\n");
			goto cleanup;
		}
		req->has_ref_emitter = 1;
		req->ref_lat = ref_lat;
		req->ref_lon = ref_lon;
	}

	const char *arr = json_find_val(body, "nodes");

	if (!arr || *arr != '[') {
		send_http_json_str(c, 400, "Bad Request",
				   "{\"ok\":false,\"error\":\"expected nodes array\"}\n");
		goto cleanup;
	}

	size_t max_raw = (size_t)MESH_TDOA_MAX_SAMPLES * 8u;
	size_t max_b64 = ((max_raw + 2u) / 3u) * 4u + 4u;
	size_t max_obj = max_b64 * 2u + 512u;

	raw_scratch = malloc(max_raw);
	b64_scratch = malloc(max_b64);
	obj_scratch = malloc(max_obj);
	if (!raw_scratch || !b64_scratch || !obj_scratch) {
		send_http_json_str(c, 503, "Service Unavailable", "{\"ok\":false,\"error\":\"oom\"}\n");
		goto cleanup;
	}

	const char *p = arr + 1;
	const char *os = NULL;
	size_t olen = 0;

	while (req->node_count < MESH_TDOA_MAX_NODES &&
	       (p = json_next_obj(p, &os, &olen)) != NULL) {
		if (olen >= max_obj) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"tdoa node object too large\"}\n");
			goto cleanup;
		}
		memcpy(obj_scratch, os, olen);
		obj_scratch[olen] = '\0';

		int idx = req->node_count;
		struct mesh_tdoa_node_in *ni = &req->nodes[idx];

		if (!json_get_str(obj_scratch, "node_id", ni->node_id, sizeof(ni->node_id)) ||
		    !mesh_node_id_valid(ni->node_id)) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"invalid node_id in tdoa\"}\n");
			goto cleanup;
		}
		double lat = 0.0, lon = 0.0;

		if (!json_get_f64(obj_scratch, "lat", &lat) ||
		    !json_get_f64(obj_scratch, "lon", &lon) ||
		    !gps_coord_valid(lat, lon)) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"invalid node lat/lon in tdoa\"}\n");
			goto cleanup;
		}
		ni->lat = lat;
		ni->lon = lon;

		double rlag = 0.0, tlag = 0.0;
		int has_tlag_key = (json_find_val(obj_scratch, "target_lag_ns") != NULL);
		int has_rlag_key = (json_find_val(obj_scratch, "ref_lag_ns") != NULL);
		int has_tiq_key = (json_find_val(obj_scratch, "target_iq_b64") != NULL);
		int has_riq_key = (json_find_val(obj_scratch, "ref_iq_b64") != NULL);

		if (has_tiq_key) {
			if (!json_get_str(obj_scratch, "target_iq_b64", b64_scratch, max_b64) ||
			    !b64_scratch[0]) {
				send_http_json_str(c, 400, "Bad Request",
						   "{\"ok\":false,\"error\":\"invalid or oversized target_iq_b64\"}\n");
				goto cleanup;
			}
			enum mesh_tdoa_iq_fmt use_fmt = (iq_fmt != MESH_TDOA_IQ_NONE) ? iq_fmt : MESH_TDOA_IQ_CS16;
			int rbytes = mesh_tdoa_b64_decode(b64_scratch, raw_scratch, max_raw);

			if (rbytes <= 0) {
				send_http_json_str(c, 400, "Bad Request",
						   "{\"ok\":false,\"error\":\"invalid target_iq_b64\"}\n");
				goto cleanup;
			}
			tgt_iq_bufs[idx] = malloc((size_t)MESH_TDOA_MAX_SAMPLES * 2u * sizeof(float));
			if (!tgt_iq_bufs[idx]) {
				send_http_json_str(c, 503, "Service Unavailable", "{\"ok\":false,\"error\":\"oom\"}\n");
				goto cleanup;
			}
			int ns = mesh_tdoa_unpack_iq(use_fmt, raw_scratch, (size_t)rbytes,
						     tgt_iq_bufs[idx], MESH_TDOA_MAX_SAMPLES);

			if (ns < MESH_TDOA_MIN_SAMPLES) {
				send_http_json_str(c, 400, "Bad Request",
						   "{\"ok\":false,\"error\":\"invalid target IQ samples\"}\n");
				goto cleanup;
			}
			ni->tgt_iq = tgt_iq_bufs[idx];
			ni->n_tgt_samples = ns;

			if (has_riq_key) {
				if (!json_get_str(obj_scratch, "ref_iq_b64", b64_scratch, max_b64) ||
				    !b64_scratch[0]) {
					send_http_json_str(c, 400, "Bad Request",
							   "{\"ok\":false,\"error\":\"invalid or oversized ref_iq_b64\"}\n");
					goto cleanup;
				}
				int rrb = mesh_tdoa_b64_decode(b64_scratch, raw_scratch, max_raw);

				if (rrb <= 0) {
					send_http_json_str(c, 400, "Bad Request",
							   "{\"ok\":false,\"error\":\"invalid ref_iq_b64\"}\n");
					goto cleanup;
				}
				ref_iq_bufs[idx] = malloc((size_t)MESH_TDOA_MAX_SAMPLES * 2u * sizeof(float));
				if (!ref_iq_bufs[idx]) {
					send_http_json_str(c, 503, "Service Unavailable", "{\"ok\":false,\"error\":\"oom\"}\n");
					goto cleanup;
				}
				int rns = mesh_tdoa_unpack_iq(use_fmt, raw_scratch, (size_t)rrb,
							      ref_iq_bufs[idx], MESH_TDOA_MAX_SAMPLES);

				if (rns < MESH_TDOA_MIN_SAMPLES) {
					send_http_json_str(c, 400, "Bad Request",
							   "{\"ok\":false,\"error\":\"invalid ref IQ samples\"}\n");
					goto cleanup;
				}
				ni->ref_iq = ref_iq_bufs[idx];
				ni->n_ref_samples = rns;
			}
		} else if (has_riq_key) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"ref_iq_b64 requires target_iq_b64\"}\n");
			goto cleanup;
		} else if (has_tlag_key || idx == 0) {
			if (has_tlag_key) {
				if (!json_get_f64(obj_scratch, "target_lag_ns", &tlag) ||
				    !isfinite(tlag) || fabs(tlag) > 1e7) {
					send_http_json_str(c, 400, "Bad Request",
							   "{\"ok\":false,\"error\":\"target_lag_ns out of range\"}\n");
					goto cleanup;
				}
			}
			if (has_rlag_key) {
				if (!json_get_f64(obj_scratch, "ref_lag_ns", &rlag) ||
				    !isfinite(rlag) || fabs(rlag) > 1e7) {
					send_http_json_str(c, 400, "Bad Request",
							   "{\"ok\":false,\"error\":\"ref_lag_ns out of range\"}\n");
					goto cleanup;
				}
			}
			ni->has_lags = 1;
			ni->target_lag_ns = tlag;
			ni->ref_lag_ns = rlag;
		} else {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"tdoa node needs target_lag_ns or target_iq_b64\"}\n");
			goto cleanup;
		}
		req->node_count++;
	}

	if (req->node_count < 3) {
		send_http_json_str(c, 400, "Bad Request",
				   "{\"ok\":false,\"error\":\"tdoa requires at least 3 nodes\"}\n");
		goto cleanup;
	}

	struct mesh_tdoa_fix tfix;

	if (mesh_tdoa_solve(req, &tfix) != 0 || !tfix.valid) {
		send_http_json_str(c, 422, "Unprocessable Entity",
				   "{\"ok\":false,\"error\":\"tdoa geometry or correlation failed\"}\n");
		goto cleanup;
	}

	if (mesh_geoloc_store_tdoa(&d->geoloc, cat, key, label, &tfix, now) < 0) {
		send_http_json_str(c, 400, "Bad Request",
				   "{\"ok\":false,\"error\":\"invalid category or key\"}\n");
		goto cleanup;
	}

	int n = snprintf(d->api_buf, sizeof(d->api_buf),
			 "{\"ok\":true,\"fix\":{\"valid\":true,\"method\":\"tdoa\","
			 "\"lat\":%.6f,\"lon\":%.6f,\"err_m\":%.2f,\"nodes_used\":%d,"
			 "\"iq_calibrated\":%s},\"clk_offset_ns\":[",
			 tfix.lat, tfix.lon, tfix.err_m, tfix.nodes_used,
			 tfix.iq_calibrated ? "true" : "false");

	if (n > 0 && (size_t)n < sizeof(d->api_buf)) {
		size_t pos = (size_t)n;
		int overflow = 0;

		for (int i = 0; i < tfix.nodes_used; i++) {
			int w = snprintf(d->api_buf + pos, sizeof(d->api_buf) - pos,
					 "%s%.2f", i ? "," : "", tfix.clk_offset_ns[i]);
			if (w <= 0 || (size_t)w >= sizeof(d->api_buf) - pos) {
				overflow = 1;
				break;
			}
			pos += (size_t)w;
		}
		if (!overflow) {
			int w2 = snprintf(d->api_buf + pos, sizeof(d->api_buf) - pos, "],\"tdoa_ns\":[");

			if (w2 <= 0 || (size_t)w2 >= sizeof(d->api_buf) - pos)
				overflow = 1;
			else
				pos += (size_t)w2;
		}
		for (int i = 0; !overflow && i < tfix.nodes_used; i++) {
			int w = snprintf(d->api_buf + pos, sizeof(d->api_buf) - pos,
					 "%s%.2f", i ? "," : "", tfix.tdoa_ns[i]);
			if (w <= 0 || (size_t)w >= sizeof(d->api_buf) - pos) {
				overflow = 1;
				break;
			}
			pos += (size_t)w;
		}
		if (!overflow && pos + 4 <= sizeof(d->api_buf)) {
			d->api_buf[pos++] = ']';
			d->api_buf[pos++] = '}';
			d->api_buf[pos++] = '\n';
			d->api_buf[pos] = '\0';
			sse_broadcast(d, "geoloc", d->api_buf);
			send_http_json(c, 200, "OK", d->api_buf, pos);
		} else {
			send_http_json_str(c, 500, "Internal Server Error", "{\"ok\":false}\n");
		}
	} else {
		send_http_json_str(c, 500, "Internal Server Error", "{\"ok\":false}\n");
	}

cleanup:
	for (int i = 0; i < MESH_TDOA_MAX_NODES; i++) {
		free(ref_iq_bufs[i]);
		free(tgt_iq_bufs[i]);
	}
	free(raw_scratch);
	free(b64_scratch);
	free(obj_scratch);
	free(req);
}

static int format_full_state_json(struct mesh_daemon *d, uint64_t now, char *buf, size_t cap)
{
	(void)compute_partition_plan(d, d->part_role_filter, &d->part_plan);
	esb_relay_sync(d);

	int base_len = mesh_cluster_format_state_json(&d->cl, now, buf, cap);

	if (base_len < 3 || buf[base_len - 2] != '}' || buf[base_len - 1] != '\n')
		return base_len;

	/* Replace trailing "}\n" with T3-02 partitions, policy, cues, failover_events */
	size_t pos = (size_t)(base_len - 2);
	int n = snprintf(buf + pos, cap - pos,
			 ",\"auto_partition\":%s,\"auto_failover\":%s,\"policy\":",
			 d->coord.policy.auto_partition ? "true" : "false",
			 d->coord.policy.auto_failover ? "true" : "false");

	if (n < 0 || pos + (size_t)n >= cap)
		return -1;
	pos += (size_t)n;

	int pn = mesh_coord_format_policy_json(&d->coord.policy, buf + pos, cap - pos);

	if (pn < 0 || pos + (size_t)pn >= cap)
		return -1;
	pos += (size_t)pn;

	n = snprintf(buf + pos, cap - pos, ",\"partitions\":");
	if (n < 0 || pos + (size_t)n >= cap)
		return -1;
	pos += (size_t)n;

	int alen = mesh_partition_format_array_json(&d->part_plan, buf + pos, cap - pos);

	if (alen < 0 || pos + (size_t)alen >= cap)
		return -1;
	pos += (size_t)alen;

	n = snprintf(buf + pos, cap - pos, ",\"cues\":");
	if (n < 0 || pos + (size_t)n >= cap)
		return -1;
	pos += (size_t)n;

	int clen = mesh_coord_format_cues_array_json(&d->coord, buf + pos, cap - pos);

	if (clen < 0 || pos + (size_t)clen >= cap)
		return -1;
	pos += (size_t)clen;

	n = snprintf(buf + pos, cap - pos, ",\"failover_events\":");
	if (n < 0 || pos + (size_t)n >= cap)
		return -1;
	pos += (size_t)n;

	int flen = mesh_coord_format_failovers_array_json(&d->coord, buf + pos, cap - pos);

	if (flen < 0 || pos + (size_t)flen >= cap)
		return -1;
	pos += (size_t)flen;

	n = snprintf(buf + pos, cap - pos, ",\"rtk\":");
	if (n < 0 || pos + (size_t)n >= cap)
		return -1;
	pos += (size_t)n;

	int rlen = mesh_geoloc_format_rtk_json(&d->geoloc, &d->cl, buf + pos, cap - pos);

	if (rlen < 0 || pos + (size_t)rlen >= cap)
		return -1;
	while (rlen > 0 && (buf[pos + (size_t)rlen - 1] == '\n' || buf[pos + (size_t)rlen - 1] == '\r'))
		rlen--;
	pos += (size_t)rlen;

	n = snprintf(buf + pos, cap - pos, ",\"esb_diversity\":");
	if (n < 0 || pos + (size_t)n >= cap)
		return -1;
	pos += (size_t)n;

	int dlen = format_esb_diversity_json(d, 0, buf + pos, cap - pos);

	if (dlen < 0 || pos + (size_t)dlen >= cap)
		return -1;
	pos += (size_t)dlen;

	n = snprintf(buf + pos, cap - pos, ",\"esb_focus\":");
	if (n < 0 || pos + (size_t)n >= cap)
		return -1;
	pos += (size_t)n;

	int fclen = format_esb_focus_json(&d->esb_focus, 0, buf + pos, cap - pos);

	if (fclen < 0 || pos + (size_t)fclen >= cap)
		return -1;
	pos += (size_t)fclen;

	char tcp_ep[64];

	format_merged_tcp_endpoint(d, tcp_ep, sizeof(tcp_ep));
	n = snprintf(buf + pos, cap - pos,
		     ",\"merged_tcp_endpoint\":\"%s\","
		     "\"esb_relay\":{\"active\":%s,\"unix_sock\":\"%s\","
		     "\"tcp_port\":%u,\"merged_tcp_endpoint\":\"%s\","
		     "\"clients\":%d,\"tcp_clients\":%d}",
		     tcp_ep,
		     (d->esb_sock_fd >= 0 || d->esb_tcp_fd >= 0 || tcp_ep[0]) ? "true" : "false",
		     d->esb_sock_fd >= 0 ? d->esb_sock_path : "",
		     (unsigned)(d->esb_tcp_fd >= 0 ? d->esb_tcp_bound_port
						   : (d->cl.is_leader ? 0u : d->leader_esb_relay_port)),
		     tcp_ep,
		     esb_relay_client_count(d),
		     esb_relay_tcp_client_count(d));
	if (n < 0 || pos + (size_t)n >= cap)
		return -1;
	pos += (size_t)n;

	if (pos + 3 > cap)
		return -1;
	buf[pos++] = '}';
	buf[pos++] = '\n';
	buf[pos] = '\0';
	return (int)pos;
}

static void step_coord_failover(struct mesh_daemon *d, uint64_t now)
{
	if (!d->cl.is_leader)
		return;
	struct mesh_failover_event evs[4];
	int n = mesh_coord_eval_failover(&d->coord, &d->cl, now, evs, 4);

	if (n <= 0)
		return;
	d->cl.state_json_dirty = 1;
	for (int i = 0; i < n; i++) {
		char ev_json[384];

		snprintf(ev_json, sizeof(ev_json),
			 "{\"id\":%u,\"reason\":\"%s\",\"from_node\":\"%s\","
			 "\"to_node\":\"%s\",\"role\":\"%s\",\"temp_c\":%d,\"status\":\"%s\"}",
			 (unsigned)evs[i].id, evs[i].reason, evs[i].from_node,
			 evs[i].to_node, evs[i].role, evs[i].temp_c, evs[i].status);
		sse_broadcast(d, "failover", ev_json);

		if (d->coord.policy.auto_failover) {
			struct mesh_packet pkt;
			uint32_t dst_ip = 0;
			uint16_t dst_port = 0;
			int rc = mesh_cluster_assign_role(&d->cl, evs[i].to_node, evs[i].role,
							  now, &pkt, &dst_ip, &dst_port);

			if (rc == 1 && (d->cl.has_key || d->cl.trust_mode == MESH_TRUST_OPEN)) {
				uint8_t raw[MESH_PACKET_SIZE];

				if (mesh_packet_encode(&pkt, d->cl.has_key ? d->cl.key : NULL,
						       d->cl.has_key, raw) == 0)
					send_udp_to(d, dst_ip, dst_port, raw);
			}
			/* Cool down overheated source node to idle */
			if (strcmp(evs[i].reason, "thermal") == 0) {
				rc = mesh_cluster_assign_role(&d->cl, evs[i].from_node, "idle",
							      now, &pkt, &dst_ip, &dst_port);
				if (rc == 0) {
					d->role_grace_until_ms = 0;
					d->role_grace_svc[0] = '\0';
				}
				if (rc == 1 && (d->cl.has_key || d->cl.trust_mode == MESH_TRUST_OPEN)) {
					uint8_t raw[MESH_PACKET_SIZE];

					if (mesh_packet_encode(&pkt, d->cl.has_key ? d->cl.key : NULL,
							       d->cl.has_key, raw) == 0)
						send_udp_to(d, dst_ip, dst_port, raw);
				}
			}
		}
	}
}

static void save_override_conf(struct mesh_daemon *d)
{
	if (!d || !d->override_file[0])
		return;
	char buf[64];
	int n = snprintf(buf, sizeof(buf), "MESH_TRUST=%s\n",
			 d->cl.trust_mode == MESH_TRUST_OPEN ? "open" : "paired");

	if (n > 0 && (size_t)n < sizeof(buf))
		(void)mesh_write_file_atomic(d->override_file, buf, 0644);
}

static void flush_runtime_files(struct mesh_daemon *d, uint64_t now)
{
	if (d->cl.leader_file_dirty) {
		(void)mesh_cluster_write_leader_state_atomic(&d->cl, d->leader_file);
		d->cl.leader_file_dirty = 0;
	}
	if (format_full_state_json(d, now, d->state_buf, sizeof(d->state_buf)) > 0) {
		if (mesh_write_file_atomic(d->state_file, d->state_buf, 0644) == 0)
			sync_on_disk_part(d);
	}
	d->cl.state_json_dirty = 0;
	d->last_state_write_ms = now;
}

static void handle_http_req(struct mesh_daemon *d, struct http_cli *c,
			    const char *method, const char *path, const char *query,
			    const char *body, uint64_t now)
{
	if (strcmp(method, "GET") == 0 &&
	    (strcmp(path, "/api/state") == 0 || strcmp(path, "/api/status") == 0 ||
	     strcmp(path, "/api/fleet") == 0 || strcmp(path, "/api/peers") == 0)) {
		(void)refresh_radio_state(d, now);
		int len = format_full_state_json(d, now, d->state_buf, sizeof(d->state_buf));

		if (len > 0)
			send_http_json(c, 200, "OK", d->state_buf, (size_t)len);
		else
			send_http_json(c, 500, "Internal Server Error",
				       "{\"ok\":false,\"error\":\"state overflow\"}\n", 39);
		return;
	}

	if (strcmp(method, "GET") == 0 && strcmp(path, "/api/plan") == 0) {
		(void)refresh_radio_state(d, now);
		char role_q[MESH_ROLE_MAX] = "";

		(void)query_get_param(query, "role", role_q, sizeof(role_q));
		struct mesh_partition_plan plan;
		const char *rf = role_q[0] ? role_q : d->part_role_filter;

		if (compute_partition_plan(d, rf, &plan) < 0) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"invalid partition role\"}\n");
			return;
		}
		int len = mesh_partition_format_json(&plan, d->api_buf, sizeof(d->api_buf));

		if (len > 0)
			send_http_json(c, 200, "OK", d->api_buf, (size_t)len);
		else
			send_http_json_str(c, 500, "Internal Server Error",
					   "{\"ok\":false,\"error\":\"plan overflow\"}\n");
		return;
	}

	if (strcmp(method, "GET") == 0 && strcmp(path, "/api/events") == 0) {
		int sse_cnt = 0;

		for (int i = 0; i < HTTP_CLIENTS_MAX; i++) {
			if (d->clients[i].fd >= 0 && d->clients[i].is_sse)
				sse_cnt++;
		}
		if (sse_cnt >= SSE_CLIENTS_MAX) {
			send_http_json_str(c, 503, "Service Unavailable",
					   "{\"ok\":false,\"error\":\"sse client limit reached\"}\n");
			return;
		}
		start_sse_client(c);
		return;
	}

	if (strcmp(method, "GET") == 0 &&
	    (strcmp(path, "/api/esb/diversity") == 0 ||
	     strcmp(path, "/api/mesh/esb/diversity") == 0)) {
		(void)refresh_radio_state(d, now);
		int len = format_esb_diversity_json(d, 1, d->api_buf, sizeof(d->api_buf));

		if (len > 0)
			send_http_json(c, 200, "OK", d->api_buf, (size_t)len);
		else
			send_http_json_str(c, 500, "Internal Server Error",
					   "{\"ok\":false,\"error\":\"esb diversity overflow\"}\n");
		return;
	}

	if (strcmp(method, "POST") == 0 &&
	    (strcmp(path, "/api/esb/diversity") == 0 ||
	     strcmp(path, "/api/mesh/esb/diversity") == 0)) {
		int enabled = 0;

		if (!json_get_bool(body, "enabled", &enabled)) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"enabled must be boolean\"}\n");
			return;
		}
		struct mesh_esb_diversity_cfg cfg;

		memset(&cfg, 0, sizeof(cfg));
		if (enabled) {
			int64_t lo_v = -1, flt_v = 80, cs_v = 0, ce_v = 70;
			int has_lo = (json_find_val(body, "lo_mhz") != NULL);
			int has_flt = (json_find_val(body, "filter_mhz") != NULL);
			int has_cs = (json_find_val(body, "chan_start") != NULL);
			int has_ce = (json_find_val(body, "chan_end") != NULL);
			int has_addr = (json_find_val(body, "target_addr") != NULL);

			if (has_cs && (!json_get_i64(body, "chan_start", &cs_v) ||
				       cs_v < 0 || cs_v > 125)) {
				send_http_json_str(c, 400, "Bad Request",
						   "{\"ok\":false,\"error\":\"chan_start must be 0..125\"}\n");
				return;
			}
			if (has_ce && (!json_get_i64(body, "chan_end", &ce_v) ||
				       ce_v < 0 || ce_v > 125)) {
				send_http_json_str(c, 400, "Bad Request",
						   "{\"ok\":false,\"error\":\"chan_end must be 0..125\"}\n");
				return;
			}
			if (cs_v > ce_v) {
				send_http_json_str(c, 400, "Bad Request",
						   "{\"ok\":false,\"error\":\"chan_start must be <= chan_end\"}\n");
				return;
			}
			if (has_lo) {
				if (!json_get_i64(body, "lo_mhz", &lo_v) ||
				    lo_v < 2400 || lo_v > 2525) {
					send_http_json_str(c, 400, "Bad Request",
							   "{\"ok\":false,\"error\":\"lo_mhz must be 2400..2525\"}\n");
					return;
				}
			} else {
				lo_v = 2400 + (cs_v + ce_v + 1) / 2;
			}
			if (has_flt && (!json_get_i64(body, "filter_mhz", &flt_v) ||
					(flt_v != 20 && flt_v != 40 && flt_v != 80 &&
					 flt_v != 160 && flt_v != 320))) {
				send_http_json_str(c, 400, "Bad Request",
						   "{\"ok\":false,\"error\":\"filter_mhz must be 20, 40, 80, 160, or 320\"}\n");
				return;
			}
			if (has_addr) {
				char addr_tmp[64] = "";

				if (!json_get_str(body, "target_addr", addr_tmp, sizeof(addr_tmp))) {
					send_http_json_str(c, 400, "Bad Request",
							   "{\"ok\":false,\"error\":\"invalid target_addr\"}\n");
					return;
				}
				size_t alen = strlen(addr_tmp);

				if (alen > 10u) {
					send_http_json_str(c, 400, "Bad Request",
							   "{\"ok\":false,\"error\":\"target_addr max 10 hex chars\"}\n");
					return;
				}
				for (size_t i = 0; i < alen; i++) {
					if (!isxdigit((unsigned char)addr_tmp[i])) {
						send_http_json_str(c, 400, "Bad Request",
								   "{\"ok\":false,\"error\":\"target_addr must be hex\"}\n");
						return;
					}
					cfg.target_addr[i] = (char)tolower((unsigned char)addr_tmp[i]);
				}
				cfg.target_addr[alen] = '\0';
			}
			cfg.enabled = 1;
			cfg.lo_mhz = (int)lo_v;
			cfg.filter_mhz = (int)flt_v;
			cfg.chan_start = (int)cs_v;
			cfg.chan_end = (int)ce_v;
			if (mesh_esb_diversity_valid(&cfg) != 0) {
				send_http_json_str(c, 400, "Bad Request",
						   "{\"ok\":false,\"error\":\"invalid esb diversity config\"}\n");
				return;
			}
		}

		d->esb_div = cfg;
		(void)compute_partition_plan(d, d->part_role_filter, &d->part_plan);
		d->cl.state_json_dirty = 1;
		flush_runtime_files(d, now);
		broadcast_esb_div_udp(d);
		int len = format_esb_diversity_json(d, 1, d->api_buf, sizeof(d->api_buf));

		if (len > 0) {
			sse_broadcast(d, "esb_diversity", d->api_buf);
			send_http_json(c, 200, "OK", d->api_buf, (size_t)len);
		} else {
			send_http_json_str(c, 200, "OK", "{\"ok\":true}\n");
		}
		return;
	}

	if (strcmp(method, "GET") == 0 &&
	    (strcmp(path, "/api/esb/focus") == 0 ||
	     strcmp(path, "/api/mesh/esb/focus") == 0)) {
		int len = format_esb_focus_json(&d->esb_focus, 1, d->api_buf, sizeof(d->api_buf));

		if (len > 0)
			send_http_json(c, 200, "OK", d->api_buf, (size_t)len);
		else
			send_http_json_str(c, 500, "Internal Server Error",
					   "{\"ok\":false,\"error\":\"esb focus overflow\"}\n");
		return;
	}

	if (strcmp(method, "POST") == 0 &&
	    (strcmp(path, "/api/esb/focus") == 0 ||
	     strcmp(path, "/api/mesh/esb/focus") == 0)) {
		struct mesh_esb_focus nf;
		int has_active = (json_find_val(body, "active") != NULL);
		int active_v = 1;

		memset(&nf, 0, sizeof(nf));
		if (has_active && !json_get_bool(body, "active", &active_v)) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"active must be boolean\"}\n");
			return;
		}
		if (active_v) {
			char addr_tmp[64] = "";
			const char *addr_k = json_find_val(body, "focus_addr") ? "focus_addr" : "target_addr";

			if (json_find_val(body, addr_k) != NULL) {
				if (!json_get_str(body, addr_k, addr_tmp, sizeof(addr_tmp)) ||
				    esb_focus_addr_valid(addr_tmp, nf.target_addr) != 0) {
					send_http_json_str(c, 400, "Bad Request",
							   "{\"ok\":false,\"error\":\"focus_addr must be empty or 2..10 even hex chars\"}\n");
					return;
				}
			}
			const char *ch_s = json_find_val(body, "focus_channels");

			if (ch_s != NULL) {
				char ctmp[256] = "";

				if (!json_get_str(body, "focus_channels", ctmp, sizeof(ctmp)) ||
				    esb_focus_parse_channels_str(ctmp, &nf.ch_lo, &nf.ch_hi) != 0) {
					send_http_json_str(c, 400, "Bad Request",
							   "{\"ok\":false,\"error\":\"focus_channels must be empty or comma/range list in 0..125\"}\n");
					return;
				}
			} else {
				const char *ca = json_find_val(body, "channels");

				if (ca != NULL && *ca == '[') {
					if (esb_focus_parse_channels_arr(ca, &nf.ch_lo, &nf.ch_hi) != 0) {
						send_http_json_str(c, 400, "Bad Request",
								   "{\"ok\":false,\"error\":\"channels must be array of 0..125\"}\n");
						return;
					}
				}
			}
			int64_t lo_k = 0, flt_v = 0;

			if (json_find_val(body, "lo_khz") != NULL) {
				if (!json_get_i64(body, "lo_khz", &lo_k) ||
				    (lo_k != 0 && (lo_k < 2400000 || lo_k > 2525000))) {
					send_http_json_str(c, 400, "Bad Request",
							   "{\"ok\":false,\"error\":\"lo_khz must be 0 or 2400000..2525000\"}\n");
					return;
				}
				nf.lo_khz = (uint32_t)lo_k;
			}
			if (json_find_val(body, "filter_mhz") != NULL) {
				if (!json_get_i64(body, "filter_mhz", &flt_v) ||
				    (flt_v != 0 && flt_v != 20 && flt_v != 40 &&
				     flt_v != 80 && flt_v != 160 && flt_v != 320)) {
					send_http_json_str(c, 400, "Bad Request",
							   "{\"ok\":false,\"error\":\"filter_mhz must be 0, 20, 40, 80, 160, or 320\"}\n");
					return;
				}
				nf.filter_mhz = (uint16_t)flt_v;
			}
			nf.active = (nf.target_addr[0] != '\0' || (nf.ch_lo | nf.ch_hi) != 0ull) ? 1 : 0;
		}
		uint32_t next_gen = d->esb_focus.gen + 1u;

		if (next_gen == 0u)
			next_gen = 1u;
		nf.gen = next_gen;
		snprintf(nf.origin_id, sizeof(nf.origin_id), "%s", d->cl.node_id);
		d->esb_focus = nf;
		d->cl.state_json_dirty = 1;
		esb_ctrl_schedule(d, &d->esb_focus, now);
		if (d->cl.is_leader)
			broadcast_esb_focus_udp(d);
		flush_runtime_files(d, now);
		int len = format_esb_focus_json(&d->esb_focus, 1, d->api_buf, sizeof(d->api_buf));

		if (len > 0) {
			sse_broadcast(d, "esb_focus", d->api_buf);
			send_http_json(c, 200, "OK", d->api_buf, (size_t)len);
		} else {
			send_http_json_str(c, 200, "OK", "{\"ok\":true}\n");
		}
		return;
	}

	if (strcmp(method, "GET") == 0 &&
	    (strcmp(path, "/api/esb") == 0 || strcmp(path, "/api/esb/federation") == 0)) {
		int len = mesh_fed_format_esb_json(&d->fed, d->esb_sock_path,
						   esb_relay_client_count(d),
						   d->api_buf, sizeof(d->api_buf));

		if (len > 3 && d->api_buf[len - 2] == '}' && d->api_buf[len - 1] == '\n') {
			char tcp_ep[64];

			format_merged_tcp_endpoint(d, tcp_ep, sizeof(tcp_ep));
			size_t pos = (size_t)(len - 2);
			int extra = snprintf(d->api_buf + pos, sizeof(d->api_buf) - pos,
					     ",\"is_leader\":%s,\"merged_tcp_endpoint\":\"%s\","
					     "\"tcp_clients\":%d,\"esb_batches_tx\":%llu,"
					     "\"esb_batches_rx\":%llu}\n",
					     d->cl.is_leader ? "true" : "false",
					     tcp_ep,
					     esb_relay_tcp_client_count(d),
					     (unsigned long long)d->esb_batches_tx,
					     (unsigned long long)d->esb_batches_rx);

			if (extra > 0 && pos + (size_t)extra < sizeof(d->api_buf))
				len = (int)(pos + (size_t)extra);
		}
		if (len > 0)
			send_http_json(c, 200, "OK", d->api_buf, (size_t)len);
		else
			send_http_json_str(c, 500, "Internal Server Error",
					   "{\"ok\":false,\"error\":\"esb overflow\"}\n");
		return;
	}

	if (strcmp(method, "POST") == 0 &&
	    (strcmp(path, "/api/esb") == 0 || strcmp(path, "/api/ingest/esb") == 0)) {
		struct mesh_esb_pkt pkt;
		int64_t ch = -1, pid = 0, crc = 0, rssi = -70, ts = (int64_t)now;
		char pay_hex[MESH_ESB_PAYLOAD_MAX * 2 + 4] = "";

		memset(&pkt, 0, sizeof(pkt));
		if (!json_get_str(body, "node_id", pkt.node_id, sizeof(pkt.node_id)))
			snprintf(pkt.node_id, sizeof(pkt.node_id), "%s", d->cl.node_id);
		if (!json_get_str(body, "addr", pkt.addr_hex, sizeof(pkt.addr_hex)) &&
		    !json_get_str(body, "addr_hex", pkt.addr_hex, sizeof(pkt.addr_hex))) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"missing addr\"}\n");
			return;
		}
		if (!json_get_i64(body, "channel", &ch) || ch < 0 || ch > 125) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"channel must be 0..125\"}\n");
			return;
		}
		(void)json_get_i64(body, "pid", &pid);
		(void)json_get_i64(body, "crc", &crc);
		(void)json_get_i64(body, "rssi_dbm", &rssi);
		(void)json_get_i64(body, "ts_ms", &ts);
		if (rssi < -128)
			rssi = -128;
		if (rssi > 127)
			rssi = 127;
		int64_t fl_v = 0x13;

		if (json_find_val(body, "flags") != NULL)
			(void)json_get_i64(body, "flags", &fl_v);
		pkt.channel = (uint8_t)ch;
		pkt.pid = (uint8_t)(pid & 0xff);
		pkt.crc = (uint16_t)(crc & 0xffff);
		pkt.rssi_dbm = (int8_t)rssi;
		pkt.flags = (uint8_t)(fl_v & 0xff);
		pkt.ts_ms = ts >= 0 ? (uint64_t)ts : now;
		pkt.rate_code = 2;
		if (json_find_val(body, "payload_hex") != NULL) {
			if (!json_get_str(body, "payload_hex", pay_hex, sizeof(pay_hex))) {
				send_http_json_str(c, 400, "Bad Request",
						   "{\"ok\":false,\"error\":\"invalid payload_hex\"}\n");
				return;
			}
			size_t hlen = strlen(pay_hex);

			if ((hlen & 1u) != 0 || hlen / 2u > MESH_ESB_PAYLOAD_MAX) {
				send_http_json_str(c, 400, "Bad Request",
						   "{\"ok\":false,\"error\":\"invalid payload_hex length\"}\n");
				return;
			}
			size_t plen = hlen / 2u;

			if (plen > 0) {
				if (mesh_hex_decode(pay_hex, pkt.payload, plen) != 0) {
					send_http_json_str(c, 400, "Bad Request",
							   "{\"ok\":false,\"error\":\"invalid payload_hex\"}\n");
					return;
				}
				pkt.payload_len = (uint8_t)plen;
			}
		}
		struct mesh_esb_pkt best;
		int is_loc = (strcmp(pkt.node_id, d->cl.node_id) == 0);
		int rc = mesh_fed_ingest_esb_ex(&d->fed, &pkt, is_loc, &best);

		if (rc < 0) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"invalid esb packet\"}\n");
			return;
		}
		d->esb_last_activity_ms = now;
		if (rc == 1)
			esb_relay_emit(d, &best);
		char out[256];
		int n = snprintf(out, sizeof(out),
				 "{\"ok\":true,\"unique\":%s,\"deduped\":%s,"
				 "\"addr\":\"%s\",\"channel\":%u,\"best_rssi_dbm\":%d,"
				 "\"best_node_id\":\"%s\"}\n",
				 rc == 1 ? "true" : "false",
				 rc == 0 ? "true" : "false",
				 best.addr_hex, (unsigned)best.channel,
				 (int)best.rssi_dbm, best.node_id);

		if (n > 0 && (size_t)n < sizeof(out)) {
			if (rc == 1)
				sse_broadcast(d, "esb", out);
			send_http_json(c, 200, "OK", out, (size_t)n);
		} else {
			send_http_json_str(c, 200, "OK", "{\"ok\":true}\n");
		}
		return;
	}

	if (strcmp(method, "GET") == 0 && strcmp(path, "/api/tracks") == 0) {
		int len = mesh_fed_format_tracks_json(&d->fed, d->api_buf, sizeof(d->api_buf));

		if (len > 3 && d->api_buf[len - 2] == '}' && d->api_buf[len - 1] == '\n') {
			/* Embed fused TDOA/AoA/RSSI geoloc fixes alongside tracks[] */
			int glen = mesh_geoloc_format_json(&d->geoloc, &d->fed, d->ext_buf, sizeof(d->ext_buf));
			const char *fp = (glen > 0) ? strstr(d->ext_buf, "\"fixes\":[") : NULL;

			if (fp) {
				size_t pos = (size_t)(len - 2);
				const char *arr = fp + 8; /* starts at '[' */
				size_t alen = strlen(arr);

				while (alen > 0 && (arr[alen - 1] == '\n' || arr[alen - 1] == '}'))
					alen--;
				if (pos + 12 + alen + 3 < sizeof(d->api_buf)) {
					memcpy(d->api_buf + pos, ",\"geoloc\":", 10);
					pos += 10;
					memcpy(d->api_buf + pos, arr, alen);
					pos += alen;
					d->api_buf[pos++] = '}';
					d->api_buf[pos++] = '\n';
					d->api_buf[pos] = '\0';
					len = (int)pos;
				}
			}
			send_http_json(c, 200, "OK", d->api_buf, (size_t)len);
		} else {
			send_http_json_str(c, 500, "Internal Server Error",
					   "{\"ok\":false,\"error\":\"tracks overflow\"}\n");
		}
		return;
	}

	if (strcmp(method, "GET") == 0 && strcmp(path, "/api/geoloc") == 0) {
		int len = mesh_geoloc_format_json(&d->geoloc, &d->fed, d->api_buf, sizeof(d->api_buf));

		if (len > 0)
			send_http_json(c, 200, "OK", d->api_buf, (size_t)len);
		else
			send_http_json_str(c, 500, "Internal Server Error",
					   "{\"ok\":false,\"error\":\"geoloc overflow\"}\n");
		return;
	}

	if (strcmp(method, "POST") == 0 && strcmp(path, "/api/aoa") == 0) {
		char cat[16] = "sigwatch";
		char key[48] = "";
		char label[48] = "";

		if (json_find_val(body, "category") != NULL &&
		    !json_get_str(body, "category", cat, sizeof(cat))) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"invalid category\"}\n");
			return;
		}
		if (!json_get_str(body, "key", key, sizeof(key)) || !key[0]) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"missing key\"}\n");
			return;
		}
		if (json_find_val(body, "label") != NULL &&
		    !json_get_str(body, "label", label, sizeof(label))) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"invalid label\"}\n");
			return;
		}

		const char *obs_arr = json_find_val(body, "obs");
		int ingested = 0;
		int last_slot = -1;

		if (obs_arr != NULL) {
			if (*obs_arr != '[') {
				send_http_json_str(c, 400, "Bad Request",
						   "{\"ok\":false,\"error\":\"obs must be array\"}\n");
				return;
			}
			const char *p = obs_arr + 1;
			const char *os = NULL;
			size_t olen = 0;
			char obj[512];
			struct mesh_aoa_obs batch[MESH_GEOLOC_MAX_NODES];
			int batch_n = 0;

			/* Parse & validate ALL obs[] before mutating geoloc state (atomic batch) */
			while ((p = json_next_obj(p, &os, &olen)) != NULL) {
				if (batch_n >= MESH_GEOLOC_MAX_NODES) {
					send_http_json_str(c, 400, "Bad Request",
							   "{\"ok\":false,\"error\":\"too many aoa obs\"}\n");
					return;
				}
				if (olen >= sizeof(obj)) {
					send_http_json_str(c, 400, "Bad Request",
							   "{\"ok\":false,\"error\":\"aoa obs too large\"}\n");
					return;
				}
				memcpy(obj, os, olen);
				obj[olen] = '\0';
				if (parse_aoa_obj(obj, &d->cl, now, &batch[batch_n]) != 0) {
					send_http_json_str(c, 400, "Bad Request",
							   "{\"ok\":false,\"error\":\"invalid aoa observation\"}\n");
					return;
				}
				if (mesh_geoloc_validate_aoa(&d->cl, cat, key, &batch[batch_n]) != 0) {
					send_http_json_str(c, 400, "Bad Request",
							   "{\"ok\":false,\"error\":\"invalid aoa category or coordinates\"}\n");
					return;
				}
				batch_n++;
			}
			if (batch_n == 0) {
				send_http_json_str(c, 400, "Bad Request",
						   "{\"ok\":false,\"error\":\"empty aoa obs array\"}\n");
				return;
			}
			for (int i = 0; i < batch_n; i++) {
				int sl = mesh_geoloc_ingest_aoa(&d->geoloc, &d->cl, cat, key, label, &batch[i]);

				if (sl < 0) {
					send_http_json_str(c, 500, "Internal Server Error",
							   "{\"ok\":false,\"error\":\"aoa ingest failed\"}\n");
					return;
				}
				last_slot = sl;
				ingested++;
			}
		} else {
			struct mesh_aoa_obs aobs;

			if (parse_aoa_obj(body, &d->cl, now, &aobs) != 0) {
				send_http_json_str(c, 400, "Bad Request",
						   "{\"ok\":false,\"error\":\"invalid aoa observation\"}\n");
				return;
			}
			last_slot = mesh_geoloc_ingest_aoa(&d->geoloc, &d->cl, cat, key, label, &aobs);
			if (last_slot < 0) {
				send_http_json_str(c, 400, "Bad Request",
						   "{\"ok\":false,\"error\":\"invalid aoa category or coordinates\"}\n");
				return;
			}
			ingested = 1;
		}

		struct mesh_geoloc_fix fx;
		int has_fix = (last_slot >= 0 && d->geoloc.tracks[last_slot].aoa_fix.valid);

		if (has_fix)
			fx = d->geoloc.tracks[last_slot].aoa_fix;
		char out[320];
		int n;

		if (has_fix) {
			n = snprintf(out, sizeof(out),
				     "{\"ok\":true,\"ingested\":%d,\"fix\":{\"valid\":true,\"method\":\"aoa\","
				     "\"lat\":%.6f,\"lon\":%.6f,\"err_m\":%.2f,\"gdop\":%.2f,"
				     "\"nodes_used\":%d,\"mirror_mask\":%u}}\n",
				     ingested, fx.lat, fx.lon, fx.err_m, fx.gdop,
				     fx.nodes_used, (unsigned)fx.mirror_mask);
		} else {
			n = snprintf(out, sizeof(out),
				     "{\"ok\":true,\"ingested\":%d,\"fix\":null}\n", ingested);
		}
		if (n <= 0 || (size_t)n >= sizeof(out)) {
			send_http_json_str(c, 500, "Internal Server Error",
					   "{\"ok\":false,\"error\":\"aoa response overflow\"}\n");
			return;
		}
		if (has_fix)
			sse_broadcast(d, "geoloc", out);
		send_http_json(c, 200, "OK", out, (size_t)n);
		return;
	}

	if (strcmp(method, "POST") == 0 && strcmp(path, "/api/tdoa") == 0) {
		handle_tdoa_post(d, c, body, now);
		return;
	}

	if (strcmp(method, "GET") == 0 && strcmp(path, "/api/rtk") == 0) {
		int len = mesh_geoloc_format_rtk_json(&d->geoloc, &d->cl, d->api_buf, sizeof(d->api_buf));

		if (len > 0)
			send_http_json(c, 200, "OK", d->api_buf, (size_t)len);
		else
			send_http_json_str(c, 500, "Internal Server Error",
					   "{\"ok\":false,\"error\":\"rtk overflow\"}\n");
		return;
	}

	if (strcmp(method, "POST") == 0 && strcmp(path, "/api/rtk") == 0) {
		char base_id[MESH_NODE_ID_MAX] = "";
		int enabled = d->geoloc.rtk_enabled;

		if (json_find_val(body, "base_node_id") != NULL) {
			if (!json_get_str(body, "base_node_id", base_id, sizeof(base_id)) ||
			    (base_id[0] && !mesh_node_id_valid(base_id))) {
				send_http_json_str(c, 400, "Bad Request",
						   "{\"ok\":false,\"error\":\"invalid base_node_id\"}\n");
				return;
			}
		}
		if (json_find_val(body, "enabled") != NULL) {
			if (!json_get_bool(body, "enabled", &enabled)) {
				send_http_json_str(c, 400, "Bad Request",
						   "{\"ok\":false,\"error\":\"invalid enabled boolean\"}\n");
				return;
			}
		}
		if (mesh_geoloc_set_rtk(&d->geoloc, &d->cl, base_id, enabled) != 0) {
			send_http_json_str(c, 404, "Not Found",
					   "{\"ok\":false,\"error\":\"unknown base_node_id in cluster\"}\n");
			return;
		}
		d->cl.state_json_dirty = 1;
		if (format_full_state_json(d, now, d->state_buf, sizeof(d->state_buf)) > 0)
			(void)mesh_write_file_atomic(d->state_file, d->state_buf, 0644);
		int len = mesh_geoloc_format_rtk_json(&d->geoloc, &d->cl, d->api_buf, sizeof(d->api_buf));

		if (len > 0)
			send_http_json(c, 200, "OK", d->api_buf, (size_t)len);
		else
			send_http_json_str(c, 200, "OK", "{\"ok\":true}\n");
		return;
	}

	if (strcmp(method, "GET") == 0 && strcmp(path, "/api/ota") == 0) {
		int len = mesh_geoloc_format_ota_json(&d->cl, d->api_buf, sizeof(d->api_buf));

		if (len > 0)
			send_http_json(c, 200, "OK", d->api_buf, (size_t)len);
		else
			send_http_json_str(c, 500, "Internal Server Error",
					   "{\"ok\":false,\"error\":\"ota overflow\"}\n");
		return;
	}

	if (strcmp(method, "GET") == 0 && strcmp(path, "/api/radar") == 0) {
		int len = mesh_geoloc_format_radar_json(&d->geoloc, &d->cl, now,
							d->api_buf, sizeof(d->api_buf));

		if (len > 0)
			send_http_json(c, 200, "OK", d->api_buf, (size_t)len);
		else
			send_http_json_str(c, 500, "Internal Server Error",
					   "{\"ok\":false,\"error\":\"radar overflow\"}\n");
		return;
	}

	if (strcmp(method, "POST") == 0 &&
	    (strcmp(path, "/api/radar") == 0 || strcmp(path, "/api/ingest/radar") == 0)) {
		struct mesh_radar_obs obs;
		int64_t band = 1, ch = 36, ts = (int64_t)now;
		double dopp = 0.0, vel = 0.0, score = 0.0, range_m = 0.0;
		double bearing = 0.0, heading = 0.0, conf = 0.0, lat = 0.0, lon = 0.0;
		int aoa_v = 0, mirror = 0;

		memset(&obs, 0, sizeof(obs));
		if (json_find_val(body, "node_id") != NULL) {
			if (!json_get_str(body, "node_id", obs.node_id, sizeof(obs.node_id)) ||
			    !mesh_node_id_valid(obs.node_id)) {
				send_http_json_str(c, 400, "Bad Request",
						   "{\"ok\":false,\"error\":\"invalid node_id\"}\n");
				return;
			}
		} else {
			snprintf(obs.node_id, sizeof(obs.node_id), "%s", d->cl.node_id);
		}
		(void)json_get_i64(body, "band", &band);
		(void)json_get_i64(body, "channel", &ch);
		if (band < 0 || band > 2 || ch < 0 || ch > 233) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"invalid band or channel\"}\n");
			return;
		}
		if (!json_get_str(body, "state", obs.state, sizeof(obs.state)))
			snprintf(obs.state, sizeof(obs.state), "quiet");
		(void)json_get_f64(body, "doppler_hz", &dopp);
		(void)json_get_f64(body, "vel_mps", &vel);
		(void)json_get_f64(body, "score", &score);
		(void)json_get_f64(body, "range_m", &range_m);
		(void)json_get_f64(body, "bearing_deg", &bearing);
		(void)json_get_f64(body, "heading_deg", &heading);
		(void)json_get_f64(body, "aoa_conf", &conf);
		if (json_find_val(body, "aoa_valid") != NULL) {
			if (!json_get_bool(body, "aoa_valid", &aoa_v)) {
				send_http_json_str(c, 400, "Bad Request",
						   "{\"ok\":false,\"error\":\"invalid aoa_valid\"}\n");
				return;
			}
		} else if (json_find_val(body, "bearing_deg") != NULL && conf > 0.0) {
			aoa_v = 1;
		}
		if (json_find_val(body, "mirror_ambiguous") != NULL)
			(void)json_get_bool(body, "mirror_ambiguous", &mirror);
		if (json_find_val(body, "ts_ms") != NULL) {
			if (!json_get_i64(body, "ts_ms", &ts) || ts < 0) {
				send_http_json_str(c, 400, "Bad Request",
						   "{\"ok\":false,\"error\":\"invalid ts_ms\"}\n");
				return;
			}
		}
		int has_lat = json_get_f64(body, "lat", &lat);
		int has_lon = json_get_f64(body, "lon", &lon);

		if (has_lat || has_lon) {
			if (!has_lat || !has_lon || !gps_coord_valid(lat, lon)) {
				send_http_json_str(c, 400, "Bad Request",
						   "{\"ok\":false,\"error\":\"invalid lat/lon\"}\n");
				return;
			}
			obs.has_pos = 1;
			obs.lat = lat;
			obs.lon = lon;
		}
		obs.band = (int)band;
		obs.channel = (int)ch;
		if (!f64_to_f32_safe(dopp, &obs.doppler_hz) ||
		    !f64_to_f32_safe(vel, &obs.vel_mps) ||
		    !f64_to_f32_safe(score, &obs.score) ||
		    !f64_to_f32_safe(range_m, &obs.range_m) ||
		    !f64_to_f32_safe(bearing, &obs.bearing_deg) ||
		    !f64_to_f32_safe(heading, &obs.heading_deg) ||
		    !f64_to_f32_safe(conf, &obs.aoa_conf)) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"numeric field out of range\"}\n");
			return;
		}
		obs.aoa_valid = aoa_v ? 1 : 0;
		obs.mirror_ambiguous = mirror ? 1 : 0;
		/* Always stamp monotonic clock on ingest to prevent wall-clock vs monotonic poisoning */
		(void)ts;
		obs.ts_ms = now;

		if (mesh_geoloc_ingest_radar(&d->geoloc, &d->cl, &obs) < 0) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"invalid radar observation\"}\n");
			return;
		}
		int len = mesh_geoloc_format_radar_json(&d->geoloc, &d->cl, now,
							d->api_buf, sizeof(d->api_buf));

		if (len > 0) {
			sse_broadcast(d, "radar", d->api_buf);
			send_http_json(c, 200, "OK", d->api_buf, (size_t)len);
		} else {
			send_http_json_str(c, 200, "OK", "{\"ok\":true}\n");
		}
		return;
	}

	if (strcmp(method, "POST") == 0 && strcmp(path, "/api/radar/mode") == 0) {
		char mode_s[24] = "";
		int64_t band = -1, ch = 0;

		if (!json_get_str(body, "mode", mode_s, sizeof(mode_s))) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"missing mode (dual_band|multistatic)\"}\n");
			return;
		}
		enum mesh_radar_part_mode rm;

		if (strcmp(mode_s, "dual_band") == 0)
			rm = MESH_RADAR_MODE_DUAL_BAND;
		else if (strcmp(mode_s, "multistatic") == 0)
			rm = MESH_RADAR_MODE_MULTISTATIC;
		else {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"mode must be dual_band or multistatic\"}\n");
			return;
		}
		if (json_find_val(body, "band") != NULL &&
		    (!json_get_i64(body, "band", &band) || band < 0 || band > 2)) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"band must be 0, 1, or 2\"}\n");
			return;
		}
		if (json_find_val(body, "channel") != NULL &&
		    (!json_get_i64(body, "channel", &ch) || ch < 1 || ch > 233)) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"channel must be 1..233\"}\n");
			return;
		}
		if (mesh_geoloc_set_radar_mode(&d->geoloc, rm, (int)band, (int)ch) != 0) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"invalid radar mode config\"}\n");
			return;
		}
		(void)compute_partition_plan(d, d->part_role_filter, &d->part_plan);
		d->cl.state_json_dirty = 1;
		flush_runtime_files(d, now);
		broadcast_radar_mode_udp(d);
		int len = mesh_geoloc_format_radar_json(&d->geoloc, &d->cl, now,
							d->api_buf, sizeof(d->api_buf));

		if (len > 0) {
			sse_broadcast(d, "radar", d->api_buf);
			send_http_json(c, 200, "OK", d->api_buf, (size_t)len);
		} else {
			send_http_json_str(c, 200, "OK", "{\"ok\":true}\n");
		}
		return;
	}

	if (strcmp(method, "POST") == 0 &&
	    (strcmp(path, "/api/tracks") == 0 || strcmp(path, "/api/ingest/track") == 0)) {
		struct mesh_track_obs obs;
		double rssi = -70.0, snr = 10.0, lat = 0.0, lon = 0.0, p0 = 0.0, pln = 0.0;
		int64_t freq = 0, ts = (int64_t)now;

		memset(&obs, 0, sizeof(obs));
		if (!json_get_str(body, "category", obs.category, sizeof(obs.category)) ||
		    !json_get_str(body, "key", obs.key, sizeof(obs.key))) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"missing category or key\"}\n");
			return;
		}
		(void)json_get_str(body, "label", obs.label, sizeof(obs.label));
		if (!json_get_str(body, "node_id", obs.node_id, sizeof(obs.node_id)))
			snprintf(obs.node_id, sizeof(obs.node_id), "%s", d->cl.node_id);
		if (!json_get_f64(body, "rssi_dbm", &rssi)) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"missing rssi_dbm\"}\n");
			return;
		}
		(void)json_get_f64(body, "snr_db", &snr);
		if (!isfinite(snr) || snr < -100.0 || snr > 150.0) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"snr_db must be -100..150\"}\n");
			return;
		}
		if (!isfinite(rssi) || rssi < -140.0 || rssi > 20.0) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"rssi_dbm must be -140..20\"}\n");
			return;
		}
		(void)json_get_i64(body, "freq_mhz", &freq);
		(void)json_get_i64(body, "ts_ms", &ts);
		obs.freq_mhz = (int)freq;
		obs.rssi_dbm = (float)rssi;
		obs.snr_db = (float)snr;
		obs.ts_ms = ts >= 0 ? (uint64_t)ts : now;
		int have_lat = json_get_f64(body, "lat", &lat);
		int have_lon = json_get_f64(body, "lon", &lon);

		if (have_lat || have_lon) {
			if (!have_lat || !have_lon || !gps_coord_valid(lat, lon)) {
				send_http_json_str(c, 400, "Bad Request",
						   "{\"ok\":false,\"error\":\"invalid lat/lon coordinates\"}\n");
				return;
			}
			obs.has_node_pos = 1;
			obs.node_lat = lat;
			obs.node_lon = lon;
		}
		if (json_get_f64(body, "ref_rssi_1m", &p0))
			obs.ref_rssi_1m = (float)p0;
		if (json_get_f64(body, "path_loss_n", &pln))
			obs.path_loss_n = (float)pln;

		/* Validate optional coherent 2-ch AoA fields BEFORE mutating tracks */
		struct mesh_aoa_obs aobs;
		int has_aoa = (json_find_val(body, "bearing_deg") != NULL);

		if (has_aoa && parse_aoa_obj(body, &d->cl, now, &aobs) != 0) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"invalid bearing_deg/aoa fields\"}\n");
			return;
		}

		int slot = mesh_fed_ingest_track(&d->fed, &d->cl, &obs);

		if (slot < 0) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"invalid track observation\"}\n");
			return;
		}
		if (has_aoa) {
			(void)mesh_geoloc_ingest_aoa(&d->geoloc, &d->cl, obs.category,
						     obs.key, obs.label, &aobs);
		}
		int tlen = mesh_fed_format_single_track_json(&d->fed.tracks[slot],
							     d->api_buf, sizeof(d->api_buf) - 32);

		if (tlen > 0) {
			sse_broadcast(d, "track", d->api_buf);
			int flen = snprintf(d->ext_buf, sizeof(d->ext_buf),
					    "{\"ok\":true,\"track\":%s}\n", d->api_buf);

			if (flen > 0 && (size_t)flen < sizeof(d->ext_buf)) {
				send_http_json(c, 200, "OK", d->ext_buf, (size_t)flen);
				return;
			}
		}
		send_http_json_str(c, 200, "OK", "{\"ok\":true}\n");
		return;
	}

	if (strcmp(method, "GET") == 0 && strcmp(path, "/api/spectrum") == 0) {
		int len = mesh_fed_format_spectrum_json(&d->fed, d->api_buf, sizeof(d->api_buf));

		if (len > 0)
			send_http_json(c, 200, "OK", d->api_buf, (size_t)len);
		else
			send_http_json_str(c, 500, "Internal Server Error",
					   "{\"ok\":false,\"error\":\"spectrum overflow\"}\n");
		return;
	}

	if (strcmp(method, "POST") == 0 &&
	    (strcmp(path, "/api/spectrum") == 0 || strcmp(path, "/api/ingest/spectrum") == 0)) {
		struct mesh_spec_slice sl;
		int64_t band = -1, fs = 0, fe = 0, ts = (int64_t)now;

		memset(&sl, 0, sizeof(sl));
		if (!json_get_str(body, "node_id", sl.node_id, sizeof(sl.node_id)))
			snprintf(sl.node_id, sizeof(sl.node_id), "%s", d->cl.node_id);
		if (!json_get_i64(body, "band", &band) ||
		    !json_get_i64(body, "freq_start_mhz", &fs) ||
		    !json_get_i64(body, "freq_end_mhz", &fe) ||
		    !json_get_i8_array(body, "bins_dbm", sl.bins_dbm,
				       MESH_SPEC_BINS_MAX, &sl.bin_count)) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"invalid spectrum slice\"}\n");
			return;
		}
		(void)json_get_i64(body, "ts_ms", &ts);
		sl.band = (int)band;
		sl.freq_start_mhz = (int)fs;
		sl.freq_end_mhz = (int)fe;
		sl.ts_ms = ts >= 0 ? (uint64_t)ts : now;
		if (mesh_fed_ingest_spectrum(&d->fed, &sl) != 0) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"spectrum slice out of range\"}\n");
			return;
		}
		char out[160];
		int n = snprintf(out, sizeof(out),
				 "{\"ok\":true,\"node_id\":\"%s\",\"band\":%d,\"bins\":%d}\n",
				 sl.node_id, sl.band, sl.bin_count);

		send_http_json(c, 200, "OK", out, (size_t)(n > 0 ? n : 0));
		return;
	}

	if (strcmp(method, "POST") == 0 && strcmp(path, "/api/cue") == 0) {
		struct mesh_cue_req req;
		int64_t band = 0, freq = 0, bw = 20;
		double rssi = -65.0;

		memset(&req, 0, sizeof(req));
		if (!json_get_str(body, "kind", req.kind, sizeof(req.kind)) ||
		    !mesh_coord_cue_kind_valid(req.kind) ||
		    !json_get_i64(body, "freq_mhz", &freq)) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"expected kind (fpv|droneid|elrs|esb|sniffer|spectrum) and freq_mhz\"}\n");
			return;
		}
		(void)json_get_i64(body, "band", &band);
		(void)json_get_i64(body, "bw_mhz", &bw);
		(void)json_get_f64(body, "rssi_dbm", &rssi);
		if (json_find_val(body, "sentry_id") != NULL) {
			if (!json_get_str(body, "sentry_id", req.sentry_id, sizeof(req.sentry_id)) ||
			    (req.sentry_id[0] && !mesh_node_id_valid(req.sentry_id))) {
				send_http_json_str(c, 400, "Bad Request",
						   "{\"ok\":false,\"error\":\"invalid sentry_id\"}\n");
				return;
			}
		}
		if (band < 0 || band > 2 || freq < 2000 || freq > 7200 ||
		    bw < 1 || bw > 320 || !isfinite(rssi) || rssi < -140.0 || rssi > 20.0) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"cue parameters out of range\"}\n");
			return;
		}
		req.band = (int)band;
		req.freq_mhz = (int)freq;
		req.bw_mhz = (int)bw;
		req.rssi_dbm = (float)rssi;

		char tracker[MESH_NODE_ID_MAX] = "";
		struct mesh_cue_record rec;
		int rc = mesh_coord_dispatch_cue(&d->coord, &d->cl, &req, now, tracker, &rec);

		d->cl.state_json_dirty = 1;
		if (rc != 0) {
			send_http_json_str(c, 409, "Conflict",
					   "{\"ok\":false,\"error\":\"no healthy standby tracker available\"}\n");
			return;
		}

		/* Dispatch authenticated mesh role assignment to chosen tracker */
		struct mesh_packet pkt;
		uint32_t dst_ip = 0;
		uint16_t dst_port = 0;
		int arc = mesh_cluster_assign_role(&d->cl, tracker, req.kind, now,
						   &pkt, &dst_ip, &dst_port);

		if (arc == 1 && (d->cl.has_key || d->cl.trust_mode == MESH_TRUST_OPEN)) {
			uint8_t raw[MESH_PACKET_SIZE];

			if (mesh_packet_encode(&pkt, d->cl.has_key ? d->cl.key : NULL,
					       d->cl.has_key, raw) == 0)
				send_udp_to(d, dst_ip, dst_port, raw);
		}
		flush_runtime_files(d, now);

		char out[320];
		int n = snprintf(out, sizeof(out),
				 "{\"ok\":true,\"cue\":{\"id\":%u,\"kind\":\"%s\",\"band\":%d,"
				 "\"freq_mhz\":%d,\"bw_mhz\":%d,\"rssi_dbm\":%.1f,"
				 "\"sentry_id\":\"%s\",\"tracker_id\":\"%s\",\"status\":\"%s\"}}\n",
				 (unsigned)rec.id, rec.kind, rec.band, rec.freq_mhz, rec.bw_mhz,
				 (double)rec.rssi_dbm, rec.sentry_id, rec.tracker_id, rec.status);

		if (n > 0 && (size_t)n < sizeof(out)) {
			sse_broadcast(d, "cue", out);
			send_http_json(c, 200, "OK", out, (size_t)n);
		} else {
			send_http_json_str(c, 200, "OK", "{\"ok\":true}\n");
		}
		return;
	}

	if (strcmp(method, "GET") == 0 && strcmp(path, "/api/policy") == 0) {
		char pbuf[256];
		int pn = mesh_coord_format_policy_json(&d->coord.policy, pbuf, sizeof(pbuf));

		if (pn > 0) {
			char out[320];
			int n = snprintf(out, sizeof(out), "{\"ok\":true,\"policy\":%s}\n", pbuf);

			send_http_json(c, 200, "OK", out, (size_t)(n > 0 ? n : 0));
		} else {
			send_http_json_str(c, 500, "Internal Server Error", "{\"ok\":false}\n");
		}
		return;
	}

	if (strcmp(method, "POST") == 0 && strcmp(path, "/api/policy") == 0) {
		struct mesh_coord_policy next = d->coord.policy;
		int bval = 0;
		int64_t ival = 0;

		if (json_find_val(body, "auto_partition") != NULL) {
			if (!json_get_bool(body, "auto_partition", &bval)) {
				send_http_json_str(c, 400, "Bad Request",
						   "{\"ok\":false,\"error\":\"auto_partition must be boolean\"}\n");
				return;
			}
			next.auto_partition = bval;
		}
		if (json_find_val(body, "auto_failover") != NULL) {
			if (!json_get_bool(body, "auto_failover", &bval)) {
				send_http_json_str(c, 400, "Bad Request",
						   "{\"ok\":false,\"error\":\"auto_failover must be boolean\"}\n");
				return;
			}
			next.auto_failover = bval;
		}
		if (json_find_val(body, "thermal_limit_c") != NULL) {
			if (!json_get_i64(body, "thermal_limit_c", &ival) || ival < 50 || ival > 110) {
				send_http_json_str(c, 400, "Bad Request",
						   "{\"ok\":false,\"error\":\"thermal_limit_c must be 50..110\"}\n");
				return;
			}
			next.thermal_limit_c = (int)ival;
		}
		if (json_find_val(body, "healthy_limit_c") != NULL) {
			if (!json_get_i64(body, "healthy_limit_c", &ival) || ival < 30 || ival > 109) {
				send_http_json_str(c, 400, "Bad Request",
						   "{\"ok\":false,\"error\":\"healthy_limit_c must be 30..109\"}\n");
				return;
			}
			next.healthy_limit_c = (int)ival;
		}
		if (next.healthy_limit_c >= next.thermal_limit_c) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"healthy_limit_c must be < thermal_limit_c\"}\n");
			return;
		}
		if (json_find_val(body, "thermal_sustain_ms") != NULL) {
			if (!json_get_i64(body, "thermal_sustain_ms", &ival) || ival < 0 || ival > 60000) {
				send_http_json_str(c, 400, "Bad Request",
						   "{\"ok\":false,\"error\":\"thermal_sustain_ms must be 0..60000\"}\n");
				return;
			}
			next.thermal_sustain_ms = (uint32_t)ival;
		}
		d->coord.policy = next;
		d->cl.state_json_dirty = 1;
		step_coord_failover(d, now);
		flush_runtime_files(d, now);

		char pbuf[256], out[320];
		int pn = mesh_coord_format_policy_json(&d->coord.policy, pbuf, sizeof(pbuf));
		int n = (pn > 0) ? snprintf(out, sizeof(out), "{\"ok\":true,\"policy\":%s}\n", pbuf) : 0;

		send_http_json(c, 200, "OK", out, (size_t)(n > 0 ? n : 0));
		return;
	}

	if (strcmp(method, "POST") == 0 && strcmp(path, "/api/telemetry") == 0) {
		char target[MESH_NODE_ID_MAX] = "";
		char svc[MESH_ROLE_MAX] = "";
		int64_t temp_v = 0;
		double lat = 0.0, lon = 0.0;
		int have_temp = json_get_i64(body, "temp_c", &temp_v);
		int have_lat = json_get_f64(body, "lat", &lat);
		int have_lon = json_get_f64(body, "lon", &lon);
		int have_gps = 0;

		if (have_lat || have_lon) {
			if (!have_lat || !have_lon || !gps_coord_valid(lat, lon)) {
				send_http_json_str(c, 400, "Bad Request",
						   "{\"ok\":false,\"error\":\"invalid lat/lon coordinates\"}\n");
				return;
			}
			have_gps = 1;
		}
		int have_svc = json_get_str(body, "active_service", svc, sizeof(svc)) ||
			       json_get_str(body, "active_svc", svc, sizeof(svc));

		if (have_svc && !mesh_role_valid(svc)) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"invalid active_service\"}\n");
			return;
		}
		if (have_temp && (temp_v < -40 || temp_v > 125)) {
			send_http_json_str(c, 400, "Bad Request",
					   "{\"ok\":false,\"error\":\"temp_c must be -40..125\"}\n");
			return;
		}
		if (!json_get_str(body, "node_id", target, sizeof(target)))
			snprintf(target, sizeof(target), "%s", d->cl.node_id);

		int updated = 0;

		if (strcmp(target, d->cl.node_id) == 0) {
			if (have_temp) {
				d->cl.has_temp = 1;
				d->cl.temp_c = (int8_t)temp_v;
				d->explicit_temp = 1;
			}
			if (have_gps) {
				d->cl.has_gps = 1;
				d->cl.lat = lat;
				d->cl.lon = lon;
				d->explicit_gps = 1;
			}
			if (have_svc) {
				snprintf(d->cl.active_svc, sizeof(d->cl.active_svc), "%s", svc);
				d->explicit_active_svc = 1;
				if (strcmp(svc, "idle") == 0) {
					d->role_grace_until_ms = 0;
					d->role_grace_svc[0] = '\0';
					memset(&d->applied_part, 0, sizeof(d->applied_part));
					d->pending_part_since_ms = 0;
				}
			}
			updated = 1;
		} else {
			for (int i = 0; i < MESH_MAX_PEERS; i++) {
				struct mesh_peer *p = &d->cl.peers[i];

				if (p->in_use && p->paired && strcmp(p->node_id, target) == 0) {
					if (have_temp) {
						p->has_temp = 1;
						p->temp_c = (int8_t)temp_v;
					}
					if (have_gps) {
						p->has_gps = 1;
						p->lat = lat;
						p->lon = lon;
					}
					if (have_svc)
						snprintf(p->active_svc, sizeof(p->active_svc), "%s", svc);
					updated = 1;
					break;
				}
			}
		}
		if (!updated) {
			send_http_json_str(c, 404, "Not Found",
					   "{\"ok\":false,\"error\":\"unknown or unpaired node\"}\n");
			return;
		}
		d->cl.state_json_dirty = 1;
		step_coord_failover(d, now);
		flush_runtime_files(d, now);
		if (strcmp(target, d->cl.node_id) == 0)
			send_beacon(d, now);
		send_http_json_str(c, 200, "OK", "{\"ok\":true}\n");
		return;
	}

	if (strcmp(method, "GET") == 0 && strcmp(path, "/api/trust") == 0) {
		const char *tm = d->cl.trust_mode == MESH_TRUST_OPEN ? "open" : "paired";
		char out[128];
		int n = snprintf(out, sizeof(out),
				 "{\"ok\":true,\"trust\":\"%s\",\"trust_mode\":\"%s\"}\n",
				 tm, tm);

		send_http_json(c, 200, "OK", out, (size_t)(n > 0 ? n : 0));
		return;
	}

	if (strcmp(method, "POST") == 0 && strcmp(path, "/api/trust") == 0) {
		static const char bad_trust[] = "{\"ok\":false,\"error\":\"trust must be open or paired\"}\n";
		char trust[16] = "";

		if (!json_get_str(body, "trust", trust, sizeof(trust)) &&
		    !json_get_str(body, "trust_mode", trust, sizeof(trust))) {
			send_http_json(c, 400, "Bad Request", bad_trust, sizeof(bad_trust) - 1);
			return;
		}
		enum mesh_trust_mode new_mode;

		if (strcmp(trust, "open") == 0)
			new_mode = MESH_TRUST_OPEN;
		else if (strcmp(trust, "paired") == 0)
			new_mode = MESH_TRUST_PAIRED;
		else {
			send_http_json(c, 400, "Bad Request", bad_trust, sizeof(bad_trust) - 1);
			return;
		}
		(void)mesh_cluster_set_trust_mode(&d->cl, new_mode, now);
		save_override_conf(d);
		flush_runtime_files(d, now);
		send_beacon(d, now);

		int paired_online = 0;

		for (int i = 0; i < MESH_MAX_PEERS; i++) {
			if (d->cl.peers[i].in_use && d->cl.peers[i].paired && d->cl.peers[i].online)
				paired_online++;
		}
		const char *tm = d->cl.trust_mode == MESH_TRUST_OPEN ? "open" : "paired";
		char out[160];
		int n = snprintf(out, sizeof(out),
				 "{\"ok\":true,\"trust\":\"%s\",\"trust_mode\":\"%s\","
				 "\"is_leader\":%s,\"cluster_size\":%d}\n",
				 tm, tm, d->cl.is_leader ? "true" : "false", 1 + paired_online);

		send_http_json(c, 200, "OK", out, (size_t)(n > 0 ? n : 0));
		return;
	}

	if (strcmp(method, "POST") == 0 && strcmp(path, "/api/pair/clear") == 0) {
		uint8_t key[MESH_KEY_LEN];

		if (mesh_random_bytes(key, sizeof(key)) != 0) {
			send_http_json(c, 500, "Internal Server Error",
				       "{\"ok\":false,\"error\":\"entropy unavailable\"}\n", 44);
			return;
		}
		mesh_cluster_set_key(&d->cl, key);
		(void)save_key_file(d->key_file, key);
		mesh_secure_zero(key, sizeof(key));
		mesh_cluster_elect(&d->cl, now);
		flush_runtime_files(d, now);
		send_beacon(d, now);
		char out[192];
		int n = snprintf(out, sizeof(out),
				 "{\"ok\":true,\"fingerprint\":\"%s\",\"node_id\":\"%s\"}\n",
				 d->cl.key_fingerprint, d->cl.node_id);

		send_http_json(c, 200, "OK", out, (size_t)(n > 0 ? n : 0));
		return;
	}

	if (strcmp(method, "POST") == 0 && strcmp(path, "/api/pair/token") == 0) {
		int rotate = 0;

		json_get_bool(body, "rotate", &rotate);
		if (rotate || !d->cl.has_key) {
			uint8_t key[MESH_KEY_LEN];

			if (mesh_random_bytes(key, sizeof(key)) != 0) {
				send_http_json(c, 500, "Internal Server Error",
					       "{\"ok\":false,\"error\":\"entropy unavailable\"}\n", 44);
				return;
			}
			mesh_cluster_set_key(&d->cl, key);
			(void)save_key_file(d->key_file, key);
			mesh_secure_zero(key, sizeof(key));
			send_beacon(d, now);
		}
		char token[MESH_KEY_LEN * 2 + 1];
		char out[256];

		mesh_hex_encode(d->cl.key, MESH_KEY_LEN, token, sizeof(token));
		int n = snprintf(out, sizeof(out),
				 "{\"ok\":true,\"token\":\"%s\",\"fingerprint\":\"%s\",\"node_id\":\"%s\"}\n",
				 token, d->cl.key_fingerprint, d->cl.node_id);

		mesh_secure_zero(token, sizeof(token));
		if (n > 0 && (size_t)n < sizeof(out))
			send_http_json(c, 200, "OK", out, (size_t)n);
		else
			send_http_json(c, 500, "Internal Server Error", "{\"ok\":false}\n", 13);
		mesh_secure_zero(out, sizeof(out));
		return;
	}

	if (strcmp(method, "POST") == 0 && strcmp(path, "/api/pair/join") == 0) {
		char token[96] = "";

		if (!json_get_str(body, "token", token, sizeof(token)) &&
		    !json_get_str(body, "key", token, sizeof(token))) {
			send_http_json(c, 400, "Bad Request",
				       "{\"ok\":false,\"error\":\"expected 64-hex token\"}\n", 46);
			return;
		}
		uint8_t key[MESH_KEY_LEN];

		if (mesh_hex_decode(token, key, MESH_KEY_LEN) != 0) {
			mesh_secure_zero(token, sizeof(token));
			send_http_json(c, 400, "Bad Request",
				       "{\"ok\":false,\"error\":\"invalid 64-hex pairing token\"}\n", 53);
			return;
		}
		mesh_secure_zero(token, sizeof(token));
		mesh_cluster_set_key(&d->cl, key);
		(void)save_key_file(d->key_file, key);
		mesh_secure_zero(key, sizeof(key));
		send_beacon(d, now);
		char out[192];
		int n = snprintf(out, sizeof(out),
				 "{\"ok\":true,\"fingerprint\":\"%s\",\"node_id\":\"%s\"}\n",
				 d->cl.key_fingerprint, d->cl.node_id);

		send_http_json(c, 200, "OK", out, (size_t)(n > 0 ? n : 0));
		return;
	}

	if (strcmp(method, "POST") == 0 && strcmp(path, "/api/role") == 0) {
		char target[MESH_NODE_ID_MAX] = "";
		char role[MESH_ROLE_MAX] = "";

		if (!json_get_str(body, "node_id", target, sizeof(target)))
			snprintf(target, sizeof(target), "%s", d->cl.node_id);
		if (!json_get_str(body, "role", role, sizeof(role)) || !mesh_role_valid(role)) {
			send_http_json(c, 400, "Bad Request",
				       "{\"ok\":false,\"error\":\"invalid or missing role\"}\n", 48);
			return;
		}
		struct mesh_packet pkt;
		uint32_t dst_ip = 0;
		uint16_t dst_port = 0;
		int rc = mesh_cluster_assign_role(&d->cl, target, role, now,
						  &pkt, &dst_ip, &dst_port);

		if (rc < 0) {
			send_http_json(c, 404, "Not Found",
				       "{\"ok\":false,\"error\":\"unknown or unpaired peer\"}\n", 49);
			return;
		}
		if (rc == 0 && strcmp(role, "idle") == 0) {
			d->role_grace_until_ms = 0;
			d->role_grace_svc[0] = '\0';
		}
		if (rc == 1 && (d->cl.has_key || d->cl.trust_mode == MESH_TRUST_OPEN)) {
			uint8_t raw[MESH_PACKET_SIZE];

			if (mesh_packet_encode(&pkt, d->cl.has_key ? d->cl.key : NULL,
					       d->cl.has_key, raw) == 0)
				send_udp_to(d, dst_ip, dst_port, raw);
		}
		char out[160];
		int n = snprintf(out, sizeof(out),
				 "{\"ok\":true,\"node_id\":\"%s\",\"role\":\"%s\"}\n",
				 target, role);

		send_http_json(c, 200, "OK", out, (size_t)(n > 0 ? n : 0));
		return;
	}

	if (strcmp(method, "POST") == 0 && strcmp(path, "/api/partition") == 0) {
		char preset[32] = "";
		char role_f[MESH_ROLE_MAX] = "";
		char rmode_s[24] = "";
		int enabled_v = 0;
		int64_t rband = -1, rch = 0;
		int has_enabled = json_get_bool(body, "enabled", &enabled_v);
		int has_role = json_get_str(body, "role", role_f, sizeof(role_f));
		int has_rmode = json_get_str(body, "radar_mode", rmode_s, sizeof(rmode_s));

		if (json_get_str(body, "preset", preset, sizeof(preset))) {
			int count = mesh_cluster_partition_preset(&d->cl, preset, now);

			if (count < 0) {
				send_http_json(c, 400, "Bad Request",
					       "{\"ok\":false,\"error\":\"unknown preset\"}\n", 39);
				return;
			}
			dispatch_pending_peer_roles(d, now);
			flush_runtime_files(d, now);
			char out[128];
			int n = snprintf(out, sizeof(out),
					 "{\"ok\":true,\"preset\":\"%s\",\"assigned\":%d}\n",
					 preset, count);

			send_http_json(c, 200, "OK", out, (size_t)(n > 0 ? n : 0));
			return;
		}

		if (has_enabled || has_role || has_rmode) {
			char next_role[MESH_ROLE_MAX];

			snprintf(next_role, sizeof(next_role), "%s", d->part_role_filter);
			if (has_role) {
				if (role_f[0] == '\0' || strcmp(role_f, "all") == 0) {
					next_role[0] = '\0';
				} else {
					char canon[MESH_ROLE_MAX];

					if (!mesh_partition_canonical_role(role_f, role_f,
									   canon, sizeof(canon))) {
						send_http_json_str(c, 400, "Bad Request",
								   "{\"ok\":false,\"error\":\"invalid partition role\"}\n");
						return;
					}
					snprintf(next_role, sizeof(next_role), "%s", canon);
				}
			}
			if (has_rmode) {
				enum mesh_radar_part_mode rm;

				if (strcmp(rmode_s, "dual_band") == 0)
					rm = MESH_RADAR_MODE_DUAL_BAND;
				else if (strcmp(rmode_s, "multistatic") == 0)
					rm = MESH_RADAR_MODE_MULTISTATIC;
				else {
					send_http_json_str(c, 400, "Bad Request",
							   "{\"ok\":false,\"error\":\"radar_mode must be dual_band or multistatic\"}\n");
					return;
				}
				if (json_find_val(body, "radar_band") != NULL &&
				    (!json_get_i64(body, "radar_band", &rband) || rband < 0 || rband > 2)) {
					send_http_json_str(c, 400, "Bad Request",
							   "{\"ok\":false,\"error\":\"invalid radar_band\"}\n");
					return;
				}
				if (json_find_val(body, "radar_channel") != NULL &&
				    (!json_get_i64(body, "radar_channel", &rch) || rch < 1 || rch > 233)) {
					send_http_json_str(c, 400, "Bad Request",
							   "{\"ok\":false,\"error\":\"invalid radar_channel\"}\n");
					return;
				}
				if (mesh_geoloc_set_radar_mode(&d->geoloc, rm, (int)rband, (int)rch) != 0) {
					send_http_json_str(c, 400, "Bad Request",
							   "{\"ok\":false,\"error\":\"invalid radar band/channel combination\"}\n");
					return;
				}
			}
			if (has_enabled)
				d->coord.policy.auto_partition = enabled_v;
			if (has_role)
				snprintf(d->part_role_filter, sizeof(d->part_role_filter), "%s", next_role);
			(void)compute_partition_plan(d, d->part_role_filter, &d->part_plan);
			esb_relay_sync(d);
			d->cl.state_json_dirty = 1;
			flush_runtime_files(d, now);
			if (has_rmode)
				broadcast_radar_mode_udp(d);
			int len = mesh_partition_format_json(&d->part_plan, d->api_buf,
							     sizeof(d->api_buf));

			if (len > 0) {
				sse_broadcast(d, "partition", d->api_buf);
				send_http_json(c, 200, "OK", d->api_buf, (size_t)len);
			} else {
				send_http_json_str(c, 500, "Internal Server Error",
						   "{\"ok\":false,\"error\":\"plan overflow\"}\n");
			}
			return;
		}

		send_http_json_str(c, 400, "Bad Request",
				   "{\"ok\":false,\"error\":\"expected preset or enabled/role\"}\n");
		return;
	}

	if (strcmp(method, "POST") == 0 && strcmp(path, "/api/stepdown") == 0) {
		struct mesh_packet sd;

		mesh_cluster_build_stepdown(&d->cl, &sd);
		mesh_cluster_stepdown(&d->cl, now);
		if (d->cl.leader_file_dirty) {
			(void)mesh_cluster_write_leader_state_atomic(&d->cl, d->leader_file);
			d->cl.leader_file_dirty = 0;
		}
		broadcast_packet(d, &sd);
		char out[128];
		int n = snprintf(out, sizeof(out),
				 "{\"ok\":true,\"is_leader\":%s,\"epoch\":%llu}\n",
				 d->cl.is_leader ? "true" : "false",
				 (unsigned long long)d->cl.epoch);

		send_http_json(c, 200, "OK", out, (size_t)(n > 0 ? n : 0));
		return;
	}

	if (strcmp(method, "POST") == 0 && strcmp(path, "/api/config") == 0) {
		int64_t prio = 0;
		char trust[16] = "";
		int has_prio = 0;
		int has_trust = 0;
		enum mesh_trust_mode new_mode = d->cl.trust_mode;

		if (json_find_val(body, "leader_prio") != NULL) {
			if (!json_get_i64(body, "leader_prio", &prio) || prio < 1 || prio > 65535) {
				send_http_json(c, 400, "Bad Request",
					       "{\"ok\":false,\"error\":\"leader_prio must be 1..65535\"}\n", 53);
				return;
			}
			has_prio = 1;
		}
		if (json_find_val(body, "trust_mode") != NULL || json_find_val(body, "trust") != NULL) {
			if (!json_get_str(body, "trust_mode", trust, sizeof(trust)) &&
			    !json_get_str(body, "trust", trust, sizeof(trust))) {
				send_http_json(c, 400, "Bad Request",
					       "{\"ok\":false,\"error\":\"trust_mode must be paired or open\"}\n", 58);
				return;
			}
			if (strcmp(trust, "paired") == 0)
				new_mode = MESH_TRUST_PAIRED;
			else if (strcmp(trust, "open") == 0)
				new_mode = MESH_TRUST_OPEN;
			else {
				send_http_json(c, 400, "Bad Request",
					       "{\"ok\":false,\"error\":\"trust_mode must be paired or open\"}\n", 58);
				return;
			}
			has_trust = 1;
		}
		if (has_prio) {
			d->cl.base_prio = (uint16_t)prio;
			d->cl.stepdown_until_ms = 0;
		}
		if (has_trust)
			(void)mesh_cluster_set_trust_mode(&d->cl, new_mode, now);
		if (has_prio || has_trust) {
			if (has_trust)
				save_override_conf(d);
			mesh_cluster_elect(&d->cl, now);
			flush_runtime_files(d, now);
			send_beacon(d, now);
		}
		char out[128];
		int n = snprintf(out, sizeof(out),
				 "{\"ok\":true,\"leader_prio\":%u,\"trust_mode\":\"%s\"}\n",
				 (unsigned)d->cl.base_prio,
				 d->cl.trust_mode == MESH_TRUST_OPEN ? "open" : "paired");

		send_http_json(c, 200, "OK", out, (size_t)(n > 0 ? n : 0));
		return;
	}

	send_http_json(c, 404, "Not Found", "{\"ok\":false,\"error\":\"not found\"}\n", 34);
}

static int parse_content_length(const char *req, const char *hdr_end, size_t *out_len)
{
	*out_len = 0;
	int seen = 0;
	const char *line = strstr(req, "\r\n");

	while (line && line < hdr_end) {
		line += 2;
		if (line >= hdr_end)
			break;
		const char *eol = strstr(line, "\r\n");

		if (!eol || eol > hdr_end)
			eol = hdr_end;
		size_t llen = (size_t)(eol - line);

		if (llen >= 18 && strncasecmp(line, "Transfer-Encoding:", 18) == 0)
			return -2;
		if (llen >= 15 && strncasecmp(line, "Content-Length:", 15) == 0) {
			if (seen)
				return -1;
			const char *v = line + 15;

			while (v < eol && (*v == ' ' || *v == '\t'))
				v++;
			if (v >= eol || !isdigit((unsigned char)*v))
				return -1;
			size_t val = 0;

			while (v < eol && isdigit((unsigned char)*v)) {
				if (val <= HTTP_TDOA_REQ_MAX)
					val = val * 10u + (size_t)(*v - '0');
				v++;
			}
			while (v < eol && (*v == ' ' || *v == '\t'))
				v++;
			if (v != eol)
				return -1;
			*out_len = val;
			seen = 1;
		}
		line = eol;
	}
	return 0;
}

static void step_http_cli(struct mesh_daemon *d, struct http_cli *c, uint64_t now)
{
	if (!c->is_sse && now >= c->start_ms + 5000u) {
		close_http_cli(c);
		return;
	}
	if (c->is_sse) {
		if (c->sse_len > 0) {
			ssize_t n = send(c->fd, c->sse_buf, c->sse_len, MSG_NOSIGNAL);

			if (n > 0) {
				size_t sent = (size_t)n;

				if (sent < c->sse_len)
					memmove(c->sse_buf, c->sse_buf + sent, c->sse_len - sent);
				c->sse_len -= sent;
				c->last_tx_ms = now;
			} else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
				if (now >= c->last_tx_ms + SSE_STALL_TIMEOUT_MS) {
					close_http_cli(c);
					return;
				}
				return;
			} else {
				close_http_cli(c);
				return;
			}
		}
		/* Detect client disconnect on SSE socket */
		char probe[16];
		ssize_t rn = recv(c->fd, probe, sizeof(probe), MSG_DONTWAIT);

		if (rn == 0 || (rn < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR))
			close_http_cli(c);
		return;
	}
	if (!c->sending) {
		char *dst = c->req_dyn ? c->req_dyn : c->req;
		size_t dcap = c->req_dyn ? c->req_dyn_cap : sizeof(c->req);
		ssize_t n = recv(c->fd, dst + c->req_len, dcap - 1 - c->req_len, 0);

		if (n > 0) {
			c->req_len += (size_t)n;
			dst[c->req_len] = '\0';
			const char *hdr_end = strstr(dst, "\r\n\r\n");

			if (hdr_end) {
				size_t clen = 0;
				size_t hlen = (size_t)((hdr_end + 4) - dst);
				int rc = parse_content_length(dst, hdr_end, &clen);
				int is_tdoa = (strncmp(dst, "POST /api/tdoa ", 15) == 0 ||
					       strncmp(dst, "POST /api/tdoa?", 15) == 0);
				size_t max_total = is_tdoa ? HTTP_TDOA_REQ_MAX : sizeof(c->req);

				if (rc == -2) {
					send_http_json(c, 501, "Not Implemented",
						       "{\"ok\":false,\"error\":\"chunked unsupported\"}\n", 44);
				} else if (rc < 0) {
					send_http_json(c, 400, "Bad Request",
						       "{\"ok\":false,\"error\":\"bad content-length\"}\n", 43);
				} else if (hlen + 1 >= max_total || clen > max_total - 1 - hlen) {
					send_http_json(c, 413, "Payload Too Large",
						       "{\"ok\":false,\"error\":\"payload too large\"}\n", 42);
				} else {
					if (!c->req_dyn && hlen + clen >= sizeof(c->req)) {
						size_t need = hlen + clen + 1;
						char *nb = malloc(need);

						if (!nb) {
							send_http_json_str(c, 503, "Service Unavailable",
									   "{\"ok\":false,\"error\":\"oom\"}\n");
							goto maybe_send;
						}
						memcpy(nb, c->req, c->req_len + 1);
						c->req_dyn = nb;
						c->req_dyn_cap = need;
						dst = nb;
					}
					if (c->req_len >= hlen && c->req_len - hlen >= clen) {
						if (memchr(dst, '\0', hlen + clen) != NULL) {
							send_http_json(c, 400, "Bad Request",
								       "{\"ok\":false,\"error\":\"nul byte in request\"}\n", 44);
							goto maybe_send;
						}
						dst[hlen + clen] = '\0';
						char method[16] = "", path[128] = "", ver[16] = "";

						if (sscanf(dst, "%15s %127s %15s", method, path, ver) == 3 &&
						    strncmp(ver, "HTTP/1.", 7) == 0) {
							const char *query = "";
							char *q = strchr(path, '?');

							if (q) {
								*q = '\0';
								query = q + 1;
							}
							handle_http_req(d, c, method, path, query, dst + hlen, now);
						} else {
							send_http_json(c, 400, "Bad Request",
								       "{\"ok\":false,\"error\":\"bad request\"}\n", 36);
						}
					}
				}
			} else if (c->req_len >= sizeof(c->req) - 1) {
				send_http_json(c, 413, "Payload Too Large",
					       "{\"ok\":false,\"error\":\"headers too large\"}\n", 42);
			}
		} else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
			close_http_cli(c);
			return;
		}
	}
maybe_send:
	if (c->is_sse && c->sse_len > 0) {
		ssize_t n = send(c->fd, c->sse_buf, c->sse_len, MSG_NOSIGNAL);

		if (n > 0) {
			size_t sent = (size_t)n;

			if (sent < c->sse_len)
				memmove(c->sse_buf, c->sse_buf + sent, c->sse_len - sent);
			c->sse_len -= sent;
			c->last_tx_ms = now;
		} else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
			close_http_cli(c);
		}
		return;
	}
	if (c->sending) {
		while (c->resp_sent < c->resp_len) {
			ssize_t n = send(c->fd, c->resp + c->resp_sent,
					 c->resp_len - c->resp_sent, MSG_NOSIGNAL);

			if (n <= 0) {
				if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
					return;
				close_http_cli(c);
				return;
			}
			c->resp_sent += (size_t)n;
		}
		close_http_cli(c);
	}
}

static void accept_http_clients(struct mesh_daemon *d, uint64_t now)
{
	for (;;) {
		int fd = accept4(d->http_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);

		if (fd < 0)
			return;
		int slot = -1;

		for (int i = 0; i < HTTP_CLIENTS_MAX; i++) {
			if (d->clients[i].fd < 0) {
				slot = i;
				break;
			}
		}
		if (slot < 0) {
			close(fd);
			continue;
		}
		int one = 1;

		setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
		memset(&d->clients[slot], 0, sizeof(d->clients[slot]));
		d->clients[slot].fd = fd;
		d->clients[slot].start_ms = now;
	}
}

static int usage(void)
{
	fprintf(stderr,
		"usage: w1700k-meshd [--conf FILE] [--run-dir DIR] [--leader-file FILE]\n"
		"       [--state-file FILE] [--key-file FILE] [--fallback-key-file FILE]\n"
		"       [--net-state FILE] [--radio-state FILE] [--role-script PATH] [--serial-file FILE]\n"
		"       [--node-id ID] [--mac AA:BB:CC:DD:EE:FF] [--alias NAME]\n"
		"       [--advertise-ip IP] [--hub-port PORT]\n"
		"       [--udp-bind IP] [--udp-port PORT] [--mcast-addr IP] [--no-mcast] [--no-bcast] [--peers CSV]\n"
		"       [--http-listen IP] [--http-port PORT] [--http-port-file FILE]\n"
		"       [--trust open|paired] [--prio N] [--beacon-ms N] [--lease-ms N] [--stepdown-ms N]\n"
		"       [--allow-open-loopback] [--dry-run]\n");
	return 2;
}

static int dry_run_dump(const struct mesh_daemon *d)
{
	char adv_ip[20];

	mesh_format_ipv4(d->cl.own_ip, adv_ip, sizeof(adv_ip));
	printf("{\"node_id\":\"%s\",\"serial\":\"%s\",\"perm_host\":\"%s\",\"floating_alias\":\"%s\","
	       "\"advertise_ip\":\"%s\",\"hub_port\":%u,\"udp_bind\":\"%s\",\"udp_port\":%u,"
	       "\"mcast_addr\":\"%s\",\"use_mcast\":%s,\"use_bcast\":%s,\"http_listen\":\"%s\",\"http_port\":%u,"
	       "\"trust_mode\":\"%s\",\"leader_prio\":%u,\"beacon_ms\":%u,\"lease_ms\":%u,"
	       "\"leader_file\":\"%s\",\"state_file\":\"%s\",\"key_file\":\"%s\","
	       "\"static_peers\":%d}\n",
	       d->cl.node_id, d->cl.serial, d->cl.perm_host, d->cl.floating_alias,
	       d->cl.own_ip ? adv_ip : "", (unsigned)d->cl.hub_port,
	       d->udp_bind, (unsigned)d->udp_port,
	       d->mcast_addr, d->use_mcast ? "true" : "false",
	       d->use_bcast ? "true" : "false",
	       d->http_listen, (unsigned)d->http_port,
	       d->cl.trust_mode == MESH_TRUST_OPEN ? "open" : "paired",
	       (unsigned)d->cl.base_prio, (unsigned)d->cl.beacon_ms,
	       (unsigned)d->cl.lease_ms, d->leader_file, d->state_file, d->key_file,
	       d->static_peer_count);
	return 0;
}

int main(int argc, char **argv)
{
	struct mesh_daemon *d = calloc(1, sizeof(*d));

	if (!d)
		return 1;

	d->udp_fd = -1;
	d->http_fd = -1;
	d->esb_sock_fd = -1;
	d->esb_tcp_fd = -1;
	d->esb_in_fd = -1;
	d->esb_ctrl.fd = -1;
	d->rjob.pid = -1;
	d->esb_tcp_port = ESB_RELAY_TCP_PORT_DEFAULT;
	d->esb_http_port = ESB_HTTP_PORT_DEFAULT;
	d->role_grace_ms = ROLE_GRACE_MS;
	d->rebalance_debounce_ms = PART_REBALANCE_DEBOUNCE_MS;
	d->rebalance_cooldown_ms = PART_REBALANCE_COOLDOWN_MS;
	for (int i = 0; i < HTTP_CLIENTS_MAX; i++)
		d->clients[i].fd = -1;
	for (int i = 0; i < ESB_RELAY_CLIENTS_MAX; i++)
		d->esb_cli_fds[i] = -1;
	mesh_fed_init(&d->fed);
	mesh_coord_init(&d->coord);
	mesh_geoloc_init(&d->geoloc);
	uint64_t seq_seed = ((uint64_t)(time(NULL) > 0 ? time(NULL) : 1) << 16) | 1ull;

	d->esb_udp_seq = seq_seed;
	d->radar_udp_seq = seq_seed;
	d->rmode_udp_seq = seq_seed;
	d->esb_div_udp_seq = seq_seed;
	d->esb_focus_udp_seq = seq_seed;

	snprintf(d->conf_path, sizeof(d->conf_path), "/etc/w1700k/mesh.conf");
	snprintf(d->run_dir, sizeof(d->run_dir), "/run/w1700k-mesh");
	snprintf(d->fallback_key_file, sizeof(d->fallback_key_file), "/etc/w1700k/mesh.key");
	snprintf(d->net_state_file, sizeof(d->net_state_file), "/run/w1700k-net/state.json");
	snprintf(d->radio_state_file, sizeof(d->radio_state_file), "/tmp/w1700k-state.json");
	snprintf(d->gps_status_file, sizeof(d->gps_status_file), "/run/w1700k-gpsview/status.json");
	snprintf(d->radar_status_file, sizeof(d->radar_status_file), "/run/w1700k-radar/status.json");
	snprintf(d->esb_status_file, sizeof(d->esb_status_file), "/run/w1700k-esb/status.json");
	snprintf(d->esb_in_sock_path, sizeof(d->esb_in_sock_path), "/tmp/esb.sock");
	snprintf(d->role_script, sizeof(d->role_script), "/usr/sbin/w1700k-mesh");
	const char *env_serial = getenv("W1700K_SERIAL_FILE");

	snprintf(d->serial_file, sizeof(d->serial_file), "%s",
		 (env_serial && env_serial[0]) ? env_serial : "/proc/device-tree/chosen/w1700k,serial");
	snprintf(d->udp_bind, sizeof(d->udp_bind), "0.0.0.0");
	d->udp_port = MESH_UDP_PORT_DEFAULT;
	snprintf(d->mcast_addr, sizeof(d->mcast_addr), "%s", MESH_MCAST_ADDR_DEFAULT);
	d->use_mcast = 1;
	d->use_bcast = 1;
	snprintf(d->http_listen, sizeof(d->http_listen), "127.0.0.1");
	d->http_port = MESH_HTTP_PORT_DEFAULT;

	uint8_t mac[6] = { 0 };

	(void)read_sysfs_mac(mac);
	mesh_cluster_init(&d->cl, NULL, mac, "w1700k");

	/* Pre-scan --conf so CLI flags override mesh.conf */
	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--conf") == 0 && i + 1 < argc) {
			snprintf(d->conf_path, sizeof(d->conf_path), "%s", argv[++i]);
		}
	}
	load_mesh_conf(d, d->conf_path);

	int dry_run = 0;
	int have_cli_lat = 0, have_cli_lon = 0;
	char opt_node_id[MESH_NODE_ID_MAX] = "";
	char opt_alias[MESH_HOST_MAX] = "";
	int have_leader_file = 0, have_state_file = 0, have_key_file = 0;

	for (int i = 1; i < argc; i++) {
		const char *a = argv[i];

		if (strcmp(a, "--conf") == 0 && i + 1 < argc) {
			i++;
		} else if (strcmp(a, "--run-dir") == 0 && i + 1 < argc) {
			snprintf(d->run_dir, sizeof(d->run_dir), "%s", argv[++i]);
		} else if (strcmp(a, "--leader-file") == 0 && i + 1 < argc) {
			snprintf(d->leader_file, sizeof(d->leader_file), "%s", argv[++i]);
			have_leader_file = 1;
		} else if (strcmp(a, "--state-file") == 0 && i + 1 < argc) {
			snprintf(d->state_file, sizeof(d->state_file), "%s", argv[++i]);
			have_state_file = 1;
		} else if (strcmp(a, "--key-file") == 0 && i + 1 < argc) {
			snprintf(d->key_file, sizeof(d->key_file), "%s", argv[++i]);
			have_key_file = 1;
		} else if (strcmp(a, "--fallback-key-file") == 0 && i + 1 < argc) {
			snprintf(d->fallback_key_file, sizeof(d->fallback_key_file), "%s", argv[++i]);
		} else if (strcmp(a, "--net-state") == 0 && i + 1 < argc) {
			snprintf(d->net_state_file, sizeof(d->net_state_file), "%s", argv[++i]);
		} else if (strcmp(a, "--radio-state") == 0 && i + 1 < argc) {
			snprintf(d->radio_state_file, sizeof(d->radio_state_file), "%s", argv[++i]);
		} else if (strcmp(a, "--gps-status") == 0 && i + 1 < argc) {
			snprintf(d->gps_status_file, sizeof(d->gps_status_file), "%s", argv[++i]);
		} else if (strcmp(a, "--radar-status") == 0 && i + 1 < argc) {
			snprintf(d->radar_status_file, sizeof(d->radar_status_file), "%s", argv[++i]);
		} else if (strcmp(a, "--esb-in-sock") == 0 && i + 1 < argc) {
			snprintf(d->esb_in_sock_path, sizeof(d->esb_in_sock_path), "%s", argv[++i]);
		} else if (strcmp(a, "--role-script") == 0 && i + 1 < argc) {
			snprintf(d->role_script, sizeof(d->role_script), "%s", argv[++i]);
		} else if (strcmp(a, "--serial-file") == 0 && i + 1 < argc) {
			snprintf(d->serial_file, sizeof(d->serial_file), "%s", argv[++i]);
		} else if (strcmp(a, "--node-id") == 0 && i + 1 < argc) {
			snprintf(opt_node_id, sizeof(opt_node_id), "%s", argv[++i]);
			if (!mesh_node_id_valid(opt_node_id)) {
				free(d);
				return usage();
			}
			d->explicit_node_id = 1;
		} else if (strcmp(a, "--mac") == 0 && i + 1 < argc) {
			if (parse_mac_str(argv[++i], mac) != 0) {
				free(d);
				return usage();
			}
			d->explicit_mac = 1;
		} else if (strcmp(a, "--alias") == 0 && i + 1 < argc) {
			snprintf(opt_alias, sizeof(opt_alias), "%s", argv[++i]);
		} else if (strcmp(a, "--advertise-ip") == 0 && i + 1 < argc) {
			uint32_t ip = 0;

			if (mesh_parse_ipv4(argv[++i], &ip) != 0) {
				free(d);
				return usage();
			}
			d->cl.own_ip = ip;
			d->cl.leader_ip = ip;
			d->explicit_adv_ip = 1;
		} else if (strcmp(a, "--hub-port") == 0 && i + 1 < argc) {
			long p = strtol(argv[++i], NULL, 10);

			if (p <= 0 || p > 65535) {
				free(d);
				return usage();
			}
			d->cl.hub_port = (uint16_t)p;
			d->cl.leader_http_port = (uint16_t)p;
		} else if (strcmp(a, "--udp-bind") == 0 && i + 1 < argc) {
			snprintf(d->udp_bind, sizeof(d->udp_bind), "%s", argv[++i]);
		} else if (strcmp(a, "--udp-port") == 0 && i + 1 < argc) {
			long p = strtol(argv[++i], NULL, 10);

			if (p < 0 || p > 65535) {
				free(d);
				return usage();
			}
			d->udp_port = (uint16_t)p;
		} else if (strcmp(a, "--mcast-addr") == 0 && i + 1 < argc) {
			const char *mv = argv[++i];
			uint32_t mip = 0;

			if (mesh_parse_ipv4(mv, &mip) != 0 || (mip & 0xf0000000u) != 0xe0000000u) {
				free(d);
				return usage();
			}
			snprintf(d->mcast_addr, sizeof(d->mcast_addr), "%s", mv);
		} else if (strcmp(a, "--no-mcast") == 0) {
			d->use_mcast = 0;
		} else if (strcmp(a, "--no-bcast") == 0) {
			d->use_bcast = 0;
		} else if (strcmp(a, "--peers") == 0 && i + 1 < argc) {
			parse_peers_csv(d, argv[++i]);
		} else if (strcmp(a, "--http-listen") == 0 && i + 1 < argc) {
			snprintf(d->http_listen, sizeof(d->http_listen), "%s", argv[++i]);
		} else if (strcmp(a, "--http-port") == 0 && i + 1 < argc) {
			long p = strtol(argv[++i], NULL, 10);

			if (p < 0 || p > 65535) {
				free(d);
				return usage();
			}
			d->http_port = (uint16_t)p;
		} else if (strcmp(a, "--http-port-file") == 0 && i + 1 < argc) {
			snprintf(d->http_port_file, sizeof(d->http_port_file), "%s", argv[++i]);
		} else if (strcmp(a, "--trust") == 0 && i + 1 < argc) {
			const char *tv = argv[++i];

			if (strcmp(tv, "open") == 0) {
				d->cl.trust_mode = MESH_TRUST_OPEN;
				d->explicit_trust = 1;
			} else if (strcmp(tv, "paired") == 0) {
				d->cl.trust_mode = MESH_TRUST_PAIRED;
				d->explicit_trust = 1;
			} else {
				free(d);
				return usage();
			}
		} else if (strcmp(a, "--allow-open-loopback") == 0) {
			d->cl.allow_open_loopback = 1;
		} else if (strcmp(a, "--prio") == 0 && i + 1 < argc) {
			long pr = strtol(argv[++i], NULL, 10);

			if (pr < 1 || pr > 65535) {
				free(d);
				return usage();
			}
			d->cl.base_prio = (uint16_t)pr;
		} else if (strcmp(a, "--beacon-ms") == 0 && i + 1 < argc) {
			long ms = strtol(argv[++i], NULL, 10);

			if (ms < 50 || ms > 60000) {
				free(d);
				return usage();
			}
			d->cl.beacon_ms = (uint32_t)ms;
		} else if (strcmp(a, "--lease-ms") == 0 && i + 1 < argc) {
			long ms = strtol(argv[++i], NULL, 10);

			if (ms < 150 || ms > 300000) {
				free(d);
				return usage();
			}
			d->cl.lease_ms = (uint32_t)ms;
		} else if (strcmp(a, "--stepdown-ms") == 0 && i + 1 < argc) {
			long ms = strtol(argv[++i], NULL, 10);

			if (ms < 200 || ms > 300000) {
				free(d);
				return usage();
			}
			d->cl.stepdown_hold_ms = (uint32_t)ms;
		} else if (strcmp(a, "--temp-c") == 0 && i + 1 < argc) {
			long tc = strtol(argv[++i], NULL, 10);

			if (tc < -40 || tc > 125) {
				free(d);
				return usage();
			}
			d->cl.has_temp = 1;
			d->cl.temp_c = (int8_t)tc;
			d->explicit_temp = 1;
		} else if (strcmp(a, "--lat") == 0 && i + 1 < argc) {
			const char *lv = argv[++i];
			char *end = NULL;
			double v = strtod(lv, &end);

			if (end == lv || *end != '\0' || !isfinite(v) || v < -90.0 || v > 90.0) {
				free(d);
				return usage();
			}
			d->cl.lat = v;
			have_cli_lat = 1;
		} else if (strcmp(a, "--lon") == 0 && i + 1 < argc) {
			const char *lv = argv[++i];
			char *end = NULL;
			double v = strtod(lv, &end);

			if (end == lv || *end != '\0' || !isfinite(v) || v < -180.0 || v > 180.0) {
				free(d);
				return usage();
			}
			d->cl.lon = v;
			have_cli_lon = 1;
		} else if (strcmp(a, "--active-svc") == 0 && i + 1 < argc) {
			const char *sv = argv[++i];

			if (!mesh_role_valid(sv)) {
				free(d);
				return usage();
			}
			snprintf(d->cl.active_svc, sizeof(d->cl.active_svc), "%s", sv);
			snprintf(d->cl.assigned_role, sizeof(d->cl.assigned_role), "%s", sv);
			d->explicit_active_svc = 1;
		} else if (strcmp(a, "--esb-mesh-sock") == 0 && i + 1 < argc) {
			snprintf(d->esb_sock_path, sizeof(d->esb_sock_path), "%s", argv[++i]);
			d->explicit_esb_sock = 1;
		} else if (strcmp(a, "--esb-relay-port") == 0 && i + 1 < argc) {
			long p = strtol(argv[++i], NULL, 10);

			if (p < 0 || p > 65535) {
				free(d);
				return usage();
			}
			d->esb_tcp_port = (uint16_t)p;
			d->explicit_esb_tcp_port = 1;
		} else if (strcmp(a, "--esb-http-port") == 0 && i + 1 < argc) {
			long p = strtol(argv[++i], NULL, 10);

			if (p <= 0 || p > 65535) {
				free(d);
				return usage();
			}
			d->esb_http_port = (uint16_t)p;
		} else if (strcmp(a, "--esb-status-file") == 0 && i + 1 < argc) {
			snprintf(d->esb_status_file, sizeof(d->esb_status_file), "%s", argv[++i]);
		} else if (strcmp(a, "--auto-failover") == 0) {
			d->coord.policy.auto_failover = 1;
		} else if (strcmp(a, "--thermal-sustain-ms") == 0 && i + 1 < argc) {
			long ms = strtol(argv[++i], NULL, 10);

			if (ms < 0 || ms > 60000) {
				free(d);
				return usage();
			}
			d->coord.policy.thermal_sustain_ms = (uint32_t)ms;
		} else if (strcmp(a, "--role-grace-ms") == 0 && i + 1 < argc) {
			long ms = strtol(argv[++i], NULL, 10);

			if (ms < 0 || ms > 60000) {
				free(d);
				return usage();
			}
			d->role_grace_ms = (uint32_t)ms;
		} else if (strcmp(a, "--rebalance-debounce-ms") == 0 && i + 1 < argc) {
			long ms = strtol(argv[++i], NULL, 10);

			if (ms < 0 || ms > 60000) {
				free(d);
				return usage();
			}
			d->rebalance_debounce_ms = (uint32_t)ms;
		} else if (strcmp(a, "--rebalance-cooldown-ms") == 0 && i + 1 < argc) {
			long ms = strtol(argv[++i], NULL, 10);

			if (ms < 0 || ms > 60000) {
				free(d);
				return usage();
			}
			d->rebalance_cooldown_ms = (uint32_t)ms;
		} else if (strcmp(a, "--dry-run") == 0) {
			dry_run = 1;
		} else if (strcmp(a, "--help") == 0 || strcmp(a, "-h") == 0) {
			free(d);
			usage();
			return 0;
		} else {
			free(d);
			return usage();
		}
	}

	if (have_cli_lat != have_cli_lon) {
		free(d);
		return usage();
	}
	if (have_cli_lat && have_cli_lon)
		d->explicit_gps = 1;

	/* Re-apply identity overrides cleanly */
	if (d->explicit_mac || d->explicit_node_id || opt_alias[0]) {
		uint32_t saved_ip = d->cl.own_ip;
		uint16_t saved_hub = d->cl.hub_port;
		uint16_t saved_prio = d->cl.base_prio;
		enum mesh_trust_mode saved_trust = d->cl.trust_mode;
		int saved_open_lo = d->cl.allow_open_loopback;
		uint32_t saved_beacon = d->cl.beacon_ms;
		uint32_t saved_lease = d->cl.lease_ms;
		uint32_t saved_step = d->cl.stepdown_hold_ms;
		uint8_t saved_has_temp = d->cl.has_temp;
		int8_t saved_temp = d->cl.temp_c;
		double saved_lat = d->cl.lat, saved_lon = d->cl.lon;
		char saved_svc[MESH_ROLE_MAX], saved_role[MESH_ROLE_MAX];
		const char *al = opt_alias[0] ? opt_alias : d->cl.floating_alias;

		snprintf(saved_svc, sizeof(saved_svc), "%s", d->cl.active_svc);
		snprintf(saved_role, sizeof(saved_role), "%s", d->cl.assigned_role);

		mesh_cluster_init(&d->cl, d->explicit_node_id ? opt_node_id : NULL, mac, al);
		d->cl.own_ip = saved_ip;
		d->cl.leader_ip = saved_ip;
		d->cl.hub_port = saved_hub;
		d->cl.leader_http_port = saved_hub;
		d->cl.base_prio = saved_prio;
		d->cl.trust_mode = saved_trust;
		d->cl.allow_open_loopback = saved_open_lo;
		d->cl.beacon_ms = saved_beacon;
		d->cl.lease_ms = saved_lease;
		d->cl.stepdown_hold_ms = saved_step;
		d->cl.has_temp = saved_has_temp;
		d->cl.temp_c = saved_temp;
		if (d->explicit_gps) {
			d->cl.has_gps = 1;
			d->cl.lat = saved_lat;
			d->cl.lon = saved_lon;
		}
		if (d->explicit_active_svc) {
			snprintf(d->cl.active_svc, sizeof(d->cl.active_svc), "%s", saved_svc);
			snprintf(d->cl.assigned_role, sizeof(d->cl.assigned_role), "%s", saved_role);
		}
	} else if (d->explicit_gps) {
		d->cl.has_gps = 1;
	}
	read_unit_serial(d->serial_file, d->cl.serial, sizeof(d->cl.serial));
	snprintf(d->cl.leader_serial, sizeof(d->cl.leader_serial), "%s", d->cl.serial);
	d->cl.mesh_port = d->udp_port;

	snprintf(d->override_file, sizeof(d->override_file), "%.255s/override.conf", d->run_dir);
	if (!d->explicit_trust)
		load_mesh_conf(d, d->override_file);
	if (strcmp(d->udp_bind, "127.0.0.1") == 0)
		d->cl.allow_open_loopback = 1;

	if (!have_leader_file)
		snprintf(d->leader_file, sizeof(d->leader_file), "%.255s/leader.state", d->run_dir);
	if (!have_state_file)
		snprintf(d->state_file, sizeof(d->state_file), "%.255s/state.json", d->run_dir);
	if (!have_key_file)
		snprintf(d->key_file, sizeof(d->key_file), "%.255s/mesh.key", d->run_dir);
	if (d->use_mcast) {
		if (mesh_parse_ipv4(d->mcast_addr, &d->mcast_ip) != 0 ||
		    (d->mcast_ip & 0xf0000000u) != 0xe0000000u)
			d->mcast_ip = 0;
	}

	if (dry_run) {
		int rc = dry_run_dump(d);

		free(d);
		return rc;
	}

	struct sigaction sa = { .sa_handler = on_signal };

	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGHUP, &sa, NULL);
	signal(SIGPIPE, SIG_IGN);

	ensure_dir(d->run_dir);
	init_cluster_key(d);

	d->udp_fd = open_udp_socket(d);
	if (d->udp_fd < 0)
		say("warning: UDP socket bind failed on %s:%u (%s)",
		    d->udp_bind, (unsigned)d->udp_port, strerror(errno));
	uint64_t t0 = now_ms();

	(void)refresh_lan_ifaces(d);
	(void)refresh_local_telemetry(d, t0);

	d->http_fd = open_http_listener(d);
	if (d->http_fd < 0)
		say("warning: HTTP API bind failed on %s:%u (%s)",
		    d->http_listen, (unsigned)d->http_port, strerror(errno));

	/* Publish initial standalone leader.state & state.json immediately */
	(void)mesh_cluster_write_leader_state_atomic(&d->cl, d->leader_file);
	d->cl.leader_file_dirty = 0;
	if (format_full_state_json(d, t0, d->state_buf, sizeof(d->state_buf)) > 0) {
		if (mesh_write_file_atomic(d->state_file, d->state_buf, 0644) == 0)
			sync_on_disk_part(d);
	}
	if (d->on_disk_part.valid)
		d->applied_part = d->on_disk_part;
	d->cl.state_json_dirty = 0;
	d->last_state_write_ms = t0;
	d->last_telemetry_ms = t0;
	d->last_sse_ping_ms = t0;
	send_beacon(d, t0);

	while (!stopping) {
		uint64_t pre_now = now_ms();

		if (d->esb_tx_count > 0 && pre_now >= d->esb_tx_first_ms + MESH_ESB_BATCH_FLUSH_MS)
			flush_esb_udp_batch(d);

		struct pollfd pfds[HTTP_CLIENTS_MAX + ESB_RELAY_CLIENTS_MAX + 8];
		int pmap[HTTP_CLIENTS_MAX + ESB_RELAY_CLIENTS_MAX + 8]; /* <=-10=esb_cli, -6=esb_ctrl, -5=esb_tcp, -4=esb_in, -3=esb_sock, -2=udp, -1=http_listen, >=0=client idx */
		int nfds = 0;

		if (d->esb_ctrl.fd >= 0) {
			short ev = (d->esb_ctrl.state == ESB_CTRL_READING) ? POLLIN : POLLOUT;

			pfds[nfds] = (struct pollfd){ .fd = d->esb_ctrl.fd, .events = ev };
			pmap[nfds++] = -6;
		}
		if (d->esb_tcp_fd >= 0) {
			pfds[nfds] = (struct pollfd){ .fd = d->esb_tcp_fd, .events = POLLIN };
			pmap[nfds++] = -5;
		}
		if (d->esb_in_fd >= 0) {
			pfds[nfds] = (struct pollfd){ .fd = d->esb_in_fd, .events = POLLIN };
			pmap[nfds++] = -4;
		}
		if (d->esb_sock_fd >= 0) {
			pfds[nfds] = (struct pollfd){ .fd = d->esb_sock_fd, .events = POLLIN };
			pmap[nfds++] = -3;
		}
		for (int i = 0; i < ESB_RELAY_CLIENTS_MAX; i++) {
			if (d->esb_cli_fds[i] >= 0) {
				short ev = (short)(POLLIN | (d->esb_cli_out_len[i] > 0 ? POLLOUT : 0));

				pfds[nfds] = (struct pollfd){ .fd = d->esb_cli_fds[i], .events = ev };
				pmap[nfds++] = -(10 + i);
			}
		}
		if (d->udp_fd >= 0) {
			pfds[nfds] = (struct pollfd){ .fd = d->udp_fd, .events = POLLIN };
			pmap[nfds++] = -2;
		}
		if (d->http_fd >= 0) {
			pfds[nfds] = (struct pollfd){ .fd = d->http_fd, .events = POLLIN };
			pmap[nfds++] = -1;
		}
		for (int i = 0; i < HTTP_CLIENTS_MAX; i++) {
			if (d->clients[i].fd < 0)
				continue;
			short ev = POLLIN;

			if (d->clients[i].is_sse)
				ev = (short)(POLLIN | (d->clients[i].sse_len > 0 ? POLLOUT : 0));
			else if (d->clients[i].sending)
				ev = POLLOUT;
			pfds[nfds] = (struct pollfd){
				.fd = d->clients[i].fd,
				.events = ev,
			};
			pmap[nfds++] = i;
		}

		int poll_ms = 100;

		if (d->esb_tx_count > 0) {
			uint64_t elapsed = (pre_now >= d->esb_tx_first_ms) ? (pre_now - d->esb_tx_first_ms) : 0u;
			uint64_t rem = (elapsed < MESH_ESB_BATCH_FLUSH_MS) ? (MESH_ESB_BATCH_FLUSH_MS - elapsed) : 1u;

			if (rem < (uint64_t)poll_ms)
				poll_ms = (int)rem;
			if (poll_ms < 1)
				poll_ms = 1;
		}

		int rc = poll(pfds, (nfds_t)nfds, poll_ms);
		uint64_t now = now_ms();

		if (rc > 0) {
			for (int k = 0; k < nfds; k++) {
				if (!(pfds[k].revents & (POLLIN | POLLOUT | POLLHUP | POLLERR)))
					continue;
				int kind = pmap[k];

				if (kind <= -10) {
					int ei = -(kind + 10);

					if (ei >= 0 && ei < ESB_RELAY_CLIENTS_MAX && d->esb_cli_fds[ei] >= 0) {
						if (pfds[k].revents & POLLOUT)
							esb_relay_flush_cli(d, ei, now);
						if (d->esb_cli_fds[ei] >= 0 &&
						    (pfds[k].revents & (POLLIN | POLLHUP | POLLERR))) {
							char drain[32];
							ssize_t rn = recv(d->esb_cli_fds[ei], drain, sizeof(drain), MSG_DONTWAIT);

							if (rn == 0 || (rn < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) ||
							    (pfds[k].revents & (POLLHUP | POLLERR)))
								esb_relay_close_cli(d, ei);
						}
					}
				} else if (kind == -6)
					esb_ctrl_on_event(d, pfds[k].revents, now);
				else if (kind == -5)
					esb_relay_tcp_accept(d);
				else if (kind == -4)
					esb_in_on_readable(d, now);
				else if (kind == -3)
					esb_relay_accept(d);
				else if (kind == -2)
					handle_udp_rx(d, now);
				else if (kind == -1)
					accept_http_clients(d, now);
				else
					step_http_cli(d, &d->clients[kind], now);
			}
		}

		if (d->esb_tx_count > 0 && now >= d->esb_tx_first_ms + MESH_ESB_BATCH_FLUSH_MS)
			flush_esb_udp_batch(d);
		esb_ctrl_step(d, now);

		/* Sweep timed-out idle HTTP clients and write-stalled SSE clients */
		for (int i = 0; i < HTTP_CLIENTS_MAX; i++) {
			if (d->clients[i].fd < 0)
				continue;
			if (!d->clients[i].is_sse && now >= d->clients[i].start_ms + 5000u)
				close_http_cli(&d->clients[i]);
			else if (d->clients[i].is_sse && d->clients[i].sse_len > 0 &&
				 now >= d->clients[i].last_tx_ms + SSE_STALL_TIMEOUT_MS)
				close_http_cli(&d->clients[i]);
		}

		/* Periodic SSE keepalive ping */
		if (now >= d->last_sse_ping_ms + 15000u) {
			for (int i = 0; i < HTTP_CLIENTS_MAX; i++) {
				if (d->clients[i].fd >= 0 && d->clients[i].is_sse)
					sse_queue(&d->clients[i], ": ping\n\n", 8);
			}
			d->last_sse_ping_ms = now;
		}

		if (now >= d->last_telemetry_ms + 1000u) {
			int new_net = refresh_lan_ifaces(d);
			int telem_changed = refresh_local_telemetry(d, now);

			d->last_telemetry_ms = now;
			(void)compute_partition_plan(d, d->part_role_filter, &d->part_plan);
			esb_relay_sync(d);
			refresh_local_radar_status(d, now);
			refresh_local_esb_focus(d, now);
			if (d->cl.is_leader) {
				broadcast_radar_mode_udp(d);
				broadcast_esb_div_udp(d);
				if (d->esb_focus.gen > 0u || d->esb_tcp_fd >= 0 || esb_partition_is_multi(d))
					broadcast_esb_focus_udp(d);
			}
			if (new_net || telem_changed)
				send_beacon(d, now);
		}
		esb_in_step(d, now);

		int was_leader = d->cl.is_leader;

		if (mesh_cluster_elect(&d->cl, now)) {
			if (was_leader != d->cl.is_leader)
				flush_esb_udp_batch(d);
			if (!was_leader && d->cl.is_leader)
				send_beacon(d, now);
		}
		step_coord_failover(d, now);
		step_role_job(d, now);
		dispatch_pending_peer_roles(d, now);
		step_partition_rebalance(d, now);

		if (now >= d->last_beacon_ms + d->cl.beacon_ms)
			send_beacon(d, now);

		if (d->cl.leader_file_dirty) {
			(void)mesh_cluster_write_leader_state_atomic(&d->cl, d->leader_file);
			d->cl.leader_file_dirty = 0;
		}
		if (d->cl.state_json_dirty || now >= d->last_state_write_ms + 2000u) {
			if (format_full_state_json(d, now, d->state_buf, sizeof(d->state_buf)) > 0) {
				if (mesh_write_file_atomic(d->state_file, d->state_buf, 0644) == 0)
					sync_on_disk_part(d);
			}
			d->cl.state_json_dirty = 0;
			d->last_state_write_ms = now;
		}
	}

	/* Graceful shutdown: step down if leader so peers & netd converge cleanly */
	if (d->cl.is_leader) {
		struct mesh_packet sd;

		mesh_cluster_build_stepdown(&d->cl, &sd);
		broadcast_packet(d, &sd);
		d->cl.is_leader = 0;
		d->cl.lease_valid = 0;
		(void)mesh_cluster_write_leader_state_atomic(&d->cl, d->leader_file);
	}

	if (d->rjob.active && d->rjob.pid > 0) {
		kill(-d->rjob.pid, SIGKILL);
		int st = 0;

		while (waitpid(d->rjob.pid, &st, 0) < 0 && errno == EINTR)
			;
	}
	flush_esb_udp_batch(d);
	esb_ctrl_close(d);
	esb_in_close(d, 0);
	esb_relay_close(d);
	for (int i = 0; i < HTTP_CLIENTS_MAX; i++)
		close_http_cli(&d->clients[i]);
	if (d->udp_fd >= 0)
		close(d->udp_fd);
	if (d->http_fd >= 0)
		close(d->http_fd);
	if (d->http_port_file[0])
		unlink(d->http_port_file);
	mesh_secure_zero(d->cl.key, sizeof(d->cl.key));
	free(d);
	return 0;
}
