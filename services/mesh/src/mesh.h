// SPDX-License-Identifier: MIT
/*
 * w1700k-meshd — Multi-Unit Mesh Coordination Daemon (T3-01).
 *
 * Zero-config LAN discovery, HMAC-SHA256 authenticated pairing & control,
 * deterministic leader election + failover writing /run/w1700k-mesh/leader.state
 * for w1700k-netd floating w1700k.local / w1700k ownership, RF role partitioning,
 * and local HTTP JSON API for Control Hub federation.
 */
#ifndef W1700K_MESH_H
#define W1700K_MESH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MESH_MAGIC_0 'W'
#define MESH_MAGIC_1 '1'
#define MESH_MAGIC_2 '7'
#define MESH_MAGIC_3 'M'
#define MESH_PROTO_VERSION 1u

#define MESH_PACKET_V1_SIZE 160u
#define MESH_HMAC_V1_OFFSET 128u
#define MESH_PACKET_SIZE 192u
#define MESH_HMAC_OFFSET 160u
#define MESH_KEY_LEN 32u
#define MESH_HMAC_LEN 32u

#define MESH_MAX_PEERS 16
#define MESH_MAX_STATIC_PEERS 16
#define MESH_MAX_LAN_IFACES 16
#define MESH_NODE_ID_MAX 16
#define MESH_SERIAL_MAX 32
#define MESH_HOST_MAX 48
#define MESH_ROLE_MAX 24

#define MESH_MCAST_ADDR_DEFAULT "239.77.0.1"
#define MESH_UDP_PORT_DEFAULT 57030u
#define MESH_HTTP_PORT_DEFAULT 57024u
#define MESH_HUB_PORT_DEFAULT 80u

#define MESH_BEACON_INTERVAL_DEFAULT_MS 2000u
#define MESH_LEASE_TIMEOUT_DEFAULT_MS 6000u
#define MESH_STEPDOWN_HOLD_DEFAULT_MS 10000u
#define MESH_PEER_EXPIRE_DEFAULT_MS 60000u
#define MESH_DEFAULT_PRIO 100u

/* Wire message types */
enum mesh_msg_type {
	MESH_MSG_BEACON = 1,
	MESH_MSG_ROLE_ASSIGN = 2,
	MESH_MSG_STEPDOWN = 3,
	MESH_MSG_ROLE_ACK = 4
};

/* Wire flags */
#define MESH_FLAG_AUTH       (1u << 0)
#define MESH_FLAG_IS_LEADER  (1u << 1)
#define MESH_FLAG_OPEN_TRUST (1u << 2)
#define MESH_FLAG_RTK_BASE   (1u << 3)

/* Capability bitmask */
#define MESH_CAP_RX       (1u << 0)
#define MESH_CAP_TX       (1u << 1)
#define MESH_CAP_GPS      (1u << 2)
#define MESH_CAP_BLE      (1u << 3)
#define MESH_CAP_SPECTRUM (1u << 4)
#define MESH_CAP_RADAR    (1u << 5)

/* Trust modes (§9.4) */
enum mesh_trust_mode {
	MESH_TRUST_PAIRED = 0,	/* Explicit PSK mode: strict HMAC-SHA256 required for cluster membership */
	MESH_TRUST_OPEN = 1	/* Default: auto-link sibling W1700K units across active private/fallback LANs */
};

struct mesh_packet {
	uint8_t version;
	uint8_t msg_type;
	uint8_t flags;
	uint8_t has_temp;
	int8_t temp_c;		/* board temperature in C when has_temp != 0 */
	char node_id[MESH_NODE_ID_MAX];
	uint8_t mac[6];
	uint16_t http_port;
	uint16_t mesh_port;
	uint16_t leader_prio;
	uint32_t advertise_ip;	/* host byte order; 0 means use UDP source IP */
	uint64_t epoch;
	uint64_t seq;
	uint32_t uptime_s;
	uint32_t caps_mask;
	char active_svc[MESH_ROLE_MAX];
	char assigned_role[MESH_ROLE_MAX];
	char target_node_id[MESH_NODE_ID_MAX];
	char perm_host[MESH_HOST_MAX];
	char serial[MESH_SERIAL_MAX];
	uint8_t hmac[MESH_HMAC_LEN];
};

struct mesh_replay_win {
	int initialized;
	uint64_t max_seq;
	uint64_t bitmap;
};

struct mesh_peer {
	int in_use;
	int paired;
	int hmac_authed;	/* 1 if authenticated via shared HMAC-SHA256 PSK, 0 if open-linked */
	int online;
	int is_leader;
	char node_id[MESH_NODE_ID_MAX];
	char serial[MESH_SERIAL_MAX];
	char perm_host[MESH_HOST_MAX];
	uint8_t mac[6];
	uint32_t ip;		/* host byte order */
	uint16_t http_port;	/* peer's Control Hub HTTP port */
	uint16_t mesh_port;	/* peer's UDP mesh port */
	uint16_t leader_prio;
	uint64_t epoch;
	uint32_t uptime_s;
	uint32_t caps_mask;
	int8_t temp_c;
	uint8_t has_temp;
	int has_gps;
	double lat;
	double lon;
	int rtk_base_active;	/* 1 if peer advertises active RTCM3 base output (:57020) */
	char active_svc[MESH_ROLE_MAX];
	char assigned_role[MESH_ROLE_MAX];
	char desired_role[MESH_ROLE_MAX];	/* set by leader when partitioning */
	uint64_t desired_role_sent_ms;
	uint64_t last_seen_ms;
	struct mesh_replay_win replay;
	struct mesh_replay_win esb_replay;
	struct mesh_replay_win radar_replay;
	struct mesh_replay_win rmode_replay;
	struct mesh_replay_win esb_div_replay;
	struct mesh_replay_win esb_focus_replay;
};

struct mesh_local_subnet {
	uint32_t ip;	/* host byte order */
	uint32_t mask;	/* host byte order */
};

struct mesh_cluster {
	/* Self identity */
	char node_id[MESH_NODE_ID_MAX];
	char serial[MESH_SERIAL_MAX];
	char perm_host[MESH_HOST_MAX];
	char floating_alias[MESH_HOST_MAX];	/* default "w1700k" */
	uint8_t mac[6];
	uint32_t own_ip;		/* host byte order */
	uint16_t hub_port;
	uint16_t mesh_port;
	uint16_t base_prio;
	uint32_t caps_mask;
	uint32_t uptime_s;
	int8_t temp_c;
	uint8_t has_temp;
	int has_gps;
	double lat;
	double lon;
	int rtk_base_active;	/* 1 if local w1700k-gpsd outputs RTCM3 base stream (:57020) */
	char active_svc[MESH_ROLE_MAX];
	char assigned_role[MESH_ROLE_MAX];

	/* Active local LAN subnets (host byte order) for same-subnet open-trust checks */
	struct mesh_local_subnet local_subnets[MESH_MAX_LAN_IFACES];
	int local_subnet_count;

	/* Security / key */
	enum mesh_trust_mode trust_mode;
	int allow_open_loopback;	/* test-only flag for localhost open-trust testing */
	uint8_t key[MESH_KEY_LEN];
	int has_key;
	char key_fingerprint[17];	/* first 16 hex chars of SHA-256(key) */
	uint64_t tx_seq;

	/* Election state */
	int is_leader;
	int lease_valid;
	uint64_t epoch;
	char leader_id[MESH_NODE_ID_MAX];
	char leader_serial[MESH_SERIAL_MAX];
	uint32_t leader_ip;
	uint16_t leader_http_port;
	char leader_host[MESH_HOST_MAX];
	uint64_t stepdown_until_ms;

	/* Timing */
	uint32_t beacon_ms;
	uint32_t lease_ms;
	uint32_t stepdown_hold_ms;
	uint32_t peer_expire_ms;

	/* Pending local role transition requested by leader or API */
	int pending_role_apply;
	char pending_role[MESH_ROLE_MAX];

	/* Dirty flags */
	int leader_file_dirty;
	int state_json_dirty;

	/* Peers */
	struct mesh_peer peers[MESH_MAX_PEERS];
};

/* ---- crypto.c -------------------------------------------------------------------------------- */
void mesh_secure_zero(void *ptr, size_t len);
void mesh_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
void mesh_hmac_sha256(const uint8_t *key, size_t key_len,
		      const uint8_t *msg, size_t msg_len,
		      uint8_t out[32]);
int mesh_ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len);
void mesh_hex_encode(const uint8_t *in, size_t len, char *out, size_t out_cap);
int mesh_hex_decode(const char *hex, uint8_t *out, size_t out_len);
int mesh_random_bytes(uint8_t *out, size_t len);
void mesh_key_fingerprint(const uint8_t key[MESH_KEY_LEN], char out[17]);

/* ---- proto.c --------------------------------------------------------------------------------- */
int mesh_replay_check(struct mesh_replay_win *win, uint64_t seq);
void mesh_sanitize_serial(const char *in, char *out, size_t cap);
int mesh_packet_encode(const struct mesh_packet *pkt,
		       const uint8_t *key, int sign,
		       uint8_t out[MESH_PACKET_SIZE]);
int mesh_packet_decode(const uint8_t *in, size_t len,
		       struct mesh_packet *out);
int mesh_packet_verify(const uint8_t *in, size_t len,
		       const uint8_t key[MESH_KEY_LEN]);
int mesh_role_valid(const char *role);
int mesh_node_id_valid(const char *id);
int mesh_http_port_valid(uint16_t port);
int mesh_ipv4_is_valid_unicast(uint32_t ip_host_order);
int mesh_ipv4_is_private_lan(uint32_t ip_host_order);
int mesh_ipv4_is_fallback_lan(uint32_t ip_host_order);
void mesh_format_ipv4(uint32_t ip, char *buf, size_t cap);
int mesh_parse_ipv4(const char *s, uint32_t *out);

/* ---- cluster.c ------------------------------------------------------------------------------- */
void mesh_cluster_init(struct mesh_cluster *c, const char *node_id,
		       const uint8_t mac[6], const char *alias);
void mesh_cluster_set_key(struct mesh_cluster *c, const uint8_t key[MESH_KEY_LEN]);
void mesh_cluster_set_local_subnets(struct mesh_cluster *c,
				    const struct mesh_local_subnet *subnets,
				    int count);
int mesh_cluster_ip_on_local_subnet(const struct mesh_cluster *c,
				    uint32_t ip_host_order);
int mesh_cluster_set_trust_mode(struct mesh_cluster *c, enum mesh_trust_mode mode,
				uint64_t now_ms);
uint16_t mesh_cluster_effective_prio(const struct mesh_cluster *c, uint64_t now_ms);
void mesh_cluster_build_beacon(struct mesh_cluster *c, uint64_t now_ms,
			       struct mesh_packet *out);
int mesh_cluster_build_role_assign(struct mesh_cluster *c, const char *target_id,
				   const char *role, struct mesh_packet *out);
void mesh_cluster_build_stepdown(struct mesh_cluster *c, struct mesh_packet *out);
int mesh_cluster_on_packet(struct mesh_cluster *c, const uint8_t *raw,
			   size_t len, uint32_t src_ip, uint16_t src_port,
			   uint64_t now_ms, int *want_ack_out,
			   struct mesh_packet *ack_pkt_out);
int mesh_cluster_elect(struct mesh_cluster *c, uint64_t now_ms);
void mesh_cluster_stepdown(struct mesh_cluster *c, uint64_t now_ms);
int mesh_cluster_assign_role(struct mesh_cluster *c, const char *target_id,
			     const char *role, uint64_t now_ms,
			     struct mesh_packet *wire_out,
			     uint32_t *dst_ip_out, uint16_t *dst_port_out);
int mesh_cluster_partition_preset(struct mesh_cluster *c, const char *preset,
				  uint64_t now_ms);
int mesh_cluster_format_leader_state(const struct mesh_cluster *c,
				     char *buf, size_t cap);
int mesh_cluster_write_leader_state_atomic(const struct mesh_cluster *c,
					   const char *path);
int mesh_cluster_format_state_json(const struct mesh_cluster *c, uint64_t now_ms,
				   char *buf, size_t cap);
int mesh_write_file_atomic(const char *path, const char *text, int mode);

#endif /* W1700K_MESH_H */
