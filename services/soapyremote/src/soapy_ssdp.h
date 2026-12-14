/* SPDX-License-Identifier: MIT */
/*
 * Pure-C11 IPv4 SSDP responder for w1700k-soapyremoted.
 * Wire-compatible with upstream pothosware/SoapyRemote SoapySSDPEndpoint.
 */
#ifndef W1700K_SOAPY_SSDP_H
#define W1700K_SOAPY_SSDP_H

#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SOAPY_SSDP_MCAST_ADDR "239.255.255.250"
#define SOAPY_SSDP_DEFAULT_PORT 1900U
#define SOAPY_SSDP_TARGET "urn:schemas-pothosware-com:service:soapyRemote:1"
#define SOAPY_SSDP_CACHE_MAX_AGE 120U
#define SOAPY_SSDP_NOTIFY_INTERVAL_MS 45000ULL
#define SOAPY_SSDP_SERVER_HEADER "W1700K-SoapyRemote/1.0"
#define SOAPY_SSDP_MAX_IFACES 16U

struct soapy_ssdp_iface {
	unsigned int ifindex;
	struct in_addr addr;
	char ip_str[INET_ADDRSTRLEN];
};

struct soapy_ssdp {
	int fd;
	uint16_t ssdp_port;
	int rpc_port;
	char uuid[64];
	char fallback_ip[INET_ADDRSTRLEN];
	struct soapy_ssdp_iface ifaces[SOAPY_SSDP_MAX_IFACES];
	size_t n_ifaces;
	uint64_t last_notify_ms;
	uint64_t rl_window_ms;
	unsigned rl_count;
};

/*
 * Initialize SSDP responder.
 * Returns 0 on success (including when disabled with ssdp_port == 0),
 * or -1 if UDP bind failed (non-fatal: leaves ss->fd = -1 and sets errbuf).
 */
int soapy_ssdp_init(struct soapy_ssdp *ss, const char *bind_addr, int rpc_port,
		    uint16_t ssdp_port, const char *uuid, uint64_t now_ms,
		    char *errbuf, size_t errcap);

/* Drain pending UDP packets and answer valid M-SEARCH requests. */
void soapy_ssdp_poll_read(struct soapy_ssdp *ss, uint64_t now_ms);

/* Emit periodic multicast NOTIFY ssdp:alive when interval has elapsed. */
void soapy_ssdp_tick(struct soapy_ssdp *ss, uint64_t now_ms);

/* Emit multicast NOTIFY ssdp:byebye and close socket cleanly. */
void soapy_ssdp_close(struct soapy_ssdp *ss);

#endif /* W1700K_SOAPY_SSDP_H */
