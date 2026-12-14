/* SPDX-License-Identifier: MIT */
/*
 * Pure-C11 IPv4 SSDP responder for w1700k-soapyremoted.
 * Wire-compatible with upstream pothosware/SoapyRemote SoapySSDPEndpoint.cpp:
 *  - Multicast group 239.255.255.250:1900
 *  - Service type urn:schemas-pothosware-com:service:soapyRemote:1
 *  - Uppercase HTTP/1.1 header keys (required by upstream SoapyHTTPHeader::getField)
 */
#define _GNU_SOURCE
#include "soapy_ssdp.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define SOAPY_SSDP_RECV_MAX 1536U
#define SOAPY_SSDP_RATE_LIMIT_PER_SEC 16U

static void set_err(char *buf, size_t cap, const char *fmt, ...)
{
	va_list ap;

	if (!buf || cap == 0)
		return;
	va_start(ap, fmt);
	vsnprintf(buf, cap, fmt, ap);
	va_end(ap);
}

static bool is_valid_unicast_ipv4(uint32_t addr_net)
{
	uint32_t h = ntohl(addr_net);

	if (h == 0U || h == 0xffffffffU)
		return false;
	if ((h & 0xf0000000U) == 0xe0000000U)
		return false;	/* multicast 224.0.0.0/4 */
	return true;
}

static bool is_loopback_ipv4(uint32_t addr_net)
{
	return ((ntohl(addr_net) >> 24) == 127U);
}

static void format_gmt_date(char out[64])
{
	time_t now = time(NULL);
	struct tm tm_utc;

	if (!gmtime_r(&now, &tm_utc) ||
	    strftime(out, 64U, "%a, %d %b %Y %H:%M:%S GMT", &tm_utc) == 0) {
		snprintf(out, 64U, "Thu, 01 Jan 1970 00:00:00 GMT");
	}
}

static int send_notify_iface(const struct soapy_ssdp *ss,
			     const struct soapy_ssdp_iface *ifc, bool alive)
{
	if (ss->fd < 0 || !ifc)
		return -1;

	struct ip_mreqn mreq;

	memset(&mreq, 0, sizeof(mreq));
	mreq.imr_address = ifc->addr;
	mreq.imr_ifindex = (int)ifc->ifindex;
	(void)setsockopt(ss->fd, IPPROTO_IP, IP_MULTICAST_IF, &mreq, sizeof(mreq));

	char msg[768];
	int n;

	if (alive) {
		n = snprintf(msg, sizeof(msg),
			     "NOTIFY * HTTP/1.1\r\n"
			     "HOST: %s:%u\r\n"
			     "CACHE-CONTROL: max-age=%u\r\n"
			     "LOCATION: tcp://%s:%d\r\n"
			     "SERVER: %s\r\n"
			     "NT: %s\r\n"
			     "USN: uuid:%s::%s\r\n"
			     "NTS: ssdp:alive\r\n"
			     "\r\n",
			     SOAPY_SSDP_MCAST_ADDR, (unsigned)ss->ssdp_port,
			     SOAPY_SSDP_CACHE_MAX_AGE,
			     ifc->ip_str, ss->rpc_port,
			     SOAPY_SSDP_SERVER_HEADER,
			     SOAPY_SSDP_TARGET,
			     ss->uuid, SOAPY_SSDP_TARGET);
	} else {
		/* Match upstream SoapySSDPEndpoint.cpp:367-376: omit CACHE-CONTROL & LOCATION on byebye. */
		n = snprintf(msg, sizeof(msg),
			     "NOTIFY * HTTP/1.1\r\n"
			     "HOST: %s:%u\r\n"
			     "SERVER: %s\r\n"
			     "NT: %s\r\n"
			     "USN: uuid:%s::%s\r\n"
			     "NTS: ssdp:byebye\r\n"
			     "\r\n",
			     SOAPY_SSDP_MCAST_ADDR, (unsigned)ss->ssdp_port,
			     SOAPY_SSDP_SERVER_HEADER,
			     SOAPY_SSDP_TARGET,
			     ss->uuid, SOAPY_SSDP_TARGET);
	}
	if (n <= 0 || (size_t)n >= sizeof(msg))
		return -1;

	struct sockaddr_in dst;

	memset(&dst, 0, sizeof(dst));
	dst.sin_family = AF_INET;
	dst.sin_port = htons(ss->ssdp_port);
	inet_pton(AF_INET, SOAPY_SSDP_MCAST_ADDR, &dst.sin_addr);

	ssize_t r = sendto(ss->fd, msg, (size_t)n, MSG_DONTWAIT | MSG_NOSIGNAL,
			   (const struct sockaddr *)&dst, sizeof(dst));
	return (r == n) ? 0 : -1;
}

static void send_notify_all(struct soapy_ssdp *ss, bool alive, uint64_t now_ms)
{
	for (size_t i = 0; i < ss->n_ifaces; i++)
		(void)send_notify_iface(ss, &ss->ifaces[i], alive);
	if (alive)
		ss->last_notify_ms = now_ms;
}

static void add_iface_if_unique(struct soapy_ssdp *ss, unsigned int ifindex,
				struct in_addr addr)
{
	if (ss->n_ifaces >= SOAPY_SSDP_MAX_IFACES || ifindex == 0U)
		return;
	for (size_t i = 0; i < ss->n_ifaces; i++) {
		if (ss->ifaces[i].ifindex == ifindex &&
		    ss->ifaces[i].addr.s_addr == addr.s_addr)
			return;
	}
	char ip_str[INET_ADDRSTRLEN];

	if (!inet_ntop(AF_INET, &addr, ip_str, sizeof(ip_str)))
		return;

	struct ip_mreqn mreq;

	memset(&mreq, 0, sizeof(mreq));
	inet_pton(AF_INET, SOAPY_SSDP_MCAST_ADDR, &mreq.imr_multiaddr);
	mreq.imr_address = addr;
	mreq.imr_ifindex = (int)ifindex;
	if (setsockopt(ss->fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) != 0)
		return;

	struct soapy_ssdp_iface *dst = &ss->ifaces[ss->n_ifaces++];

	dst->ifindex = ifindex;
	dst->addr = addr;
	snprintf(dst->ip_str, sizeof(dst->ip_str), "%s", ip_str);
}

int soapy_ssdp_init(struct soapy_ssdp *ss, const char *bind_addr, int rpc_port,
		    uint16_t ssdp_port, const char *uuid, uint64_t now_ms,
		    char *errbuf, size_t errcap)
{
	memset(ss, 0, sizeof(*ss));
	ss->fd = -1;
	ss->ssdp_port = ssdp_port;
	ss->rpc_port = rpc_port;
	snprintf(ss->uuid, sizeof(ss->uuid), "%s", (uuid && uuid[0]) ? uuid : "00000000-0000-4000-8000-000000000000");
	snprintf(ss->fallback_ip, sizeof(ss->fallback_ip), "127.0.0.1");

	if (ssdp_port == 0U)
		return 0;

	/* Determine whether RPC server is pinned to a specific IPv4 address. */
	bool specific_v4 = false;
	bool bind_loopback = false;
	struct in_addr filter_v4;

	memset(&filter_v4, 0, sizeof(filter_v4));
	if (bind_addr && bind_addr[0] &&
	    strcmp(bind_addr, "0.0.0.0") != 0 && strcmp(bind_addr, "::") != 0) {
		if (inet_pton(AF_INET, bind_addr, &filter_v4) == 1) {
			specific_v4 = true;
			bind_loopback = is_loopback_ipv4(filter_v4.s_addr);
			snprintf(ss->fallback_ip, sizeof(ss->fallback_ip), "%s", bind_addr);
		}
	}

	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (fd < 0) {
		set_err(errbuf, errcap, "socket(AF_INET, SOCK_DGRAM): %s", strerror(errno));
		return -1;
	}

	int one = 1;
	unsigned char ttl = 2U;
	unsigned char loop = 1U;

	(void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
	(void)setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif
	(void)setsockopt(fd, IPPROTO_IP, IP_PKTINFO, &one, sizeof(one));
	(void)setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl));
	(void)setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof(loop));

	struct sockaddr_in baddr;

	memset(&baddr, 0, sizeof(baddr));
	baddr.sin_family = AF_INET;
	baddr.sin_port = htons(ssdp_port);
	baddr.sin_addr.s_addr = bind_loopback ? filter_v4.s_addr : htonl(INADDR_ANY);

	if (bind(fd, (const struct sockaddr *)&baddr, sizeof(baddr)) != 0) {
		set_err(errbuf, errcap, "bind(UDP :%u): %s", (unsigned)ssdp_port, strerror(errno));
		close(fd);
		return -1;
	}

	ss->fd = fd;

	/* Join multicast on eligible non-loopback IPv4 interfaces (skip if bound strictly to loopback). */
	if (!bind_loopback) {
		struct ifaddrs *ifa_list = NULL;

		if (getifaddrs(&ifa_list) == 0) {
			for (struct ifaddrs *ifa = ifa_list; ifa != NULL; ifa = ifa->ifa_next) {
				if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET)
					continue;
				if (!(ifa->ifa_flags & IFF_UP))
					continue;
				if (ifa->ifa_flags & IFF_LOOPBACK)
					continue;
				if (!(ifa->ifa_flags & IFF_MULTICAST))
					continue;
				const struct sockaddr_in *sin =
					(const struct sockaddr_in *)ifa->ifa_addr;

				if (!is_valid_unicast_ipv4(sin->sin_addr.s_addr))
					continue;
				if (specific_v4 && sin->sin_addr.s_addr != filter_v4.s_addr)
					continue;
				unsigned int idx = if_nametoindex(ifa->ifa_name);

				if (idx != 0U)
					add_iface_if_unique(ss, idx, sin->sin_addr);
			}
			freeifaddrs(ifa_list);
		}
	}

	if (!specific_v4 && ss->n_ifaces > 0U)
		snprintf(ss->fallback_ip, sizeof(ss->fallback_ip), "%s", ss->ifaces[0].ip_str);

	/* Announce presence immediately on all joined multicast interfaces. */
	if (ss->n_ifaces > 0U)
		send_notify_all(ss, true, now_ms);
	else
		ss->last_notify_ms = now_ms;
	return 0;
}

static bool extract_http_header(const char *msg, const char *key, char *out, size_t out_cap)
{
	size_t klen = strlen(key);
	const char *p = strchr(msg, '\n');

	if (!p)
		return false;
	p++;
	while (*p) {
		const char *eol = strchr(p, '\n');
		size_t llen = eol ? (size_t)(eol - p) : strlen(p);

		while (llen > 0U && (p[llen - 1U] == '\r' || p[llen - 1U] == ' ' || p[llen - 1U] == '\t'))
			llen--;
		if (llen == 0U)
			break;
		if (llen > klen && strncasecmp(p, key, klen) == 0 && p[klen] == ':') {
			const char *v = p + klen + 1U;
			size_t vlen = llen - klen - 1U;

			while (vlen > 0U && (*v == ' ' || *v == '\t')) {
				v++;
				vlen--;
			}
			if (vlen >= out_cap)
				vlen = out_cap - 1U;
			memcpy(out, v, vlen);
			out[vlen] = '\0';
			return true;
		}
		if (!eol)
			break;
		p = eol + 1;
	}
	return false;
}

static bool is_msearch_line0(const char *msg)
{
	const char *eol = strchr(msg, '\n');
	size_t llen = eol ? (size_t)(eol - msg) : strlen(msg);

	while (llen > 0U && (msg[llen - 1U] == '\r' || msg[llen - 1U] == ' ' || msg[llen - 1U] == '\t'))
		llen--;
	static const char want[] = "M-SEARCH * HTTP/1.1";

	return (llen == sizeof(want) - 1U && memcmp(msg, want, sizeof(want) - 1U) == 0);
}

static bool ssdp_rate_allow(struct soapy_ssdp *ss, uint64_t now_ms)
{
	if (now_ms < ss->rl_window_ms || now_ms - ss->rl_window_ms >= 1000ULL) {
		ss->rl_window_ms = now_ms;
		ss->rl_count = 0U;
	}
	if (ss->rl_count >= SOAPY_SSDP_RATE_LIMIT_PER_SEC)
		return false;
	ss->rl_count++;
	return true;
}

void soapy_ssdp_poll_read(struct soapy_ssdp *ss, uint64_t now_ms)
{
	if (!ss || ss->fd < 0)
		return;

	for (unsigned iter = 0; iter < 32U; iter++) {
		char buf[SOAPY_SSDP_RECV_MAX];
		union {
			char buf[CMSG_SPACE(sizeof(struct in_pktinfo)) + 64U];
			struct cmsghdr align;
		} cbuf;
		struct sockaddr_in src;
		struct iovec iov = { .iov_base = buf, .iov_len = sizeof(buf) - 1U };
		struct msghdr hdr;

		memset(&src, 0, sizeof(src));
		memset(&hdr, 0, sizeof(hdr));
		hdr.msg_name = &src;
		hdr.msg_namelen = sizeof(src);
		hdr.msg_iov = &iov;
		hdr.msg_iovlen = 1;
		hdr.msg_control = cbuf.buf;
		hdr.msg_controllen = sizeof(cbuf.buf);

		ssize_t n = recvmsg(ss->fd, &hdr, MSG_DONTWAIT);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (n == 0 || (hdr.msg_flags & MSG_TRUNC))
			continue;
		buf[n] = '\0';

		if (src.sin_family != AF_INET || src.sin_port == 0U ||
		    !is_valid_unicast_ipv4(src.sin_addr.s_addr))
			continue;

		if (!is_msearch_line0(buf))
			continue;

		char man[64] = "";
		char st[128] = "";

		if (!extract_http_header(buf, "MAN", man, sizeof(man)) ||
		    strcasecmp(man, "\"ssdp:discover\"") != 0)
			continue;
		if (!extract_http_header(buf, "ST", st, sizeof(st)))
			continue;

		char uuid_st[80];

		snprintf(uuid_st, sizeof(uuid_st), "uuid:%s", ss->uuid);
		bool match = (strcmp(st, SOAPY_SSDP_TARGET) == 0 ||
			      strcasecmp(st, "ssdp:all") == 0 ||
			      strcmp(st, uuid_st) == 0);
		if (!match)
			continue;

		if (!ssdp_rate_allow(ss, now_ms))
			continue;

		/* Resolve ingress interface IP for LOCATION header via IP_PKTINFO. */
		unsigned int rx_ifindex = 0U;
		struct in_addr spec_dst = { 0 };

		for (struct cmsghdr *cm = CMSG_FIRSTHDR(&hdr); cm != NULL;) {
			if (cm->cmsg_level == IPPROTO_IP && cm->cmsg_type == IP_PKTINFO &&
			    cm->cmsg_len >= CMSG_LEN(sizeof(struct in_pktinfo))) {
				struct in_pktinfo pi;

				memcpy(&pi, CMSG_DATA(cm), sizeof(pi));
				rx_ifindex = (unsigned int)pi.ipi_ifindex;
				spec_dst = pi.ipi_spec_dst;
				break;
			}
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wsign-compare"
#endif
			cm = CMSG_NXTHDR(&hdr, cm);
#if defined(__clang__)
#pragma clang diagnostic pop
#endif
		}

		const struct soapy_ssdp_iface *matched_ifc = NULL;
		char loc_ip[INET_ADDRSTRLEN];

		snprintf(loc_ip, sizeof(loc_ip), "%s", ss->fallback_ip);
		if (rx_ifindex != 0U) {
			for (size_t i = 0; i < ss->n_ifaces; i++) {
				if (ss->ifaces[i].ifindex == rx_ifindex) {
					matched_ifc = &ss->ifaces[i];
					snprintf(loc_ip, sizeof(loc_ip), "%s", matched_ifc->ip_str);
					break;
				}
			}
		}
		if (!matched_ifc && is_valid_unicast_ipv4(spec_dst.s_addr)) {
			char tmp_ip[INET_ADDRSTRLEN];

			if (inet_ntop(AF_INET, &spec_dst, tmp_ip, sizeof(tmp_ip)))
				snprintf(loc_ip, sizeof(loc_ip), "%s", tmp_ip);
		}

		char date_str[64];

		format_gmt_date(date_str);

		char resp[768];
		int rlen = snprintf(resp, sizeof(resp),
				    "HTTP/1.1 200 OK\r\n"
				    "CACHE-CONTROL: max-age=%u\r\n"
				    "DATE: %s\r\n"
				    "EXT: \r\n"
				    "LOCATION: tcp://%s:%d\r\n"
				    "SERVER: %s\r\n"
				    "ST: %s\r\n"
				    "USN: uuid:%s::%s\r\n"
				    "\r\n",
				    SOAPY_SSDP_CACHE_MAX_AGE,
				    date_str,
				    loc_ip, ss->rpc_port,
				    SOAPY_SSDP_SERVER_HEADER,
				    SOAPY_SSDP_TARGET,
				    ss->uuid, SOAPY_SSDP_TARGET);
		if (rlen > 0 && (size_t)rlen < sizeof(resp)) {
			(void)sendto(ss->fd, resp, (size_t)rlen, MSG_DONTWAIT | MSG_NOSIGNAL,
				     (const struct sockaddr *)&src, sizeof(src));
		}

		/* Upstream SoapySSDPEndpoint.cpp:406 also sends multicast NOTIFY ssdp:alive
		 * so multiple SSDP clients on the requester host all see the reply. */
		if (matched_ifc)
			(void)send_notify_iface(ss, matched_ifc, true);
	}
}

void soapy_ssdp_tick(struct soapy_ssdp *ss, uint64_t now_ms)
{
	if (!ss || ss->fd < 0 || ss->n_ifaces == 0U)
		return;
	if (now_ms >= ss->last_notify_ms &&
	    now_ms - ss->last_notify_ms >= SOAPY_SSDP_NOTIFY_INTERVAL_MS) {
		send_notify_all(ss, true, now_ms);
	}
}

void soapy_ssdp_close(struct soapy_ssdp *ss)
{
	if (!ss || ss->fd < 0)
		return;
	if (ss->n_ifaces > 0U)
		send_notify_all(ss, false, 0ULL);
	close(ss->fd);
	ss->fd = -1;
	ss->n_ifaces = 0U;
}
