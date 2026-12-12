/* SPDX-License-Identifier: MIT */
/*
 * Unified W1700K SDR control engine & pure-C11 w1700k-sdrctl CLI.
 *
 * Zero shell-injection (strict fork/execv), zero BusyBox flock -w dependency,
 * zero jq/python3 dependency on the embedded unit.
 */
#define _GNU_SOURCE
#include "sdrctl.h"
#define DDC_DECIM_IMPLEMENTATION
#include "ddc_decim.h"
#define SDR_STATE_IMPLEMENTATION
#include "sdr_state.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <netinet/in.h>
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
#include <unistd.h>

int sdr_valid_tier(const char *tier)
{
	return tier && (strcmp(tier, "libiio") == 0 ||
			strcmp(tier, "soapyremote") == 0 ||
			strcmp(tier, "wideband") == 0);
}

int sdr_valid_lo_for_band(int band, double hz)
{
	if (!isfinite(hz))
		return 0;
	if (band == 0)
		return hz >= 2070e6 && hz <= 2750e6;
	if (band == 1 || band == 2)
		return hz >= 4640e6 && hz <= 8000e6;
	return 0;
}

double sdr_default_lo_for_band(int band)
{
	if (band == 0)
		return 2442e6;
	if (band == 2)
		return 6105e6;
	return 5250e6;
}

int sdr_band_for_freq(int cur_band, double hz)
{
	if (cur_band >= 0 && cur_band <= 2 && sdr_valid_lo_for_band(cur_band, hz))
		return cur_band;
	if (hz >= 2070e6 && hz <= 2750e6)
		return 0;
	if (hz >= 5925e6 && hz <= 8000e6)
		return 2;
	if (hz >= 4640e6 && hz <= 8000e6)
		return 1;
	return -1;
}

int sdr_valid_iface_name(const char *s)
{
	if (!s || !*s)
		return 1;
	size_t n = strlen(s);

	if (n > 15u || !isalnum((unsigned char)s[0]) || strcmp(s, "lo") == 0 || strstr(s, "..") != NULL)
		return 0;
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)s[i];

		if (!isalnum(c) && c != '_' && c != '-' && c != '.')
			return 0;
	}
	return 1;
}

int sdr_valid_packing_name(const char *p)
{
	if (!p || !*p)
		return 0;
	return !strcmp(p, "auto") || !strcmp(p, "raw") || !strcmp(p, "full") ||
	       !strcmp(p, "half") || !strcmp(p, "split") ||
	       !strcmp(p, "16") || !strcmp(p, "14") || !strcmp(p, "8") || !strcmp(p, "7");
}

static int write_text_atomic(const char *path, const char *text)
{
	if (!path || !path[0] || !text)
		return -1;
	sdr_mkdir_parents(path);
	char tmp[PATH_MAX];
	int tn = snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());

	if (tn <= 0 || (size_t)tn >= sizeof(tmp))
		return -1;
	int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);

	if (fd < 0)
		return -1;
	size_t len = strlen(text), off = 0;

	while (off < len) {
		ssize_t w = write(fd, text + off, len - off);

		if (w < 0) {
			if (errno == EINTR)
				continue;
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

static int read_small_file(const char *path, char *buf, size_t cap)
{
	if (!path || !path[0] || !buf || cap < 2u)
		return -1;
	int fd = open(path, O_RDONLY | O_CLOEXEC);

	if (fd < 0)
		return -1;
	size_t used = 0;

	while (used + 1u < cap) {
		ssize_t r = read(fd, buf + used, cap - 1u - used);

		if (r < 0) {
			if (errno == EINTR)
				continue;
			close(fd);
			return -1;
		}
		if (r == 0)
			break;
		used += (size_t)r;
	}
	close(fd);
	buf[used] = '\0';
	return (used > 0) ? 0 : -1;
}

/* ---- Atomic lease & conflict protection ------------------------------------------------------ */

static int lease_check_locked(const struct sdr_state_paths *paths, int lfd,
			      const char *radio_state_file, const char *req_owner,
			      int force, struct sdr_conflict_info *cinfo)
{
	if (cinfo)
		memset(cinfo, 0, sizeof(*cinfo));
	if (force)
		return 0;

	struct sdr_live_state st;

	sdr_state_init_idle(&st);
	if (paths && sdr_state_read_raw(paths->state_path, &st) == 0) {
		if (sdr_state_reconcile(&st) && lfd >= 0)
			(void)sdr_state_write_atomic(paths, &st);
	}

	/* 1) Check active SDR lease owner mismatch (e.g. WebUI vs SSH/host). */
	if (st.active && st.owner[0] && strcmp(st.owner, "none") != 0 &&
	    req_owner && strcmp(st.owner, req_owner) != 0) {
		if (cinfo) {
			cinfo->conflict = 1;
			snprintf(cinfo->owner, sizeof(cinfo->owner), "%.15s", st.owner);
			snprintf(cinfo->tier, sizeof(cinfo->tier), "%.23s", st.tier);
			snprintf(cinfo->daemon, sizeof(cinfo->daemon), "%.31s", st.daemon);
			snprintf(cinfo->error, sizeof(cinfo->error),
				 "SDR is in use by %s (%s / %s); pass %s to take over",
				 st.owner,
				 st.tier[0] ? st.tier : "sdr",
				 st.daemon[0] ? st.daemon : "unknown",
				 strcmp(req_owner, "webui") == 0 ? "force/takeover=true" : "--force");
		}
		return -EADDRINUSE;
	}

	/* 2) Check non-SDR radio service conflict (sniffer, elrs, esb, droneid, spectrum, ...). */
	char nsvc[32] = "", ndaemon[32] = "";
	pid_t npid = 0;

	if (sdr_detect_non_sdr_owner(radio_state_file, nsvc, sizeof(nsvc),
				     ndaemon, sizeof(ndaemon), &npid)) {
		if (cinfo) {
			cinfo->conflict = 1;
			cinfo->is_non_sdr = 1;
			snprintf(cinfo->owner, sizeof(cinfo->owner), "other");
			snprintf(cinfo->non_sdr_service, sizeof(cinfo->non_sdr_service), "%.31s", nsvc);
			snprintf(cinfo->daemon, sizeof(cinfo->daemon), "%.31s", ndaemon);
			snprintf(cinfo->error, sizeof(cinfo->error),
				 "radio is held by non-SDR service '%s' (%s); pass %s to stop it and switch",
				 nsvc, ndaemon,
				 strcmp(req_owner ? req_owner : "", "webui") == 0 ? "force/takeover=true" : "--force");
		}
		return -EBUSY;
	}

	return 0;
}

static int lease_write_starting_locked(const struct sdr_state_paths *paths, const char *tier,
				       const char *owner, const char *owner_detail,
				       const struct sdr_live_state *planned)
{
	struct sdr_live_state st = *planned;

	st.schema = SDR_STATE_SCHEMA;
	sdr_state_read_boot_id(st.boot_id, sizeof(st.boot_id));
	snprintf(st.state, sizeof(st.state), "starting");
	st.active = 1;
	snprintf(st.tier, sizeof(st.tier), "%.23s", tier);
	snprintf(st.daemon, sizeof(st.daemon), "%.31s", sdr_tier_daemon_name(tier));
	snprintf(st.owner, sizeof(st.owner), "%.15s", (owner && owner[0]) ? owner : "ssh");
	snprintf(st.owner_detail, sizeof(st.owner_detail), "%.63s",
		 (owner_detail && owner_detail[0]) ? owner_detail : st.owner);
	st.owner_pid = (int64_t)getpid();
	st.daemon_pid = 0;
	st.non_sdr_service[0] = '\0';
	st.started_at_ms = sdr_state_now_ms();
	st.updated_at_ms = st.started_at_ms;

	int rc = sdr_state_write_atomic(paths, &st);

	return (rc == -2) ? 0 : rc;
}

int sdr_lease_check_conflict(const struct sdr_state_paths *paths, const char *radio_state_file,
			     const char *req_owner, int force,
			     struct sdr_conflict_info *cinfo)
{
	if (cinfo)
		memset(cinfo, 0, sizeof(*cinfo));
	if (force)
		return 0;

	int lfd = sdr_lock_acquire(paths, SDR_LOCK_DEFAULT_TIMEOUT_MS);

	if (lfd < 0 && lfd != -2) {
		if (cinfo) {
			cinfo->conflict = 1;
			snprintf(cinfo->error, sizeof(cinfo->error),
				 "could not acquire SDR lease lock (%s)", strerror(errno));
		}
		return -1;
	}

	int rc = lease_check_locked(paths, lfd, radio_state_file, req_owner, force, cinfo);

	sdr_lock_release(lfd);
	return rc;
}

int sdr_lease_commit_starting(const struct sdr_state_paths *paths, const char *tier,
			      const char *owner, const char *owner_detail,
			      const struct sdr_live_state *planned)
{
	int lfd = sdr_lock_acquire(paths, SDR_LOCK_DEFAULT_TIMEOUT_MS);

	if (lfd == -2)
		return 0;
	if (lfd < 0)
		return -1;

	int rc = lease_write_starting_locked(paths, tier, owner, owner_detail, planned);

	sdr_lock_release(lfd);
	return rc;
}

int sdr_lease_acquire_starting(const struct sdr_state_paths *paths, const char *radio_state_file,
			       const char *tier, const char *owner, const char *owner_detail,
			       int force, const struct sdr_live_state *planned,
			       struct sdr_conflict_info *cinfo)
{
	if (cinfo)
		memset(cinfo, 0, sizeof(*cinfo));
	int lfd = sdr_lock_acquire(paths, SDR_LOCK_DEFAULT_TIMEOUT_MS);

	if (lfd < 0 && lfd != -2) {
		if (cinfo) {
			cinfo->conflict = 1;
			snprintf(cinfo->error, sizeof(cinfo->error),
				 "could not acquire SDR lease lock (%s)", strerror(errno));
		}
		return -1;
	}

	int crc = lease_check_locked(paths, lfd, radio_state_file, owner, force, cinfo);

	if (crc != 0) {
		sdr_lock_release(lfd);
		return crc;
	}

	int wrc = (lfd == -2) ? 0 : lease_write_starting_locked(paths, tier, owner, owner_detail, planned);

	sdr_lock_release(lfd);
	return wrc;
}

int sdr_lease_clear(const struct sdr_state_paths *paths)
{
	int lfd = sdr_lock_acquire(paths, SDR_LOCK_DEFAULT_TIMEOUT_MS);

	if (lfd == -2)
		return 0;
	if (lfd < 0)
		return -1;

	struct sdr_live_state idle;

	sdr_state_init_idle(&idle);
	idle.updated_at_ms = sdr_state_now_ms();
	int rc = sdr_state_write_atomic(paths, &idle);

	sdr_lock_release(lfd);
	return (rc == -2) ? 0 : rc;
}

int sdr_lease_clear_if_match(const struct sdr_state_paths *paths, const char *expected_tier,
			     const char *expected_owner, int starting_only)
{
	int lfd = sdr_lock_acquire(paths, SDR_LOCK_DEFAULT_TIMEOUT_MS);

	if (lfd == -2)
		return 0;
	if (lfd < 0)
		return -1;

	struct sdr_live_state cur;
	int should_clear = 1;

	sdr_state_init_idle(&cur);
	if (paths && sdr_state_read_raw(paths->state_path, &cur) == 0) {
		(void)sdr_state_reconcile(&cur);
		if (cur.active) {
			if (expected_tier && expected_tier[0] &&
			    strcmp(cur.tier, expected_tier) != 0)
				should_clear = 0;
			if (expected_owner && expected_owner[0] &&
			    strcmp(cur.owner, expected_owner) != 0)
				should_clear = 0;
			if (starting_only &&
			    (strcmp(cur.state, "starting") != 0 || cur.daemon_pid > 1))
				should_clear = 0;
		}
	}

	int rc = 0;

	if (should_clear) {
		struct sdr_live_state idle;

		sdr_state_init_idle(&idle);
		idle.updated_at_ms = sdr_state_now_ms();
		rc = sdr_state_write_atomic(paths, &idle);
	}
	sdr_lock_release(lfd);
	return (rc == -2) ? 0 : rc;
}

/* ---- Tier planning & validated override.conf writers ----------------------------------------- */

int sdr_plan_start_state(const char *tier, const struct sdr_tune_req *req,
			 const struct sdr_tier_paths *tp,
			 struct sdr_live_state *out, char *err, size_t err_cap)
{
	if (!sdr_valid_tier(tier) || !req || !out) {
		snprintf(err, err_cap, "invalid tier (expected libiio, soapyremote, or wideband)");
		return -1;
	}
	sdr_state_init_idle(out);
	out->active = 1;
	snprintf(out->state, sizeof(out->state), "starting");
	snprintf(out->tier, sizeof(out->tier), "%.23s", tier);
	snprintf(out->daemon, sizeof(out->daemon), "%.31s", sdr_tier_daemon_name(tier));

	int is_libiio = (strcmp(tier, "libiio") == 0);
	int is_soapy = (strcmp(tier, "soapyremote") == 0);
	int is_wide = (strcmp(tier, "wideband") == 0);

	int band = req->have_band ? req->band : (is_wide ? 1 : 0);

	if (band < 0 || band > 2) {
		snprintf(err, err_cap, "band must be 0, 1, or 2");
		return -1;
	}

	/* If center or rf_lo given without explicit band, infer band automatically. */
	if (!req->have_band) {
		double f = req->have_rf_lo ? req->rf_lo_hz : (req->have_center ? req->center_hz : 0.0);

		if (f > 0.0) {
			int ib = sdr_band_for_freq(band, f);

			if (ib >= 0)
				band = ib;
		}
	}

	double rf_lo = req->have_rf_lo ? req->rf_lo_hz
		     : (req->have_center ? req->center_hz : sdr_default_lo_for_band(band));
	double ddc_off = req->have_offset ? req->offset_hz : 0.0;
	int pinned = req->have_pin ? req->rf_lo_pinned : (req->have_rf_lo && (req->have_offset || req->have_center));

	if (!sdr_valid_lo_for_band(band, rf_lo)) {
		snprintf(err, err_cap, "rf_lo_hz %.3f MHz out of range for band %d", rf_lo / 1e6, band);
		return -1;
	}

	if (is_wide) {
		/* Tier 3 (wideband): bypasses DDC transparently, 40/80/160/320 Msps. */
		if (req->have_offset && fabs(ddc_off) > 1.0) {
			snprintf(err, err_cap,
				 "wideband tier bypasses DDC (use libiio or soapyremote for DDC offset tuning)");
			return -1;
		}
		int rate_msps = 160;

		if (req->have_rate) {
			double r = req->rate_hz;

			if (r <= 20e6 + 1.0) {
				snprintf(err, err_cap,
					 "wideband tier requires 40/80/160/320 Msps (use libiio or soapyremote for <=20 Msps DDC)");
				return -1;
			}
			int rm = (int)llround(r / 1e6);

			if (rm != 40 && rm != 80 && rm != 160 && rm != 320) {
				snprintf(err, err_cap, "wideband rate must be 40, 80, 160, or 320 Msps");
				return -1;
			}
			rate_msps = rm;
		}
		const char *pack = (req->have_packing && req->packing[0]) ? req->packing : "auto";

		if (!sdr_valid_packing_name(pack)) {
			snprintf(err, err_cap, "invalid packing '%s'", pack);
			return -1;
		}
		if ((!strcmp(pack, "full") || !strcmp(pack, "16") || !strcmp(pack, "14") ||
		     !strcmp(pack, "8") || !strcmp(pack, "7")) && rate_msps > 160) {
			snprintf(err, err_cap, "packing %s supports up to 160 Msps", pack);
			return -1;
		}
		if (!strcmp(pack, "split") && rate_msps <= 160) {
			snprintf(err, err_cap, "packing split requires 320 Msps");
			return -1;
		}
		if (req->have_dst_ip && req->dst_ip[0]) {
			struct in_addr a;

			if (inet_pton(AF_INET, req->dst_ip, &a) != 1) {
				snprintf(err, err_cap, "dst_ip must be a valid IPv4 address");
				return -1;
			}
		}
		if (req->have_iface && !sdr_valid_iface_name(req->iface)) {
			snprintf(err, err_cap, "invalid iface '%s'", req->iface);
			return -1;
		}
		if (req->have_link_mbps && req->link_mbps != 0 &&
		    (req->link_mbps < 10 || req->link_mbps > 100000)) {
			snprintf(err, err_cap, "link_mbps must be 0 or 10..100000");
			return -1;
		}
		if (req->have_piece && req->piece != 0 && (req->piece < 256 || req->piece > 8192)) {
			snprintf(err, err_cap, "piece must be 0 or 256..8192");
			return -1;
		}

		out->band = band;
		out->rf_lo_hz = (uint64_t)llround(rf_lo);
		out->rf_rate_hz = (uint64_t)rate_msps * 1000000ull;
		out->filter_mhz = req->have_filter ? req->filter_mhz : rate_msps;
		out->ddc.engaged = 0;
		out->ddc.auto_engaged = 0;
		out->ddc.bypassed = 1;
		out->ddc.rf_lo_hz = out->rf_lo_hz;
		out->ddc.offset_hz = 0;
		out->ddc.center_hz = out->rf_lo_hz;
		out->ddc.out_rate_hz = out->rf_rate_hz;
		out->ddc.decim = 1u;
		out->ddc.rf_lo_pinned = 0;
		snprintf(out->endpoint.protocol, sizeof(out->endpoint.protocol), "wideband-udp");
		out->endpoint.port = (tp && tp->sdr_port > 0) ? tp->sdr_port : 7700;
		snprintf(out->endpoint.packing, sizeof(out->endpoint.packing), "%.15s", pack);
		snprintf(out->endpoint.dst_ip, sizeof(out->endpoint.dst_ip), "%.47s",
			 (req->have_dst_ip && req->dst_ip[0]) ? req->dst_ip : "10.77.0.10");
		if (req->have_iface)
			snprintf(out->endpoint.iface, sizeof(out->endpoint.iface), "%.31s", req->iface);
		if (req->have_link_mbps)
			out->endpoint.link_mbps = req->link_mbps;
		return 0;
	}

	/* Tier 1 (libiio) or Tier 2 (soapyremote): interleaved DDC planning. */
	if (req->have_rf_lo && req->have_center && !req->have_offset) {
		ddc_off = req->center_hz - rf_lo;
		pinned = 1;
	}
	double req_rate = req->have_rate ? req->rate_hz : (is_libiio ? 2.5e6 : 40e6);
	double pref_rf = is_libiio ? 80e6 : 0.0;
	struct ddc_rate_plan plan;

	if (ddc_plan_rate(req_rate, ddc_off, pref_rf, is_libiio ? 1 : 0, &plan) != 0) {
		snprintf(err, err_cap,
			 "DDC offset %.3f MHz exceeds Nyquist margin (max +/-72 MHz at 160 Msps)",
			 ddc_off / 1e6);
		return -1;
	}

	out->band = band;
	out->rf_lo_hz = (uint64_t)llround(rf_lo);
	out->rf_rate_hz = (uint64_t)llround(plan.rf_rate_hz);
	out->filter_mhz = req->have_filter ? req->filter_mhz : (int)llround(plan.rf_rate_hz / 1e6);
	out->ddc.engaged = plan.engaged;
	out->ddc.auto_engaged = plan.auto_engaged;
	out->ddc.bypassed = 0;
	out->ddc.rf_lo_hz = out->rf_lo_hz;
	out->ddc.offset_hz = (int64_t)llround(plan.offset_hz);
	out->ddc.center_hz = (uint64_t)((int64_t)out->rf_lo_hz + out->ddc.offset_hz);
	out->ddc.out_rate_hz = (uint64_t)llround(plan.out_rate_hz);
	out->ddc.decim = plan.decim;
	out->ddc.rf_lo_pinned = pinned ? 1 : 0;
	out->legacy_endpoints = (is_libiio && req->have_legacy && req->legacy) ? 1 : 0;

	if (is_libiio) {
		snprintf(out->endpoint.protocol, sizeof(out->endpoint.protocol), "iiod");
		out->endpoint.port = 30431;
		snprintf(out->endpoint.transport, sizeof(out->endpoint.transport), "tcp");
	} else if (is_soapy) {
		snprintf(out->endpoint.protocol, sizeof(out->endpoint.protocol), "soapyremote");
		out->endpoint.port = (tp && tp->soapy_port > 0) ? tp->soapy_port : 55132;
		snprintf(out->endpoint.transport, sizeof(out->endpoint.transport),
			 plan.engaged ? "userspace_ddc_udp" : "udp");
	}
	return 0;
}

int sdr_write_ddc_override(const char *run_dir, const struct sdr_live_state *planned,
			   char *err, size_t err_cap)
{
	char path[PATH_MAX], buf[512];

	if (!run_dir || !run_dir[0] ||
	    snprintf(path, sizeof(path), "%s/override.conf", run_dir) >= (int)sizeof(path)) {
		snprintf(err, err_cap, "invalid ddc run_dir");
		return -1;
	}
	int rf_msps = (int)(planned->rf_rate_hz / 1000000ull);

	if (rf_msps != 40 && rf_msps != 80 && rf_msps != 160)
		rf_msps = 80;
	snprintf(buf, sizeof(buf),
		 "# Generated by w1700k unified SDR control\n"
		 "DDC_BAND=%d\n"
		 "DDC_LO=%" PRIu64 "\n"
		 "DDC_RATE=%d\n"
		 "DDC_FILTER=%d\n"
		 "DDC_DECIM=%u\n"
		 "DDC_OFFSET_HZ=%" PRId64 "\n"
		 "DDC_OUT_RATE=%" PRIu64 "\n"
		 "DDC_RF_LO_PINNED=%d\n"
		 "DDC_LEGACY_ENDPOINTS=%d\n",
		 planned->band, planned->rf_lo_hz, rf_msps,
		 planned->filter_mhz ? planned->filter_mhz : rf_msps,
		 planned->ddc.decim ? planned->ddc.decim : 16u,
		 planned->ddc.offset_hz, planned->ddc.out_rate_hz,
		 planned->ddc.rf_lo_pinned ? 1 : 0,
		 planned->legacy_endpoints ? 1 : 0);
	if (write_text_atomic(path, buf) != 0) {
		snprintf(err, err_cap, "cannot write %s", path);
		return -1;
	}
	return 0;
}

int sdr_write_soapy_override(const char *run_dir, const struct sdr_live_state *planned,
			     char *err, size_t err_cap)
{
	char path[PATH_MAX], buf[512];

	if (!run_dir || !run_dir[0] ||
	    snprintf(path, sizeof(path), "%s/override.conf", run_dir) >= (int)sizeof(path)) {
		snprintf(err, err_cap, "invalid soapyremote run_dir");
		return -1;
	}
	snprintf(buf, sizeof(buf),
		 "# Generated by w1700k unified SDR control\n"
		 "SOAPYREMOTE_BAND=%d\n"
		 "SOAPYREMOTE_RF_LO=%" PRIu64 "\n"
		 "SOAPYREMOTE_RATE=%" PRIu64 "\n"
		 "SOAPYREMOTE_DDC_OFFSET=%" PRId64 "\n"
		 "SOAPYREMOTE_RF_LO_PINNED=%d\n",
		 planned->band, planned->rf_lo_hz,
		 planned->ddc.out_rate_hz ? planned->ddc.out_rate_hz : planned->rf_rate_hz,
		 planned->ddc.offset_hz,
		 planned->ddc.rf_lo_pinned ? 1 : 0);
	if (write_text_atomic(path, buf) != 0) {
		snprintf(err, err_cap, "cannot write %s", path);
		return -1;
	}
	return 0;
}

int sdr_write_wideband_override(const char *run_dir, const struct sdr_live_state *planned,
				char *err, size_t err_cap)
{
	char path[PATH_MAX], buf[512];

	if (!run_dir || !run_dir[0] ||
	    snprintf(path, sizeof(path), "%s/override.conf", run_dir) >= (int)sizeof(path)) {
		snprintf(err, err_cap, "invalid sdr run_dir");
		return -1;
	}
	int rf_msps = (int)(planned->rf_rate_hz / 1000000ull);

	if (rf_msps != 40 && rf_msps != 80 && rf_msps != 160 && rf_msps != 320)
		rf_msps = 160;
	snprintf(buf, sizeof(buf),
		 "# Generated by w1700k unified SDR control\n"
		 "SDR_BAND=%d\n"
		 "SDR_RATE=%d\n"
		 "SDR_LO=%" PRIu64 "\n"
		 "SDR_PACKING=%s\n"
		 "SDR_DST_IP=%s\n"
		 "SDR_IFACE=%s\n"
		 "SDR_LINK_MBPS=%s%d\n",
		 planned->band, rf_msps, planned->rf_lo_hz,
		 planned->endpoint.packing[0] ? planned->endpoint.packing : "auto",
		 planned->endpoint.dst_ip[0] ? planned->endpoint.dst_ip : "10.77.0.10",
		 planned->endpoint.iface,
		 planned->endpoint.link_mbps > 0 ? "" : "#",
		 planned->endpoint.link_mbps > 0 ? planned->endpoint.link_mbps : 0);
	if (planned->endpoint.link_mbps <= 0) {
		/* Replace commented link_mbps line cleanly with empty SDR_LINK_MBPS= */
		snprintf(buf, sizeof(buf),
			 "# Generated by w1700k unified SDR control\n"
			 "SDR_BAND=%d\n"
			 "SDR_RATE=%d\n"
			 "SDR_LO=%" PRIu64 "\n"
			 "SDR_PACKING=%s\n"
			 "SDR_DST_IP=%s\n"
			 "SDR_IFACE=%s\n"
			 "SDR_LINK_MBPS=\n",
			 planned->band, rf_msps, planned->rf_lo_hz,
			 planned->endpoint.packing[0] ? planned->endpoint.packing : "auto",
			 planned->endpoint.dst_ip[0] ? planned->endpoint.dst_ip : "10.77.0.10",
			 planned->endpoint.iface);
	}
	if (write_text_atomic(path, buf) != 0) {
		snprintf(err, err_cap, "cannot write %s", path);
		return -1;
	}
	return 0;
}

/* ---- Live glitch-free tune transports -------------------------------------------------------- */

static int resolve_ddc_http_port(const struct sdr_tier_paths *tp)
{
	const char *env_p = getenv("W1700K_DDC_HTTP_PORT");

	if (env_p && env_p[0]) {
		int p = atoi(env_p);

		if (p > 0 && p <= 65535)
			return p;
	}
	if (tp && tp->ddc_run && tp->ddc_run[0]) {
		char sp[PATH_MAX], buf[4096];

		if (snprintf(sp, sizeof(sp), "%s/status.json", tp->ddc_run) < (int)sizeof(sp) &&
		    read_small_file(sp, buf, sizeof(buf)) == 0) {
			int64_t hp = 0;

			if (sdr_ji64(buf, "http_port", &hp) && hp > 0 && hp <= 65535)
				return (int)hp;
		}
	}
	return (tp && tp->ddc_http_port > 0) ? tp->ddc_http_port : 57025;
}

static void resolve_soapy_ctl_sock(const struct sdr_tier_paths *tp, char *out, size_t cap)
{
	out[0] = '\0';
	const char *env_s = getenv("W1700K_SOAPYREMOTE_CTL_SOCK");

	if (env_s && env_s[0]) {
		snprintf(out, cap, "%s", env_s);
		return;
	}
	if (tp && tp->soapy_ctl_sock && tp->soapy_ctl_sock[0]) {
		snprintf(out, cap, "%s", tp->soapy_ctl_sock);
		return;
	}
	if (tp && tp->soapy_run && tp->soapy_run[0]) {
		char sp[PATH_MAX], buf[4096];

		if (snprintf(sp, sizeof(sp), "%s/status.json", tp->soapy_run) < (int)sizeof(sp) &&
		    read_small_file(sp, buf, sizeof(buf)) == 0) {
			if (sdr_jstr(buf, "ctl_sock", out, cap) && out[0])
				return;
		}
		snprintf(out, cap, "%s/ctl.sock", tp->soapy_run);
		return;
	}
	snprintf(out, cap, "/run/w1700k-soapyremote/ctl.sock");
}

static size_t format_tune_body(const struct sdr_tune_req *req, int include_cmd,
			       char *buf, size_t cap)
{
	struct sdr_sb sb;

	sdr_sb_init(&sb, buf, cap);
	sdr_sb_puts(&sb, "{");
	int first = 1;

	if (include_cmd) {
		sdr_sb_puts(&sb, "\"cmd\":\"tune\"");
		first = 0;
	}
	if (req->have_band) {
		sdr_sb_printf(&sb, "%s\"band\":%d", first ? "" : ",", req->band);
		first = 0;
	}
	if (req->have_rf_lo) {
		sdr_sb_printf(&sb, "%s\"rf_lo_hz\":%.0f", first ? "" : ",", req->rf_lo_hz);
		first = 0;
	}
	if (req->have_center) {
		sdr_sb_printf(&sb, "%s\"center_hz\":%.0f", first ? "" : ",", req->center_hz);
		first = 0;
	}
	if (req->have_offset) {
		sdr_sb_printf(&sb, "%s\"offset_hz\":%.0f", first ? "" : ",", req->offset_hz);
		first = 0;
	}
	if (req->have_rate) {
		sdr_sb_printf(&sb, "%s\"rate_hz\":%.0f", first ? "" : ",", req->rate_hz);
		first = 0;
	}
	if (req->have_pin) {
		sdr_sb_printf(&sb, "%s\"rf_lo_pinned\":%s", first ? "" : ",",
			      req->rf_lo_pinned ? "true" : "false");
	}
	sdr_sb_puts(&sb, "}");
	return sb.truncated ? 0u : sb.len;
}

int sdr_live_tune_libiio(const struct sdr_tier_paths *tp, const struct sdr_tune_req *req,
			 char *resp_out, size_t resp_cap, char *err, size_t err_cap)
{
	int port = resolve_ddc_http_port(tp);
	char body[512];
	size_t blen = format_tune_body(req, 0, body, sizeof(body));

	if (blen == 0) {
		snprintf(err, err_cap, "tune payload too large");
		return -1;
	}
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);

	if (fd < 0) {
		snprintf(err, err_cap, "socket failed: %s", strerror(errno));
		return -1;
	}
	struct timeval tv = { .tv_sec = 3, .tv_usec = 0 };

	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	(void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

	struct sockaddr_in sa;

	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons((uint16_t)port);
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (connect(fd, (const struct sockaddr *)&sa, sizeof(sa)) != 0) {
		snprintf(err, err_cap, "cannot connect to w1700k-ddcd HTTP :%d (%s)", port, strerror(errno));
		close(fd);
		return -1;
	}
	char req_buf[1024];
	int rlen = snprintf(req_buf, sizeof(req_buf),
			    "POST /api/ddc HTTP/1.1\r\n"
			    "Host: 127.0.0.1:%d\r\n"
			    "Content-Type: application/json\r\n"
			    "Content-Length: %zu\r\n"
			    "Connection: close\r\n\r\n%s",
			    port, blen, body);

	if (rlen <= 0 || (size_t)rlen >= sizeof(req_buf)) {
		close(fd);
		snprintf(err, err_cap, "request build overflow");
		return -1;
	}
	size_t off = 0;

	while (off < (size_t)rlen) {
		ssize_t w = send(fd, req_buf + off, (size_t)rlen - off, MSG_NOSIGNAL);

		if (w <= 0) {
			close(fd);
			snprintf(err, err_cap, "send to w1700k-ddcd failed");
			return -1;
		}
		off += (size_t)w;
	}
	char raw[2048];
	size_t used = 0;

	while (used + 1u < sizeof(raw)) {
		ssize_t r = recv(fd, raw + used, sizeof(raw) - 1u - used, 0);

		if (r <= 0)
			break;
		used += (size_t)r;
	}
	close(fd);
	raw[used] = '\0';

	const char *sep = strstr(raw, "\r\n\r\n");

	if (!sep) {
		snprintf(err, err_cap, "malformed response from w1700k-ddcd");
		return -1;
	}
	int http_code = 0;

	(void)sscanf(raw, "HTTP/%*d.%*d %d", &http_code);
	const char *rbody = sep + 4;

	if (resp_out && resp_cap > 0)
		snprintf(resp_out, resp_cap, "%s", rbody);
	if (http_code != 200) {
		char derr[160] = "";

		if (sdr_jstr(rbody, "error", derr, sizeof(derr)) && derr[0])
			snprintf(err, err_cap, "%s", derr);
		else
			snprintf(err, err_cap, "w1700k-ddcd returned HTTP %d", http_code);
		return -1;
	}
	return 0;
}

int sdr_live_tune_soapyremote(const struct sdr_tier_paths *tp, const struct sdr_tune_req *req,
			      char *resp_out, size_t resp_cap, char *err, size_t err_cap)
{
	char sock_path[256];

	resolve_soapy_ctl_sock(tp, sock_path, sizeof(sock_path));
	size_t plen = strlen(sock_path);

	if (plen == 0 || plen >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
		snprintf(err, err_cap, "invalid soapyremote ctl_sock path");
		return -1;
	}
	char body[512];
	size_t blen = format_tune_body(req, 1, body, sizeof(body) - 1u);

	if (blen == 0) {
		snprintf(err, err_cap, "tune payload too large");
		return -1;
	}
	body[blen++] = '\n';
	body[blen] = '\0';

	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);

	if (fd < 0) {
		snprintf(err, err_cap, "unix socket failed: %s", strerror(errno));
		return -1;
	}
	struct timeval tv = { .tv_sec = 3, .tv_usec = 0 };

	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	(void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

	struct sockaddr_un un;

	memset(&un, 0, sizeof(un));
	un.sun_family = AF_UNIX;
	memcpy(un.sun_path, sock_path, plen + 1u);
	if (connect(fd, (const struct sockaddr *)&un, sizeof(un)) != 0) {
		snprintf(err, err_cap, "cannot connect to soapyremote ctl_sock %s (%s)",
			 sock_path, strerror(errno));
		close(fd);
		return -1;
	}
	size_t off = 0;

	while (off < blen) {
		ssize_t w = send(fd, body + off, blen - off, MSG_NOSIGNAL);

		if (w <= 0) {
			close(fd);
			snprintf(err, err_cap, "send to soapyremote ctl_sock failed");
			return -1;
		}
		off += (size_t)w;
	}
	char rbuf[1600];
	size_t used = 0;

	while (used + 1u < sizeof(rbuf)) {
		ssize_t r = recv(fd, rbuf + used, sizeof(rbuf) - 1u - used, 0);

		if (r <= 0)
			break;
		used += (size_t)r;
		if (memchr(rbuf, '\n', used) != NULL)
			break;
	}
	close(fd);
	rbuf[used] = '\0';
	if (resp_out && resp_cap > 0)
		snprintf(resp_out, resp_cap, "%s", rbuf);

	int ok = 0;

	if (!sdr_jbool(rbuf, "ok", &ok) || !ok) {
		char derr[160] = "";

		if (sdr_jstr(rbuf, "error", derr, sizeof(derr)) && derr[0])
			snprintf(err, err_cap, "%s", derr);
		else
			snprintf(err, err_cap, "soapyremote live tune failed");
		return -1;
	}
	return 0;
}

void sdr_overlay_daemon_status(const struct sdr_tier_paths *tp, struct sdr_live_state *st)
{
	if (!tp || !st || !st->active)
		return;
	char sp[PATH_MAX], buf[4096];

	if (strcmp(st->tier, "libiio") == 0 && tp->ddc_run && tp->ddc_run[0]) {
		if (snprintf(sp, sizeof(sp), "%s/status.json", tp->ddc_run) < (int)sizeof(sp) &&
		    read_small_file(sp, buf, sizeof(buf)) == 0) {
			int64_t iv = 0;
			uint64_t uv = 0;
			int bv = 0;
			char sub[1024];

			if (sdr_ji64(buf, "clients", &iv))
				st->clients = (int)iv;
			if (sdr_ju64(buf, "throughput_bps", &uv))
				st->throughput_bps = uv;
			if (sdr_jbool(buf, "legacy_endpoints", &bv))
				st->legacy_endpoints = bv;
			if (sdr_jsubobj(buf, "iiod", sub, sizeof(sub))) {
				if (sdr_ji64(sub, "port", &iv) && iv > 0)
					st->endpoint.port = (int)iv;
				if (sdr_ju64(sub, "bytes_tx", &uv))
					st->bytes_tx = uv;
				if (sdr_ju64(sub, "drops", &uv))
					st->drops = uv;
				if (sdr_ju64(sub, "center_hz", &uv) && uv > 0)
					st->ddc.center_hz = uv;
				if (sdr_ju64(sub, "sample_rate_hz", &uv) && uv > 0)
					st->ddc.out_rate_hz = uv;
				if (sdr_ju64(sub, "decim", &uv) && uv >= 1u && uv <= 128u)
					st->ddc.decim = (unsigned)uv;
			}
		}
	} else if (strcmp(st->tier, "soapyremote") == 0 && tp->soapy_run && tp->soapy_run[0]) {
		if (snprintf(sp, sizeof(sp), "%s/status.json", tp->soapy_run) < (int)sizeof(sp) &&
		    read_small_file(sp, buf, sizeof(buf)) == 0) {
			int64_t iv = 0;
			uint64_t uv = 0;
			char pbuf[32] = "";

			if (sdr_ji64(buf, "port", &iv) && iv > 0)
				st->endpoint.port = (int)iv;
			if (sdr_ji64(buf, "clients", &iv))
				st->clients = (int)iv;
			if (sdr_ju64(buf, "bytes_tx", &uv))
				st->bytes_tx = uv;
			if (sdr_ju64(buf, "throughput_bps", &uv))
				st->throughput_bps = uv;
			if (sdr_ju64(buf, "drops", &uv))
				st->drops = uv;
			if (sdr_jstr(buf, "path", pbuf, sizeof(pbuf)) && pbuf[0])
				snprintf(st->endpoint.transport, sizeof(st->endpoint.transport), "%.31s", pbuf);
		}
	} else if (strcmp(st->tier, "wideband") == 0 && tp->sdr_run && tp->sdr_run[0]) {
		if (snprintf(sp, sizeof(sp), "%s/status.json", tp->sdr_run) < (int)sizeof(sp) &&
		    read_small_file(sp, buf, sizeof(buf)) == 0) {
			int64_t iv = 0;
			char sbuf[48] = "";

			if (sdr_jstr(buf, "packing", sbuf, sizeof(sbuf)) && sbuf[0])
				snprintf(st->endpoint.packing, sizeof(st->endpoint.packing), "%.15s", sbuf);
			if (sdr_jstr(buf, "transport", sbuf, sizeof(sbuf)) && sbuf[0])
				snprintf(st->endpoint.transport, sizeof(st->endpoint.transport), "%.31s", sbuf);
			if (sdr_jstr(buf, "dst_ip", sbuf, sizeof(sbuf)) && sbuf[0])
				snprintf(st->endpoint.dst_ip, sizeof(st->endpoint.dst_ip), "%.47s", sbuf);
			if (sdr_jstr(buf, "iface", sbuf, sizeof(sbuf)) && sbuf[0])
				snprintf(st->endpoint.iface, sizeof(st->endpoint.iface), "%.31s", sbuf);
			if (sdr_ji64(buf, "link_mbps", &iv))
				st->endpoint.link_mbps = (int)iv;
			if (sdr_ji64(buf, "mtu", &iv))
				st->endpoint.mtu = (int)iv;
			if (sdr_ji64(buf, "port", &iv) && iv > 0)
				st->endpoint.port = (int)iv;
		}
	}
}

/* ---- fork/execv script runner (no shell invocation) ------------------------------------------ */

static int run_script_cmd(const char *script, const char *arg1, char *out_buf, size_t out_cap)
{
	if (out_buf && out_cap > 0)
		out_buf[0] = '\0';
	if (!script || !script[0] || access(script, X_OK) != 0)
		return 0;	/* absent optional service script -> nothing to stop */

	int want_out = (out_buf != NULL && out_cap > 1u);
	int pfd[2] = { -1, -1 };

	if (want_out && pipe2(pfd, O_CLOEXEC) != 0)
		return -1;
	pid_t pid = fork();

	if (pid < 0) {
		if (want_out) {
			close(pfd[0]);
			close(pfd[1]);
		}
		return -1;
	}
	if (pid == 0) {
		setpgid(0, 0);
		signal(SIGPIPE, SIG_DFL);
		int dn = open("/dev/null", O_RDWR);

		if (dn >= 0) {
			if (dn != STDIN_FILENO)
				dup2(dn, STDIN_FILENO);
			if (!want_out) {
				if (dn != STDOUT_FILENO)
					dup2(dn, STDOUT_FILENO);
				if (dn != STDERR_FILENO)
					dup2(dn, STDERR_FILENO);
			}
			if (dn > 2)
				close(dn);
		}
		if (want_out) {
			dup2(pfd[1], STDOUT_FILENO);
			dup2(pfd[1], STDERR_FILENO);
			if (pfd[0] > 2)
				close(pfd[0]);
			if (pfd[1] > 2)
				close(pfd[1]);
		}
		char *argv[3] = { (char *)script, (char *)arg1, NULL };

		execv(script, argv);
		_exit(127);
	}
	(void)setpgid(pid, pid);
	if (want_out) {
		close(pfd[1]);
		size_t used = 0;
		char sink[256];

		for (;;) {
			ssize_t r;

			if (used + 1u < out_cap)
				r = read(pfd[0], out_buf + used, out_cap - 1u - used);
			else
				r = read(pfd[0], sink, sizeof(sink));
			if (r > 0) {
				if (used + 1u < out_cap)
					used += (size_t)r;
			} else if (r < 0 && errno == EINTR) {
				continue;
			} else {
				break;
			}
		}
		out_buf[used] = '\0';
		close(pfd[0]);
	}

	int st = 0;

	while (waitpid(pid, &st, 0) < 0) {
		if (errno != EINTR)
			return -1;
	}
	return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : (WIFEXITED(st) ? WEXITSTATUS(st) : 1);
}

/* ---- Standalone w1700k-sdrctl CLI ------------------------------------------------------------ */

static int parse_freq_or_rate(const char *s, int allow_msps_shorthand, double *out)
{
	if (!s || !*s || !out)
		return -1;
	char *end = NULL;

	errno = 0;
	double v = strtod(s, &end);

	if (end == s || errno == ERANGE || !isfinite(v))
		return -1;
	while (*end && isspace((unsigned char)*end))
		end++;
	double scale = 1.0;

	if (*end) {
		char u = (char)tolower((unsigned char)*end);

		if (u == 'k')
			scale = 1e3;
		else if (u == 'm')
			scale = 1e6;
		else if (u == 'g')
			scale = 1e9;
		else if (u != 'h')
			return -1;
	} else if (allow_msps_shorthand && v > 0.0 && v <= 320.0) {
		scale = 1e6;
	}
	*out = v * scale;
	return 0;
}

static const char *env_or(const char *name, const char *def)
{
	const char *v = getenv(name);

	return (v && v[0]) ? v : def;
}

static void sdrctl_usage(void)
{
	fprintf(stderr,
		"usage: w1700k-sdrctl <status|start|tune|stop> [options]\n"
		"  status [--json]\n"
		"  start <libiio|soapyremote|wideband> [--band 0|1|2] [--freq|--center HZ]\n"
		"        [--rf-lo HZ] [--ddc|--offset HZ] [--rate HZ|MSPS] [--filter MHZ]\n"
		"        [--packing auto|raw|full|half|split|16|14|8|7] [--dst-ip IP]\n"
		"        [--link-mbps N] [--iface IF] [--rf-lo-pin] [--legacy] [--force] [--json]\n"
		"  tune  [--band 0|1|2] [--freq|--center HZ] [--rf-lo HZ] [--ddc|--offset HZ]\n"
		"        [--rate HZ|MSPS] [--rf-lo-pin|--no-rf-lo-pin] [--force] [--json]\n"
		"  stop  [--force] [--json]\n");
}

static void print_conflict_json(const struct sdr_conflict_info *cinfo)
{
	char ebuf[512];
	struct sdr_sb sb;

	sdr_sb_init(&sb, ebuf, sizeof(ebuf));
	sdr_sb_puts(&sb, "{\"ok\":false,\"conflict\":true,\"owner\":");
	sdr_sb_jstr(&sb, cinfo->owner);
	sdr_sb_puts(&sb, ",\"tier\":");
	sdr_sb_jstr_or_null(&sb, cinfo->tier);
	sdr_sb_puts(&sb, ",\"daemon\":");
	sdr_sb_jstr_or_null(&sb, cinfo->daemon);
	sdr_sb_puts(&sb, ",\"non_sdr_service\":");
	sdr_sb_jstr_or_null(&sb, cinfo->non_sdr_service);
	sdr_sb_puts(&sb, ",\"error\":");
	sdr_sb_jstr(&sb, cinfo->error);
	sdr_sb_puts(&sb, "}\n");
	fputs(sb.buf, stdout);
}

static void print_human_status(const struct sdr_live_state *st)
{
	printf("state:      %s\n", st->state);
	if (st->owner_detail[0])
		printf("owner:      %s (%s)\n", st->owner, st->owner_detail);
	else
		printf("owner:      %s\n", st->owner);
	if (st->non_sdr_service[0]) {
		printf("conflict:   non-SDR radio service '%s' (%s)\n",
		       st->non_sdr_service, st->daemon);
		return;
	}
	if (!st->active) {
		printf("tier:       none (radio idle)\n");
		return;
	}
	printf("tier:       %s (%s, pid=%" PRId64 ")\n", st->tier, st->daemon, st->daemon_pid);
	printf("rf:         band=%d  rf_lo=%.3f MHz  rf_rate=%.3f Msps\n",
	       st->band, (double)st->rf_lo_hz / 1e6, (double)st->rf_rate_hz / 1e6);
	if (st->ddc.bypassed) {
		printf("ddc:        bypassed (wideband)\n");
	} else {
		printf("ddc:        %s (auto=%s, rf_lo_pinned=%s)  offset=%+.3f MHz  center=%.3f MHz  out_rate=%.3f Msps  decim=%u\n",
		       st->ddc.engaged ? "engaged" : "off",
		       st->ddc.auto_engaged ? "yes" : "no",
		       st->ddc.rf_lo_pinned ? "yes" : "no",
		       (double)st->ddc.offset_hz / 1e6,
		       (double)st->ddc.center_hz / 1e6,
		       (double)st->ddc.out_rate_hz / 1e6,
		       st->ddc.decim);
	}
	printf("endpoint:   %s :%d (%s)\n",
	       st->endpoint.protocol[0] ? st->endpoint.protocol : "-",
	       st->endpoint.port,
	       st->endpoint.transport[0] ? st->endpoint.transport : "-");
	printf("telemetry:  clients=%d  throughput=%.2f Mbps  bytes_tx=%" PRIu64 "  drops=%" PRIu64 "\n",
	       st->clients, (double)st->throughput_bps / 1e6, st->bytes_tx, st->drops);
	if (st->error[0])
		printf("error:      %s\n", st->error);
}

static void stop_competing_services(const struct sdr_tier_paths *tp, const char *keep_tier)
{
	const char *others[] = {
		env_or("W1700K_SNIFFER", "/usr/sbin/w1700k-sniffer"),
		env_or("W1700K_ELRS", "/usr/sbin/w1700k-elrs"),
		env_or("W1700K_ESB", "/usr/sbin/w1700k-esb"),
		env_or("W1700K_DRONEID", "/usr/sbin/w1700k-droneid"),
		env_or("W1700K_SPECTRUM", "/usr/sbin/w1700k-spectrum"),
		env_or("W1700K_RADAR", "/usr/sbin/w1700k-radar"),
		env_or("W1700K_FPV", "/usr/sbin/w1700k-fpv"),
		env_or("W1700K_AURACAST", "/usr/sbin/w1700k-auracast"),
		env_or("W1700K_ISM", "/usr/sbin/w1700k-ism"),
		env_or("W1700K_TX", "/usr/sbin/w1700k-tx"),
	};

	for (size_t i = 0; i < sizeof(others) / sizeof(others[0]); i++)
		(void)run_script_cmd(others[i], "stop", NULL, 0);
	if (!keep_tier || strcmp(keep_tier, "libiio") != 0)
		(void)run_script_cmd(tp->ddc_script, "stop", NULL, 0);
	if (!keep_tier || strcmp(keep_tier, "soapyremote") != 0)
		(void)run_script_cmd(tp->soapy_script, "stop", NULL, 0);
	if (!keep_tier || strcmp(keep_tier, "wideband") != 0)
		(void)run_script_cmd(tp->sdr_script, "stop", NULL, 0);
}

int sdrctl_main(int argc, char **argv)
{
	if (argc < 2 || strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) {
		sdrctl_usage();
		return (argc < 2) ? 2 : 0;
	}

	const char *cmd = argv[1];
	const char *explicit_state = NULL, *explicit_lock = NULL;
	const char *owner = "ssh";
	const char *tier = NULL;
	int force = 0, json_out = 0;
	struct sdr_tune_req req;

	memset(&req, 0, sizeof(req));

	int i = 2;

	if (strcmp(cmd, "start") == 0 && i < argc && argv[i][0] != '-')
		tier = argv[i++];

	for (; i < argc; i++) {
		const char *a = argv[i];

		if (strcmp(a, "--force") == 0 || strcmp(a, "-f") == 0) {
			force = 1;
		} else if (strcmp(a, "--json") == 0) {
			json_out = 1;
		} else if (strcmp(a, "--legacy") == 0) {
			req.have_legacy = 1;
			req.legacy = 1;
		} else if (strcmp(a, "--rf-lo-pin") == 0 || strcmp(a, "--rf-lo-pinned") == 0) {
			req.have_pin = 1;
			req.rf_lo_pinned = 1;
		} else if (strcmp(a, "--no-rf-lo-pin") == 0 || strcmp(a, "--unpin-rf-lo") == 0) {
			req.have_pin = 1;
			req.rf_lo_pinned = 0;
		} else if (i + 1 < argc) {
			const char *v = argv[++i];

			if (strcmp(a, "--tier") == 0) {
				tier = v;
			} else if (strcmp(a, "--owner") == 0) {
				if (strcmp(v, "ssh") != 0 && strcmp(v, "webui") != 0 && strcmp(v, "host") != 0) {
					fprintf(stderr, "w1700k-sdrctl: invalid --owner '%s' (expected ssh, webui, or host)\n", v);
					return 2;
				}
				owner = v;
			} else if (strcmp(a, "--sdr-state") == 0) {
				explicit_state = v;
			} else if (strcmp(a, "--sdr-lock") == 0) {
				explicit_lock = v;
			} else if (strcmp(a, "--band") == 0) {
				req.have_band = 1;
				req.band = atoi(v);
			} else if (strcmp(a, "--freq") == 0 || strcmp(a, "--center") == 0) {
				if (parse_freq_or_rate(v, 0, &req.center_hz) != 0) {
					fprintf(stderr, "w1700k-sdrctl: invalid frequency '%s'\n", v);
					return 2;
				}
				req.have_center = 1;
			} else if (strcmp(a, "--rf-lo") == 0) {
				if (parse_freq_or_rate(v, 0, &req.rf_lo_hz) != 0) {
					fprintf(stderr, "w1700k-sdrctl: invalid --rf-lo '%s'\n", v);
					return 2;
				}
				req.have_rf_lo = 1;
			} else if (strcmp(a, "--ddc") == 0 || strcmp(a, "--offset") == 0) {
				if (parse_freq_or_rate(v, 0, &req.offset_hz) != 0) {
					fprintf(stderr, "w1700k-sdrctl: invalid --ddc offset '%s'\n", v);
					return 2;
				}
				req.have_offset = 1;
			} else if (strcmp(a, "--rate") == 0) {
				if (parse_freq_or_rate(v, 1, &req.rate_hz) != 0) {
					fprintf(stderr, "w1700k-sdrctl: invalid --rate '%s'\n", v);
					return 2;
				}
				req.have_rate = 1;
			} else if (strcmp(a, "--filter") == 0) {
				req.have_filter = 1;
				req.filter_mhz = atoi(v);
			} else if (strcmp(a, "--packing") == 0) {
				req.have_packing = 1;
				snprintf(req.packing, sizeof(req.packing), "%.15s", v);
			} else if (strcmp(a, "--dst-ip") == 0) {
				req.have_dst_ip = 1;
				snprintf(req.dst_ip, sizeof(req.dst_ip), "%.47s", v);
			} else if (strcmp(a, "--iface") == 0) {
				req.have_iface = 1;
				snprintf(req.iface, sizeof(req.iface), "%.31s", v);
			} else if (strcmp(a, "--link-mbps") == 0) {
				req.have_link_mbps = 1;
				req.link_mbps = atoi(v);
			} else if (strcmp(a, "--piece") == 0) {
				req.have_piece = 1;
				req.piece = atoi(v);
			} else {
				fprintf(stderr, "w1700k-sdrctl: unknown option '%s'\n", a);
				return 2;
			}
		} else {
			fprintf(stderr, "w1700k-sdrctl: option '%s' requires a value\n", a);
			return 2;
		}
	}

	struct sdr_tier_paths tp;

	memset(&tp, 0, sizeof(tp));
	tp.ddc_script = env_or("W1700K_DDC", "/usr/sbin/w1700k-ddc");
	tp.ddc_run = env_or("W1700K_DDC_RUN", "/run/w1700k-ddc");
	tp.ddc_http_port = 57025;
	tp.soapy_script = env_or("W1700K_SOAPYREMOTE", "/usr/sbin/w1700k-soapyremote");
	tp.soapy_run = env_or("W1700K_SOAPYREMOTE_RUN", "/run/w1700k-soapyremote");
	tp.soapy_port = 55132;
	tp.soapy_ctl_sock = getenv("W1700K_SOAPYREMOTE_CTL_SOCK");
	tp.sdr_script = env_or("W1700K_SDR", "/usr/sbin/w1700k-sdr");
	tp.sdr_run = env_or("W1700K_SDR_RUN", "/run/w1700k-sdr");
	tp.sdr_port = 7700;
	tp.radio_state_file = env_or("W1700K_STATE", "/tmp/w1700k-state.json");
	sdr_state_paths_resolve(&tp.state_paths, explicit_state, explicit_lock);

	if (strcmp(cmd, "status") == 0) {
		struct sdr_live_state st;

		sdr_state_read_snapshot(&tp.state_paths, tp.radio_state_file, &st);
		sdr_overlay_daemon_status(&tp, &st);
		if (json_out) {
			char jbuf[8192];

			if (sdr_state_format_json(&st, jbuf, sizeof(jbuf)) > 0)
				fputs(jbuf, stdout);
		} else {
			print_human_status(&st);
		}
		return st.active ? 0 : 1;
	}

	if (strcmp(cmd, "start") == 0) {
		if (!sdr_valid_tier(tier)) {
			fprintf(stderr, "w1700k-sdrctl: start requires tier: libiio | soapyremote | wideband\n");
			return 2;
		}

		struct sdr_live_state planned;
		char err[192] = "";

		if (sdr_plan_start_state(tier, &req, &tp, &planned, err, sizeof(err)) != 0) {
			fprintf(stderr, "w1700k-sdrctl: %s\n", err);
			return 2;
		}

		const char *target_script = (strcmp(tier, "libiio") == 0) ? tp.ddc_script
					  : (strcmp(tier, "soapyremote") == 0) ? tp.soapy_script
									       : tp.sdr_script;

		if (!target_script || access(target_script, X_OK) != 0) {
			fprintf(stderr, "w1700k-sdrctl: tier '%s' script missing (%s)\n",
				tier, target_script ? target_script : "(null)");
			return 1;
		}

		/* Atomically check conflicts and commit the starting lease under one flock (no TOCTOU). */
		struct sdr_conflict_info cinfo;
		int arc = sdr_lease_acquire_starting(&tp.state_paths, tp.radio_state_file,
						     tier, owner, owner, force, &planned, &cinfo);

		if (arc == -EADDRINUSE || arc == -EBUSY) {
			if (json_out)
				print_conflict_json(&cinfo);
			fprintf(stderr, "w1700k-sdrctl: conflict: %s\n", cinfo.error);
			return 3;
		}
		if (arc != 0) {
			fprintf(stderr, "w1700k-sdrctl: failed to commit shared SDR lease\n");
			return 1;
		}

		int ov_rc = 0;

		if (strcmp(tier, "libiio") == 0)
			ov_rc = sdr_write_ddc_override(tp.ddc_run, &planned, err, sizeof(err));
		else if (strcmp(tier, "soapyremote") == 0)
			ov_rc = sdr_write_soapy_override(tp.soapy_run, &planned, err, sizeof(err));
		else
			ov_rc = sdr_write_wideband_override(tp.sdr_run, &planned, err, sizeof(err));
		if (ov_rc != 0) {
			(void)sdr_lease_clear_if_match(&tp.state_paths, tier, owner, 1);
			fprintf(stderr, "w1700k-sdrctl: %s\n", err);
			return 1;
		}

		stop_competing_services(&tp, tier);
		char sout[512] = "";
		int rc = run_script_cmd(target_script, "start", sout, sizeof(sout));

		if (rc != 0) {
			(void)sdr_lease_clear_if_match(&tp.state_paths, tier, owner, 1);
			fprintf(stderr, "w1700k-sdrctl: failed to start %s (%s)\n", tier, sout);
			return 1;
		}
		struct sdr_live_state cur;

		sdr_state_read_snapshot(&tp.state_paths, tp.radio_state_file, &cur);
		sdr_overlay_daemon_status(&tp, &cur);
		if (json_out) {
			char jbuf[8192];

			if (sdr_state_format_json(&cur, jbuf, sizeof(jbuf)) > 0)
				fputs(jbuf, stdout);
		} else {
			print_human_status(&cur);
		}
		return 0;
	}

	if (strcmp(cmd, "tune") == 0) {
		struct sdr_conflict_info cinfo;

		if (sdr_lease_check_conflict(&tp.state_paths, tp.radio_state_file, owner, force, &cinfo) != 0) {
			if (json_out)
				print_conflict_json(&cinfo);
			fprintf(stderr, "w1700k-sdrctl: conflict: %s\n", cinfo.error);
			return 3;
		}
		struct sdr_live_state cur;

		sdr_state_read_snapshot(&tp.state_paths, tp.radio_state_file, &cur);
		if (!cur.active) {
			fprintf(stderr, "w1700k-sdrctl: no active SDR session to tune\n");
			return 1;
		}
		char resp[1600] = "", err[192] = "";
		int rc = -1;

		if (strcmp(cur.tier, "libiio") == 0) {
			rc = sdr_live_tune_libiio(&tp, &req, resp, sizeof(resp), err, sizeof(err));
		} else if (strcmp(cur.tier, "soapyremote") == 0) {
			rc = sdr_live_tune_soapyremote(&tp, &req, resp, sizeof(resp), err, sizeof(err));
		} else if (strcmp(cur.tier, "wideband") == 0) {
			struct sdr_live_state planned;

			if (!req.have_band) {
				req.have_band = 1;
				req.band = cur.band;
			}
			if (!req.have_rate) {
				req.have_rate = 1;
				req.rate_hz = (double)cur.rf_rate_hz;
			}
			if (!req.have_rf_lo && !req.have_center && cur.rf_lo_hz > 0) {
				req.have_rf_lo = 1;
				req.rf_lo_hz = (double)cur.rf_lo_hz;
			}
			if (!req.have_packing && cur.endpoint.packing[0]) {
				req.have_packing = 1;
				snprintf(req.packing, sizeof(req.packing), "%.15s", cur.endpoint.packing);
			}
			if (!req.have_dst_ip && cur.endpoint.dst_ip[0]) {
				req.have_dst_ip = 1;
				snprintf(req.dst_ip, sizeof(req.dst_ip), "%.47s", cur.endpoint.dst_ip);
			}
			if (!req.have_iface && cur.endpoint.iface[0]) {
				req.have_iface = 1;
				snprintf(req.iface, sizeof(req.iface), "%.31s", cur.endpoint.iface);
			}
			if (!req.have_link_mbps && cur.endpoint.link_mbps > 0) {
				req.have_link_mbps = 1;
				req.link_mbps = cur.endpoint.link_mbps;
			}
			if (sdr_plan_start_state("wideband", &req, &tp, &planned, err, sizeof(err)) == 0 &&
			    sdr_write_wideband_override(tp.sdr_run, &planned, err, sizeof(err)) == 0) {
				(void)sdr_lease_commit_starting(&tp.state_paths, "wideband", owner, owner, &planned);
				rc = run_script_cmd(tp.sdr_script, "start", NULL, 0);
				if (rc != 0)
					(void)sdr_lease_clear_if_match(&tp.state_paths, "wideband", owner, 1);
			}
		}
		if (rc != 0) {
			fprintf(stderr, "w1700k-sdrctl: tune failed: %s\n", err[0] ? err : "error");
			return 1;
		}
		if (json_out) {
			if (resp[0])
				fputs(resp, stdout);
			else {
				sdr_state_read_snapshot(&tp.state_paths, tp.radio_state_file, &cur);
				char jbuf[8192];

				if (sdr_state_format_json(&cur, jbuf, sizeof(jbuf)) > 0)
					fputs(jbuf, stdout);
			}
		} else {
			sdr_state_read_snapshot(&tp.state_paths, tp.radio_state_file, &cur);
			sdr_overlay_daemon_status(&tp, &cur);
			print_human_status(&cur);
		}
		return 0;
	}

	if (strcmp(cmd, "stop") == 0) {
		struct sdr_conflict_info cinfo;

		if (sdr_lease_check_conflict(&tp.state_paths, tp.radio_state_file, owner, force, &cinfo) != 0) {
			if (json_out)
				print_conflict_json(&cinfo);
			fprintf(stderr, "w1700k-sdrctl: conflict: %s\n", cinfo.error);
			return 3;
		}
		(void)run_script_cmd(tp.ddc_script, "stop", NULL, 0);
		(void)run_script_cmd(tp.soapy_script, "stop", NULL, 0);
		(void)run_script_cmd(tp.sdr_script, "stop", NULL, 0);
		(void)sdr_lease_clear(&tp.state_paths);
		if (json_out)
			printf("{\"ok\":true,\"state\":\"idle\"}\n");
		else
			printf("SDR stopped (radio idle)\n");
		return 0;
	}

	fprintf(stderr, "w1700k-sdrctl: unknown command '%s'\n", cmd);
	sdrctl_usage();
	return 2;
}
