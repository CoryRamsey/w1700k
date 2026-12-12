/* SPDX-License-Identifier: MIT */
/*
 * Unified W1700K SDR control engine shared by:
 *   - w1700k-hubd (/api/sdr REST API)
 *   - w1700k-sdrctl (on-unit SSH/CLI multicall: `w1700k-hubd --sdrctl ...`)
 */
#ifndef W1700K_HUB_SDRCTL_H
#define W1700K_HUB_SDRCTL_H

#include "ddc_decim.h"
#include "sdr_state.h"

#include <stddef.h>
#include <stdint.h>

struct sdr_tier_paths {
	const char *ddc_script;
	const char *ddc_run;
	int ddc_http_port;
	const char *soapy_script;
	const char *soapy_run;
	int soapy_port;
	const char *soapy_ctl_sock;
	const char *sdr_script;
	const char *sdr_run;
	int sdr_port;
	const char *radio_state_file;
	struct sdr_state_paths state_paths;
};

struct sdr_tune_req {
	int have_band;
	int band;
	int have_center;
	double center_hz;
	int have_rf_lo;
	double rf_lo_hz;
	int have_offset;
	double offset_hz;
	int have_rate;
	double rate_hz;
	int have_filter;
	int filter_mhz;
	int have_pin;
	int rf_lo_pinned;
	int have_packing;
	char packing[16];
	int have_dst_ip;
	char dst_ip[48];
	int have_iface;
	char iface[32];
	int have_link_mbps;
	int link_mbps;
	int have_piece;
	int piece;
	int have_legacy;
	int legacy;
};

struct sdr_conflict_info {
	int conflict;
	int is_non_sdr;
	char owner[16];
	char tier[24];
	char daemon[32];
	char non_sdr_service[32];
	char error[192];
};

/* Validation & planning helpers */
int sdr_valid_tier(const char *tier);
int sdr_valid_lo_for_band(int band, double hz);
double sdr_default_lo_for_band(int band);
int sdr_band_for_freq(int cur_band, double hz);
int sdr_valid_iface_name(const char *s);
int sdr_valid_packing_name(const char *p);

/* Atomic lease & conflict operations (take flock) */
int sdr_lease_check_conflict(const struct sdr_state_paths *paths, const char *radio_state_file,
			     const char *req_owner, int force,
			     struct sdr_conflict_info *cinfo);
int sdr_lease_commit_starting(const struct sdr_state_paths *paths, const char *tier,
			      const char *owner, const char *owner_detail,
			      const struct sdr_live_state *planned);
int sdr_lease_acquire_starting(const struct sdr_state_paths *paths, const char *radio_state_file,
			       const char *tier, const char *owner, const char *owner_detail,
			       int force, const struct sdr_live_state *planned,
			       struct sdr_conflict_info *cinfo);
int sdr_lease_clear(const struct sdr_state_paths *paths);
int sdr_lease_clear_if_match(const struct sdr_state_paths *paths, const char *expected_tier,
			     const char *expected_owner, int starting_only);

/* Validated runtime override.conf writers (tmpfs only, zero NAND writes) */
int sdr_write_ddc_override(const char *run_dir, const struct sdr_live_state *planned,
			   char *err, size_t err_cap);
int sdr_write_soapy_override(const char *run_dir, const struct sdr_live_state *planned,
			     char *err, size_t err_cap);
int sdr_write_wideband_override(const char *run_dir, const struct sdr_live_state *planned,
				char *err, size_t err_cap);

/* Build validated planned sdr_live_state from tier + request */
int sdr_plan_start_state(const char *tier, const struct sdr_tune_req *req,
			 const struct sdr_tier_paths *tp,
			 struct sdr_live_state *out, char *err, size_t err_cap);

/* Live glitch-free tuning for running Tier 1 (libiio) and Tier 2 (soapyremote) */
int sdr_live_tune_libiio(const struct sdr_tier_paths *tp, const struct sdr_tune_req *req,
			 char *resp_out, size_t resp_cap, char *err, size_t err_cap);
int sdr_live_tune_soapyremote(const struct sdr_tier_paths *tp, const struct sdr_tune_req *req,
			      char *resp_out, size_t resp_cap, char *err, size_t err_cap);

/* Refresh snapshot with live daemon status.json fields when available (lock-free) */
void sdr_overlay_daemon_status(const struct sdr_tier_paths *tp, struct sdr_live_state *st);

/* Standalone CLI entry point for w1700k-sdrctl (`w1700k-hubd --sdrctl ...`) */
int sdrctl_main(int argc, char **argv);

#endif /* W1700K_HUB_SDRCTL_H */
