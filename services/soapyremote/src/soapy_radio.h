/* SPDX-License-Identifier: MIT */
/*
 * RX-only W1700K radio control & /dev/w1700k-sdr DMA ring manager for w1700k-soapyremote.
 * Also supports --mock mode for host testing without hardware.
 */
#ifndef W1700K_SOAPY_RADIO_H
#define W1700K_SOAPY_RADIO_H

#include "w1700k_sdr.h"

#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SOAPY_RADIO_SLICE_BYTES 8192U
#define SOAPY_RADIO_SLICE_ELEMS 2048U
#define SOAPY_RADIO_BANDS 3

struct soapy_radio_cfg {
	bool mock;
	const char *dev_path;
	const char *iface;
	const char *load_cmd;
	const char *eeprom_path;
	int pump_cpu;
	bool kernel_export_enable;
	bool kernel_export_raw_cs16;
	double mock_tone_hz;
	int init_band;
	double init_rf_lo_hz;
	double init_rate_hz;
	double init_ddc_offset_hz;
	bool init_rf_lo_pinned;
};

struct soapy_radio {
	pthread_mutex_t lock;
	bool open;
	bool mock;
	bool radio_up;
	bool band_ready[SOAPY_RADIO_BANDS];
	bool config_dirty;

	char dev_path[128];
	char iface[16];
	char load_cmd[256];
	char eeprom_path[256];
	int pump_cpu;
	bool kernel_export_enable;
	bool kernel_export_raw_cs16;
	int kernel_export_probed;	/* 0 = unknown, 1 = supported, -1 = unsupported */
	double mock_tone_hz;

	/* /dev/w1700k-sdr state (live mode) */
	int fd;
	void *map;
	size_t map_len;
	const uint64_t *completed;
	const uint32_t *ctrl;
	const uint8_t *slices;
	uint32_t n_slices;
	uint32_t slots;
	uint32_t slice_bytes;

	/* Active hardware pump */
	bool pumping;
	bool pumping_export;
	pthread_t pump_thr;
	struct w1700k_sdr_stream_rx pump_rx;
	atomic_int pump_done;
	int pump_rc;
	int pump_err;
	uint32_t stream_req;

	/* Current RF & interleaved DDC configuration */
	int band;			/* 0=2.4G, 1=5G, 2=6G */
	double lo_hz;			/* Hardware RF LO in Hz */
	double rate_hz;			/* Hardware capture rate: 40e6, 80e6, 160e6, 320e6 */
	double bw_hz;			/* 20e6, 40e6, 80e6, 160e6, 320e6 */
	bool ddc_engaged;		/* True when narrowband DDC decimator/NCO is active */
	bool ddc_auto;			/* True when DDC was auto-engaged (rate <= 20 Msps) */
	bool rf_lo_pinned;		/* Pin RF LO and retune via DDC offset only */
	double ddc_offset_hz;		/* Signed DDC NCO offset relative to lo_hz */
	unsigned ddc_decim;		/* 1 (bypass) or power-of-2 in 2..128 */
	double out_rate_hz;		/* Effective output sample rate = rate_hz / ddc_decim */
	atomic_uint ddc_gen;		/* Bumped on any DDC param change for live stream sync */
	bool agc;
	int lna;			/* 0..4 (step 6 dB, 0..24 dB) */
	int lpf;			/* 0..9 (step 2 dB, 0..18 dB) */
	bool synth_locked;
};

struct soapy_ddc_snapshot {
	int band;
	double rf_lo_hz;
	double rf_rate_hz;
	double bw_hz;
	bool ddc_engaged;
	bool ddc_auto;
	bool rf_lo_pinned;
	double ddc_offset_hz;
	double center_hz;
	double out_rate_hz;
	unsigned ddc_decim;
	bool agc;
	int lna;
	int lpf;
	bool synth_locked;
};

void soapy_radio_init(struct soapy_radio *r, const struct soapy_radio_cfg *cfg);
void soapy_radio_destroy(struct soapy_radio *r);

/* Open/close radio session (called on MAKE / UNMAKE). Returns 0 or -1 with errbuf filled. */
int soapy_radio_open(struct soapy_radio *r, char *errbuf, size_t errcap);
void soapy_radio_close(struct soapy_radio *r);
/* Reset per-client DDC offset & pinned LO across client sessions. */
void soapy_radio_reset_session_ddc(struct soapy_radio *r);

/* RF & interleaved DDC parameter controls (RX-only). */
int soapy_radio_set_antenna(struct soapy_radio *r, const char *name, char *errbuf, size_t errcap);
const char *soapy_radio_get_antenna(struct soapy_radio *r);
int soapy_radio_set_freq(struct soapy_radio *r, double hz, char *errbuf, size_t errcap);
double soapy_radio_get_freq(struct soapy_radio *r);
int soapy_radio_set_rf_lo(struct soapy_radio *r, double hz, char *errbuf, size_t errcap);
double soapy_radio_get_rf_lo(struct soapy_radio *r);
int soapy_radio_set_ddc_offset(struct soapy_radio *r, double offset_hz, char *errbuf, size_t errcap);
double soapy_radio_get_ddc_offset(struct soapy_radio *r);
void soapy_radio_set_rf_lo_pinned(struct soapy_radio *r, bool pinned);
bool soapy_radio_get_rf_lo_pinned(struct soapy_radio *r);
int soapy_radio_set_rate(struct soapy_radio *r, double rate_hz, char *errbuf, size_t errcap);
double soapy_radio_get_rate(struct soapy_radio *r);
double soapy_radio_get_rf_rate(struct soapy_radio *r);
bool soapy_radio_ddc_engaged(struct soapy_radio *r);
void soapy_radio_get_ddc_snapshot(struct soapy_radio *r, struct soapy_ddc_snapshot *out);
int soapy_radio_set_bw(struct soapy_radio *r, double bw_hz, char *errbuf, size_t errcap);
double soapy_radio_get_bw(struct soapy_radio *r);
int soapy_radio_set_gain_mode(struct soapy_radio *r, bool automatic, char *errbuf, size_t errcap);
bool soapy_radio_get_gain_mode(struct soapy_radio *r);
int soapy_radio_set_gain(struct soapy_radio *r, double gain_db, char *errbuf, size_t errcap);
double soapy_radio_get_gain(struct soapy_radio *r);
int soapy_radio_set_gain_elem(struct soapy_radio *r, const char *name, double gain_db,
			      char *errbuf, size_t errcap);
double soapy_radio_get_gain_elem(struct soapy_radio *r, const char *name);

/* Resolve Ethernet interface + source IP + neighbor MAC for kernel export offload. */
int soapy_radio_resolve_export(struct soapy_radio *r, const struct sockaddr_in *dst,
			       uint16_t src_port_net, uint32_t mtu, uint16_t flags,
			       struct w1700k_sdr_stream_export *out);

/* Probe whether the loaded kernel module supports a SoapyRemote export flag. */
bool soapy_radio_probe_export(struct soapy_radio *r, const struct w1700k_sdr_stream_export *cfg);

/* Start/stop the hardware DMA pump (optional kernel export cfg; NULL = userspace mmap). */
int soapy_radio_start_pump(struct soapy_radio *r, const struct w1700k_sdr_stream_export *export_cfg,
			   char *errbuf, size_t errcap);
void soapy_radio_stop_pump(struct soapy_radio *r);

#endif /* W1700K_SOAPY_RADIO_H */
