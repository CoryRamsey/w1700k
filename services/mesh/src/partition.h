// SPDX-License-Identifier: MIT
/*
 * Deterministic same-role RF spectrum / sub-band partition planner (T3-02 + Batch 8).
 *
 * When 2+ online paired mesh units share a partitionable role/service
 * ("esb", "spectrum", "sniffer", "sigwatch", "droneid", "fpv", "elrs",
 * "auracast", "ism", "radar"), computes non-blind, overlap-guarded sub-band
 * assignments deterministically sorted by node_id.
 * Single-node deployments always preserve exact legacy full-band defaults.
 */
#ifndef W1700K_MESH_PARTITION_H
#define W1700K_MESH_PARTITION_H

#include "mesh.h"

#define MESH_PARTITION_MAX (MESH_MAX_PEERS + 1)

/* Band bitmask flags */
#define MESH_BAND_2G4 (1 << 0)
#define MESH_BAND_5G  (1 << 1)
#define MESH_BAND_6G  (1 << 2)

enum mesh_radar_part_mode {
	MESH_RADAR_MODE_DUAL_BAND = 0,
	MESH_RADAR_MODE_MULTISTATIC = 1
};

struct mesh_radar_part_cfg {
	enum mesh_radar_part_mode mode;
	int band;		/* 0=2.4G, 1=5G, 2=6G (target band in multistatic mode) */
	int channel;		/* Wi-Fi channel in target band (default 36 on 5G, 6 on 2.4G, 37 on 6G) */
};

struct mesh_esb_diversity_cfg {
	int enabled;
	int lo_mhz;		/* 2400..2525 */
	int filter_mhz;		/* 20, 40, 80, 160, or 320 */
	int chan_start;		/* 0..125 */
	int chan_end;		/* chan_start..125 */
	char target_addr[12];	/* optional hex address/prefix (up to 10 hex chars) */
};

struct mesh_band_partition {
	char node_id[MESH_NODE_ID_MAX];
	char role[MESH_ROLE_MAX];
	uint8_t slot_index;
	uint8_t slot_count;
	char band_mode[24];
	char label[48];
	int band_mask;
	int band_id;		/* -1 = multi/all, 0 = 2.4G, 1 = 5/5.8G, 2 = 6G */
	int freq_start_mhz;
	int freq_end_mhz;
	int lo_mhz;
	int lo_khz;		/* exact LO in kHz (ESB uses .5 MHz half-channel offsets to avoid DC spurs) */
	int filter_mhz;		/* 20/40/80/160/320, 0 if N/A */
	int chan_start;		/* channel range start, -1 if N/A */
	int chan_end;		/* channel range end, -1 if N/A */
	int overlap_mhz;
};

struct mesh_partition_plan {
	int enabled;
	char role_filter[MESH_ROLE_MAX];
	enum mesh_radar_part_mode radar_mode;
	int count;
	struct mesh_band_partition items[MESH_PARTITION_MAX];
};

/* Map active_svc / assigned_role to a canonical partitionable role name
 * or return 0 if not partitionable. */
int mesh_partition_canonical_role(const char *active_svc, const char *assigned_role,
				  char *out, size_t cap);

/* Compute the deterministic partition plan across self + all online paired peers. */
int mesh_partition_compute(const struct mesh_cluster *c, int enabled,
			   const char *role_filter,
			   struct mesh_partition_plan *out);

/* Validate an ESB macro-diversity configuration (returns 0 if valid, -1 if invalid). */
int mesh_esb_diversity_valid(const struct mesh_esb_diversity_cfg *cfg);

/* Extended partition computation supporting radar dual_band / multistatic mode config. */
int mesh_partition_compute_ex(const struct mesh_cluster *c, int enabled,
			      const char *role_filter,
			      const struct mesh_radar_part_cfg *radar_cfg,
			      struct mesh_partition_plan *out);

/* Full partition computation supporting both radar mode and ESB macro-diversity config. */
int mesh_partition_compute_full(const struct mesh_cluster *c, int enabled,
				const char *role_filter,
				const struct mesh_radar_part_cfg *radar_cfg,
				const struct mesh_esb_diversity_cfg *esb_div_cfg,
				struct mesh_partition_plan *out);

/* Look up a specific node's partition entry inside a computed plan (or NULL). */
const struct mesh_band_partition *mesh_partition_find_node(const struct mesh_partition_plan *plan,
							   const char *node_id);

/* Serialize plan.items as a JSON array "[...]" (for embedding in state.json). */
int mesh_partition_format_array_json(const struct mesh_partition_plan *plan,
				     char *buf, size_t cap);

/* Serialize full plan object {"ok":true,"enabled":...,"partitions":[...]} (for GET /api/plan). */
int mesh_partition_format_json(const struct mesh_partition_plan *plan,
			       char *buf, size_t cap);

#endif /* W1700K_MESH_PARTITION_H */
