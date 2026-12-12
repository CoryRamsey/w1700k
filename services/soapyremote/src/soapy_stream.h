/* SPDX-License-Identifier: MIT */
/*
 * High-throughput SoapyRemote streaming engine:
 *  - Fast-path 1: Kernel export.c SoapyRemote UDP/CS12/CS16 offload (auto-fallback on -EINVAL)
 *  - Fast-path 2: Direct mmap DMA ring + NEON/SSE2/SWAR converters + sendmmsg() batching
 *                 + flow-control ACK listener with NAT peer-addr learning + TCP stream mode
 */
#ifndef W1700K_SOAPY_STREAM_H
#define W1700K_SOAPY_STREAM_H

#include "soapy_conv.h"
#include "soapy_radio.h"
#include "soapy_rpc.h"

#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

#define SOAPY_STREAM_BATCH_MAX 64U

enum soapy_stream_path {
	SOAPY_PATH_IDLE = 0,
	SOAPY_PATH_KERNEL_EXPORT = 1,
	SOAPY_PATH_USERSPACE_UDP = 2,
	SOAPY_PATH_USERSPACE_TCP = 3,
	SOAPY_PATH_MOCK = 4,
	SOAPY_PATH_USERSPACE_DDC_UDP = 5,
	SOAPY_PATH_USERSPACE_DDC_TCP = 6,
	SOAPY_PATH_MOCK_DDC = 7,
};

struct soapy_stream_opts {
	enum soapy_sample_fmt fmt;
	bool datagram_mode;	/* true = UDP, false = TCP */
	bool bypass_mode;	/* true = remote:prot=none */
	size_t mtu;
	size_t window;
	double priority;
	uint16_t client_data_port;
	uint16_t client_status_port;
	int rpc_fd;		/* for TCP mode intermediate reply + local/peer addr */
	uint32_t rpc_version;
};

struct soapy_stream {
	int id;
	struct soapy_radio *radio;
	enum soapy_sample_fmt fmt;
	size_t elem_bytes;
	bool datagram_mode;
	bool bypass_mode;
	size_t mtu;
	size_t xfer_size;
	size_t chunk_elems;
	size_t window;
	double priority;

	int stream_fd;
	int status_fd;
	uint16_t server_port;
	struct sockaddr_storage peer_data_addr;
	socklen_t peer_data_len;
	struct sockaddr_storage peer_status_addr;
	socklen_t peer_status_len;
	pthread_mutex_t addr_lock;

	/* Flow control state */
	bool got_ack;
	bool flow_ctrl_active;
	uint32_t send_seq;
	uint32_t last_acked_seq;
	uint32_t max_in_flight;
	uint8_t tcp_ack_buf[SOAPY_REMOTE_DGRAM_HDR_BYTES];
	size_t tcp_ack_len;

	/* Worker thread & activation state */
	pthread_mutex_t state_lock;
	pthread_cond_t state_cond;
	bool active;
	bool worker_running;
	bool stop_thread;
	bool thread_started;
	pthread_t worker_thr;
	int activate_flags;
	int64_t activate_time_ns;
	size_t burst_rem;	/* 0 = continuous, >0 = remaining elements in burst */
	enum soapy_stream_path active_path;

	/* Preallocated batch buffers & DDC accumulator (zero malloc in hot loop) */
	uint8_t *batch_slab;
	size_t batch_stride;
	int16_t *ddc_accum;
	size_t ddc_accum_cap;	/* in complex samples */

	/* Stats */
	_Atomic uint64_t dgrams_tx;
	_Atomic uint64_t elems_tx;
	_Atomic uint64_t bytes_tx;
	_Atomic uint64_t overflows;
};

int soapy_stream_create(struct soapy_stream **out, int stream_id,
			struct soapy_radio *radio, const struct soapy_stream_opts *opts,
			char *server_port_out, size_t server_port_cap,
			char *errbuf, size_t errcap);

int soapy_stream_activate(struct soapy_stream *st, int flags, int64_t time_ns,
			  size_t num_elems, char *errbuf, size_t errcap);

int soapy_stream_deactivate(struct soapy_stream *st, int flags, int64_t time_ns);

void soapy_stream_destroy(struct soapy_stream *st);

const char *soapy_stream_path_name(enum soapy_stream_path p);

#endif /* W1700K_SOAPY_STREAM_H */
