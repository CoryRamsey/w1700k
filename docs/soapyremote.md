# Pure-C11 SoapyRemote Daemon (`w1700k-soapyremoted`) & Kernel Framer

`w1700k-soapyremoted` is **Tier 2 (`soapyremote`)** of the [Unified SDR Streaming & DDC Guide](sdr-streaming.md). It is a zero-C++, zero-`libSoapySDR` pure-C11 daemon that speaks the upstream
`pothosware/SoapyRemote` binary RPC protocol (`SoapyRPCVersion = 0x000400`, default TCP port `55132`)
and streams live RX IQ samples over UDP or TCP directly from `/dev/w1700k-sdr` (with auto-engaged userspace DDC at `<= 20 Msps` and kernel `export.c` offload at `40/80/160 Msps`).

## Architecture

### Fast-Path 1: Kernel `export.c` SoapyRemote UDP/CS12 & Zero-Copy CS16 Framer
- **Zero ABI break** (`W1700K_SDR_ABI_VERSION = 5`, `sizeof(struct w1700k_sdr_stream_export) == 32`).
- New mutually-exclusive export flags in `include/uapi/w1700k_sdr.h`:
  - `W1700K_SDR_EXPORT_SOAPY_CS16` (`0x2`): zero-copy `skb_fill_page_desc()` sub-sliced directly from DMA ring pages behind the 24-byte big-endian `StreamDatagramHeader`, with `CHECKSUM_PARTIAL` NIC checksum offload and `__dev_direct_xmit` bypassing qdisc.
  - `W1700K_SDR_EXPORT_SOAPY_CS12` (`0x4`): in-kernel 64-bit SWAR conversion of MT7996 14-bit I/Q DMA words directly to packed 3-byte SoapySDR `CS12` (25% smaller wire payload) behind the 24-byte big-endian `StreamDatagramHeader`.
  - In SoapyRemote modes `src_port` stays fixed (matching connected UDP peers) and `src_ports` carries the SoapyRemote endpoint MTU (`0` defaults to `dev->mtu`).
- Shared host-testable framing & packing logic lives in `kernel/w1700k_sdr/soapy_frame.h` with unit tests in `kernel/w1700k_sdr/tests/soapy-frame-test.c`.
- Older kernel modules reject unknown flags with `-EINVAL`, triggering automatic fallback to Fast-Path 2.

### Fast-Path 2: Userspace High-Throughput Engine
- Direct `mmap()` of the `/dev/w1700k-sdr` DMA ring (or deterministic CW + noise generator in `--mock` mode).
- Single-pass AArch64 NEON (`vld2q`/`vst3_u8`), x86_64 SSE2, and 64-bit SWAR converters for `CS16` (`fullScale=32768.0`), `CS12` (`fullScale=2048.0`), and `CF32`.
- Pre-allocated 64-datagram `sendmmsg()` UDP batching, `SO_SNDBUF` window tuning, `TCP_NODELAY`, flow-control ACK listener with NAT peer-address learning, optional CPU affinity (`--cpu`) / RT priority (`remote:priority`), and upstream two-step TCP stream mode (`remote:prot=tcp`).

## Building & Running

```sh
# Build host binary (GCC -Os -Wall -Wextra -Werror)
uv run services/soapyremote/build.py host

# Build static aarch64 musl unit binary (Cortex-A53 NEON)
uv run --with ziglang services/soapyremote/build.py unit

# Run host unit test for kernel soapy_frame.h
gcc -std=c11 -Os -Wall -Wextra -Werror \
    -Ikernel/w1700k_sdr -Ikernel/w1700k_sdr/tests -Iinclude/uapi -Iinclude \
    kernel/w1700k_sdr/tests/soapy-frame-test.c -o /tmp/soapy-frame-test && /tmp/soapy-frame-test

# Mock mode on host
services/soapyremote/build/host/w1700k-soapyremoted --mock --port 55132

# On unit (single radio owner: stop conflicting SDR services first)
w1700k-soapyremote start
```

Connect from any upstream SoapySDR client with `driver=remote,remote=w1700k.local` (or `remote:format=CS12` for 25% bandwidth savings, `remote:mtu=9000` for 1 datagram/slice jumbo frames, or `remote:prot=tcp` for reliable TCP streaming).
