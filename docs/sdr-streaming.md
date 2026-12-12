# W1700K Unified SDR Streaming & DDC Guide

The W1700K exposes **three cleanly-tiered SDR streaming daemons**, controlled seamlessly from **two first-class surfaces** (**Control Hub WebUI** and **SSH / Host CLI**) backed by **one shared live state and atomic radio-ownership lease** (`/run/w1700k/sdr-state.json` + `/run/w1700k/sdr.lock`).

---

## 1. The Three SDR Streaming Tiers

| Tier | Name | Daemon & Default Endpoint | Typical Link & MTU | Sample Rate Range | DDC Behavior | Ideal Clients |
| --- | --- | --- | --- | --- | --- | --- |
| **Tier 1 — Easy / Low-Bandwidth** | `libiio` | `w1700k-ddcd` (`iiod` TCP `:30431`, PlutoSDR / AD9361 compatible) | 1 GbE or Wi-Fi, MTU 1500 | `0.625 – 20 Msps` | **Auto-engaged** (half-band FIR + NCO decimator) | SDR++, GQRX, GNU Radio (`iio_attr` / `gr-iio`), MATLAB, macOS / Windows / Linux zero-setup |
| **Tier 2 — Mid-Level / General-Purpose** | `soapyremote` | `w1700k-soapyremoted` (TCP `:55132` + UDP `CS12`/`CS16` or TCP, kernel `export.c` offload) | 1 – 10 GbE, MTU 1500 or 9000 | `1.25 – 160 Msps` | **Auto-engaged at `<= 20 Msps`** (userspace DDC); wideband kernel offload at `40/80/160 Msps` | Any upstream SoapySDR client (`driver=remote,remote=w1700k.local`), CubicSDR, SDRangel, GNU Radio |
| **Tier 3 — High-Bandwidth / Wideband** | `wideband` | `w1700k-sdrd` / `mt7996-stream` (8-stream zero-copy UDP `:7700`) | 2.5 / 5 / 10 GbE, jumbo frames | `40 / 80 / 160 / 320 Msps` (`640/2` on 6 GHz) | **Bypassed transparently** (full wideband RF capture + adaptive packing `raw`/`half`/`full`/`split`) | `w1700k-stream`, `w1700k-spectrum`, `sdr-recv`, Linux `libw1700kSupport.so` |

### Legacy Endpoints (Disabled by Default)

Overlapping legacy endpoints (`rtl_tcp :1234` and raw VFO TCP ports `:57026–57029` on `w1700k-ddcd`) are **disabled by default** (`DDC_LEGACY_ENDPOINTS=0` in `/etc/w1700k/ddc.conf`) so the default surface exposes only the three clean tiers above.

To explicitly opt in to legacy endpoints:

- **Config file:** set `DDC_LEGACY_ENDPOINTS=1` in `/etc/w1700k/ddc.conf`.
- **CLI / SSH:** pass `--legacy` to `w1700k-sdrctl start libiio --legacy` or `w1700k sdr start libiio --legacy`.
- **Daemon flag:** pass `--legacy` directly to `w1700k-ddcd` (or `--no-legacy` to force off).

---

## 2. Two Control Surfaces, One Shared Live State

Both **Control Hub WebUI** (`http://w1700k.local/` -> **SDR Streaming** panel, `/api/sdr/*`) and **SSH / Host CLI** (`w1700k-sdrctl` on-unit, `w1700k sdr ...` and `w1700k load/start` on host) share:

- **Live State Snapshot:** `/run/w1700k/sdr-state.json` (atomically replaced via temporary file + `rename(2)`). Records `schema`, `boot_id`, `state` (`idle` | `starting` | `ready` | `streaming` | `busy_other`), `active`, `tier` (`libiio` | `soapyremote` | `wideband` | `null`), `daemon`, `daemon_pid`, `owner` (`webui` | `ssh` | `host` | `other` | `none`), `owner_detail`, `owner_pid`, `non_sdr_service`, `band`, `rf_lo_hz`, `rf_rate_hz`, `filter_mhz`, `gain_mode`, `lna`, `lpf`, `ddc {engaged, auto, bypassed, rf_lo_hz, offset_hz, center_hz, out_rate_hz, decim, rf_lo_pinned}`, `endpoint {protocol, port, transport, packing, dst_ip, iface, link_mbps, mtu}`, `legacy_endpoints`, `clients`, `throughput_bps`, `bytes_tx`, `drops`, `started_at_ms`, `updated_at_ms`, and `error`.
- **Atomic Lease Lock:** `/run/w1700k/sdr.lock` guarded by `flock(LOCK_EX | LOCK_NB)` with bounded retry so WebUI and SSH never race.
- **Single Radio Owner:** Enforces exclusive ownership of `/dev/w1700k-sdr` across all 3 SDR tiers AND all non-SDR radio services (`sniffer`, `elrs`, `esb`, `droneid`, `spectrum`, `radar`, `fpv`, `auracast`, `ism`, and opt-in `tx`).
- **Stale Lease Auto-Recovery:** If a daemon exits unexpectedly or the unit reboots (`boot_id` mismatch or dead PID verified via `/proc/<pid>/cmdline`), the stale lease is automatically cleared on the next status/mutation check.

### Mutual Respect & Conflict Protection

- **SSH respects WebUI:** Starting, tuning, or stopping an active WebUI-owned SDR session from SSH (`w1700k-sdrctl` or `w1700k sdr ...` or `w1700k load/start`) is **refused** (exit code `3`) unless `--force` is passed.
- **WebUI respects SSH / Host:** When SSH or a host wideband session holds the radio, the WebUI SDR panel reflects the live tier, RF LO, DDC state, and telemetry immediately, displays a clear **`In use by SSH / <daemon>`** banner, and returns HTTP `409 Conflict` to normal actions unless the operator clicks **`Take Over`** or **`Take Over & Stop`** (`force: true`).
- **Live Reflection Both Ways:**
  - Actions taken via SSH (`w1700k-sdrctl start ...`, `tune ...`, `stop`) appear immediately in the Control Hub WebUI.
  - Actions taken in the Control Hub WebUI appear immediately in `w1700k-sdrctl status` and `w1700k sdr status` (as well as `w1700k status`).

---

## 3. Interleaved DDC (Channel / Narrowband Zoom)

DDC is integrated directly into **Tier 1 (`libiio`)** and **Tier 2 (`soapyremote`)** instead of being a separate silo:

1. **Auto-Engage (`<= 20 Msps`):** Requesting any narrowband rate `<= 20 Msps` automatically picks the minimum wideband RF capture rate (`40`, `80`, or `160 Msps`) and power-of-2 decimation factor (`2..128`) that satisfies the Nyquist passband margin (`<= 0.45 * rf_rate`) and engages the cascading half-band FIR + phase-continuous NCO decimator (`services/common/src/ddc_decim.h`).
2. **Pinned RF LO + Glitch-Free DDC Retuning:** Pass `--rf-lo <freq> --ddc <signed_offset>` (or check **Pin RF LO** in WebUI) to hold the hardware PLL fixed while shifting the narrowband channel inside the captured wideband span with zero PLL relock glitch.
3. **Wideband Bypass:** Tier 3 (`wideband`) always runs full wideband capture (`ddc.bypassed: true`), and Tier 2 (`soapyremote`) automatically switches to wideband kernel `export.c` offload at `40 / 80 / 160 Msps`.

---

## 4. Quick Command Reference

### On-Unit SSH CLI (`w1700k-sdrctl`)

```sh
# Inspect live shared state (human-readable or JSON)
w1700k-sdrctl status
w1700k-sdrctl status --json

# Tier 1: libiio (auto-engages DDC at 5 Msps on 2.442 GHz)
w1700k-sdrctl start libiio --band 0 --freq 2442M --rate 5M

# Tier 2: SoapyRemote with auto-DDC at 10 Msps
w1700k-sdrctl start soapyremote --band 0 --freq 2442M --rate 10M

# Pin wideband RF LO at 2442 MHz and shift DDC +12 MHz (glitch-free inside 80 MHz span)
w1700k-sdrctl tune --rf-lo 2442M --ddc +12M --rf-lo-pin

# Tier 2: SoapyRemote wideband (80 Msps, bypasses DDC, uses kernel export.c offload)
w1700k-sdrctl start soapyremote --band 1 --freq 5250M --rate 80M

# Tier 3: Wideband 8-stream UDP (DDC bypassed)
w1700k-sdrctl start wideband --band 1 --freq 5250M --rate 160M --packing full

# Stop active SDR session (add --force to take over from WebUI)
w1700k-sdrctl stop
w1700k-sdrctl stop --force
```

### Host CLI (`host/bin/w1700k`)

```sh
# Unified 3-tier control over SSH (delegates to on-unit w1700k-sdrctl)
w1700k sdr status
w1700k sdr start libiio --band 0 --freq 2442M --rate 5M
w1700k sdr tune --ddc -8M --rf-lo-pin
w1700k sdr start soapyremote --band 0 --freq 2442M --rate 10M
w1700k sdr stop

# Host-driven wideband workflow (respects active WebUI SDR lease unless --force)
w1700k load --band 1
w1700k start
w1700k load --band 1 --force
```

### Control Hub HTTP API

| Endpoint | Method | Description |
| --- | --- | --- |
| `/api/sdr/status` | `GET` | Lock-free live unified SDR state (`active`, `state`, `owner`, `owner_pid`, `tier`, `daemon`, `daemon_pid`, `band`, `rf_lo_hz`, `rf_rate_hz`, `ddc {engaged, rf_lo_pinned, ...}`, `endpoint`, `clients`, `throughput_bps`, `started_at_ms`, `updated_at_ms`, `error`) |
| `/api/sdr/start` | `POST` | Start tier (`{"tier":"libiio\|soapyremote\|wideband","band":0,"center_hz":2442000000,"rate_hz":5000000,"rf_lo_hz":...,"ddc_offset_hz":...,"rf_lo_pinned":false,"force":false}`) |
| `/api/sdr/tune` | `POST` | Live retune active tier (glitch-free DDC offset when inside span; `409 Conflict` if owned by SSH/host without `force:true`) |
| `/api/sdr/stop` | `POST` | Stop active SDR tier (`{"force":true}` to stop an SSH/host-owned session) |

---

## 5. Related Documentation

- [Pure-C11 SoapyRemote Daemon & Kernel Framer](soapyremote.md)
- [On-Unit Services Reference](services.md)
- [Host Tools & Utilities Reference](host-tools.md)
