# On-Unit Services Reference

All on-unit user-space services live under [`services/`](../services/) and share common radio, GPS, TCP/Unix socket streaming, Viterbi, and vendored DSP libraries under [`services/common/`](../services/common/). They run directly on the AN7581 quad-core Cortex-A53 SoC from the 1 GiB DMA ring, so only decoded packets, telemetry, or video frames cross Ethernet (a standard 1 GbE link suffices for every on-unit receiver). `services/tx/` is an opt-in build path (`uv run build.py --with-tx`) omitted completely from default receive-only images.

| Service | Directory | Binary | Unit CLI / Config | Ports / Endpoints | Boot Default |
| --- | --- | --- | --- | --- | --- |
| **Control Hub** | [`services/hub/`](../services/hub/) | `w1700k-hubd` | `w1700k-hub`, `w1700k-sdrctl` / `hub.conf` | `http://w1700k.local/` / `0.0.0.0:80`, `/api/sdr/*` | Enabled |
| **Network Supervisor** | [`services/netd/`](../services/netd/) | `w1700k-netd` | `inittab` / `network.conf` | `mDNS :5353`, `LLMNR :5355`, `/run/w1700k-net/state.json` | Enabled |
| **Multi-Unit Mesh** | [`services/mesh/`](../services/mesh/) | `w1700k-meshd` | `w1700k-mesh` / `mesh.conf` | `UDP 239.77.0.1:57030`, `127.0.0.1:57024`, `/run/w1700k-mesh/` | Enabled |
| **Wideband SDR Stream (Tier 3)** | [`services/hub/`](../services/hub/) | `w1700k-sdrd` | `w1700k-sdr` / `sdr.conf` | `UDP 10.77.0.10:7700` ([Unified SDR Guide](sdr-streaming.md)) | On-demand |
| **SoapyRemote SDR (Tier 2)** | [`services/soapyremote/`](../services/soapyremote/) | `w1700k-soapyremoted` | `w1700k-soapyremote` / `soapyremote.conf` | `TCP :55132` + UDP `CS12`/`CS16` ([Unified SDR Guide](sdr-streaming.md)) | On-demand |
| **802.11 Wi-Fi Sniffer** | [`services/sniffer/`](../services/sniffer/) | `w1700k-sniffd` | `w1700k-sniffer` / `sniffer.conf` | `TCP@10.77.0.1:57012` | Enabled |
| **Counter-Surveillance (SigWatch)** | [`services/sigwatch/`](../services/sigwatch/) | `w1700k-sigwatchd` | `w1700k-sigwatch` / `sigwatch.conf` | `http://10.77.0.1:57018/` | On-demand (companion to `sniffer`) |
| **GNSS / GPS Viewer** | [`services/gps/`](../services/gps/) | `w1700k-gpsd` | `w1700k-gpsview` / `gpsview.conf` | `http://10.77.0.1:57019/`, `TCP :57020`, `127.0.0.1:57021` | On-demand (independent of MT7996) |
| **ExpressLRS 2.4 GHz** | [`services/elrs/`](../services/elrs/) | `w1700k-elrsd` | `w1700k-elrs` / `elrs.conf` | `http://10.77.0.1:57013/` | On-demand |
| **nRF24 / ESB / XN297** | [`services/esb/`](../services/esb/) | `w1700k-esbd` | `w1700k-esb` / `esb.conf` | `TCP@10.77.0.1:57014`, `unix:///tmp/esb.sock`, `http://10.77.0.1:57015/` | On-demand |
| **ESB Video Monitor** | [`services/esb-video/`](../services/esb-video/) | `w1700k-esb-videod` | `w1700k-esb-video` / `esb-video.conf` | `http://10.77.0.1:57017/` | On-demand (companion to `esb`) |
| **DJI OcuSync DroneID** | [`services/droneid/`](../services/droneid/) | `w1700k-droneidd` | `w1700k-droneid` / `droneid.conf` | `http://10.77.0.1:57016/` | On-demand |
| **RF Spectrum Analyzer** | [`services/spectrum/`](../services/spectrum/) | `w1700k-specd` | `w1700k-spectrum` / `spectrum.conf` | `http://10.77.0.1:57022/` | On-demand |
| **Wi-Fi Micro-Doppler Radar** | [`services/radar/`](../services/radar/) | `w1700k-radard` | `w1700k-radar` / `radar.conf` | `http://10.77.0.1:57023/` | On-demand |
| **1 GbE Narrowband DDC Exporter** | [`services/ddc/`](../services/ddc/) | `w1700k-ddcd` | `w1700k-ddc` / `ddc.conf` | `http://10.77.0.1:57025/`, VFO `:57026–57029`, `rtl_tcp :1234`, `iiod :30431` | On-demand (`DDC_ENABLE=0`) |
| **Analog 5.8 / 2.4 GHz FPV Video** | [`services/fpv/`](../services/fpv/) | `w1700k-fpvd` | `w1700k-fpv` / `fpv.conf` | `http://10.77.0.1:57030/` | On-demand (`FPV_ENABLE=0`) |
| **OpenIPC / WFB-ng 5.8 GHz HD FPV** | [`services/wfb/`](../services/wfb/) | `w1700k-wfbd` | `w1700k-wfb` / `wfb.conf` | `http://10.77.0.1:57031/` (`ws://.../ws/video`) | Optional (`fpv`/`full` profile, companion to `sniffer`) |
| **BLE Audio / Auracast BIS + LC3** | [`services/auracast/`](../services/auracast/) | `w1700k-auracastd` | `w1700k-auracast` / `auracast.conf` | `http://10.77.0.1:57032/` (`/api/audio/pcm`) | Optional (`audio`/`full` profile, radio owner) |
| **Inline 1G/10G L2 Network Tap** | [`services/tap/`](../services/tap/) | `w1700k-tapd` | `w1700k-tap` / `tap.conf` | `http://10.77.0.1:57033/` (`/svc/tap/`) | Optional (`netops`/`full` profile, zero radio conflict) |
| **2.4 GHz Multi-Protocol ISM Sniffer** | [`services/ism/`](../services/ism/) | `w1700k-ismd` | `w1700k-ism` / `ism.conf` | `http://10.77.0.1:57034/`, `TCP :57035` (PCAPng) | Optional (`ism-esb`/`full` profile, radio owner) |
| **Full-Duplex TX SDR** *(`--with-tx`)* | [`services/tx/`](../services/tx/) | `w1700k-txd` | `w1700k-tx` / `tx.conf` | `http://10.77.0.1:7702/` (`/svc/tx/` Signal Generator SPA + JSON/HTTP), `TCP/UDP :7701` (IQ) | Disabled (`TX_ENABLE=0`, loopback ePA OFF) |

---

## 1. Shared Foundation (`services/common/`)

To eliminate cross-service coupling, every shared C module and vendored library lives in [`services/common/`](../services/common/):

- `services/common/src/radio.c`, `radio.h` — MT7996 WM mailbox bring-up (`BRINGUP`, `FILTER`, `SETUP`, `CAPTURE`, `SELECT`, `STREAM`), mid-stream gain/filter commands, and EEPROM loading (matching `host/w1700k/radio.py`).
- `services/common/src/gps.c`, `gps.h` — Exclusive `flock`-locked NMEA 0183 reader (`/dev/ttyS2`, 921600 baud) with volatile WAAS/SBAS enable (`$PAIR410,1` + `$PAIR400,2`), automatic fallback to the local `127.0.0.1:57021` clean NMEA mirror whenever `w1700k-gpsd` owns `/dev/ttyS2`, fix assembly (`GGA`, `RMC`, `ZDA`, `GST`), UTC capture timestamping, and conservative two-fix clock stepping (0.25 s deadband, rejects dates before 2024).
- `services/common/src/server.c`, `server.h` — Zero-allocation lock-free ring broadcaster serving live TCP and Unix domain socket (`--pcap-unix`) clients with per-client cursors and `TCP_NODELAY`.
- `services/common/src/viterbi.c`, `viterbi.h` — K=7 rate-1/2 Viterbi decoder (SIMD + scalar) shared by 802.11 OFDM/HT and ExpressLRS FLRC.
- `services/common/src/aoa.c`, `aoa.h` — Coherent 2-channel Angle-of-Arrival / Direction-Finding engine (`T1-09`): computes complex cross-correlation `R10 = sum(x1 * conj(x0))`, normalized coherence `|R10| / sqrt(E0 * E1)`, calibrated linear-array bearing `theta = asin(clamp(lambda * wrap_pi(delta_phi - phi0) / (2*pi*d), -1, 1))`, explicit front/back mirror bearing (`mirror_ambiguous: true` for 2-element `ICAP0` dual-RX), per-band calibration persistence (`/run/w1700k-aoa/cal.json` with `/etc/w1700k/aoa.json` fallback), and per-emitter circular phasor EMA smoothing.
- `services/common/src/ddc_taps.h` — Shared half-band decimation filter taps (`7 / 15 / 47` taps, generated by `services/sniffer/tools/design_filters.py`) used by `sniffer`, `elrs`, `esb`, `droneid`, `spectrum` (`audio_demod.c`), and `radar`.
- `services/common/web/w1700k_geo.js` — Shared zero-CDN **Offline Geospatial Map & GIS Export** module (`T2-14`) inlined at build time into `droneid`, `sigwatch`, and `gps` SPAs: interactive pan/zoom Web-Mercator & Equirectangular Canvas renderer (graticule, scale bar, concentric range rings, tracks, markers), client-side `.geojson` / image basemap file loader cached in browser `IndexedDB` (0 B NAND), and XML/RFC-4180-safe client-side **GeoJSON**, Google Earth/ATAK **KML**, and `WigleWifi-1.4` **WigleCSV** exporters.
- `services/common/third_party/kissfft/` — Unmodified KISS FFT 131.1.0 (BSD-3-Clause).
- `services/common/third_party/minmea/` — Unmodified minmea 1.0.0 (MIT grant).

### Radio Ownership & Mutual Exclusion

Because the MT7996 has one capture ring, only one radio-owning service (`sniffer`, `elrs`, `esb`, `droneid`, `spectrum`, `radar`, `ddc`, `fpv`, `auracast`, `ism`, `sdr`, opt-in `--with-tx` `tx`, or a host `w1700k load` session) runs at a time:

- **`w1700k-hubd`**, **`w1700k-netd`**, and **`w1700k-meshd`** never open `/dev/w1700k-sdr` and stay running permanently. All service wrappers default blank `*_LISTEN` settings to `0.0.0.0` (wildcard bind, still honoring explicit operator overrides) so every SPA and stream stays reachable on both DHCP LAN leases and direct-attached fallback IPs (`10.77.0.1`, `192.168.1.1`). Local companions (`w1700k-sigwatch`, `w1700k-esb-video` TCP fallback) connect via `127.0.0.1`, while `w1700k-sdr` resolves the live IPv4 of `EXPORT_IF` from `/run/w1700k-net/<iface>.env`.
- Starting any radio service via the Control Hub or `w1700k-<svc> start` stops the other radio services before taking `/dev/w1700k-sdr` and writes its ownership record to `/tmp/w1700k-state.json`.
- **`w1700k-sigwatchd`** attaches as a companion to `w1700k-sniffd` over `TCP :57012` (auto-starting `sniffer` if needed), optionally reads passive BLE advertisements from the EFR32MG21 on `/dev/ttyS1`, and optionally polls Band-0 WF4 DFS/RDD radar pulses from the WM's lock-free patch-SRAM ring (`0x0090b580`) via `W1700K_SDR_CTL` without claiming the capture DMA ring.
- **`w1700k-gpsd`** (`w1700k-gpsview`) never opens `/dev/w1700k-sdr`; it opens only `/dev/ttyS2` and re-serves a clean NMEA mirror on `127.0.0.1:57021`, so it runs simultaneously alongside any radio service without conflict.
- **`w1700k-esb-videod`** does not open `/dev/w1700k-sdr`; it attaches as a companion to `w1700k-esbd` over `unix:///tmp/esb.sock`. Starting `esb-video` leaves `esb` running (and auto-starts `esb` if needed).
- **`w1700k-wfbd`** (`w1700k-wfb`) never opens `/dev/w1700k-sdr`; it attaches as a zero-contention companion to `w1700k-sniffd` over `127.0.0.1:57012` (auto-starting `sniffer` if needed), and is packaged as an optional service (`default_selected: false`, included in `fpv` and `full` profiles) so the `default` SquashFS stays below the `5,500,000 B` W25N04LV rollback threshold.
- All default configs live in [`platform/rootfs/overlay/etc/w1700k/`](../platform/rootfs/overlay/etc/w1700k/) and control scripts in [`platform/rootfs/overlay/usr/sbin/`](../platform/rootfs/overlay/usr/sbin/). Per-unit overrides placed in `~/.local/share/w1700k/units/<SERIAL>/` replace them on install or OTA flash.
- All four wideband sniffers share the same forced-gain ladder (`auto`: LNA/LPF `{4,9} -> {3,9} -> {2,9} -> {1,9} -> {0,9} -> {0,5} -> {0,0}` with measured steps `0, 5.6, 11.4, 17.5, 24.3, 32.3 dB`), optional hardware `agc`, or fixed `LNA,LPF`.

---

## 2. Control Hub & Wideband SDR Launcher (`services/hub/`)

### Control Hub (`w1700k-hubd`)

Single-threaded `poll()` HTTP/1.1 portal listening on `http://10.77.0.1/` (configured via `/etc/w1700k/hub.conf`) with an embedded SPA (`services/hub/web/index.html`) and zero external dependencies.

- **Non-blocking service orchestration:** Runs `/usr/sbin/w1700k-*` scripts asynchronously in isolated process groups with bounded timeouts (35 s) so `GET /` and `GET /api/services` remain responsive at all times.
- **5-second System CPU Meter & All-Interfaces Network Inventory (`net_info.{h,c}`):** Samples `/proc/stat` (aggregate + per-core active ticks), `/proc/loadavg`, and every non-loopback interface under `/sys/class/net` (configurable via `--net-dir` for deterministic tests, strictly omitting MAC addresses) in deterministic order (`eth1`, `eth2`, `lan3`, `lan4`, `br-lan`, additional external NICs, then internal `eth0` tagged `role: "dsa"` / `internal: true`), overlaying live `role` and `config_mode` from `/run/w1700k-net/state.json`. Exposes `system: {cpu_pct, ncpus, cores, load1, sample_s, eth1_mbps, eth1_mtu, interfaces: [{name, state, carrier, speed_mbps, duplex, mtu, ipv4, role, config_mode, internal}, ...]}` in `/api/services`, rendered as a live CPU meter and an every-interface Network Interfaces status strip with role badges and bridge-fallback warnings on the Hub dashboard.
- **HTTP API:**
  - `GET /` — Embedded Control Hub SPA (all-interfaces NIC strip, service cards, Patrol Mode scheduler, Fleet Mesh panel, and RAM Captures manager).
  - `GET /api/services` (alias `GET /api/status`) — Live JSON status of all managed services (`sniffer`, `sigwatch`, `gpsview`, `elrs`, `esb`, `esb-video`, `droneid`, `spectrum`, `radar`, `ddc`, `fpv`, `sdr`, plus opt-in `tx`), active radio owner, GPS & EFR32 BLE hardware/port state, and `system` CPU + all-NIC telemetry, runtime `serial` (cached once at startup from `W1700K_SERIAL_FILE` / `/proc/device-tree/chosen/w1700k,serial`, falling back read-only via `O_RDONLY` to `serial_number=` in the first `0x800` bytes of the `"calibration"` `/dev/mtdXro` partition with zero NAND writes), and `identify_remaining_s`.
  - **Device Identify (`GET`/`POST /api/identify`, `HUB-ID-01`):** Header **Identify** button always opens a device dropdown listing every unit in the mesh with its runtime serial and IP (including a single-item dropdown when standalone). Selecting a unit triggers `POST /api/identify` (local) or `POST /peer/<node_id>/api/identify` (mesh peer, inheriting all SSRF/pairing/HMAC guards) with `{"duration_s":60}` (validated `1..300`, or `{"stop":true}` to cancel early). `w1700k-hubd` atomically writes the `CLOCK_MONOTONIC` deadline in milliseconds to `/run/w1700k-led/identify` (overridable via `W1700K_LED_IDENTIFY_FILE`), which `w1700k-led` polls every `0.25 s` to blink the front LED alternating bright red and bright blue (`0.5 s` each) for 60 s while leaving physical paperclip key-slot presses intact on top, then resumes the normal status look and unlinks the expired file. `w1700k-meshd` propagates each unit's runtime `serial` in its HMAC-authenticated beacons and `/api/mesh/state` (`leader`, `self`, `peers[]`).
  - `POST /api/action` — JSON control endpoint supporting service `start` / `stop` (with optional validated SDR overrides including `band`, `rate`, `lo_hz`, `packing`, `piece`, `link_mbps`, `iface`, `dst_ip` and TX runtime overrides), `{"service":"all","action":"stop"}` (stops every service and releases `/dev/w1700k-sdr`), and `gps` / `efr32` hardware power & `--keep` boot switch toggling. Any manual radio service action automatically stops Patrol Mode cleanly so Patrol never fights the operator.
  - **Single-Radio "Patrol Mode" Mission Scheduler with Sticky Dwell (`T1-08`):** Non-blocking state machine inside `w1700k-hubd`'s `poll()` loop (`services/hub/src/patrol.{h,c}`, zero extra daemon) that time-slices exclusive `/dev/w1700k-sdr` ownership across built-in profiles (`counter-uas`, `ism-audit`, `full-sweep`) or optional `/etc/w1700k/missions.json` (`--missions FILE`) while keeping `gpsview` and EFR32 BLE permanently running. Enforces a strict radio-service allowlist (`sniffer`, `droneid`, `elrs`, `esb`, `spectrum`, `radar`, `fpv`, `ddc` — **never `tx`**), bounded dwell (`5..3600 s`) and sticky caps (`0..600 s`), gracefully skips uninstalled services (`PKG-01` selective profiles), extends slots automatically on live targets/alerts (DJI DroneID active drones/packets, ELRS links/packets, SigWatch `CAUTION`/`ALERT`, ESB confirmed devices/video, FPV H/V-sync lock, Radar motion, DDC clients), and maintains a bounded 64-event timeline ring in RAM:
    - `GET /api/patrol` — Available mission profiles, active state, current slot, remaining dwell, sticky-dwell telemetry, and 64-entry timeline ring (`scheduled`, `sticky_extend`, `sticky_release`, `manual_stop`, `skip_missing`, `error`).
    - `POST /api/patrol/start` — Starts a built-in/configured mission (`{"mission":"counter-uas"}`) or a validated custom schedule (`{"slots":[{"service":"droneid","dwell_s":20,"sticky_max_s":60},...]}`).
    - `POST /api/patrol/stop` — Stops Patrol Mode cleanly (optional `{"stop_current":true}` to also stop the active radio service).
    - `POST /api/patrol/next` — Immediately advances an active patrol to the next installed slot.
  - **On-Unit `/work/captures/` RAM Burst Recorder (`T1-05`):** Zero NAND wear — records bounded live local streams strictly inside tmpfs `/work/captures/` with a hard **512 MiB** total cap (`--captures-dir`, `--captures-cap-mb`), strict loopback-only source allowlist (`sniffer` `:57012` PCAPng, `esb` `:57014` PCAP, `gps_rtcm` `:57020` RTCM3 — zero SSRF), optional GPS-tagged `.sigmf-meta` sidecar when `w1700k-gpsd` (`127.0.0.1:57019`) has a valid fix, and strict filename sanitization + `openat(O_NOFOLLOW)`:
    - `GET /api/captures` — Lists stored captures (`name`, `size_bytes`, `mtime`, `type`, `active`), active recording telemetry, and `/work/captures` byte budget (`used_bytes`, `limit_bytes`, `free_bytes`).
    - `POST /api/captures/start` — Starts a non-blocking burst capture (`source`: `sniffer|esb|gps_rtcm`, optional `duration_s` `1..300`, `max_mb` `1..256`, optional `label` matching `[A-Za-z0-9_-]{1,32}`).
    - `POST /api/captures/stop` — Stops and finalizes the active burst capture.
    - `GET /api/captures/<filename>` — Non-blocking streaming download (`Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`).
    - `DELETE /api/captures/<filename>` — Removes a completed capture file (rejects deleting the active capture file with HTTP `409`).
  - **Opt-In Authenticated Unit Control Socket (`services/hub/src/ctld.{h,c}`, TCP `:7703`, `T2-18`):** Disabled by default (listening socket is NOT bound) unless a valid owner-only (`0600`) bearer token (`16..128` printable non-whitespace ASCII chars) is provisioned at `--ctl-token PATH` / `CTL_TOKEN_PATH` (default search: `/etc/w1700k/ctl.token`, `/run/w1700k-ctl.token`; never mounts `/durable` automatically, never logs/echoes the token, uses constant-time `ctld_ct_eq()` and wipes token memory on exit). Serves strictly whitelisted newline-delimited JSON RF/status commands (`auth`, `ping`, `status`, `tune`, `gain`, `filter`, `rate` — zero shell execution) directly over `W1700K_SDR_CTL` with bounded `4 KiB` line buffers, `4` max concurrent clients, `30 s` idle timeout, and 3-failure auth disconnect. Paired with `host/w1700k/ctl_client.py` (`CtlClient`) and opt-in `unit.transport = "tcp"` (`host/w1700k/config.py`, `rf.TcpCtlSession` / `rf.open_session()`) for `<2 ms` RTT RF retuning without SSH ControlMaster overhead.

### Wideband SDR Launcher (`w1700k-sdrd`)

Unit-side supervisor launched from the Hub's Wideband SDR card or `w1700k-sdr start` (configured via `/etc/w1700k/sdr.conf`):

- Loads MT7996 firmware and calibration EEPROM, brings up all three bands (`0` = 2.4 GHz, `1` = 5 GHz, `2` = 6 GHz), inspects the resolved egress interface (`SDR_IFACE` or `ip route get "$SDR_DST_IP"`, fallback `EXPORT_IF`/`eth1`) via sysfs (`operstate`, `carrier`, `speed`, `mtu` — refusing link-down or unknown-speed ports instead of silently falling back to `10000` Mbps), optionally caps link speed via `SDR_LINK_MBPS` / `--link-mbps` (matching host `export.link_mbps`), selects optimal packing (`auto`, `raw`, `half`, `full`, `split`, `16`, `14`, `8`, `7` — e.g. `14` on 2.5 Gbps @ 160 Msps jumbo, or automatic `--piece 1456` fragmentation on MTU 1500 DHCP LANs), preserves `packing_req` separately from resolved `packing` in `status.json`, publishes accurate `packing_manual` in `/tmp/w1700k-state.json`, and starts `mt7996-stream` exporting UDP IQ to `10.77.0.10:7700`.
- Host tools (`w1700k-stream` with optional `--decimate 1|2|4|8|16|32` + `--offset-hz` cascading half-band FIR decimator, `w1700k-spectrum`, `sdr-recv` with optional `--sigmf <prefix>` + `--gps-url` / `--freq-hz` / `--rate-hz` / `--gain` / `--lat` / `--lon` / `--alt` GPS-tagged SigMF v1.x export, `driver=w1700k`, and `host/bin/w1700k tune|band|stop`) attach seamlessly to a Hub-launched stream.

### 1 GbE Narrowband DDC Exporter (`services/ddc/`, `w1700k-ddcd`, `T1-07`)

On-demand radio-owning service (`DDC_ENABLE=0` at boot; configured via `/etc/w1700k/ddc.conf` and `/usr/sbin/w1700k-ddc`) that downconverts wideband 40–160 Msps MT7996 IQ directly on the Cortex-A53 using cascading half-band FIR stages (`services/common/src/ddc_taps.h`, >55 dB stopband rejection) so standard 1 GbE laptops can consume narrowband `1.25–20 Msps` IQ streams:

- **4 Independent VFO Channels (`TCP :57026..57029` + optional unicast UDP):** Independently tuned NCO frequency offset (`--offset-hz` or `POST /api/vfo`), power-of-2 decimation (`1..128`), and `CS16` / `CF32` / `CU8` output packing.
- **`rtl_tcp` Compatibility Server (`TCP :1234`):** Emits the standard 12-byte `RTL0` dongle header (`R820T`, 29 gains), parses 5-byte big-endian tuning/rate/gain/ppm commands (`0x01`–`0x0d`), and streams `CU8` IQ straight to SDR++, GNU Radio (`osmosdr`), and Gqrx.
- **IIOD / `libiio` PlutoSDR Compatibility Server (`TCP :30431`, `--iiod-port` / `DDC_IIOD_PORT`):** Pure-C11 `libiio` v0.25 network daemon supporting up to 8 concurrent TCP clients (simultaneous Control + Buffer connections) with an AD9361/PlutoSDR-compatible XML model (`iio:device0` `ad9361-phy` + `iio:device1` `cf-ad9361-lpc`, `le:s16/16>>0` CS16 streaming, 64-bit `RX_LO` NCO/LO tuning, power-of-2 `sampling_frequency`, `gain_control_mode` + `hardwaregain` mapped to MT7996 LNA/LPF, and read-only `w1700k_*` telemetry) so stock macOS/Windows SDR++, SDRangel, GNU Radio `gr-iio`/PlutoSDR, MATLAB, `iio_info`, `iio_readdev`, and `pylibiio` connect out of the box via `ip:10.77.0.1` (`ip:w1700k.local`) with zero custom plugins.
- **Control & Status API (`http://10.77.0.1:57025/` or Hub `/svc/ddc/`):** Zero-CDN SPA using relative `./api/...` paths (`GET /api/status`, `POST /api/vfo`, `POST /api/radio`). Also supports hardware-free `--input-file <path>` and `--synth-tone-hz <hz>` modes for host/CI testing.

### Analog 5.8 GHz & 2.4 GHz FPV Live Video Decoder & 4-Channel 160 Msps Mosaic (`services/fpv/`, `w1700k-fpvd`, `T2-01` + `T3-04`)

On-demand radio-owning service (`FPV_ENABLE=0` at boot; configured via `/etc/w1700k/fpv.conf` and `/usr/sbin/w1700k-fpv`) that captures 40 Msps IQ in single-channel mode (default) on Band 1 (`5.8 GHz`: all 48 standard Raceband/FatShark/Boscam A/B/E/Lowband channels `5362–5945 MHz`) or Band 0 (`2.4 GHz`: 16 analog FPV & wireless camera channels `2370–2510 MHz`), with coherent dual-RX SNR-weighted diversity, OR switches seamlessly at runtime into **160 Msps 4-Channel Simultaneous Raceband Mosaic (`T3-04`)**:

- **Single-Channel FM + CVBS Pipeline (`fpv_dsp.c`):** 7-tap `/2` half-band decimation (`40 → 20 Msps`), quadrature FM discriminator (`atan2f`), baseband LPF (`10 Msps` CVBS) with rolling AFC, sync-pulse autocorrelation scanner distinguishing `15.734 kHz` NTSC vs `15.625 kHz` PAL vs noise/CW, flywheel H/V-sync PLL, luma + optional colorburst chroma demod (`Color` / `Mono` sharp-OSD mode), and zero-dependency pure-C11 Baseline JPEG encoder (`320×240`).
- **4-Channel Simultaneous `160 Msps` Raceband Mosaic (`fpv_mosaic.c`, `T3-04`):** Tunes the MT7996 wideband front-end to `160 Msps` (`bw=2`, `filter=160 MHz`, single-RX) centered on `R1–R4` (`LO 5713.5 MHz`, offsets `±18.5 / ±55.5 MHz`), `R5–R8` (`LO 5861.5 MHz`), or any validated custom 4-channel quad within `<= 128 MHz` span on a single band. Four parallel channelizers (incremental complex NCO + 19-tap symmetric Hamming `/4` FIR with `> 63 dB` rejection at `37 MHz` Raceband spacing, distributed across 4 Cortex-A53 cores via a persistent worker pool) decode all 4 NTSC/PAL feeds simultaneously, compositing a `640×480` 2×2 JPEG/MJPEG mosaic with active-slot border highlight alongside individual `320×240` `/api/slot/<0..3>/frame.jpg` snapshots.
- **Live Viewer SPA & API (`http://10.77.0.1:57030/` or Hub `/svc/fpv/`):** Zero-CDN DOM-only SPA using strictly relative `./api/...` paths (`GET /api/status`, `GET /api/scan`, `POST /api/control`, `POST /api/mosaic`, `GET /api/frame.jpg`, `GET /api/slot/<0..3>/frame.jpg`, `GET /api/mjpg`) with click-to-solo-audio (`audio_slot`), 1-click Focus Fullscreen (`focus_slot` -> instant drop to single-channel mode), and Back to Mosaic. Supports hardware-free `--demo` (including `--mosaic` 4-channel demo) and `--input-file <path>` (`--input-rate 20|40|160`) `ci16` replay modes.

### OpenIPC / WFB-ng 5.8 GHz Digital HD FPV Live Player (`services/wfb/`, `w1700k-wfbd`, `T2-08`)

Optional companion service (`WFB_ENABLE=0`, packaged in `fpv` and `full` profiles to preserve the `default` `<= 5,500,000 B` rollback-safe SquashFS budget; configured via `/etc/w1700k/wfb.conf` and `/usr/sbin/w1700k-wfb`) that connects to `w1700k-sniffd` (`127.0.0.1:57012` PCAPng stream) with **zero `/dev/w1700k-sdr` contention**:

- **WFB-ng + GF(2^8) RS FEC + AEAD Pipeline (`wfb_pcap.c`, `wfb_proto.c`, `wfb_fec.c`, `wfb_crypto.c`):** Parses PCAPng/PCAP + Radiotap/PPI/802.11 raw-injection WFB-ng frames (`57:42:<channel_id>` MAC encoding, `WFB_PACKET_KEY` `0x02` and `WFB_PACKET_DATA` `0x01`), supports both plaintext/unencrypted WFB-ng video streams and opt-in RFC 7539 ChaCha20-Poly1305 AEAD decryption via `WFB_KEY_FILE` / `--key-file` (zero key material ever logged or exposed in `/api/status` or HTML), and recovers lost shards in real time with a zero-malloc GF(2^8) (`0x11d`) Cauchy Reed-Solomon erasure decoder (`k <= 32, n <= 64`).
- **RTP & Annex-B H.264 / H.265 Depacketizer (`wfb_video.c`):** Extracts H.264 (`FU-A`, `STAP-A`, single NAL with SPS resolution/`avc1.PPCCLL` parsing) and H.265/HEVC (`FU`, `AP`, `VPS`/`SPS`/`PPS`/IDR) Annex-B NAL units, caching latest parameter sets for instant late-join browser decode.
- **Single-Thread `poll()` HTTP/WebSocket/SSE Server (`http://10.77.0.1:57031/` or Hub `/svc/wfb/`):** Serves a zero-CDN DOM-only browser **`WebCodecs` `VideoDecoder`** SPA (`0%` video decode CPU on the unit, with graceful fallback banner if WebCodecs is unavailable), binary RFC 6455 WebSocket `GET /ws/video` (with bidirectional WebSocket upgrade tunneling through Hub `/svc/wfb/ws/video` and slow-client non-blocking drop), `GET /api/status`, SSE `GET /events`, `POST /api/control`, snapshot PNG, and `.h264`/`.h265` recording download. Supports `--replay <file.pcapng> [--loop]` and hardware-free `--demo` synthetic H.264 RS-FEC mode.

### Live Bluetooth LE Audio / Auracast BIS + LC3 Receiver (`services/auracast/`, `w1700k-auracastd`, `T2-19`)

Optional radio-owning service (`AURACAST_ENABLE=0`, packaged in `audio` and `full` profiles to preserve the `default` `<= 5,500,000 B` rollback-safe SquashFS budget; configured via `/etc/w1700k/auracast.conf` and `/usr/sbin/w1700k-auracast`):

- **BLE 5.x PHY, Extended Advertising & AES-128-CCM (`auracast_ble.c`):** Pure-C11 1M/2M GFSK demodulator, BLE channel whitening (`x^7 + x^4 + 1`), CRC-24 (`0x00065B`), BIS Access Address derivation from `SeedAccessAddress`, Extended Advertising (`ADV_EXT_IND`/`AUX_ADV_IND`/`AUX_SYNC_IND`) parsing `BAAS` (`0x1852` `Broadcast_ID`), `BASE` (`0x1851` Level 1/2/3 LC3 config), Broadcast Name (`0x30`), and `BIGInfo` (`0x2C`, 33 B plaintext / 57 B encrypted). Supports opt-in runtime `Broadcast_Code` -> `GLTK`/`GSK` (FIPS-197 AES-128, RFC 4493 AES-CMAC, BLE `s1`/`h8`) and RFC 3610 AES-128-CCM BIS decryption; codes stay strictly in RAM, are wiped on exit and after control requests, and are never echoed in `/api/status`, `/api/streams`, `/events`, HTML, or logs.
- **Zero-Dependency Pure-C LC3 Decoder + PLC (`auracast_lc3.c`):** Compact MDCT/DCT-IV synthesis filterbank with 16-band logarithmic SNS, 4-tap TNS AR synthesis, comfort noise fill, and Packet Loss Concealment (PLC) on dropped BIS subevents across `16/24/32/48 kHz`, `7.5/10 ms`, mono and stereo (`156 KiB` static ARM64 binary / `~85 KiB` SquashFS).
- **Single-Thread `poll()` HTTP/SSE/PCM Server (`http://10.77.0.1:57032/` or Hub `/svc/auracast/`):** Serves a zero-CDN, DOM-only, **muted-by-default** WebAudio SPA, `GET /api/status`, `GET /api/streams`, SSE `GET /events`, live raw `s16le` PCM `GET /api/audio/pcm?stream=<id>`, and `POST /api/control`. Supports live Band 0 `/dev/w1700k-sdr` capture via `services/common/src/radio.c`, `--replay <file>` IQ replay, and hardware-free `--demo` mode (synthesizing both an open 48 kHz stream with periodic BIS loss/PLC and an AES-128-CCM encrypted 24 kHz stream through the full GFSK -> BLE -> AES-CCM -> LC3 -> PCM pipeline).

### Inline 1G/10G L2 Network Tap & Passive LAN Recon (`services/tap/`, `w1700k-tapd`, `T2-21`)

Optional non-radio service (`TAP_ENABLE=0`, packaged in `netops` and `full` profiles to preserve the `default` `<= 5,500,000 B` rollback-safe SquashFS budget; configured via `/etc/w1700k/tap.conf` and `/usr/sbin/w1700k-tap`):

- **Strictly Passive `AF_PACKET` (`ETH_P_ALL`) Capture & `/work/captures/tap/` PCAPng Ring (`tap_capture.c`):** Zero transmitted frames and zero `/dev/w1700k-sdr` contention (runs cleanly alongside any active SDR service). Monitors configurable interfaces (`TAP_IFACES=eth2,lan4` or `--iface`), detects Linux bridge capability read-only (`bridge_supported`), and operates seamlessly in passive mirror/tap mode when `CONFIG_BRIDGE=n` or bridge mode when enabled. Optional tmpfs PCAPng ring recorder strictly capped in RAM (`<= 64 MiB` default, automatic oldest-segment eviction, zero NAND writes) with strict filename/path-traversal validation and `O_NOFOLLOW` downloads/deletes.
- **Zero-Malloc L2/L3/L4/TLS Protocol Dissector & FoxIO JA4 Engine (`tap_parse.c`):** Extracts bounded LRU tables for LLDP (802.1AB) & CDP switch topology, 802.1Q/802.1ad QinQ VLANs, ARP hosts (with gratuitous & MAC-change spoof anomaly tracking), DHCP hostnames/vendors/servers/subnets, DNS & mDNS queries/responses (with pointer-loop DoS protection), and TLS ClientHello **JA4** fingerprints (`t<ver><sni><cc><ec><alpn>_<sha256_b>_<sha256_c>` via compact pure-C FIPS 180-4 SHA-256).
- **Single-Thread `poll()` HTTP/SSE Server (`http://10.77.0.1:57033/` or Hub `/svc/tap/`):** Serves a zero-CDN DOM-only SPA with Topology, Hosts/DNS, TLS JA4, and PCAPng Capture Ring tabs (`GET /api/status`, `GET /api/inventory`, `POST /api/capture`, `GET /api/capture/<file>`, `POST /api/control`, `GET /events`). Supports `--replay <file.pcapng>` offline PCAPng/PCAP replay and hardware-free `--demo` mode.

### Wideband 2.4 GHz Multi-Protocol ISM Sniffer (`services/ism/`, `w1700k-ismd`, `T3-05`)

Optional radio-owning service (`ISM_ENABLE=0`, packaged in `ism-esb` and `full` profiles to preserve the `default` `<= 5,500,000 B` rollback-safe SquashFS budget; configured via `/etc/w1700k/ism.conf` and `/usr/sbin/w1700k-ism`):

- **Wideband 256-pt FFT Channelizer + Sliding-Overlap DDC (`ism_detect.c`, `ism_ddc.c`):** Captures MT7996 Band 0 at `160 Msps` (`LO = 2440 MHz`, `2400–2484 MHz` with optional dual-RX MRC and warm-radio handoff), simultaneously detecting bursts across all 40 BLE channels (`2402 + 2k MHz`) and all 16 IEEE 802.15.4 channels (`2405 + 5(c-11) MHz`, `c = 11..26`) and dispatching `8 Msps` baseband bursts across bounded worker threads (`< 6 MiB` RAM).
- **40-Channel BLE 1M/2M GFSK Decoder (`ism_ble.c`):** Decodes Advertising channels `37/38/39` (`AA = 0x8E89BED6`) and Data channels `0..36` (connections learned automatically from `CONNECT_IND` plus operator-supplied `AA`/`CRCInit`), with exact LFSR dewhitening (`x^7 + x^4 + 1`) and 24-bit CRC-24 (`0x00065B`) verification. Passively audits tracker beacons (AirTag/FindMy, Tile, SmartTag) and unencrypted ATT/GATT leaks (zero TX).
- **16-Channel IEEE 802.15.4 O-QPSK DSSS Decoder (`ism_zigbee.c`):** Phase-invariant coherent 32-chip PN symbol correlator using the official IEEE 802.15.4-2011 Table 82 sequences, preamble (`0x00000000`) + SFD (`0xA7`) sync, PHR length (`5..127 B`), and exact CRC-16-CCITT (`0x8408`, init `0x0000`) verification. Classifies Zigbee NWK/APS (flagging unencrypted NWK, APS Transport-Key-in-the-clear, and rogue PAN coordinator conflicts), Thread/6LoWPAN frames, and optionally emits alerts to SigWatch (`/tmp/w1700k-events.sock`).
- **Dual-LinkType PCAPng Streamer (`:57035`) + `/work/captures/ism/` Recorder & Hardened SPA (`:57034` / Hub `/svc/ism/`):** Emits standard PCAPng with `IDB 0 = DLT_BLUETOOTH_LE_LL_WITH_PHDR (256)` and `IDB 1 = DLT_IEEE802_15_4_WITHFCS (195)` so Wireshark decodes both BLE and IEEE 802.15.4 natively in one live TCP stream or downloaded capture file. Supports hardware-free `--demo` and `--replay` modes.

---

## 3. 802.11 Wi-Fi Sniffer (`services/sniffer/`)

`w1700k-sniffd` is enabled at boot by default (`SNIFFER_ENABLE=1`). It runs **simultaneous tri-band 802.11 wardriving** and serves a unified live **pcapng** stream over TCP on `10.77.0.1:57012`:

- **2.4 GHz (Band 0, MT7976):** Continuous simultaneous all-13-channel wideband IQ at **160 Msps** (`LO = 2442 MHz` — nothing hops).
- **5 GHz (Band 1, MT7977) & 6 GHz (Band 2, MT7977):** Receive-only MT7996 hardware LMAC/RMAC monitor mode (`SNIFFER_TRIBAND=1`, `SNIFFER_MAC_DWELL_MS=110`), sweeping all 25 5 GHz channels (`UNII-1/2A/2C/3`, ch 36–165) and all 15 6 GHz PSC channels (ch 5–229) via 2.05 µs zero-PLL subband switching + non-blocking LO steps at `0.4%` Cortex-A53 CPU and merging valid-FCS management frames into the same `:57012` stream.

```sh
wireshark -k -i TCP@10.77.0.1:57012
# Or Kismet via FIFO:
mkfifo /tmp/w1700k.pcapng
nc 10.77.0.1 57012 > /tmp/w1700k.pcapng &
kismet -c /tmp/w1700k.pcapng:type=pcapfile,name=w1700k --override wardrive
```

### Supported PHYs & Frame Selection

| Format | Support |
| --- | --- |
| **802.11b (DSSS/CCK)** | 1, 2, 5.5, 11 Mbit/s, long and short preambles |
| **802.11g (OFDM)** | 6–54 Mbit/s |
| **802.11n (HT mixed)** | 1 spatial stream, 20 MHz, BCC, MCS 0–7, both guard intervals, A-MPDU subframe splitting |
| **Header-only** | Multi-stream HT, 40 MHz HT, LDPC/STBC, VHT, HE, EHT (0-length PSDU radiotap records with `--frames all --header radiotap`) |

- **Default mode (`SNIFFER_FRAMES=mgmt`):** Demodulates only the first 16 octets of every PPDU to inspect the MAC header; non-management frames are skipped immediately without down-converting their remaining samples, allowing the four Cortex-A53 cores to keep up with busy bands.
- **All frames (`SNIFFER_FRAMES=all`):** Decodes all supported data, control, and management frames; bursts arriving more than `--shed-ms` (400 ms) late shed duplicate management frames (>1/s per transmitter/subtype) and bursts past 80% of the 1.7 s ring are dropped and reported in pcapng `epb_dropcount` and Interface Statistics Blocks.

### Capture Format, GPS & Levels

- **Headers (`SNIFFER_HEADER=ppi|radiotap`, `SNIFFER_FORMAT=pcapng|pcap`):** Default `ppi` (DLT 192) carries 802.11-Common, 802.11n MAC+PHY, and PPI GPS (type 30002 v2, read directly by Wireshark and Kismet >2026-10-R1). In `pcapng`, every packet block also carries Kismet custom option `2989` (enterprise `55922`, `'G'` v1, little-endian lat/lon/alt/time/error). `radiotap` (DLT 127) adds dB-from-full-scale signal/noise, A-MPDU reference, 50 ns preamble timestamp, and 0-length PSDU records.
- **GPS (`SNIFFER_GPS=1`, `SNIFFER_GPS_CLOCK=1`):** When the GPS receiver is enabled (`w1700k gps on --keep` + reboot; see [ble-zigbee-and-gps.md](ble-zigbee-and-gps.md)), every frame carries the last valid fix (valid 2.5 s), timestamps are UTC, and the unit clock is stepped when two consecutive fixes disagree by >0.25 s. Set `SNIFFER_GPS=0` to yield `/dev/ttyS2` to host `w1700k gps pty`.
- **dBm Levels (`SNIFFER_NOISE_DBM=-95`):** Estimated as `-95 dBm + 10·log10(frame_power / channel_noise)`, compensated for each rung of the `auto` gain ladder so strong nearby transmitters do not skew readings. Use `--cal DB` (in `SNIFFER_EXTRA`) for calibrated full-scale dBm, or `--noise-dbm none` to omit dBm fields.

### DSP Pipeline & Benchmarks

- **Detector (`detect.c`):** 64-pt FFT (2.5 MHz bins) every 12.8 µs, lower-quartile per-bin noise floor, narrowband (BLE/Zigbee) rejection, conjugate-coherence IQ mirror rejection, and centroid channel assignment with second-channel fallback.
- **DDC (`ddc.c`, `ddc_taps.h`):** NCO mix + three half-band FIR decimators (`7 -> 15 -> 47` taps, designed by `services/sniffer/tools/design_filters.py`) to 20 Msps.
- **Benchmarking:** Run `uv run services/sniffer/tools/bench.py` (or `--keep DIR` to generate synthetic `.iq` scenes for on-unit `--replay`), or `uv run --with numpy python3 tools/sniffer_bench.py` for dense wardriving (`mgmt` vs `all`) timing. See [wifi-silicon-offload.md](wifi-silicon-offload.md) for NEON/DSP optimizations and Approach #1/#2 hardware offload probes.

### Configuration (`/etc/w1700k/sniffer.conf`)

Key settings: `SNIFFER_ENABLE=1`, `SNIFFER_PORT=57012`, `SNIFFER_FORMAT=pcapng`, `SNIFFER_HEADER=ppi`, `SNIFFER_FRAMES=mgmt`, `SNIFFER_RATE=160` (`80` or `40` Msps reduces CPU load for fewer channels), `SNIFFER_LO=2442e6`, `SNIFFER_CHANNELS=1-13`, `SNIFFER_GAIN=auto`, `SNIFFER_NOISE_DBM=-95`, `SNIFFER_WORKERS=2`, `SNIFFER_PUMP_CPU=1`, `SNIFFER_BEACON_DEDUP_MS=250`, `SNIFFER_TRIBAND=1`, `SNIFFER_MAC_DWELL_MS=110`, `SNIFFER_GPS=1`, `SNIFFER_GPS_CLOCK=1`, `SNIFFER_GPS_BAUD=921600`, `SNIFFER_BAD_FCS=0`, `SNIFFER_PHY_RECORDS=1`, `SNIFFER_EXTRA=""`.

---

## 4. Counter-Surveillance — SigWatch (`services/sigwatch/`)

`w1700k-sigwatchd` is a lightweight companion service (`SIGWATCH_ENABLE=0` at boot, toggled from the Control Hub or `w1700k-sigwatch start`) that fuses live tri-band 802.11 management frames from `w1700k-sniffd` (`TCP :57012`, including embedded PPI/Kismet GPS coordinates), strictly passive BLE advertisement scanning on the onboard **EFR32MG21** (`/dev/ttyS1`, Silicon Labs BGAPI at 115200 baud, zero `SCAN_REQ` / zero RF transmit), and **Band-0 WF4 background DFS / RDD radar pulse monitoring** (Die 0 MT7976GN `k=4` independent TTG PLL -> `CONN_AFE0` 5th ADC -> Band-0 `BGRX`/`RDD1` -> PHY AHB bridge -> SYSRAM `0x0041F400` -> lock-free WM patch-SRAM ring at `0x0090b580`, gated strictly on `"session":"sniffer"` in `/tmp/w1700k-state.json` and polled via `W1700K_SDR_CTL` without disturbing Band 0 ICAP0 streaming or Band 1/2 MAC monitoring). It serves a live counter-surveillance SPA on `http://10.77.0.1:57018/`.

### Detection Categories & Scoring

- **ALPR & Acoustic / Surveillance Sensors (`ALPR`):** Flock Safety, Raven acoustic detectors, Motorola/Vigilant, and related BLE/Wi-Fi signatures.
- **Law Enforcement / Bodycam & Fleet (`LE_GEAR`):** Axon Signal / bodycam & in-car wireless beacons.
- **Smart Glasses & Covert Cameras (`GLASSES_CAM`):** Ray-Ban Meta / EssilorLuxottica, Snap Spectacles, and covert Wi-Fi/BLE camera OUIs & manufacturer IDs.
- **Personal Trackers (`TRACKER`):** Apple AirTag / FindMy, Google FMDN / DULT (`0xFCB2`), Samsung SmartTag, Tile, and Chipolo.
- **Drone Remote ID (`DRONE_RID`):** ASTM F3411 Wi-Fi NAN / Beacon and BLE Legacy/Extended Remote ID broadcasts.
- **DFS / Radar Pulses (`DFS_RADAR`):** Independent Band-0 WF4 hardware radar pulse descriptors (`0.4 µs` timestamps, width, power, CSD RSSI) with automatic 5 GHz UNII-2A/2C channel sweep (`5260–5700 MHz`, or pinned frequency), constant-PRI radar burst classification (FCC Types 0–4 / ETSI Types 1–3, `150–5000 µs`, `≥ 4` pulses), and on-demand hardware self-test pulse injection (`RDD1_TOP_5`).
- **Skimmers, RF Attacks & Custom Rules (`SKIMMER`, `RF_ATTACK`, `WATCHLIST`):** HC-05/06 BLE skimmer patterns, deauth/disassoc floods, Pwnagotchi/Flipper/Marauder anomalies, plus live user-defined watchlist and allowlist rules persisted to `/tmp/w1700k-sigwatch-rules.jsonl`.
- **Live Tri-Band Wi-Fi Airspace Explorer (`airspace.{h,c}`, `T2-10`):** Zero radio contention — consumes the live tri-band 2.4 / 5 / 6 GHz PCAPng stream from `w1700k-sniffd` (`:57012`) across 802.11 Management, Data, and Control frames:
  - **Tri-Band Channel Activity & Heatmap (`2g4` / `5g` / `6g`):** Tracks per-channel frame rates (`mgmt`/`data`/`ctrl` fps), AP & client counts, peak/average RSSI, and a rolling 16-second activity history across all observed 2.4, 5, and 6 GHz channels (keyed by `(band, channel)` so 2.4 GHz and 6 GHz channel numbers never collide).
  - **Scrolling Probe / SSID Ticker:** Bounded 64-entry in-RAM ring of Probe Request / SSID sightings with 5-second per-`(client, ssid)` deduplication/rate-limiting and strict JSON escaping.
  - **Client ↔ AP Association & Traffic Graph:** Extracts unicast Client ↔ BSSID relationships from 802.11 Data/QoS (`ToDS`/`FromDS`), Auth, and Assoc/Reassoc frames with separate uplink/downlink RSSI attribution, broadcast/multicast filtering, and stale-entry eviction (`300 s` default).
- **Live BLE Neighborhood IoT & Environmental Sensor Wall (`ble_sensors.{h,c}`, `T2-11`):** Strictly passive receive-only decoder consuming EFR32 `/dev/ttyS1` BLE advertisements (zero MT7996 radio contention — runs alongside any active radio service):
  - Decodes unencrypted **BTHome v2** (Service Data `0xFCD2`: battery, temp, humidity, pressure, illuminance, voltage, PM2.5, CO2, motion/window; rejects encrypted payloads cleanly), **RuuviTag RAWv2 (`0x05`) & RAWv1 (`0x03`)** (`0x0499`: temp, humidity, pressure, 3-axis accel, battery mV, TX power, movement), **Govee H5075/H5102** (`0xEC88`/`0x0001`), **Xiaomi ATC1441 & PVVX** (`0x181A`), and **BLE TPMS** (`0xFBB0`/`0x00AC`/`0x0100`: tire pressure kPa/PSI, temp, battery, alarm flag).
  - Maintains a bounded 128-sensor table with stale eviction (`600 s` default), 16-sample per-sensor trend sparkline history, and rollback-safe JSON serialization (`GET /api/sensors`).
- **100% Passive Wireless Security Posture & Evil-Twin Auditor (`EVIL_TWIN`, `audit.c`):** Strictly receive-only (zero RF transmission / zero probing):
  - Parses 802.11 Beacon & Probe-Response Capability Info, RSN (IE 48), WPA1 (`00:50:F2:01`), and WPS (`00:50:F2:04`) IEs to classify every observed AP as `OPEN`, `WEP`, `WPA1/TKIP`, `WPA2-PSK`, `WPA2-Enterprise`, `WPA3-Transition`, `WPA3-SAE`, or `OWE`, along with 802.11w PMF (`required` / `capable` / `disabled`), TKIP/legacy downgrade, and WPS flags, computing per-AP and environment posture scores (`0–100`) and letter grades (`A`–`F` / `N/A`).
  - Tracks per-BSSID physical-layer baselines (TSF monotonicity/resets, beacon interval, channel/band jumps, RSSI distribution, MAC sequence-number interleaving, security IE flips, cross-BSSID SSID security downgrades, and optional RF/CSI/CFO fingerprint deltas) to flag probable spoofed-MAC Evil-Twin APs via `EVIL_TWIN` alerts with concrete evidence arrays and multi-factor confidence scoring.
  - Passively ingests local `w1700k-esbd` HID exposure summaries (`/run/w1700k-esb/status.json`, configurable via `--esb-status FILE`) to report unencrypted Logitech Unifying / Microsoft / nRF24 HID (`mousejack_exposure`) alongside Wi-Fi posture.
- **Decaying Threat Score:** Composite Eye Spy threat level with automatic decay (`-1/60 s`) and per-target alert cooldown (`120 s`) to keep the live SSE feed signal-focused.

### HTTP/SSE Endpoints & Configuration (`/etc/w1700k/sigwatch.conf`)

- `GET /` — Embedded Live Scope, **Airspace** tab (2.4/5/6 GHz interactive channel heatmap canvas, live Probe/SSID ticker, and Client ↔ AP relationship graph + link table with safe DOM rendering), **BLE Sensors** wall tab (protocol filter, live metric cards, and per-sensor `<canvas>` sparklines), **Posture Audit** tab (with safe DOM rendering and one-click redacted JSON/CSV export), **Map & Export** tab (offline interactive pan/zoom Canvas map with client-side IndexedDB `.geojson`/image basemap loader + one-click **GeoJSON**, **KML**, and `WigleWifi-1.4` **WigleCSV** export), Active Sightings, DFS/RDD Monitor tab, Live Alert Feed, and Rules/Allowlist SPA.
- `GET /api/status`, `GET /api/airspace`, `GET /api/sensors`, `GET /api/audit`, `GET /api/snapshot`, `GET /api/sightings`, `GET /api/alerts`, `GET /api/dfs[?since=SEQ]`, `POST /api/dfs` (`{"action":"tune","freq_mhz":0|5260..}` / `{"action":"test_pulse"}`), `GET /api/events` (SSE), `GET /api/rules`, `POST /api/rules`, `POST /api/clear`.
- Config keys (`sigwatch.conf`): `SIGWATCH_ENABLE=0`, `SIGWATCH_LISTEN=""`, `SIGWATCH_PORT=57018`, `SIGWATCH_WIFI_HOST=""`, `SIGWATCH_WIFI_PORT=""`, `SIGWATCH_BLE=1`, `SIGWATCH_BLE_DEV=/dev/ttyS1`, `SIGWATCH_BLE_BAUD=115200`, `SIGWATCH_DFS=1`, `SIGWATCH_DFS_DEV=/dev/w1700k-sdr`, `SIGWATCH_DFS_FREQ=0` (`0` = auto-sweep 5 GHz UNII-2A/2C DFS channels), `SIGWATCH_DFS_DWELL=500`, `SIGWATCH_RULES=/tmp/w1700k-sigwatch-rules.jsonl`, `SIGWATCH_EXTRA=""`.

---

## 5. GNSS / GPS Viewer — WAAS, RTK & RF Jamming (`services/gps/`)

`w1700k-gpsd` (`w1700k-gpsview`, `GPSVIEW_ENABLE=0` at boot) connects to the onboard **Airoha AG3352Q** multi-constellation GNSS receiver (`/dev/ttyS2`, 921600 baud) without ever touching `/dev/w1700k-sdr`, so it can run alongside any radio service. It serves a live GNSS Web SPA on `http://10.77.0.1:57019/`, a raw TCP NMEA + binary RTCM3 stream on **`TCP :57020`** (for RTKLIB `strsvr` / `rtknavi` / `convbin`), and a clean local-only NMEA mirror on **`127.0.0.1:57021`** that `services/common/src/gps.c` automatically connects to so all on-unit sniffers keep receiving UTC time and fixes simultaneously.

### Features & Volatile Operating Modes

- **Live Telemetry SPA (`http://10.77.0.1:57019/`):** Fix/DOP/GST 1σ quality cards, polar constellation skyplot (GPS, GLONASS, Galileo, BeiDou, QZSS, SBAS/WAAS), per-PRN C/N0 bar chart, static position-averaging survey with scatter plot, interactive **Offline Geospatial Map & Track Export** card (live fix, survey mean, breadcrumb trail, IndexedDB `.geojson`/image basemap loader, one-click **GeoJSON** / **KML** export), RTCM3 message counter table, and live NMEA/PAIR console.
- **Operating Modes (Volatile RAM only — never writes flash / never sends `$PAIR513`):**
  - `waas` *(default)* — SBAS/WAAS differential corrections ON (`$PAIR410,1` + `$PAIR400,2`), RTCM3 OFF.
  - `standard` — Standalone GNSS, SBAS/RTCM3 OFF.
  - `rtk_msm4` / `rtk_msm7` / `rtk_base` — Enables AG3352Q binary RTCM3.2 raw pseudorange, carrier-phase, Doppler, and ephemeris output (`1074`/`1084`/`1094`/`1124`, `1077`/`1087`/`1097`/`1127`, `1005`/`1019`/`1020`/`1042`/`1046`) over `:57020` and direct browser `.rtcm3` capture download (`/api/rtcm/download`). Stopping `w1700k-gpsd` automatically restores `waas` mode.
- **RF Interference & L1 Jamming Monitor:**
  - Continuous **1 Hz L1 AGC gain telemetry** (`$PAIR357,1` → `$PAIRAGC`, 0–63 dB sparkline + floor/delta summary).
  - Live **12-tone Active Interference Cancellation (AIC)** toggle (`$PAIR074`/`$PAIR075`).
  - On-demand **10-sweep L1 Jamming Spectrum Scanner** (`$PAIR392` → `$PAIRJAM`, 200 bins × 20.5 kHz across ~4.10 MHz centered on 1575.42 MHz, plotted as current + peak-hold dB spectrum with automatic `$PAIR004` hot-start navigation recovery).
- **Full AG3352Q hardware, pinout, 1PPS, `$PAIR`, and RTK reference:** see [ag3352.md](ag3352.md).

### HTTP/SSE Endpoints & Configuration (`/etc/w1700k/gpsview.conf`)

- `GET /` — Embedded GNSS Viewer, RTK & RF Jamming SPA.
- `GET /api/status`, `GET /api/waterfall[?band=0..2&limit=N]`, `GET /events` (SSE), `GET /api/rtcm/download[?seconds=N]`, `POST /api/control` (`mode`, `rate_ms`, `aic`, `jam_scan`, `jam_continuous`, `jam_bands`, `jam_dwell_ms`, `jam_waterfall_clear`, `rtk_set_ref`, `rtk_reset`, `reset_survey`, `refresh_info`).
- Config keys (`gpsview.conf`): `GPSVIEW_ENABLE=0`, `GPSVIEW_LISTEN=""` (defaults to `0.0.0.0`), `GPSVIEW_PORT=57019`, `GPSVIEW_RAW_PORT=57020`, `GPSVIEW_NMEA_PORT=57021`, `GPSVIEW_DEV=/dev/ttyS2`, `GPSVIEW_BAUD=921600`, `GPSVIEW_MODE=waas`, `GPSVIEW_RATE_MS=1000`, `GPSVIEW_EXTRA=""`.

---

## 6. ExpressLRS & Meshtastic 2.4 GHz Sniffer (`services/elrs/`)

`w1700k-elrsd` passively monitors all **80 ExpressLRS 2.4 GHz ISM channels** (`2400.4–2479.4 MHz`, 1 MHz spacing, sync channel 40) simultaneously at **160 Msps** (`LO = 2437.9 MHz`) without requiring a binding phrase, and also decodes **2.4 GHz Meshtastic LoRa** (`meshtastic.{h,c}`) in `meshtastic` or `both` mode, serving a live dual-tab Web SPA and SSE JSON stream on `http://10.77.0.1:57013/`.

### Protocol & DSP Capabilities

- **Supported Air Rates (ELRS 3.x & 4.x):**
  - **LoRa (`812.5 kHz` BW, DDC to `1.625 Msps`):** `L500`, `L333`, `L250`, `L150`, `L100`, `L50` (SF5–SF8, CR 4/6 & 4/8, OTA4 8-byte & OTA8 13-byte).
  - **FLRC (`650 kbps` GMSK, DDC to `2.600 Msps`):** `F1000`, `F500`, `D500`, `D250` (32-bit sync word + shared K=7 Viterbi decoder).
  - **Gemini Dual-Band Offset:** Aware of `(ch + 40) % 80` simultaneous diversity channels.
- **Blind Link Discovery & FHSS Locking (`proto.c`):** Recovers CRC-14 initial state via affine GF(2) inversion and runs a 32k/128k FHSS LCG seed search across observed hop deltas to lock active transmitters automatically, then reassembles StubbornReceiver **CRSF** and **MAVLink** telemetry frames.
- **2.4 GHz Meshtastic LoRa Decoder (`meshtastic.{h,c}`, `T2-09`):**
  - **Presets (`--mesh-preset`):** Defaults to `AUTO` (automatic multi-preset demodulation: single wideband DDC extraction + 7-tap half-band 2:1 decimation `3.25 -> 1.625 -> 0.8125 Msps`, duration-gated trial across all 5 presets short-circuiting on first `0x2B` sync + CRC match, tagging every decoded packet/event/node with its concrete preset name). Also supports manual pinning to `LONG_FAST` (SF11 / 812.5 kHz), `SHORT_FAST` (SF7 / 812.5 kHz), `SHORT_TURBO` (SF7 / 1625 kHz), `MEDIUM_FAST` (SF9 / 812.5 kHz), or `LONG_MODERATE` (SF11 / 406.25 kHz), with automatic passband centering for off-grid `LORA_24` channels (e.g. `2406.90625 MHz`), sync word `0x2B` verification, explicit header checksum, diagonal deinterleaving, standard LoRa whitening, and LoRa CRC-16.
  - **Zero-Dep AES-128/256-CTR & Protobuf:** Expands the default public channel key `AQ==` (`d4f1bb3a20290759f0bcffabcf4e6901`) and accepts optional RAM-only base64 custom channel PSKs via `POST /api/meshtastic/psk` (never echoed in JSON or logged). Decodes `TEXT_MESSAGE_APP` (1, strict UTF-8 sanitized), `POSITION_APP` (3), `NODEINFO_APP` (4), and `TELEMETRY_APP` (67: device & environment metrics) into bounded 128-node / 128-message rings.
  - **Backpressure-Gated Modes (`--mode all|tlm|elrs|meshtastic|both`):** Defaults to `ELRS_MODE=tlm` (ELRS-only, zero Meshtastic overhead); `both` coexists ELRS + Meshtastic without shedding locked ELRS links.
- **Modern SX1280 RC Hop-Cadence Classifier (`rc_classifier.{h,c}`, `T2-16`):** Passively analyzes non-ELRS/non-Meshtastic 2.4 GHz SX1280-band bursts (`0.42–1.85 MHz` BW across 80 ch) by hop-rate cadence (`100–500 Hz`), burst duration (`0.38–2.65 ms`), occupied bandwidth (`detect.c` interpolated `-6 dB` width), modulation hint (`FLRC`/`GFSK` vs `LoRa`), and UL/DL slot symmetry to classify **TBS Tracer 2.4G** (`250 Hz` FLRC ~`1.3 MHz`), **ImmersionRC Ghost 2.4G** (`250/500 Hz` ~`812 kHz`), **FrSky ACCESS / Twin** (`100–200 Hz` ~`500–800 kHz`), and **FlySky AFHDS 3** (`200–400 Hz` ~`800–1200 kHz` duplex). Enforces a strict fixed-grid crystal-locked OLS/PLL confirmation gate (`>= 16` hops, `>= 20` under dense ambient clutter, `>= 6` distinct channels with `>= 5` non-BLE-adv, `>= 400 ms` sustained span, per-track RSSI/duration/BW consistency, BLE Ch 37/38/39 guards, adaptive Poisson background-rate fill gating, plus simultaneous broadband-splash & adjacent-skirt filtering) for zero false positives on live ambient 2.4 GHz Wi-Fi/BLE/BT clutter, and reuses `services/common/src/aoa.c` when dual-RX phase/IQ is available.
- **Custom Interleaver/Whitening Tables:** `--li-table FILE` (`ELRS_LI_TABLE`) accepts empirical SX1280 CR/LI bit-permutation and whitening tables.
- **Load Shedding (`--mode all|tlm|elrs|meshtastic|both`, `--shed-ms 400`):** Automatically sheds high-rate RC packets to telemetry + sync + ~3 RC/s trickle on locked links when queue lag exceeds `ELRS_SHED_MS`.

### HTTP/SSE Endpoints & Configuration (`/etc/w1700k/elrs.conf`)

- `GET /` — Embedded dual-tab ExpressLRS & Meshtastic 2.4 GHz SPA (ELRS link table & CRSF/MAVLink telemetry; Meshtastic live chat room, node telemetry table, RAM-only PSK input, and offline node map via inlined `w1700k_geo.js` with GeoJSON/KML export; strictly relative URLs and zero `innerHTML`).
- `GET /api/status` — Daemon state, RF/gain state, `proto_mode`, `mesh_preset`, GPS status, burst/packet counters, `rc_classified_links`, and active links.
- `GET /api/links` — Rollback-safe valid closed JSON snapshot of passively classified modern SX1280 RC links (`links[]`, `stats`, `truncated`), rendered in the SPA's **Classified RC Links (Encrypted / RF-Tracked)** table (`T2-16`).
- `GET /api/meshtastic` — Bounded JSON snapshot (`mode`, `preset`, `psk_custom`, `stats`, `nodes[]`, `messages[]`, `truncated`).
- `POST /api/meshtastic/psk` — Set (`{"psk":"<base64>"}`) or reset (`{"clear":true}` / `{"psk":""}`) runtime channel PSK in RAM without echoing secret bytes.
- `GET /events` — SSE JSON stream of decoded ELRS (`packet`, `lock`, `crsf`, `mavlink`) and Meshtastic (`meshtastic`) events.
- `POST /api/control` — Runtime `mode` (`all|tlm|elrs|meshtastic|both`), `mesh_preset`, `gain`, `filter_mhz`, `clear_links`, and `clear_meshtastic` controls (HTTP `400` on invalid values).
- Config keys (`elrs.conf`): `ELRS_ENABLE=0`, `ELRS_PORT=57013`, `ELRS_RATE=160`, `ELRS_LO=2437.9e6`, `ELRS_GAIN=auto`, `ELRS_NOISE_DBM=-95`, `ELRS_MODE=tlm`, `ELRS_SHED_MS=400`, `ELRS_WORKERS=3`, `ELRS_PUMP_CPU=1`, `ELRS_GPS=1`, `ELRS_GPS_CLOCK=1`, `ELRS_GPS_BAUD=921600`, `ELRS_LI_TABLE=""`, `ELRS_EXTRA=""`.

---

## 7. nRF24 / ESB / XN297 Sniffer (`services/esb/`)

`w1700k-esbd` monitors all **126 nRF24 channels** (`2400–2525 MHz`, 1 MHz spacing — ISM 0–83 plus above-ISM 84–125) simultaneously at **160 Msps** (`LO = 2462.5 MHz`, `320 MHz` analog filter). It demodulates GFSK at **2 Mbps, 1 Mbps, and 250 kbps**, serving PCAP-over-IP on `TCP@10.77.0.1:57014`, a local zero-TCP-overhead Unix socket at `/tmp/esb.sock`, and a live Web SPA on `http://10.77.0.1:57015/`.

### Real-Time ARM64 NEON DSP Pipeline

- **Wideband Burst Detector (`esb_detect.c`, `nice -10`):**
  - 256-pt radix-4/2 ARM64 NEON FFT (`625 kHz` bins, 4-term Blackman-Harris window, hoisted `len=8/16` twiddles) strided every 3 slices (`38.4 µs`/look, 26,042 looks/s) to sustain `slices_lost = 0` on one Cortex-A53 core.
  - Branchless NEON lower-quartile noise floor (`vrecpeq` reciprocal ratios), conjugate spectral coherence IQ mirror rejection, `n_active >= 3` reciprocal-mixing floor-lift compensation, Wi-Fi broadband suppression (keeping active narrowband bursts alive at `+6 dB` above Wi-Fi), and `3.0×` shoulder hysteresis collapsing spectral regrowth to the fractional-bin peak.
- **Multi-Worker DDC, Dual-RX MRC & Protocol Scanner (`esb_pipe.c`, `esb_ddc.c`, `esb_demod.c`, `esb_proto.c`, default `ESB_WORKERS=3` at `nice 0`):**
  - **Dual-RX Coherent MRC & 2-Channel Batching:** Live unit sessions default to `--dual-rx` (`ESB_DUAL_RX=1`, 2-path interleaved 160 Msps beats) with coherent Maximum Ratio Combining across RX0/RX1 (`--single-rx` / `ESB_DUAL_RX=0` disables dual-RX), adaptive single-path fast path on high-SNR bursts, and 2-channel shared-pass DDC batching (`ddc_fast`, `ddc_mrc`, `ddc_batched` counters in `/api/status`).
  - **Adaptive FHSS Hop-Follow (`--follow` / `--no-follow`, `ESB_FOLLOW=1`):** Dynamically focuses burst detection onto active confirmed channels while periodically probing the full 126-channel band (`tracking`, `tracked_channels` in `/api/status`).
  - **DDC:** Cached per-channel Q15 (`int16x8_t`) NEON fused 14-bit unpack + NCO mix + CIC-2 (`/10`) to 16.0 Msps, followed by a 32-tap symmetric Kaiser channel filter (`1.30 MHz`, `/2`) to exact **8.0 Msps** (exact `4 / 8 / 32` samples/symbol across 160, 80, and 40 Msps).
  - **Demodulator:** Single-pass NEON rational `atan2f` quadrature discriminator, spike-immune outlier-trimmed 2-means FSK rail-midpoint CFO estimator, and Gardner zero-crossing timing recovery (`gain 0.24`, `nbits < 32` guard) maintaining lock across crystal ppm drift and continuous multi-packet bursts.
  - **Protocol Scanner:** Pre-packed 8-phase byte-table CRC-16/CCITT (`0x1021`, init `0xFFFF`) and CRC-8 (`0x07`, init `0xFF`) supporting:
    - **Enhanced ShockBurst (ESB):** 3–5 byte address, 9-bit PCF (`len`, `PID`, `NO_ACK`), 0–32 byte payload, CRC-16 or CRC-8.
    - **Extended 9-bit / 257-bit Video ShockBurst (`esb9`, PCAP `flags=0x33`):** 5-byte address, 9-bit header (`MSB=1` + 8-bit `seq8`), 31-byte payload (`257` bits + CRC-16-CCITT), emitted losslessly as `payload_len=32` (`payload[0]=seq8`, `payload[1..31]=data`). Includes 48-bit known-address follow-on preamble recovery for back-to-back video bursts.
    - **Legacy ShockBurst:** No PCF, 0–32 byte payload and 0-byte ACKs (`ESB_LEGACY=1` by default), with 7-bit preamble-shift lookahead, 3-byte preamble-bleed suppression inside 5-byte bursts, and burst-end validation.
    - **XN297 / XN297-Enhanced:** 24-bit `0x71 0x0F 0x55` preamble, 42-byte descrambler, bit-reversed payloads, configurable `--xn297-crc-init` (`0xB5D2`) and `--xn297-xorout`.
    - **Toy / Micro-Drone RC Dissector (`esb_rc.{h,c}`, `T2-05`):** Strict checksum & range-verified passive decoding of **Bayang** (15 B, 8-bit sum, 10-bit AETR sticks, flip/RTH/headless/expert flags + `0xA2` Silverware VBat mV & LQI telemetry), **SymaX** (10 B, XOR+`0x55` checksum, signed-magnitude sticks, flip/video/picture/headless flags), **Hubsan H107** (16 B `0x20`, 8-bit two's-complement checksum, AETR + LED/flip), **CX-10 Green/Blue** (15 B `0x55`, 16-bit LE `1000..2000` sticks, rate/flip/headless), and **H8 Mini / H8-3D** (20 B `0x13`, `sum(9..18)` checksum, sticks + trims + flip/headless/RTH). Preserves `ESB_FILTER=320` wide default.
    - **FrSky ACCST D8/D16 + FlySky AFHDS 2A Plaintext GFSK & Telemetry (`rc_gfsk.{h,c}`, `T2-06`):** Reuses the already-extracted 8.0 Msps IQ burst with backpressure (`q_depth < 12`), duration, CFO (`±850 kHz`, covering off-grid `.5 MHz` channels), and deviation gating (zero ESB regressions):
      - **FlySky AFHDS 2A (`FLYSKY_AFHDS2A`):** A7105 500 kbps GFSK (`±186 kHz` dev, 2× CFO-centered decimation to 4.0 Msps), fixed 32-bit sync `0x5475C52A`, 37-byte payload + CRC-16 (`0x8005` / `0x1021`), parsing `0x58` 14-channel PWM µs sticks (`TX_ID`, `RX_ID`) and `0xAA` / `0xAC` i-BUS telemetry (Internal/External VBat, RSSI, Noise, SNR, Err%, Temp, RPM, Baro Alt, GPS lat/lon/alt/speed).
      - **FrSky ACCST D8 (`FRSKY_D8`):** CC2500 100 kbps 2-FSK (`±50 kHz` dev, 8× CFO-centered decimation to 1.0 Msps), sync `0xD391` (16/32-bit), TI CC2500 PN9 whitening (`x^9 + x^5 + 1`, init `0x1FF`), CC2500 CRC-16 (`0x8005` init `0xFFFF`), parsing `0x11` 8-channel 12-bit sticks and downlink A1/A2/RSSI + incremental `0x5E` Hub telemetry (VFAS, Curr, Baro Alt, GPS, Temp, RPM).
      - **FrSky ACCST D16 v1.x (`FRSKY_D16`):** CC2500 100 kbps 2-FSK (`±50 kHz` dev), sync `0xD391` / `0x2941`, CC2500 PN9 whitening, FrSkyX CRC-16 (`0x1189` / `0x1081`), parsing `0x1D` 8/16-channel 12-bit packed sticks (merging lower/upper channel banks) and `0x0E` downlink RSSI/RxBt + incremental `0x7E` S.Port telemetry (VFAS, Curr, Alt/Vario, GPS, Temp, RPM, RSSI). Toggleable via `--rc-gfsk` / `--no-rc-gfsk` and `POST /api/control {"rc_gfsk": true|false}`.
    - **Unified Multi-Protocol 2.4 GHz RC Engine (`rc_spektrum.{h,c}`, `rc_cc2500_ext.{h,c}`, `T2-07`):** Modular `rc_proto_ops` dispatch sharing the worker `rc_gfsk_scratch` buffer, `esb_detect` + `esb_ddc` + `esb_demod` pipeline, backpressure gate (`q_depth < 12`), and strict `>= 2` CRC-verified frame confirmation before surfacing in normalized `GET /api/rc` (`proto`, `tx_id`, `channels[]`, `rssi_dbm`, `lq`, `telemetry`, `aoa_deg`, `last_seen_ms`) or emitting non-blocking bounded-rate NDJSON `rc_link` events to `/tmp/w1700k-events.sock` (`--events-sock`):
      - **Spektrum DSM2 & DSMX (`dsm2`, `dsmx`):** CYRF6936 `1 Mchip/s` DSSS (2× decimation to 4.0 Msps, 4 samples/chip), blind 64-chip SOP + 32-chip/nibble 8DR PN correlation across all 5 public CYRF6936 PN rows, `mfg_id`-seeded CRC-16/0x1021 validation, 10-bit (DSM2) / 11-bit (DSMX) 6–12 ch stick decoding, and X-Bus/SRXL2 telemetry (Flight Log fades/frame losses/holds/RX-V, pack VBat/Curr/Temp/RPM, baro Alt/Vario, GPS). Independently toggleable via `--rc-dsss` / `--no-rc-dsss` and `POST /api/control {"rc_dsss": true|false}`.
      - **Graupner HoTT (`hott`), Futaba S-FHSS (`sfhss`) & T-FHSS (`tfhss`), Jeti Duplex EX (`jeti_ex`):** Shared 4× (2.0 Msps: HoTT `115.2 kbps` fractional-SPS Gardner & S-FHSS `125 kbps`) and 2× (4.0 Msps: T-FHSS & Jeti EX `250 kbps`) GFSK demodulation with 32-bit sync + CRC-16 (`0x8005`/`0x1021`) + authentic Jeti EX CRC-8 (`0x07`) and typed EX TLV records, decoding 8–16 ch sticks and VBat/Curr/Alt/Vario/Temp/RPM/LQ/GPS telemetry.
- **Ordering, Shadow Suppression & Priority Queue (`esb_track.c`, `esb_pipe.c`):**
  - Suppresses `s=1..19` preamble-shift shadows (including 1–2 bit RF-error variants while preserving byte-aligned sibling pipes) from device tables and PCAP/SSE streams.
  - Watermark-ordered reorder buffer (`REORDER_MAX = 2048`) guarantees strictly non-decreasing capture timestamps across parallel workers; 512-entry 4-way set-associative cache (`100 µs` window) deduplicates burst-split overlaps (`--max-burst-us 3200`, `~192 µs` overlap).
  - Two-tier priority burst queue (`q_hi` for productive confirmed channels with 30 s yield window and 2M-only fast path; `q_lo` for discovery with unconditional `<5%`-yield `dead_ch` 1-in-32 backoff, idle-hop `<1 ms` 1-in-4 throttle, `+9 dB` fresh-channel promotion, and top-24 active channel scan) keeps live video streams smooth even under heavy 2.4 GHz BLE/Wi-Fi traffic.

### Live Endpoints, Wireshark & Configuration (`/etc/w1700k/esb.conf`)

| Endpoint | Description |
| --- | --- |
| `http://10.77.0.1:57015/` | Web SPA: 126-channel heatmap, live **RC Sticks & Telemetry** dual-gimbal HUD with 16-channel PWM bargraph, protocol badges (`FRSKY_D8` / `FRSKY_D16` / `FLYSKY_AFHDS2A` / `DSM2` / `DSMX` / `HOTT` / `SFHSS` / `TFHSS` / `JETI_EX` / `Bayang` / `SymaX` / `Hubsan` / `CX-10` / `H8`) & VBat/RSSI/LQ/Alt/GPS telemetry pills, live 2-ch AoA Polar Bearing Rose with 0° boresight calibration, confirmed device table (with bearing & coherence), live toggles (`Payloads`, `XN297`, `Legacy`, `CRC-8`, `RC GFSK`, `RC DSSS`, `Gain`, `Filter`), pipeline counters |
| `TCP@10.77.0.1:57014` & `unix:///tmp/esb.sock` | Classic PCAP stream (`DLT_USER0 = 147`) with 18-byte ESB pseudo-header (`version`, `channel`, `addr_len`, `flags`, `pid`, `rssi`, `noise`, `rate_code`, `crc`, `payload_len`, `addr[5]`, `ext9`) + payload |
| `GET /api/status`, `GET /api/devices`, `GET /api/rc`, `POST /api/control`, `GET\|POST /api/aoa/calibrate`, `GET /events` | JSON status (including `aoa` calibration/estimate block, `rc_devices`/`rc` active micro-drone controllers, and passive `hid_audit` summary), device list, dedicated RC controller endpoint (`/api/rc`), SSE packet stream (annotated with `rc` stick/flag/VBat frames, AoA bearings, and passive `hid_unencrypted` / `mousejack_exposure` / `hid_vendor` flags), runtime toggles, and 0° boresight / antenna spacing (`d_mm`) calibration |

Load the bundled Wireshark dissector [`services/esb/tools/esb.lua`](../services/esb/tools/esb.lua):

```sh
wireshark -X lua_script:services/esb/tools/esb.lua -k -i TCP@10.77.0.1:57014
```

Config keys (`esb.conf`): `ESB_ENABLE=0`, `ESB_PORT=57014`, `ESB_PCAP_UNIX=/tmp/esb.sock`, `ESB_HTTP_PORT=57015`, `ESB_RATE=160`, `ESB_LO=2462.5e6`, `ESB_FILTER=320`, `ESB_CHANNELS=all`, `ESB_RATES=all`, `ESB_GAIN=auto`, `ESB_NOISE_DBM=-95`, `ESB_WORKERS=3`, `ESB_PUMP_CPU=1`, `ESB_DUAL_RX=1`, `ESB_FOLLOW=1`, `ESB_PAYLOADS=1`, `ESB_XN297=0`, `ESB_LEGACY=1`, `ESB_CRC8=0`, `ESB_GPS=1`, `ESB_GPS_BAUD=921600`, `ESB_GPS_CLOCK=1`.

---

## 8. ESB Video Transmitter Monitor (`services/esb-video/`)

`w1700k-esb-videod` is an optional, selectable companion service (disabled at boot, toggled from the Control Hub or `w1700k-esb-video start`) written in native C11 with zero external dependencies and an embedded zero-CDN HTML/JS/CSS SPA (`services/esb-video/web/index.html`). It connects locally to `w1700k-esbd` over `unix:///tmp/esb.sock` (eliminating kernel TCP overhead) and serves a live video wall and FHSS telemetry dashboard on `http://10.77.0.1:57017/`.

### Video Classification & 4:2:0 JPEG Reconstruction

- **Device Grouping & Confidence Scoring (`src/esbv_classifier.c`):** Coalesces 4-pipe `/38` sequential LSB address rotations (e.g., `56:95:a9:a9:cc..cf`), suppresses preamble-shift ghost aliases, detects bimodal RSSI peers, and scores transmitters on near-MTU payloads (`>= 24 B`), `NO_ACK` / raw ShockBurst framing, multi-channel FHSS hopping, high sustained packet rate, and video frame signatures, filtering out low-rate HID peripherals and isolated CRC collisions.
- **Dual-Anchor 4:2:0 JPEG Decoder (`src/esbv_jpeg.c`, `src/esbv_video.c`):**
  - Reconstructs `480×272` (17 MCU rows) YCbCr 4:2:0 JPEG streams from `1..254` sequenced `0x33` (and legacy 1-bit shifted `0x11`) packets and handles the `254 -> 1` TDM audio/control slot cleanly (`shortTDMFrame`, `wrapUnverified`, `pastExpectedEnd`).
  - Tracks dynamic per-frame DQT quantization changes and performs pure-C11 DCT-domain DQT transcoding on persisted clean rows (zero `libjpeg` dependency) so frames stay seamless across bitrate transitions and custom geometry/quality presets.
  - Uses adaptive `effMinRowBytes`, Annex K Huffman MCU validation, clean-row protection, and lossless bit-level MCU prefix splicing (`esbv_splice_mcus_420`) to prevent torn RF packets from overwriting already-decoded rows.
  - **Idle-Viewer Fast Path:** Skips JPEG stitching when 0 MJPEG viewers are connected, keeping a 3-frame `idlePending` ring that materializes lazily on demand when a viewer subscribes or fetches a snapshot.

### CLI Flags, API & Footprint

| Flag | Default | Description |
| --- | --- | --- |
| `-source` | `10.77.0.1:57014` | Upstream PCAP ESB source (`host:port` TCP or `unix:///path`; `w1700k-esb-video` defaults blank `ESB_VIDEO_SOURCE` to `/tmp/esb-mesh.sock` in mesh mode, else `unix:///tmp/esb.sock`) |
| `-listen` | `:8080` | HTTP listen address (`w1700k-esb-video` defaults blank `ESB_VIDEO_LISTEN` to `0.0.0.0:57017`) |
| `-status-file` | `""` | Periodic atomic JSON status file for `w1700k-hubd` |
| `-pcap-file` | `""` | Replay a local `.pcap` capture file offline |
| `-web-dir` | `""` | Serve SPA files from disk instead of the embedded `web/index.html` |
| `-min-payload`, `-min-packets`, `-min-confidence` | `24`, `5`, `50` | Heuristic classification thresholds |

**HTTP Endpoints:** `GET /api/health`, `GET /api/snapshot[?all=true]`, `GET /api/devices[?all=true]`, `GET /api/packets[?device_id=...&limit=100&all=true]`, `GET /api/stream[?all=true]` (SSE), `GET /api/video/mjpg?device_id=...` (MJPEG), `GET /api/video/frame.jpg?device_id=...` (JPEG snapshot), `POST /api/reset`.

> **Rootfs Footprint:** As a static stripped ARM64 musl C11 binary (~222 KiB uncompressed / ~80 KiB in zstd SquashFS, down from ~6.5 MiB Go + Angular), `w1700k-esb-videod` requires no Go, Node.js, or UPX build tools and leaves ample SquashFS headroom for automatic transactional OTA rollback on both W25N04KV and W25N04LV units.

---

## 9. DJI OcuSync DroneID Tracker (`services/droneid/`)

`w1700k-droneidd` passively captures and decodes DJI OcuSync RemoteID (DroneID) OFDM broadcasts on **2.4 GHz** (`DRONEID_BAND=0`, default `LO = 2442 MHz`) or **5.8 GHz** (`DRONEID_BAND=1`, default `LO = 5785 MHz`) at **160 Msps**, serving a live radar map & telemetry SPA on `http://10.77.0.1:57016/`.

### PHY, Turbo & DUML Pipeline

- **Burst Detector & Link Classifier (`did_detect.c`):** Detects 10 MHz / 550–750 µs OFDM DroneID frames and classifies passive RF state into `ambient`, `controller_only` (1.4–2 MHz narrowband FHSS C2 without an active aircraft downlink), or `linked` (wideband OFDM downlink / decoded DroneID).
- **DDC & OFDM Receiver (`did_ddc.c`, `did_ofdm.c`):** Extracts 10 MHz bursts to `15.36 Msps` baseband (`1024`-pt FFT, `15 kHz` subcarrier spacing, 600 active data subcarriers, 8- or 9-symbol frames), performs Zadoff-Chu timing/CFO synchronization (`ZC600` on symbol 4, `ZC147` on symbol 6), MRC channel equalization, and Gold descrambling (`c_init = 0x12345678`).
- **3GPP LTE Turbo Decoder (`did_turbo.c`):** Fast hard-decision systematic check followed by iterative max-log-MAP Turbo decoding (`K = 1408` bits, `f1 = 43`, `f2 = 88`, configurable `--turbo-iters 8`) per 3GPP TS 36.212.
- **DUML Parser (`did_duml.c`):** Validates CRC-16/KERMIT (`poly 0x1021`, init `0x3692`) over the 91-byte FlightRegInfo payload and extracts aircraft serial, product type, UUID, GPS lat/lon, MSL altitude, height above takeoff, N/E/U velocities, heading/yaw, motor/in-air/private-mode state flags, pilot/app coordinates, and takeoff/home coordinates.
- **Digital & Analog FPV RF Airspace Classifier (`fpv_links.{h,c}`, `T2-16`):** Passively fingerprints wideband FPV waveforms on Band 1 (`5.15–5.95 GHz`) and Band 0 (`2.40–2.484 GHz`) using 8-look averaged FFT spectra, spectral flatness/crest, time-domain PAPR, Raceband/5.8G channel alignment, and `1.4 MHz` FHSS C2 uplink pairing — honestly reporting `encrypted: true|false` without claiming decryption of encrypted video:
  - **DJI OcuSync O3 / O4** (`dji_o3_o4`, `encrypted: true`, `10/20/40 MHz` dynamic OFDM downlink + `1.4 MHz` FHSS C2 `duplex` pairing & live BW-adaptation tracking),
  - **Walksnail Avatar** (`walksnail`, `encrypted: true`, `10/20 MHz` digital FPV on Raceband/5.8G channels),
  - **HDZero** (`hdzero`, `encrypted: false`, continuous low-PAPR ~`18–20 MHz` / `27 MHz` carrier),
  - **Analog FPV** (`analog_fpv`, `encrypted: false`, continuous narrowband-core FM carrier),
  - **Unknown Digital** (`unknown_digital`, `encrypted: true`).
  - Reuses `services/common/src/aoa.c` (`aoa_deg`, `aoa_coherence`) when dual-RX is available and maintains a bounded rolling RSSI timeline (`<= 32` points per link).

### HTTP/SSE Endpoints & Configuration (`/etc/w1700k/droneid.conf`)

- `GET /` — Embedded interactive **Offline Geospatial Map** (aircraft/pilot/home markers, live flight trails, client-side `.geojson`/image basemap loader, one-click **GeoJSON** & Google Earth/ATAK **KML** export), **FPV Airspace Scope** (digital vs analog occupancy bar scope, BW-adaptation badges, uplink/downlink/duplex tags, RSSI sparklines, AoA compass arrow; zero `innerHTML`, zero CDNs), & aircraft telemetry SPA.
- `GET /api/status`, `GET /api/drones`, `GET /api/links` (rollback-safe valid closed JSON: `links[]`, `stats`, `truncated`), `GET /events` (SSE DroneID packets + `rf_links` updates), `POST /api/control` (live band/gain/filter/`clear_drones`/`clear_links` controls).
- Config keys (`droneid.conf`): `DRONEID_ENABLE=0`, `DRONEID_PORT=57016`, `DRONEID_BAND=auto` (auto-hops 2.4 & 5.8 GHz; set `0` for 2.4 GHz or `1` for 5.8 GHz), `DRONEID_RATE=160`, `DRONEID_LO` (blank = band default), `DRONEID_FILTER=320`, `DRONEID_GAIN=auto`, `DRONEID_NOISE_DBM=-95`, `DRONEID_ICFO_BINS=10`, `DRONEID_TURBO_ITERS=8`, `DRONEID_WORKERS=3`, `DRONEID_PUMP_CPU=1`, `DRONEID_GPS=1`, `DRONEID_GPS_BAUD=921600`, `DRONEID_GPS_CLOCK=1`.

---

## 10. On-Unit RF Spectrum & Waterfall Analyzer (`services/spectrum/`)

![On-Unit RF Spectrum Analyzer SPA](images/ui-spectrum.png)

`w1700k-specd` is a low-CPU, viewer-gated multi-band ICAP0 snapshot spectrum analyzer and scrolling waterfall SPA served directly from the unit on `http://10.77.0.1:57022/` over standard 1 GbE Ethernet.

### Capture, DSP & Viewer-Gated Operation

- **Multi-Band Snapshot Sweeper (`spec_capture.c`):** Captures locked-WM one-shot ICAP0 SYSRAM snapshots across selectable **2.4 GHz** (`2400–2496 MHz`, 160 Msps single step), **5 GHz** (`5150–5895 MHz`, 320 Msps stitched steps), and **6 GHz** (`5925–7125 MHz`, 320 Msps stitched steps) bands (up to 2048 contiguous path-0 samples per trigger across 2 SYSRAM pages, using 127-word packed CTL + `W1700K_SDR_READ_MEM` readback).
- **7-Level Performance Slider & Multi-Core Pipeline (`spec_dsp.c`, `main.c`):** Scales cleanly from Level **1 (Eco)** — the original low-CPU default (`256`-pt Hann FFT, `5 Hz`, `2×` avg, `154/300/300` bins, 1 core) — through **2 (Light)**, **3 (Balanced)**, **4 (Detailed)**, **5 (High)**, **6 (Ultra)**, up to Level **7 (Max)** (`2048`-pt FFT, `1200` bins/band, uncapped sweep rate, 4-core capture/DSP pipeline where Core 0 runs continuous back-to-back radio captures while Cores 1–3 concurrently compute per-frequency FFTs, stitching, quantization, and SSE broadcast).
- **GPU-Accelerated WebUI & Compact SSE (`/events?fmt=b64`):** Uses base64-encoded quantized frames (~64% smaller than JSON arrays), GPU `drawImage` waterfall scrolling with 1-row texture uploads, cached grid canvases, pixel-column max-hold decimation, and throttled DOM updates for smooth multi-band rendering. Plain `GET /events` remains JSON-array compatible.
- **Zero-CPU Idle Gating:** Automatically sleeps at ~0% CPU when no browser viewer is connected to `/events`, no audio listener is connected to `/api/audio/pcm`, and Mic Coordinator Production Mode is disabled, waking on demand when any opens.
- **Click-and-Listen Narrowband Audio Demodulator & RF Sonifier (`audio_demod.{h,c}`, `T2-03`):**
  - Taps the live IQ already captured by `w1700k-specd` with zero extra radio contention and 0% audio DSP overhead when disabled or when zero listeners are connected.
  - Multi-stage DSP chain supporting `20 / 40 / 80 / 160 / 320 Msps`: phase-continuous complex NCO (`f_off = freq_hz - lo_hz`, Nyquist-bounds checked), 3rd-order unsigned-wrap CIC decimator, 47-tap (`-63.6 dB`) Half-Band FIR (`ddc_taps.h`) to `200 kHz` IF, fractional resampler to `48,000 Hz`, and mode-specific demodulators: **`am`** (envelope + DC blocker), **`nbfm`** (±5 kHz polar discriminator + audio LPF + `0`/`50`/`75 µs` de-emphasis), **`wbfm`** (±75 kHz IF discriminator + `50`/`75 µs` de-emphasis), **`usb`** / **`lsb`** (127-tap Weaver SSB with `>55 dB` opposite-sideband rejection), **`cw`** (`700 Hz` BFO), and **`sonify`** (peak-stretched envelope RF pulse sonifier for radar PRIs, Wi-Fi beacons, and FHSS bursts), followed by fast-attack/slow-decay AGC and hysteresis-guarded smooth squelch.
  - Non-blocking per-listener bounded 64 KiB sample-aligned PCM ring buffers (max 4 concurrent listeners, drop-newest backpressure so slow clients never stall IQ sweeps or break 2-byte `int16_t` alignment).
  - Browser SPA draws an interactive bandpass bracket (`freq ± bw/2`) on the spectrum canvas (click to tune, Shift/Alt-click or **Click-Listen** toggle to tune & play) and streams `./api/audio/pcm` into a zero-CDN inline-Blob `AudioWorklet` with automatic `AudioBufferSourceNode` fallback for non-HTTPS LAN access (both direct `:57022` and Hub `/svc/spectrum/`).
- **2.4 & 5.8 GHz Wireless Audio / Lavalier RF Coordinator — Production Mode (`micmon.{h,c}`, `T2-20`):**
  - Zero-extra-daemon Production Mode inside `w1700k-specd` (0% CPU overhead when disabled via lock-free atomic gating; zero additional `/dev/w1700k-sdr` contention).
  - **Lav TX Fingerprinting:** Analyzes contiguous active bin clusters per sweep (bridging 1-bin OFDM DC nulls) and temporal cadence across 32-sweep rolling windows on **2.4 GHz ISM (`2400–2484 MHz`)** and **5.8 GHz ISM (`5725–5875 MHz`)** to track up to 32 active narrowband digital wireless microphone clusters (`0.8–3.0 MHz` occupied BW, steady/periodic cadence) while rejecting wideband `20–80 MHz` Wi-Fi OFDM channels and sporadic single-sweep BLE spikes.
  - **Wi-Fi / BLE Collision Heatmap & Clean-Channel Advisor:** Computes live duty cycle, wideband occupancy, noise floor, peak power, and collision probability across **2.4 GHz Wi-Fi Ch 1–13** (highlighting non-overlapping `1/6/11`) + **BLE Adv Ch 37/38/39** and **5.8 GHz UNII-3 Ch 149–165 + Upper ISM**, and scores non-overlapping candidate zones (`0..100`) on a 1 MHz occupancy grid to surface ranked **Clean Frequency Zones**.
  - **Pre-Dropout Early Warning:** Tracks per-mic rolling SNR, multipath fade depth (`max − min SNR`), and co-channel wideband Wi-Fi collision rate against configurable `snr_warn_db`, `fade_warn_db`, and `collision_warn_pct` thresholds, raising structured `warn` / `critical` alerts and optional local WebAudio `OscillatorNode` chimes (muted by default) in the **Mic Coordinator** SPA panel.

### HTTP/SSE/Audio/Micmon Endpoints & Configuration (`/etc/w1700k/spectrum.conf`)

- `GET /` — Embedded multi-band spectrum, waterfall, bandpass marker, click-and-listen WebAudio & **Mic Coordinator** SPA with live 1–7 performance slider.
- `GET /api/status`, `GET /events` (SSE), `POST /api/control` (live band selection, `perf` 1..7 profile, sweep `rate_hz` `0` max or `1..60`, `avg_blocks` `1|2|4`, `gain` / AGC, `paused`).
- `GET /api/audio` — Live narrowband audio demod state (`enabled`, `band`, `freq_mhz`, `offset_hz`, `mode`, `bw_hz`, `squelch_db`, `squelch_open`, `rssi_db`, `agc`, `deemph_us`, `gain`, `sample_rate`, `clients`, `frames_out`, `drops`).
- `POST /api/audio` — Atomically configure/enable/disable audio demodulator (`enabled`, `freq_mhz`, `mode`, `bw_hz`, `squelch_db`, `agc`, `deemph_us`, `gain`); strict validation returns HTTP `400` on invalid mode, NaN/Inf, malformed JSON, or OOB parameters.
- `GET /api/audio/pcm` — Continuous raw `audio/L16; rate=48000; channels=1` (`int16_t` little-endian mono, 960 samples = 20 ms/frame) stream compatible with direct `:57022` and Hub `/svc/spectrum/api/audio/pcm` proxying.
- `GET /api/micmon` — Rollback-safe JSON snapshot (`enabled`, `band`, `band_2g4`, `band_5g8`, `thresholds`, `wifi_channels[]`, `clean_zones[]`, `mics[]`, `alerts[]`, `stats`, `truncated`) guaranteed never to truncate mid-JSON.
- `POST /api/micmon` — Atomically enable/disable Production Mode, focus band (`2g4` | `5g8` | `both`), tune thresholds (`snr_warn_db` `3..50`, `fade_warn_db` `3..50`, `collision_warn_pct` `5..95`), or `reset: true`; strict validation returns HTTP `400` on invalid/NaN/OOB params without mutating state.
- Config keys (`spectrum.conf`): `SPECTRUM_ENABLE=0`, `SPECTRUM_LISTEN` (blank = `0.0.0.0`), `SPECTRUM_PORT=57022`, `SPECTRUM_BANDS=2g4` (`2g4`, `5g`, `6g`, comma-separated, `all`, or bitmask `1..7`), `SPECTRUM_PERF=1` (`1..7`), `SPECTRUM_RATE=5` (`0` = uncapped max or `1..60`, blank = profile default), `SPECTRUM_AVG=2` (`1`, `2`, or `4`, blank = profile default), `SPECTRUM_GAIN=agc` (or `LNA,LPF`), `SPECTRUM_EXTRA`.

---

## 11. Wi-Fi / OFDM Micro-Doppler Radar (`services/radar/`)

`w1700k-radard` turns ambient IEEE 802.11a/g/n/ac/ax/be Wi-Fi beacons across **2.4 GHz**, **5 GHz**, and **6 GHz** into a passive coherent micro-Doppler, motion, and vitals radar served directly from the unit on `http://10.77.0.1:57023/`.

### Coherent Dual-RX CSI, Detail (Vitals) & Range (Multi-AP) Modes

- **40->20 Msps NEON Half-Band Decimator & L-LTF CSI Extractor (`radar_csi.c`):** Streams dual-RX coherent 40 Msps raw IQ (`RADIO_STREAM_PATHS_TWO`), skips empty thermal-noise slices via a strided energy gate, detects IEEE 802.11 L-STF/L-LTF preambles synchronously across RX0 and RX1, decodes L-SIG + legacy Beacon MAC TA addresses (isolating fixed-steering Beacons from client-steered Data frames), and computes regularized coherent CSI ratio `H1 · conj(H0)` across all 52 active subcarriers so TX/RX LO phase noise and timing jitter cancel completely.
- **Condo-Hardened Irregular-Time DFT (`radar_doppler.c`):** Evaluates a direct irregular-time complex DFT (NUFFT) at exact packet timestamps with Hampel outlier downweighting, SNR-aware adaptive quiet floors, DC-skirt rejection, and sustained confirmation hysteresis (`STILL` / `MICRO` / `MOTION` / `ACTIVE`) plus signed radial Doppler velocity (`m/s`).
- **Detail Mode (`--mode detail`, default):** Locks onto the highest-quality local Beacon AP (or a user-clicked illuminator) for close-range micro-Doppler, 52-subcarrier CSI amplitude/phase plotting, and a coherent 104-channel PC1 vitals engine estimating **respiration** (`5.4–34.8 BPM` with a 5-second breath-hold gate) and **resting heart rate** (`48–118 BPM` high-pass `>0.75 Hz` PC1 while `STILL`).
- **Range Mode (`--mode range`):** Automatically selects up to 6 spatially diverse physical Beacon APs (deduplicating co-located multi-SSID VAPs by MAC/crystal CFO/phase), scores each corridor in parallel, fuses multi-AP coincidence (`QUIET`, `SECTOR (1/N APs)`, `LOCAL (M/N APs)`), and renders a live polar spatial phase map (`∠H1·H0*` angle, `1/SNR` radius).

### HTTP/SSE Endpoints & Configuration (`/etc/w1700k/radar.conf`)

- `GET /` — Embedded Micro-Doppler spectrogram, scrolling waterfall, motion timeline, compact 2-ch AoA bearing indicator with 0° boresight calibration, CSI / Spatial Map toggle, and detected illuminator table (with per-source bearing).
- `GET /api/status`, `GET /events` (10 Hz SSE `event: frame`, including `aoa_valid`, `bearing_deg`, `mirror_deg`, `mirror_ambiguous`, and per-source AoA fields), `POST /api/control` (live `band` `0|1|2`, `channel`, `sense_mode` `0` Detail / `1` Range, `csi_mode` `0|1|2`, `doppler_span_hz` `5..100`, `sensitivity` `0.25..4.0`, `target_source_id`, `gain_auto`/`lna`/`lpf`, `reset`), `GET|POST /api/aoa/calibrate` (per-band 0° boresight calibration, `d_mm` spacing, and atomic `/run/w1700k-aoa/cal.json` persistence).
- Config keys (`radar.conf`): `RADAR_ENABLE=0`, `RADAR_LISTEN` (blank = `0.0.0.0`), `RADAR_PORT=57023`, `RADAR_BAND=5g` (`2g4`, `5g`, `6g`), `RADAR_CHANNEL=36`, `RADAR_MODE=detail` (`detail` or `range`), `RADAR_DUAL_RX=1`, `RADAR_DOPPLER_SPAN=25`, `RADAR_SENSITIVITY=1.0`, `RADAR_GAIN=auto`, `RADAR_EXTRA`.

---

## 12. Full-Duplex 3-Band TX SDR (`services/tx/`, Opt-In `--with-tx`)

Included in unit images **only** when built with `--with-tx` (or `W1700K_TX=1`); completely omitted from the default receive-only image. Even when installed, `TX_ENABLE=0` keeps the daemon stopped on boot and `TX_MODE=loopback` keeps all external PAs/FEMs strictly OFF.

- **Binary & Firmware:** `services/tx/build.py` compiles the RV32 DSP TX kernel (`dsp_tx.bin`, 7.1 KiB) and WM `MEM_DMA` helper (`wm_helper.bin`, 980 B) into C headers and embeds them into a single static `w1700k-txd` binary (`/usr/sbin/w1700k-txd`) along with the pure-C11 RF metrology & loopback self-test engine (`services/tx/src/selftest.{h,c}`).
- **Service Wrapper & Config:** `/usr/sbin/w1700k-tx` (`start|stop|status|args|selftest|bench|autocal|vna|radar|relay|tx|bringup|serve`) and `/etc/w1700k/tx.conf` (`TX_ENABLE=0`, `TX_BAND=0`, `TX_MODE=loopback`, `TX_IQ_PORT=7701`, `TX_CTL_PORT=7702`).
- **Network API, Loopback Self-Test (`T3-06`) & Hub Tile:** `w1700k-tx start` stops any active RX service and runs a two-thread server: a dedicated TX IQ feeder thread on **TCP/UDP `:7701`** (raw `cs8` / `cs16` / `cf32` complex IQ stream, using `W1700K_SDR_STREAM_TX` + WM DMA bridge when available with seamless `CTL`+`MEM_DMA` fallback) and a dedicated JSON/HTTP control & RX thread on **TCP `:7702`** (`config`, `tone`, `gfsk`, `lora`, `rx_cap`, `selftest`, `status`, `stop`, plus HTTP/1.1 `GET /api/status`, `GET /api/selftest`, and `POST /api/selftest`). Both `w1700k-tx selftest [--band 0|1|2|all] [--json] [--synthetic]` and `/api/selftest` fail closed (CLI exit non-zero / HTTP `403 Forbidden`) unless `TX_MODE=loopback` and the `'LPBK'` WM guard (`ePA OFF`, `0 mW` external RF) are verified active. Host CI (`tools/loopback_selftest.py`) runs end-to-end offline synthetic checks (verifying `w1700k-esbd` and `w1700k-elrsd` decode 100% of captured loopback packets with 0 bit errors) or live `--with-tx` unit CI with JUnit XML reporting and automatic previous-service restoration. On `--with-tx` images, `w1700k-hubd` dynamically exposes a TX control tile with a prominent `INTERLOCK: LOOPBACK · ePA OFF (0 mW external)` badge and copyable SoapySDR arg string (completely hidden on RX-only images). `w1700k-tx stop` halts the daemon and disarms all 3 bands cleanly.
- Full hardware architecture, benchmarks (`17.78 Msps` DSP TX, `857 MB/s` MEM_DMA), closed-loop autocal, VNA, FMCW radar, and cross-band relay details are in [tx-sdr.md](tx-sdr.md).

---

## 13. Network Supervisor & Zero-DNS Discovery (`services/netd/`)

`w1700k-netd` is a single-thread `poll()` pure-C11 daemon launched from `/etc/inittab` (`::respawn:/usr/sbin/w1700k-netd`) that manages `eth1`, `eth2`, `lan3`, and `lan4` while keeping `eth0` (DSA CPU master) UP with no IP and pinning `airoha_eth` QDMA IRQs to CPU 0.

- **Per-Interface State Machine (`NET_MODE=auto|static|dhcp`):**
  - **`auto` (default, including legacy `network.conf` files without `NET_MODE`):** Waits for Netlink `IFF_LOWER_UP` (500 ms debounce), negotiates DHCPv4 at safe **MTU 1500** (`DHCPDISCOVER` with deterministic FNV-1a MAC jitter `0..2500 ms`), and if leased applies Option 26 MTU (or `1500` unless `EXPORT_MTU_FORCE=1`), installs a metric-ordered default route (`eth1=100`, `eth2=110`, `lan3=200`, `lan4=210`), updates `/run/resolv.conf` (symlinked from `/etc/resolv.conf`) atomically, and keeps `udhcpd` strictly OFF.
  - **ARP-Guarded Fallback (`FALLBACK_SERVER`):** When no DHCP server answers (e.g., direct laptop cable), runs 3 RFC 5227 ARP probes (`150 ms` apart). If clear, assigns the fallback static IP (`10.77.0.1/24` on `eth1`, `10.77.1.1/24` on `eth2`, `192.168.1.1/24` on `lan3`, `192.168.77.1/24` on `lan4`), raises `eth1`/`eth2` to `EXPORT_MTU` (`9216`), and starts scoped `udhcpd` (`300 s` lease, zero Option 3 router / zero Option 6 DNS, Option 60 `"w1700k-fallback:<mac>"`). If `.1` is already claimed on the wire, enters `CONFLICT_STATIC` (`.253` or `169.254.77.x`, `udhcpd` OFF).
  - **Two-Layer Rogue-DHCP Sentinel & Tie-Breaker:** While in `FALLBACK_SERVER`, a passive BPF raw socket (`udp src port 67`) plus exponential-backoff active probes (`15 s -> 30 s -> 60 s -> 120 s`) immediately kill `udhcpd` and switch to DHCP client whenever a real router appears; between two W1700Ks on an isolated switch, the lowest MAC stays server while the higher MAC takes a client lease.
  - **Dynamic Subnet-Overlap Guard:** Real `DHCP_LEASED` subnets always win over `FALLBACK_SERVER` subnets; overlapping fallback interfaces automatically shift to clean non-overlapping backup pools (`192.168.78.1/24`, etc.).
  - **Legacy `NET_MODE=static` & Anti-Brick Preservation:** Setting `NET_MODE=static` (or per-interface `EXPORT_MODE=static` / `MGMT_MODE=static`) pins exact legacy static + `udhcpd` behavior; `/usr/sbin/w1700k-network` also falls back to direct static configuration if `/usr/sbin/w1700k-netd` is absent. Both `w1700k-netd` and `w1700k-network` pass `brd +` to BusyBox `ip address replace` (for prefixes `<= /30`) so `IFA_BROADCAST` and local subnet broadcast routes are always installed.
- **Flexible Secondary Port Modes (`EXPORT2_ROLE` & `LAN4_ROLE`, `T2-17`):**
  - Backward-compatible with existing provisioned `network.conf` files (missing keys preserve exact `T0-09` defaults: `eth1` `10.77.0.1/24` MTU 9216, `eth2` `10.77.1.1/24` MTU 9216, `lan3` `192.168.1.1/24` MTU 1500, `lan4` `192.168.77.1/24` MTU 1500).
  - **`EXPORT2_ROLE=auto|off|mgmt|export|tap_passive`** (default `auto` on `eth2`):
    - `off`: leaves `eth2` admin-down (zero IP, zero `udhcpc`/`udhcpd`, zero mDNS/LLMNR).
    - `mgmt`: configures `eth2` as dedicated 10G/2.5G/1G management (MTU `1500`, DHCP-first + fallback `10.77.1.1/24`, higher default route priority metric `50` ahead of `eth1`/`lan3`, advertising mDNS/LLMNR), freeing `eth1` for dedicated jumbo `MTU 9216` raw IQ export.
    - `export`: configures `eth2` as a dedicated jumbo-frame (`EXPORT2_MTU=9216`) IQ export port (selectable via `SDR_IFACE=eth2`).
    - `tap_passive`: 100% L2-silent prep hook for `T2-21` (disables IPv6, flushes IPv4, sets `IFF_NOARP`, admin-UP, zero DHCP/ARP/mDNS/LLMNR/NetBIOS).
  - **`LAN4_ROLE=auto|off|mgmt|aux|bridge|tap_passive`** (default `auto` = `aux` on `lan4`):
    - `off` / `aux` / `mgmt` / `tap_passive` behave analogously at MTU `1500` (`192.168.77.1/24` fallback for `aux`/`mgmt`).
    - `bridge`: probes kernel `CONFIG_BRIDGE` support cleanly — creates `br-lan` joining `lan3`+`lan4` when supported, or gracefully degrades `lan4` back to `aux` and records `bridge_supported: false` + `warnings: ["bridge_unsupported"]` in `state.json` when absent without ever disturbing `eth1` or `lan3`.
- **Built-In RFC 6762 mDNS + RFC 4795 LLMNR (+ Opt-In RFC 1002 NetBIOS-NS):**
  - Answers permanent unique `w1700k-<id>.local` (`TTL=120 s`, last 4 hex of `eth1` MAC — zero serial leakage) and floating `w1700k.local` / `w1700k` (`TTL=20 s`, plus DNS-SD `_http._tcp.local` `:80` and `_ssh._tcp.local` `:22`) using `IP_PKTINFO` so each query receives the exact IPv4 address of the interface it arrived on, while strictly refusing to join multicast or transmit any mDNS/LLMNR/NetBIOS packet on `off`, `tap_passive`, or bridge-slave interfaces (`netd_mdns_iface_allowed()` in `mdns.c`).
  - Watches `/run/w1700k-mesh/leader.state` (`role=leader|follower`, `epoch`, `lease_valid=0|1`) so standalone units always answer `w1700k.local` while multi-unit clusters (`T3-01`) advertise it exclusively from the live leader with `Cache-Flush` takeover bursts and `TTL=0` Goodbye packets.
- **Runtime State:** Publishes `/run/w1700k-net/<iface>.env` (including `ROLE` and `CONFIG_MODE`) and `/run/w1700k-net/state.json` (including `bridge_supported`, `warnings`, and per-interface `role` / `config_mode`, surfaced in Control Hub `/api/services` `system.interfaces[]`, `network`, and `#hub-net` / `#nic-list` badges).

---

## 14. Multi-Unit Mesh Coordination & Federated Hub (`services/mesh/` + `services/hub/`)

`w1700k-meshd` is a single-thread `poll()` pure-C11 daemon launched via `/etc/inittab` (`::respawn:/usr/sbin/w1700k-mesh run`) that coordinates 1 to N W1700K units over LAN without opening `/dev/w1700k-sdr`:

- **Zero-Config LAN Auto-Linking & Opt-In HMAC-SHA256 PSK Mode:**
  - Broadcasts 160-byte beacons every `2 s` (and immediately upon new interface/DHCP lease arrival) across every active non-loopback LAN interface (`getifaddrs()`) using **three complementary LAN transports**: (1) per-interface UDP multicast (`239.77.0.1:57030`, `TTL=1`, leak-free `struct ip_mreqn` `imr_ifindex` membership management; `CONFIG_IP_MULTICAST=y` in `platform/linux/receiver.config`), (2) per-interface subnet directed broadcast via `sendmsg()` + `IP_PKTINFO`, and (3) per-interface limited broadcast (`255.255.255.255`) via `IP_PKTINFO` (guaranteeing leader negotiation across managed IGMP-snooping switches and legacy `CONFIG_IP_MULTICAST=n` kernels over rootfs-only OTA), plus optional unicast `MESH_PEERS` and discovered-peer unicast, deduplicated cleanly by the 64-packet sliding replay window (which resets on peer offline transitions at `lease_ms` so RTC-less daemon restarts reconnect immediately). Own advertised IP parses `/run/w1700k-net/state.json` cleanly, preferring `dhcp` leases and peer-matching subnets over `fallback`/`static` IPs and clearing `own_ip`/`leader_ip` on lease loss.
  - **Default `MESH_TRUST=open`:** Automatically discovers and links sibling W1700K units across all active disconnected (`10.77.x.x`), private DHCP LAN subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `100.64.0.0/10`), and any directly attached local LAN interface subnet with zero PSK configuration required, while still validating protocol magic/version, ignoring self-MAC/self-ID echoes, enforcing peer IP sanity (keeping real reachable UDP `src_ip` in both `open` and `paired` modes so fallback `advertise_ip` never breaks DHCP LAN unicast or `/peer/<id>/`, rejecting public/multicast/broadcast IPs and privileged non-HTTP ports like `:22`), and enforcing strict `/peer/<id>/` SSRF allowlisting.
  - **Opt-In `MESH_TRUST=paired` (Behind Hub/Config Selector):** Switchable live via the Control Hub **Mesh Trust Mode** selector (`POST /api/mesh/trust` with `{"trust":"open"|"paired"}`, persisted to `/run/w1700k-mesh/override.conf`) or statically in `/etc/w1700k/mesh.conf`. Enforces strict RFC 2104 **HMAC-SHA256** authentication (constant-time verify + 64-packet sliding replay window) using a 256-bit shared cluster key stored with `0600` permissions in `/run/w1700k-mesh/mesh.key` (seeded at boot only from existing `/run/w1700k-mesh/mesh.key` or read-only `/etc/w1700k/mesh.key`, or auto-generated via `/dev/urandom` — never touching `/durable` at boot, preserving the zero-boot-NAND `verify-storage` invariant). Switching `open -> paired` immediately drops unauthenticated open-linked peers; pairing controls (`POST /api/mesh/pair/token`, `POST /api/mesh/pair/join`, `POST /api/mesh/pair/clear`, plus explicit post-boot `w1700k-mesh save-key` / `w1700k-mesh load-key` for `/durable/w1700k/mesh.key` persistence and restore) are cleanly revealed when `Paired (PSK)` is selected, with zero raw PSK leakage in `/api/mesh/state`.
- **Deterministic Leader Election & Floating `w1700k.local` Failover:**
  - Elects deterministically by `(effective_priority, lowest_MAC)` across live paired peers (single-unit standalone mode elects self cleanly as epoch 1 leader with zero regressions).
  - Atomically writes `/run/w1700k-mesh/leader.state` (`role=leader|follower`, `lease_valid=1|0`, `epoch=<N>`, `alias=w1700k`) watched by `w1700k-netd` so the elected leader automatically claims `w1700k.local` / `w1700k` with 3× RFC 6762 `Cache-Flush` takeover bursts and emits 2× `TTL=0` Goodbye packets on graceful step-down (`POST /api/mesh/stepdown`).
- **RF Role Partitioning & End-to-End Same-Role Band Partitioning (`partition.{h,c}`, `/usr/sbin/w1700k-mesh-slice`, `T3-02`):**
  - Leader dispatches signed `ROLE_ASSIGN` control messages (`POST /api/mesh/role` or 1-click presets `counter-uas`, `dual-watch`, `survey`, `idle` via `POST /api/mesh/partition`) so each unit runs a distinct RF service while strictly respecting single `/dev/w1700k-sdr` ownership per unit.
  - When 2+ online paired units share a partitionable RX role (`esb`/`esb-video`, `droneid`, `fpv`, `sniffer`/`sigwatch`, `spectrum`, `elrs`, `auracast`, `ism`, `radar`), the leader deterministically partitions spectrum coverage sorted by `node_id` (preserving exact legacy 1-node defaults when standalone or when auto-partition is disabled via `POST /api/mesh/partition {"enabled":false}`):
    - **`esb` / `esb-video`:** 1 node -> legacy `wide` (`lo=2460 MHz, filter=320 MHz`); 2 nodes -> `ism 2400–2475 MHz` (`lo=2438, filter=80, ch 0..75`) + `oob 2465–2525 MHz` (`lo=2495, filter=80, ch 65..125`) with 10 MHz overlap guard; 3+ nodes -> equal non-blind sub-bands with 6 MHz overlap guards and tightest `40/80/160 MHz` filter.
    - **`droneid`:** 2+ nodes -> dedicated `2.4 GHz` (`band=0`) vs `5.8 GHz` (`band=1`), eliminating 4 s band-hopping blind time.
    - **`fpv`:** 2 nodes -> `5.8 GHz low` (`5333–5695 MHz`, `lo=5510`) vs `5.8 GHz high` (`5658–5945 MHz`, `lo=5806`) with 37 MHz overlap; 3+ nodes -> equal overlapping 5.8 GHz sub-ranges.
    - **`spectrum` / `sniffer` / `sigwatch`:** 2 nodes -> continuous `2.4 GHz` (`100%`) + `5+6 GHz`; 3+ nodes -> dedicated `2.4 GHz`, `5 GHz`, `6 GHz` (or equal 5/6 GHz sub-ranges).
    - **`elrs`:** 2 nodes -> `2400–2442 MHz` (`lo=2421, filter=80`) vs `2438–2483.5 MHz` (`lo=2461, filter=80`) with 4 MHz overlap.
    - **`auracast`:** 2+ nodes -> complementary valid BLE Primary Advertising channels: Slot 0 = `ch 38` (`2426 MHz`), Slot 1 = `ch 39` (`2480 MHz`), Slot 2 = `ch 37` (`2402 MHz`) so `--freq` and `--channel` stay strictly aligned with `ble_freq_to_channel()`.
    - **`ism`:** 2 nodes -> `2400–2444 MHz` (`lo=2422, filter=80`) vs `2438–2483.5 MHz` (`lo=2461, filter=80`) with 6 MHz overlap.
    - **`radar`:** Supports both `dual_band` (default: Slot 0 = `5 GHz ch 36`, Slot 1 = `2.4 GHz ch 6`, Slot 2 = `6 GHz ch 37`) and `multistatic` (all units locked to the same target band/channel for dual-vantage bistatic/multistatic observation, configurable via `POST /api/mesh/radar/mode` or `POST /api/mesh/partition` with `radar_mode`).
  - Zero-dependency POSIX helper `/usr/sbin/w1700k-mesh-slice <service>` extracts this node's own slice from `/run/w1700k-mesh/state.json` when `auto_partition=true` and `cluster_size >= 2`, wired into all 9 RX wrappers (`w1700k-{esb,droneid,fpv,sniffer,spectrum,elrs,radar,auracast,ism}`) while preserving 100% legacy standalone defaults and explicit `.conf` overrides (`*_MESH_PARTITION=0` or custom `.conf` values).
  - Exposed live in `GET /api/mesh/state` (`partitions[]`) and `GET /api/mesh/plan[?role=<svc>]`.
- **Leader Stream Merge/Dedup, Real-Time ESB Relay, Stitched Spectrum, Multi-Device SPA Views & Mesh Micro-Doppler Radar (`federate.{h,c}`, `trilat.{h,c}`, `coord.{h,c}`, `geoloc.{h,c}`):**
  - **ESB Real-Time Local+Peer Relay & Dedup (`GET`/`POST /api/mesh/esb`):** When `esb` is partitioned across 2+ paired nodes, `w1700k-meshd` connects non-blocking inside `poll()` to local `/tmp/esb.sock` (`--esb-in-sock`), forwards follower frames to the elected leader over compact 100-byte authenticated `W17E` UDP datagrams (enforcing mesh trust/HMAC-SHA256 policy), ingests local + peer packets through `federate.c`'s `(addr, channel, pid, crc, payload_hash)` 120 ms overlap dedup & strongest-RSSI filter, and exposes `/tmp/esb-mesh.sock` (`0600`, DLT_USER0 `147`, ONLY while actively relaying — never an empty dead socket) so `w1700k-esb-video` receives one seamless stitched feed. Exposes live `local_rx`, `peer_rx`, `dedup_dropped`, `relayed_out`, and `per_node_counts` on `/api/mesh/esb`.
  - **Leader SPA Multi-Device Merged Views:** When `cluster_size >= 2`, RX SPAs (`esb`, `esb-video`, `droneid`, `fpv`, `elrs`, `spectrum`, `sigwatch`) render a clean XSS-safe **Mesh Cluster** bar showing per-unit band slices and merge peer detections via Hub's `/peer/<node_id>/svc/<svc>/...` proxy (deduped by strongest RSSI with source `node_id` badges); hidden completely in standalone single-unit mode.
  - **Multi-Device Mesh Micro-Doppler Radar (`GET`/`POST /api/mesh/radar`, `POST /api/mesh/radar/mode`):** `w1700k-meshd` reads local `/run/w1700k-radar/status.json` (`--radar-status`, gated on `active_svc == "radar"` and fresh mtime) and exchanges 104-byte authenticated/anti-replay `W17R` micro-Doppler telemetry across paired nodes (`node_id`, `band`, `channel`, `state`, `doppler_hz`, `vel_mps`, `score`, `range_m`, `bearing_deg`, `aoa_conf`, `seq`), plus 64-byte `W17M` leader->follower mode sync. Computes cross-node motion correlation within `2.5 s` (`correlated_motion`, `corroborating_nodes`, `peak_score`, `peak_vel_mps`, `bands_active`) and 2+ node multistatic AoA triangulation (`target: {lat, lon, err_m, nodes_used}` via `geoloc.c`), rendered in the **Mesh Radar** panel of `services/radar/web/index.html` with a live `Dual-Band` / `Multistatic` toggle.
  - **Federated Tracks & 2D RSSI Trilateration (`GET`/`POST /api/mesh/tracks`, SSE `GET /api/mesh/events`):** Coalesces peer `SigWatch`/`DroneID`/`ESB`/`Sniffer` detections within `500 ms` across nodes with per-node RSSI/SNR bars and strongest receiver; computes damped Gauss-Newton 2D RSSI trilateration `(lat, lon, err_m, nodes_used)` when `>= 3` positioned nodes report non-collinear geometry.
  - **Stitched Tri-Band Spectrum (`GET`/`POST /api/mesh/spectrum`):** Merges per-node `2.4 / 5 / 6 GHz` spectrum slices into one unified leader canvas in the Control Hub.
  - **Cue-and-Track (`POST /api/mesh/cue`) & Thermal/Disconnect Failover (`GET`/`POST /api/mesh/policy`):** Dispatches healthy standby follower nodes on target cues (`fpv|droneid|elrs|esb|sniffer|spectrum`, tracked in `cues[]`), and monitors peer temperature (`> 85 °C` sustained, carried in wire beacons) and disconnects to emit deterministic `failover_events[]` (`recommended` by default; opt-in `auto_failover` migration).
- **Precision Multi-Unit Geolocation, RTK Coordination & Rolling Fleet OTA (`geoloc.{h,c}`, `tdoa.{h,c}`, `tools/fleet_ota.py`, `T3-03`):**
  - **Coherent 2-Ch AoA Cross-Bearing Triangulation (`POST /api/mesh/aoa`, `GET /api/mesh/geoloc`):** Evaluates all `2^N` front/back 180° ULA mirror hypotheses across `>= 2` observing nodes in local ENU meters (rejecting near-parallel `< 8°` rays and behind-range outliers) to eliminate 2-antenna mirror ambiguity and fuse into unified `GET /api/mesh/tracks`.
  - **Stock-HW Ambient Common-Beacon `GCC-PHAT` IQ TDOA (`POST /api/mesh/tdoa`):** Pure-C11 radix-2 FFT `GCC-PHAT` with parabolic sub-sample interpolation (carrier-phase invariant, zero 1PPS/PTP hardware mod required) calibrates unknown inter-node RF ADC clock offsets from a shared stationary reference beacon IQ cutout (pre-computed lags or bounded base64 `cs16`/`cf32` up to `4096` samples in the C API; HTTP `POST /api/mesh/tdoa` enforces a `128 KiB` body cap for compact bursts or pre-computed lags), enforces correlation peak-SNR and hyperbolic RMS quality gates, and solves 2D hyperbolic TDOA across `>= 3` nodes via multi-start damped Gauss-Newton.
  - **Multi-Node RTK Base→Rover Coordination (`GET`/`POST /api/mesh/rtk`):** Designates a GPS-equipped unit as `rtk_base` (`<base_ip>:57020` RTCM3) and publishes live baseline distances (`m`) for follower `rtk_msm7` rovers.
  - **Zero-Downtime Sequential Rolling Fleet OTA (`GET /api/mesh/ota`, `tools/fleet_ota.py`):** Orders upgrades strictly followers-first, leader-last (`leader_last: true`), supports per-node provisioned scratch/image paths (`--node-scratch IP_OR_ID=DIR`, `{ip}`/`{node_id}` templates, or per-node `<scratch>/<ip|node_id>` subdirectories), and enforces a **hard fail-closed pre-stage credential safety gate** across all nodes before staging node 1 (comparing each target unit's live `/.lower/root/.ssh/authorized_keys` / `/root/.ssh/authorized_keys` and `/etc/w1700k/network.conf` SHA-256 against the SquashFS image's baked-in files, aborting on any mismatch or symlink). Stages via `tools/sandbox_deploy.py push --ip <ip> --scratch <dir> --no-reboot`, waits for kernel `boot_id` change after reboot and leader cluster rejoin (`>= 1` online peer in multi-node clusters), verifies read-only `/dev/ubi0_3` SHA-256 + fail-closed `/usr/sbin/verify-storage` (`W1700K_STORAGE_READY`, `erase_completed=0`, `program_completed=0`) before `system-update confirm`, and aborts immediately on any failure.
- **Federated Control Hub & Single-Origin Reverse Proxy (`services/hub/`):**
  - `w1700k-hubd` includes a non-blocking `poll()` reverse proxy (supporting HTTP + streaming SSE) for `/svc/<id>/*` (local SPAs on `127.0.0.1:<spa_port>`), `/api/mesh/*` (allowlisted local `w1700k-meshd` API endpoints on `127.0.0.1:57024`), and `/peer/<node_id>/*` / `/node/<node_id>/svc/<svc_id>/*` (strictly allowlisted against `paired && online` peers in `/run/w1700k-mesh/state.json`, blocking unpaired/offline targets, path traversal, and nested peer recursion for zero SSRF).
  - Follower units serve `GET /cluster` as `302 Found` to the live leader IP and render a Fleet Leader link banner; the Hub UI caches peer IPs in `sessionStorage` to guide seamless reconnection across leader failover.

---

## 15. Declarative Package Management & Selective Service Packaging

As the service suite grows, operators can choose exact subsets of optional services to stay comfortably under the **7,618,560 B** NAND rootfs UBI cap and the **5,500,000 B (~5.25 MiB)** W25N04LV automatic OTA rollback threshold without breaking existing default builds.

- **Catalog (`services/manifest.json`):** Declares every implemented package (`base`, `hub`, `netd`, `mesh`, `sdr`, `sniffer`, `sigwatch`, `gps`, `elrs`, `esb`, `esb-video`, `droneid`, `spectrum`, `radar`, `ddcd`, `fpvd`, `wfb`, `auracast`, `tap`, `ism`, opt-in `tx`), including `required`, `default_selected`, `radio_owner`, `ports`, `binaries`, `overlay_files`, `inittab_entries`, `depends_on`, `recommends`, `conflicts_with`, and `est_squashfs_bytes`.
- **Built-in Profiles:** `minimal` (`base`, `hub`, `netd`, `sdr`), `default` (standard RX suite including `mesh`, `ddcd`, `fpvd`), `counter-uas`, `ism-esb`, `rf-survey`, `fpv`, `audio`, `netops`, and `full` (all RX + opt-in `tx`, requires `--with-tx`).
- **Package Manager (`tools/pkg_manager.py`):** Resolves transitive dependencies (e.g., selecting `sigwatch` auto-adds `sniffer`; selecting `esb-video` auto-adds `esb`), protects required packages (`base`, `hub`, `netd`), measures dynamic compressed sizes from built binaries when present, and prunes unselected optional binaries/scripts/configs/`inittab` lines while stamping `/etc/w1700k/packages.json` and refusing to remove core OS, Dropbear SSH, `authorized_keys`, `network.conf`, `w1700k-netd`, or `system-update` files.

```sh
# Inspect catalog, profiles, and projected SquashFS budget (including dynamic binary sizes):
uv run build.py --list-packages
uv run tools/sandbox_deploy.py packages list --include-planned
uv run tools/sandbox_deploy.py packages budget --profile counter-uas

# Selective Buildroot / build.py build (all existing flags unchanged):
uv run build.py --profile counter-uas sdr rootfs images
uv run build.py --packages sniffer,sigwatch,gps --exclude-packages radar sdr rootfs images

# Selective sandbox build & SquashFS repack (all 4 pre-flash safety gates remain enforced):
uv run tools/sandbox_deploy.py build --profile ism-esb
uv run tools/sandbox_deploy.py pack --profile ism-esb --prune-unselected
```

---

## 16. Building & Offline Replay on Host

Every service builds natively on the host for offline IQ/PCAP replay and testing:

```sh
# Build host binaries for RX services (add `tx` or `--with-tx` for w1700k-txd):
uv run build.py sniffer sigwatch gps spectrum radar elrs esb esb-video droneid hub netd mesh ddc fpv wfb auracast tap ism
uv run build.py tx

# Replay raw MT7996 14-bit (default), --ci16 (sdr-recv), or --cf32 captures:
services/sniffer/build/host/w1700k-sniffd --replay capture.ci16 --ci16 --rate 160 --lo 2442e6 --write out.pcapng
services/elrs/build/host/w1700k-elrsd --replay capture.ci16 --ci16 --rate 160 --lo 2437.9e6
services/esb/build/host/w1700k-esbd --replay capture.ci16 --ci16 --rate 160 --lo 2462.5e6 --legacy --write out.pcap
services/esb-video/build/host/w1700k-esb-videod -pcap-file out.pcap -listen :57017
services/radar/build/host/w1700k-radard --replay capture_20m.cf32 --replay-dual --band 5g --channel 36 --mode detail
services/droneid/build/host/w1700k-droneidd --replay capture.ci16 --ci16 --rate 160 --lo 2442e6
```

To build static ARM64 unit binaries and pack them into `rootfs.squashfs`:

```sh
uv run build.py sdr rootfs images             # RX-only image (default, no TX)
uv run build.py sdr rootfs images --with-tx   # full-duplex image including w1700k-txd / w1700k-tx
```
