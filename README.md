# W1700K SDR

Turns a Gemtek W1700K / W1700K2 (or XR1710G) Wi-Fi 7 router into a tri-band wideband SDR and standalone RF/GNSS sensor. Its MediaTek MT7996 radio (2.4, 5, and 6 GHz) runs our own open-source RISC-V firmware (no MediaTek firmware blobs loaded) to capture raw 14-bit IQ at up to **320 Msps**, while the Airoha AN7581 quad-core Cortex-A53 SoC either streams IQ over **1–10 GbE** to a host or runs on-unit protocol decoders, counter-surveillance (with the onboard EFR32MG21 BLE radio), and GNSS/RTK/L1-jamming telemetry (AG3352Q). Receive-only by default, with an opt-in `--with-tx` build path for 3-band arbitrary-IQ transmit (disabled at boot, non-radiating loopback default).

![The 2.4 GHz band live: spectrum and waterfall](docs/images/live-2g4.gif)

*The entire 2.4 GHz band at 320 Msps, live, with decimation roll-off flattening enabled: 262,144-point FFT over every sample at 100 spectra/s.*

---

## Credit

This project was built with AI (Gemini Neon) on the [foundation](https://github.com/h0m3us3r/w1700k-sdr) provided by h0m3us3r.

---

## Features

- **Open-Source MT7996 Tri-Band SDR Firmware:** No MediaTek firmware blobs loaded; receive-only by default, capturing 14-bit complex IQ at **40 / 80 / 160 / 320 Msps** across **2.4 GHz (MT7976)**, **5 GHz**, and **6 GHz (two MT7977s)** (`~2.08–2.75 GHz` and `4.65–7.58 GHz`), plus coherent 2-channel RX (`2 × 160 Msps`) and on-chip RISC-V DSP spectrum occupancy (`w1700k occupancy`).
- **Always-On Control Hub, Multi-Unit Mesh & Plug-and-Play Networking (`http://w1700k.local/` or `http://10.77.0.1/`):** Single-page dashboard with 5-second aggregate/per-core CPU monitoring, an **all-interfaces NIC status strip** (`eth1`, `eth2`, `lan3`, `lan4`, internal `eth0` DSA master, and any extra NICs with live link speed `10G`/`5G`/`2.5G`/`1G`/`down`, duplex, MTU, IPv4, active port `role`/`config_mode` badges, and `netd` state — zero MAC exposure), a header **Identify** button & device dropdown (listing every mesh unit by runtime serial and IP and blinking its front status LED alternating red/blue for 60 s via `POST /api/identify` and `/peer/<node_id>/api/identify` -> `/run/w1700k-led/identify`), live fleet mesh pills, exclusive MT7996 radio handoff, GPS & EFR32 BLE hardware power/boot switches, single-origin reverse proxy (`/svc/<id>/` & SSRF-allowlisted `/peer/<node_id>/`), and one-click service/fleet role partitioning. Supervised by `w1700k-netd` (DHCP-client-first with ARP-guarded static + `udhcpd` fallback, flexible `EXPORT2_ROLE` / `LAN4_ROLE` port modes `auto`/`off`/`mgmt`/`export`/`aux`/`bridge`/`tap_passive` with graceful `CONFIG_BRIDGE` fallback, MTU 1500 LAN safety, Rogue-DHCP Sentinel, `0.0.0.0` service binds, and mDNS/LLMNR `w1700k.local` / `w1700k` responder) and `w1700k-meshd` (zero-config multi-transport LAN discovery — per-interface UDP multicast + subnet directed broadcast + `255.255.255.255` limited broadcast via `IP_PKTINFO` so leader negotiation works across `CONFIG_IP_MULTICAST=n/y` kernels and IGMP-snooping DHCP switches — auto-linking siblings by default across disconnected, private DHCP, and local interface subnets, opt-in HMAC-SHA256 PSK mode behind a Hub/config selector, deterministic leader election + floating `w1700k.local` failover, runtime unit serial propagation, and multi-unit RF role partitioning).
- **Tri-Band 802.11 Wi-Fi Sniffer (`TCP@10.77.0.1:57012`):** Simultaneous all-13-channel 2.4 GHz wideband IQ demodulation (802.11b/g/n) merged with 5 GHz (25 ch) and 6 GHz (15 PSC) hardware MAC management sweeping into a live GPS-tagged **pcapng** stream (PPI + Kismet GPS options) for Wireshark and Kismet.
- **Counter-Surveillance, Airspace Explorer, BLE Sensor Wall, Offline Map & Passive Posture Auditor — SigWatch (`http://10.77.0.1:57018/`):** Fuses tri-band 802.11 management/data/control frames from `w1700k-sniffd` (`:57012`) with strictly passive **EFR32MG21 BLE** scanning (`/dev/ttyS1`, zero `SCAN_REQ` TX) and Band-0 WF4 DFS/RDD radar monitoring to detect ALPR/Flock/Raven sensors, LE/Axon beacons, Ray-Ban Meta smart glasses, AirTag/FindMy/DULT trackers, ASTM F3411 Drone Remote ID, skimmers, RF attacks, and custom watchlists/allowlists. Includes a **Live Tri-Band Wi-Fi Airspace Explorer** (`GET /api/airspace`, `airspace.{h,c}`, zero radio contention) with interactive 2.4/5/6 GHz channel heatmap (`mgmt`/`data`/`ctrl` rates + 16 s history), rate-limited scrolling Probe/SSID ticker, and `ToDS`/`FromDS` Client ↔ AP traffic graph; a **Live BLE Neighborhood IoT & Environmental Sensor Wall** (`GET /api/sensors`, `ble_sensors.{h,c}`, zero MT7996 radio contention) passively decoding unencrypted **BTHome v2** (`0xFCD2`), **RuuviTag RAWv2/RAWv1** (`0x0499`), **Govee H5075/H5102** (`0xEC88`/`0x0001`), **Xiaomi ATC1441/PVVX** (`0x181A`), and **BLE TPMS** (`0xFBB0`/`0x00AC`/`0x0100`) broadcasts with per-sensor sparklines; an **Offline Geospatial Map & GIS Export** tab (`w1700k_geo.js`: zero-CDN pan/zoom Mercator/Equirectangular canvas with client-side IndexedDB `.geojson`/image basemap loader and one-click **GeoJSON**, Google Earth/ATAK **KML**, and `WigleWifi-1.4` **WigleCSV** exports); plus a **100% passive Wireless Security Posture & Evil-Twin Auditor** (`GET /api/audit`, `GET /api/snapshot`) classifying `OPEN` / `WEP` / `WPA1/TKIP` / `WPA2` / `WPA3-Transition` / `WPA3-SAE` / `OWE` + 802.11w PMF, multi-factor spoofed-MAC Evil-Twin anomaly detection (`EVIL_TWIN`), passive ESB HID / MouseJack exposure summary, and one-click redacted JSON/CSV export.
- **GNSS / GPS Viewer — WAAS, RTK, Offline Map & L1 Jamming (`http://10.77.0.1:57019/`):** Live **Airoha AG3352Q** telemetry SPA (polar skyplot, C/N0 bars, DOP/GST 1σ, static position-averaging survey, interactive **Offline Geospatial Map** with breadcrumb track + one-click **GeoJSON** / **KML** export), default volatile WAAS/SBAS, live **RTK RTCM3** MSM4/MSM7/Base streaming (`TCP :57020`) & browser `.rtcm3` capture download, simultaneous local clean NMEA mirror (`127.0.0.1:57021`) for all sniffers, **1 Hz L1 RF AGC** telemetry, **12-tone AIC** toggle, and an on-demand **10-sweep L1 Jamming Spectrum Scanner**.
- **ExpressLRS & Meshtastic 2.4 GHz Passive Tracker (`http://10.77.0.1:57013/`):** Monitors all 80 ISM channels simultaneously for ExpressLRS (LoRa `L50–L500` & FLRC `F500/F1000/D250/D500`) without a binding phrase (locking FHSS seeds and decoding CRSF/MAVLink telemetry), **Meshtastic 2.4 GHz LoRa** (`LONG_FAST`, `SHORT_FAST`, `SHORT_TURBO`, `MEDIUM_FAST`, `LONG_MODERATE`, sync `0x2B`, AES-128/256-CTR with default `AQ==` or RAM-only custom PSK, `TEXT_MESSAGE` chat room, `NODEINFO`, `TELEMETRY`, and `POSITION` offline node map with GeoJSON/KML export), and passive **Modern SX1280 RC Hop-Cadence Classification** (`rc_classifier.{h,c}`, `T2-16`, `GET /api/links`: passively identifies TBS Tracer 2.4G, ImmersionRC Ghost 2.4G, FrSky ACCESS/Twin, and FlySky AFHDS 3 with strict `>= 16` crystal-locked hops / `>= 6` ch / `>= 400 ms` confirmation, physical consistency & adaptive Poisson clutter gating, and optional dual-RX AoA).
- **nRF24 / ESB / XN297 Sniffer, Unified Multi-Protocol 2.4 GHz RC Engine & Live Video Monitor (`:57014`, `:57015`, `:57017`):** 126-channel 2.4 GHz dual-RX GFSK/DSSS (100k/115.2k/125k/250k/500k/1M/2M) sniffer with Wireshark dissector (`esb.lua`), live **Toy / Micro-Drone RC Dissector** (`Bayang` + `0xA2` VBat telemetry, `SymaX`, `Hubsan H107`, `CX-10`, `H8 Mini/3D`), **FrSky ACCST D8/D16 + FlySky AFHDS 2A** blind wideband GFSK & S.Port / Hub / i-BUS telemetry decoder (`rc_gfsk.{h,c}`), and **Unified Multi-Protocol 2.4 GHz RC Engine** (`T2-07`: **Spektrum DSM2/DSMX** CYRF6936 `1 Mchip/s` DSSS blind 64-chip SOP/PN correlator + 10/11-bit sticks & X-Bus/SRXL2 Flight Log/VBat/Alt/GPS telemetry in `rc_spektrum.{h,c}`, plus **Graupner HoTT**, **Futaba S-FHSS/T-FHSS**, and **Jeti Duplex EX** in `rc_cc2500_ext.{h,c}`) with strict `>= 2` CRC-verified frame confirmation, normalized `GET /api/rc` + SSE + non-blocking `/tmp/w1700k-events.sock` SigWatch fusion, virtual dual-gimbal stick HUD, 16-channel PWM bargraph, live coherent 2-channel AoA Polar Bearing Rose & 0° boresight calibration (`POST /api/aoa/calibrate`), plus an optional native C11 **ESB Video Monitor** reconstructing live 4:2:0 JPEG video walls and FHSS telemetry over `unix:///tmp/esb.sock`.
- **DJI OcuSync DroneID & Digital FPV Airspace Tracker (`http://10.77.0.1:57016/`):** Passive 2.4 GHz / 5.8 GHz auto-hopping OFDM + 3GPP LTE Turbo RemoteID decoder with interactive **Offline Geospatial Map** (aircraft/pilot/home markers, live flight trails, client-side `.geojson`/image basemap loader, GeoJSON/KML export) and passive **FPV Airspace Scope** (`fpv_links.{h,c}`, `T2-16`, `GET /api/links` + SSE `rf_links`: classifies encrypted DJI O3/O4 10/20/40 MHz + 1.4 MHz C2 duplex, Walksnail Avatar, unencrypted HDZero 20/27 MHz, and Analog FPV with BW-adaptation badges, rolling RSSI timelines, and optional dual-RX AoA).
- **On-Unit RF Spectrum, Waterfall, Audio Demod & Wireless Mic Coordinator (`http://10.77.0.1:57022/`):** Viewer-gated, low-CPU multi-band ICAP0 snapshot sweeper across 2.4, 5, and 6 GHz with 7-level performance slider (Eco to 4-core Max), Wi-Fi channel guides, peak hold, occupancy %, live **Click-and-Listen Waterfall Audio Demodulator & RF Sonifier** (`AM`, `NBFM`, `WBFM`, `USB`, `LSB`, `CW`, `Sonify` -> 48 kHz mono PCM via `./api/audio/pcm` & WebAudio `AudioWorklet` / `AudioBufferSourceNode` fallback), an integrated **2.4 & 5.8 GHz Wireless Audio / Lavalier RF Coordinator** Production Mode (`micmon.{h,c}`, `GET`/`POST /api/micmon`: narrowband lav TX fingerprinting vs wideband Wi-Fi OFDM & sporadic BLE rejection, 2.4G Ch 1–13 / BLE 37–39 & 5.8G Ch 149–165 collision heatmap, ranked Clean-Channel Advisor, pre-dropout multipath fade / co-channel Wi-Fi collision alerting with opt-in local WebAudio chime), and ~0% idle CPU when disabled with no browser or listener connected.
- **Wi-Fi / OFDM Micro-Doppler Radar (`http://10.77.0.1:57023/`):** Passive 2.4 / 5 / 6 GHz coherent dual-RX 52-subcarrier L-LTF CSI radar with signed radial velocity, per-illuminator 2-channel AoA bearing & 0° boresight calibration (`POST /api/aoa/calibrate`), condo-hardened NUFFT + Hampel motion detection, **Detail** mode (close micro-motion, PC1 respiration & resting heart rate), and **Range** mode (multi-AP spatial diversity & coincidence map).
- **Host Wideband SDR Suite & Optional Full-Duplex TX (`--with-tx`):** Adaptive 1 / 2.5 / 5 / 10 GbE IQ streaming (`w1700k-stream`, `w1700k-spectrum`, `sdr-recv`, SoapySDR `driver=w1700k`), read-only SSH hardware diagnostics (`tools/hardware_report.py`), transactional SSH OTA updates with rollback & paperclip SSH key management, plus an opt-in `--with-tx` 3-band arbitrary-IQ TX service (boot-disabled, non-radiating loopback default) with a **Closed-Loop On-Die Loopback RF Self-Test Harness (`T3-06`)** (`w1700k-tx selftest`, `GET`/`POST /api/selftest`, and `tools/loopback_selftest.py` gated strictly on the `'LPBK'` ePA-OFF safety interlock; 0 B default RX-only impact).

---

## Documentation

All project documentation is centralized under [`docs/`](docs/):

| Guide | What it covers |
| --- | --- |
| [**Quickstart**](docs/quickstart.md) | End-to-end build, first-time install (Linux/macOS/Windows), SSH OTA updates, Control Hub, and Wideband IQ capture |
| [**Architecture**](docs/architecture.md) | Hardware (AN7581 + MT7996 + MT7976/7977), bring-up, 1 GiB DMA ring, 10 GbE data path, control mailbox, and service coexistence |
| [**Unified SDR Streaming & DDC**](docs/sdr-streaming.md) | 3-tier SDR model (`libiio`, `soapyremote`, `wideband`), WebUI ↔ SSH/CLI shared state & conflict protection, and interleaved DDC |
| [**On-Unit Services**](docs/services.md) | Complete reference for all on-unit daemons (`hub`, `netd`, `mesh`, `sniffer`, `sigwatch`, `gpsview`, `elrs`, `esb`, `esb-video`, `droneid`, `spectrum`, `radar`, `ddc`, `soapyremote`, `fpv`, `wfb`, `auracast`, `tap`, `ism`, optional `tx`) and `services/common/` |
| [**AG3352 GNSS, RTK & RF Jamming**](docs/ag3352.md) | Airoha AG3352Q datasheet pinout, 1PPS hardware audit, `$PAIR` command set, WAAS/RTK/PPK RTCM3 streaming, 1 Hz AGC, AIC, and L1 Jamming scanner |
| [**Full-Duplex 3-Band TX SDR**](docs/tx-sdr.md) | Opt-in `--with-tx` arbitrary-IQ TX architecture across 2.4 / 5 / 6 GHz (up to 17.78 Msps on the 3 DSP cores), loopback autocal, VNA, FMCW radar, relay, and `:7701`/`:7702` streaming API |
| [**Wi-Fi Silicon Offload & Optimization**](docs/wifi-silicon-offload.md) | All-channel wardriving NEON/DSP optimizations, Hybrid HW-MAC + Wideband ICAP (Approach #1), zero-PLL subband switching (Approach #2), and DSP/NPU roadmap |
| [**AN7581 8-Core NPU Q15 DDC Coprocessor**](docs/npu-ddc.md) | Opt-in bare-metal RV32IMAC Q15 NCO + 7/15/47-tap half-band DDC firmware (`firmware/npu/`), lock-free DRAM ring ABI, `0x1e900000..0x1ebfffff` A53 hazard guards, DRAM bandwidth math, and bit-exact CPU Q15 fallback |
| [**Authorized Lab Compliance & Dual-Boot `mt76`/`hostapd` Recipe**](platform/lab-ap/README.md) | Host-side shielded-chamber FCC/ETSI DFS radar & adjacent-channel blocker IQ/SigMF generator (`tools/lab_compliance.py`) with fail-closed `>= 30 dB` attenuation interlocks, plus separate dual-boot/RAM-boot `mt76`/`hostapd` lab AP overlay (`platform/lab-ap/`, 0 B SDR rootfs delta) |
| [**Host Tools & Utilities**](docs/host-tools.md) | `host/bin/w1700k`, `w1700k-stream`, `w1700k-spectrum`, `sdr-recv`, SoapySDR (`driver=w1700k`), `tools/hardware_report.py`, RTL8159 5 GbE USB adapter, and DSP tools |
| [**Platform, Firmware & Provisioning**](docs/platform-and-firmware.md) | `build.py`, Buildroot/Linux/U-Boot, NAND/BMT layout, OTA root & dual-loader updates, paperclip SSH key, `w1700k_sdr` driver, MT7996 firmware, and `include/hw/` registers |
| [**Front LED**](docs/led.md) | Animated status LED legend and paperclip reset-button feedback |
| [**BLE/Zigbee & GPS**](docs/ble-zigbee-and-gps.md) | Enabling and forwarding the onboard EFR32MG21 radio and AG3352 GNSS receiver |
| [**Gemtek XR1710G**](docs/boards/xr1710g.md) | Board-specific notes and hardware measurements for the XR1710G variant |
| [**Agentic Coding Best Practices**](docs/agent-best-practices.md) | Engineering standards, CI & build-process gates, RF/DSP/silicon hard rules, live profiling, and multi-agent workflow (summary in [`AGENTS.md`](AGENTS.md)) |
| [**Roadmap**](docs/roadmap.md) | Firmware reverse-engineering milestones, open items, and release checklist |

---

## Capabilities

| Capability | Summary |
| --- | --- |
| **Sample Rates** | 40, 80, 160, or 320 Msps of 14-bit complex IQ on every band (plus `640/2` on 6 GHz), independent of LO and analog filter |
| **Bands & Tuning** | 2.4 GHz (MT7976), 5 GHz & 6 GHz (two MT7977s); continuous LO tuning (~2.08–2.75 GHz and 4.65–7.58 GHz), mid-stream retune (~1 ms) and band switch |
| **Coherent Dual-Channel & AoA** | Chains 0 and 1 sampled simultaneously up to 2 × 160 Msps (`w1700k start --channels 2`), with phase-preserving retune, automated phase alignment, and shared 2-channel Angle-of-Arrival engine (`services/common/src/aoa.c`) with per-band boresight calibration & front/back mirror reporting |
| **Front End & DSP** | AGC or manual LNA/LPF gain; 20–320 MHz analog filter; on-chip MT7996 DSP core 0 spectrum occupancy (`w1700k occupancy`) beside a live stream |
| **Adaptive Link Packing** | Automatic packing to fit 10, 5, 2.5, or 1 Gbit/s Ethernet (and optional 1500-byte MTU fragmentation) |
| **Host Suite** | `w1700k-stream` (shared memory, zero-phase roll-off flattening, optional `--decimate 1..32` & `--offset-hz` FIR DDC), `w1700k-spectrum` (browser FFT/waterfall + live controls), `sdr-recv` (raw + GPS-tagged SigMF v1.x export), SoapySDR (`driver=w1700k`) |
| **On-Unit Services & Hub** | Always-on Control Hub (`http://10.77.0.1/` with 5 s CPU meter) managing Multi-Unit Mesh, Tri-Band 802.11 Wi-Fi, Counter-Surveillance (`SigWatch`), GNSS/GPS Viewer (WAAS/RTK/L1 Jamming), ExpressLRS 2.4 GHz, nRF24/ESB/XN297, ESB 4:2:0 JPEG Video Monitor, DJI OcuSync DroneID, On-Unit RF Spectrum Analyzer, Wi-Fi Micro-Doppler Radar, 1 GbE 4-VFO DDC Exporter, Analog & WFB-ng FPV Video, BLE Audio / Auracast BIS+LC3, Passive L2 Tap, 2.4 GHz BLE + 802.15.4 ISM Sniffer, and Wideband SDR streaming |
| **Full-Duplex TX (`--with-tx`)** | Opt-in build path (`uv run build.py --with-tx`): arbitrary-IQ TX on 2.4 / 5 / 6 GHz via the 3 × 640 MHz DSP cores (up to 17.78 Msps), disabled at boot (`TX_ENABLE=0`) and defaulting to non-radiating on-die loopback (`TX_MODE=loopback`, ePA OFF) |
| **Onboard Peripherals** | AG3352Q GNSS receiver (feeds UTC time, GPS coordinates, WAAS/RTK RTCM3 & L1 RF AGC/Jamming via `w1700k-gpsview`, sniffers, or host `pty`) and EFR32MG21 BLE/Zigbee/Thread radio (passive BLE scanning in `SigWatch` or host `pty`) — both hardware-off at boot until explicitly enabled |

### Adaptive Link Packing

| Link | 14-bit Lossless (Zero-Copy) | Reduced on Unit |
| --- | --- | --- |
| **10 Gbit/s** | 320 Msps (`half` 28-bit), 160 Msps (`raw`) | — |
| **5 Gbit/s** (e.g. RTL8159 USB) | 160 Msps (`full` 28-bit, 4.5 Gbit/s), 80 Msps (`raw`) | 320 Msps `split` 14-bit (4.6 Gbit/s, radio + SoC) |
| **2.5 Gbit/s** | 80 Msps (`full`), 40 Msps (`raw`) | 160 Msps (`14`-bit) |
| **1 Gbit/s** | — | 80 Msps (`8`-bit), 40 Msps (`16`-bit) |

Details on packings, non-jumbo links (`export.piece: 1456`), and RTL8159 5 GbE USB tuning are in [docs/host-tools.md](docs/host-tools.md).

---

## On-Unit Services & Control Hub

The unit demodulates directly from the 160 Msps DMA ring on its Cortex-A53 cores (1 GbE is plenty). The **Control Hub** (`w1700k-hubd`) stays permanently available at `http://10.77.0.1/` without touching `/dev/w1700k-sdr`, reports 5-second aggregate/per-core CPU load, and coordinates exclusive radio ownership across services:

| Service | Endpoint / Port | Unit CLI | Description |
| --- | --- | --- | --- |
| **Control Hub** | `http://w1700k.local/` or `http://10.77.0.1/`, opt-in `ctld :7703` | `w1700k-hub` | Service launcher, **Patrol Mode** single-radio mission scheduler with sticky dwell (`counter-uas`, `ism-audit`, `full-sweep`), Fleet Mesh panel, `/work/captures/` RAM burst recorder (512 MiB cap, zero NAND wear), opt-in authenticated TCP JSON-line RF control socket (`ctld :7703`, disabled unless a `0600` bearer token exists), single-origin `/svc/<id>/` & `/peer/<id>/` reverse proxy, network pill, 5 s CPU meter, GPS & EFR32 BLE controls, and radio release (`Stop All`) |
| **Network Supervisor** | `mDNS :5353`, `LLMNR :5355`, `/run/w1700k-net/state.json` | `w1700k-netd` | DHCP-client-first + ARP-guarded static/`udhcpd` fallback on `eth1`/`eth2`/`lan3`/`lan4`, flexible `EXPORT2_ROLE`/`LAN4_ROLE` port modes (`mgmt`, `export`, `off`, `bridge`, `tap_passive`), Rogue-DHCP Sentinel, and floating `w1700k.local` / `w1700k` discovery |
| **Multi-Unit Mesh** | `UDP 239.77.0.1:57030`, `127.0.0.1:57024`, `/run/w1700k-mesh/` | `w1700k-mesh` | Default `open` LAN sibling auto-linking, opt-in HMAC-SHA256 PSK mode (`POST /api/mesh/trust`; zero-NAND boot), deterministic leader election (`w1700k.local` failover), **automatic same-role band partitioning** (`esb`/`spectrum`/`sniffer`/`droneid`), leader ESB merge/dedup (`/api/mesh/esb` + `/tmp/esb-mesh.sock`), federated tracks + RSSI trilateration, **2-ch AoA cross-bearing triangulation** (2^N 180° mirror resolution, `/api/mesh/aoa`), **stock-HW Ambient Common-Beacon `GCC-PHAT` IQ TDOA** (`/api/mesh/tdoa`, `/api/mesh/geoloc`), **RTK Base→Rover coordination** (`/api/mesh/rtk`), **Rolling Fleet OTA** (`/api/mesh/ota` + `tools/fleet_ota.py`), stitched spectrum, Cue-and-Track, and thermal/disconnect failover |
| **802.11 Wi-Fi Sniffer** | `TCP@10.77.0.1:57012` | `w1700k-sniffer` | Active at boot; simultaneous 2.4 GHz wideband IQ (Ch 1–13) + 5/6 GHz HW MAC sweep pcapng stream (PPI/radiotap + GPS) |
| **Counter-Surveillance (SigWatch)** | `http://10.77.0.1:57018/` | `w1700k-sigwatch` | Companion to `sniffer` + passive EFR32MG21 BLE + WF4 DFS: ALPR/Flock, LE/Axon, smart glasses, AirTag/DULT, Drone Remote ID, skimmers, **100% passive Wi-Fi Security Posture & Evil-Twin Auditor**, & custom rules |
| **GNSS / GPS Viewer** | `http://10.77.0.1:57019/`, `TCP :57020`, `127.0.0.1:57021` | `w1700k-gpsview` | Independent of MT7996: AG3352Q skyplot, survey, WAAS/SBAS, RTK RTCM3 streaming/download, NMEA mirror, 1 Hz AGC, AIC & L1 Jamming scanner |
| **ExpressLRS & Meshtastic 2.4 GHz** | `http://10.77.0.1:57013/` | `w1700k-elrs` | Passive 80-ch ELRS LoRa/FLRC FHSS tracker (CRSF/MAVLink) + 2.4 GHz Meshtastic LoRa chat, node telemetry & offline map (`w1700k_geo.js`) |
| **nRF24 / ESB / XN297** | `TCP@10.77.0.1:57014`, `http://10.77.0.1:57015/` | `w1700k-esb` | 126-ch 2.4 GHz GFSK (100k–2M) & 1 Mchip/s DSSS ESB, Legacy, 257-bit video, XN297 & RC sniffer, PCAP + `unix:///tmp/esb.sock` + SPA |
| **ESB Video Monitor** | `http://10.77.0.1:57017/` | `w1700k-esb-video` | Optional companion to `esb`: live 4:2:0 JPEG video wall & FHSS telemetry over `unix:///tmp/esb.sock` |
| **DJI OcuSync DroneID** | `http://10.77.0.1:57016/` | `w1700k-droneid` | Passive 2.4 / 5.8 GHz OcuSync OFDM/Turbo RemoteID tracker + radar SPA |
| **RF Spectrum Analyzer** | `http://10.77.0.1:57022/` | `w1700k-spectrum` | Viewer-gated 2.4 / 5 / 6 GHz ICAP0 snapshot sweeper, waterfall, peak hold, channel guides & click-and-listen audio demodulator (`AM`/`NBFM`/`WBFM`/`USB`/`LSB`/`CW`/`Sonify`) |
| **Wi-Fi Micro-Doppler Radar** | `http://10.77.0.1:57023/` | `w1700k-radar` | Passive 2.4 / 5 / 6 GHz dual-RX OFDM CSI micro-Doppler, Detail PC1 vitals & Range multi-AP spatial sensing SPA |
| **1 GbE Narrowband DDC Exporter** | `http://10.77.0.1:57025/`, `TCP :57026–57029`, `rtl_tcp :1234`, `iiod :30431` | `w1700k-ddc` | 4 independent digitally-tuned narrowband VFOs (`1.25–20 Msps` `CS16`/`CF32`/`CU8` TCP/UDP), `rtl_tcp`, and pure-C11 `libiio` / PlutoSDR-compatible IIOD (`:30431`) over 1 GbE |
| **Analog 5.8 / 2.4 GHz FPV Video** | `http://10.77.0.1:57030/` | `w1700k-fpv` | Live 5.8 GHz (48 ch: Raceband/FatShark/Boscam/Lowband) & 2.4 GHz (16 ch) analog NTSC/PAL FM video decoder with dual-RX diversity, 64-ch H-sync auto-scanner, **4-Channel Simultaneous 160 Msps Raceband Mosaic (`R1–R4`, `R5–R8`, or custom `<= 128 MHz` quad -> 2×2 `640×480` MJPEG)** & DOM-only SPA |
| **OpenIPC / WFB-ng 5.8 GHz HD FPV** *(optional `fpv`/`full` profile)* | `http://10.77.0.1:57031/` | `w1700k-wfb` | Zero-contention companion to `sniffer` (`:57012`): GF(2^8) Cauchy RS FEC erasure recovery, optional RFC 7539 ChaCha20-Poly1305 AEAD, RTP/Annex-B H.264/H.265 depacketizer & browser `WebCodecs` GPU live player (`/ws/video`) |
| **BLE Audio / Auracast BIS + LC3** *(optional `audio`/`full` profile)* | `http://10.77.0.1:57032/` | `w1700k-auracast` | 2.4 GHz BLE 5.x Extended Advertising (`BAAS`/`BASE`/`BIGInfo`), opt-in AES-128-CCM `Broadcast_Code` decryption, pure-C LC3+PLC decoder & muted-by-default WebAudio live `s16le` PCM player (`/api/audio/pcm`) |
| **Inline 1G/10G L2 Network Tap & LAN Recon** *(optional `netops`/`full` profile)* | `http://10.77.0.1:57033/` | `w1700k-tap` | Strictly passive `AF_PACKET` (`ETH_P_ALL`) tap with zero TX & zero `/dev/w1700k-sdr` contention: `/work/captures/tap/` bounded RAM PCAPng ring, LLDP/CDP/802.1Q/802.1ad topology, ARP (+ spoof detection), DHCP, DNS/mDNS & TLS ClientHello JA4 fingerprinting |
| **2.4 GHz Multi-Protocol ISM Sniffer** *(optional `ism-esb`/`full` profile)* | `http://10.77.0.1:57034/`, `TCP :57035` | `w1700k-ism` | Simultaneous 160 Msps 40-ch BLE 1M/2M (Adv 37–39 + Data 0–36 via `CONNECT_IND` & manual AA) + 16-ch IEEE 802.15.4 Zigbee/Thread/Matter O-QPSK DSSS sniffer with Dual-LinkType PCAPng (`DLT 256` + `DLT 195`) & passive security audit SPA |
| **Wideband SDR Stream** | `UDP 10.77.0.10:7700` | `w1700k-sdr` | Launches 40–320 Msps IQ export for `w1700k-stream`, `w1700k-spectrum`, `sdr-recv`, and SoapySDR |
| **Full-Duplex TX SDR** *(opt-in `--with-tx`)* | `TCP/UDP :7701`, `TCP :7702` | `w1700k-tx` | Off at boot (`TX_ENABLE=0`), loopback ePA OFF default; 3-band arbitrary-IQ TX, `autocal`, `vna`, `radar`, `relay`, `serve` |

Full DSP, API, configuration, and replay details are in [docs/services.md](docs/services.md).

---

## Web UI Screenshots

All embedded web interfaces run directly on the unit with zero external CDN dependencies (screenshots below use synthetic demonstration data):

### Control Hub (`http://10.77.0.1/`)

![W1700K Control Hub](docs/images/ui-hub.png)

### GNSS / GPS Viewer — WAAS, RTK & RF Jamming (`http://10.77.0.1:57019/`)

![GNSS / GPS Viewer SPA](docs/images/ui-gps.png)

### Counter-Surveillance — SigWatch (`http://10.77.0.1:57018/`)

![Counter-Surveillance SigWatch SPA](docs/images/ui-sigwatch.png)

### ExpressLRS 2.4 GHz Passive Tracker (`http://10.77.0.1:57013/`)

![ExpressLRS 2.4 GHz Tracker SPA](docs/images/ui-elrs.png)

### nRF24 / ESB / XN297 126-Channel Sniffer (`http://10.77.0.1:57015/`)

![nRF24 / ESB / XN297 Sniffer SPA](docs/images/ui-esb.png)

### ESB 2.4 GHz Video Transmitter Monitor (`http://10.77.0.1:57017/`)

![ESB Video Transmitter Monitor SPA](docs/images/ui-esb-video.png)

### DJI OcuSync DroneID Tracker (`http://10.77.0.1:57016/`)

![DJI OcuSync DroneID Tracker SPA](docs/images/ui-droneid.png)

### On-Unit RF Spectrum & Waterfall Analyzer (`http://10.77.0.1:57022/`)

![On-Unit RF Spectrum Analyzer SPA](docs/images/ui-spectrum.png)

---

## Front Status LED

| | Pattern | Meaning |
| --- | --- | --- |
| <img src="docs/images/led/start.svg" width="48" height="20" alt="rainbow start"> | Rainbow once out of dark | Booted; software controls LED |
| <img src="docs/images/led/no-link.svg" width="48" height="20" alt="yellow breathing"> | Yellow, breathing | No link on `eth1` (or negotiating) |
| <img src="docs/images/led/idle.svg" width="48" height="20" alt="white brightening"> | White, brightening -> steady | Reachable and linked; radio idle/loading |
| <img src="docs/images/led/ready.svg" width="48" height="20" alt="green"> | Green, steady | Radio loaded and tuned |
| <img src="docs/images/led/rates.svg" width="48" height="20" alt="cyan blue magenta"> | Cyan / blue / magenta | Streaming at 40 / 80 / 160 Msps |
| <img src="docs/images/led/rainbow.svg" width="48" height="20" alt="rainbow"> | Rainbow (6 s cycle) | Streaming at 320 Msps |
| <img src="docs/images/led/steady.svg" width="48" height="20" alt="steady"> | … steady / <img src="docs/images/led/breathing.svg" width="48" height="20" alt="breathing"> breathing | Lossless / reduced packing |
| <img src="docs/images/led/warning.svg" width="48" height="20" alt="yellow blinking"> | Yellow / <img src="docs/images/led/fault.svg" width="48" height="20" alt="red blinking"> Red, blinking | Synth unlocked / stream fault |

See [docs/led.md](docs/led.md) for the complete legend and paperclip reset-button LED states.

---

## Repository Structure

```text
.
├── build.py                     # Unified PEP 723 build orchestrator (native Linux or Docker/Podman)
├── docs/                        # Centralized project documentation (all guides & hardware notes)
├── services/                    # On-unit user-space C11 daemons (cross-compiled to aarch64 musl)
│   ├── manifest.json            #   Declarative package catalog, dependencies, profiles & SquashFS estimates
│   ├── common/                  #   Shared radio, GPS, socket server, Viterbi, kissfft & minmea
│   ├── hub/                     #   w1700k-hubd (Control Hub + Fleet UI + reverse proxy) & w1700k-sdrd
│   ├── netd/                    #   w1700k-netd (DHCP-first + fallback supervisor + mDNS/LLMNR responder)
│   ├── mesh/                    #   w1700k-meshd (LAN discovery, HMAC-SHA256 pairing, leader election, role partitioning)
│   ├── sniffer/                 #   w1700k-sniffd (Tri-band 802.11 Wi-Fi sniffer)
│   ├── sigwatch/                #   w1700k-sigwatchd (Wi-Fi + passive EFR32 BLE counter-surveillance)
│   ├── gps/                     #   w1700k-gpsd (AG3352Q GNSS, WAAS/RTK RTCM3 & L1 RF Jamming SPA)
│   ├── elrs/                    #   w1700k-elrsd (ExpressLRS 2.4 GHz LoRa/FLRC sniffer)
│   ├── esb/                     #   w1700k-esbd (126-ch nRF24/ESB/XN297 sniffer + tools/esb.lua)
│   ├── esb-video/               #   w1700k-esb-videod (Native C11 ESB 4:2:0 JPEG video monitor + SPA)
│   ├── droneid/                 #   w1700k-droneidd (DJI OcuSync 2.4/5.8 GHz DroneID tracker)
│   ├── spectrum/                #   w1700k-specd (On-unit 2.4/5/6 GHz RF Spectrum & Waterfall SPA)
│   ├── radar/                   #   w1700k-radard (Wi-Fi/OFDM Micro-Doppler Radar, Detail vitals & Range multi-AP SPA)
│   ├── ddc/                     #   w1700k-ddcd (1 GbE 4-VFO narrowband DDC & rtl_tcp exporter)
│   ├── fpv/                     #   w1700k-fpvd (Analog 5.8/2.4 GHz NTSC/PAL FPV live video decoder & 64-ch scanner)
│   ├── wfb/                     #   w1700k-wfbd (WFB-ng / OpenIPC passive H.264/H.265 video receiver)
│   ├── auracast/                #   w1700k-auracastd (BLE Audio / Auracast BIS + AES-CCM + LC3 audio receiver)
│   ├── tap/                     #   w1700k-tapd (Passive Ethernet TAP / PCAPNG capture daemon)
│   ├── ism/                     #   w1700k-ismd (2.4 GHz wideband BLE 1M/2M + IEEE 802.15.4 Zigbee/Thread sniffer)
│   └── tx/                      #   w1700k-txd (opt-in --with-tx 3-band full-duplex TX SDR + DSP firmware)
├── host/                        # Host SDR software (w1700k controller, stream, spectrum, recv, soapy)
├── firmware/                    # Our MT7996 RISC-V firmware (ROM patch, WM, WA, DSP occupancy)
├── kernel/w1700k_sdr/           # Out-of-tree Linux driver (1 GiB DMA ring, zero-copy UDP) & static clients
├── platform/                    # Buildroot rootfs overlay, Linux 6.18, U-Boot, BMT engine, Docker, images
├── init/                        # First-time install, SSH OTA flash, paperclip key, NAND backup/restore
├── include/                     # Hardware register datasheet headers (include/hw/) & UAPI ioctl ABI
├── tools/                       # Build helpers, pkg_manager.py, w1700k_tui.py (Textual TUI), dev_sandbox.py (hardware-free local sandbox), sandbox_deploy.py, hardware_report.py, CI/test reporting, RTL8159, DSP & RF benches
└── tests/                       # Automated unit, DSP, protocol, loader, TUI Pilot, and integration test suite
```

---

## Quick Start

See [docs/quickstart.md](docs/quickstart.md) for prerequisites, OS-specific instructions (Linux/macOS/Windows), and full examples.

```sh
# 1. Build everything (receive-only default; uses Docker/Podman automatically on macOS/Windows):
uv run build.py
# Or include the opt-in full-duplex 3-band TX SDR service (silent on boot, loopback default):
uv run build.py --with-tx
# Or select a mission profile / specific services to keep SquashFS headroom & OTA rollback margin:
uv run build.py --list-packages
uv run build.py --profile counter-uas sdr rootfs images
uv run tools/sandbox_deploy.py packages budget --profile counter-uas
uv run tools/sandbox_deploy.py pack --profile counter-uas --prune-unselected
# Or launch the interactive Textual TUI (package selection, live SquashFS budget, builds, OTA & serial flash):
uv run tools/w1700k_tui.py          # also available via `uv run build.py --tui` or `uv run tools/sandbox_deploy.py --tui`

# 2. First-time install from stock (backs up NAND & calibration EEPROM first):
uv run init/install.py

# 3. Fast SSH OTA updates afterwards (over eth1 10.77.0.1 or lan3 192.168.1.1):
uv run build.py sdr rootfs images                  # add --with-tx for the TX image
uv run init/flash.py --rootfs --ssh --device-ip 10.77.0.1
# On W25N04LV (256 KiB-block NAND) units where /durable holds ~11.6 MiB free:
uv run init/flash.py --rootfs --ssh --no-rollback --device-ip 10.77.0.1

# 4. Open the Control Hub or connect Wireshark:
#    http://10.77.0.1/
#    wireshark -k -i TCP@10.77.0.1:57012

# 5. Or consume Wideband IQ on the host:
sudo init/host/link keep IFACE10G 10.77.0.10/24 9216
host/stream/build/w1700k-stream &
PATH="$PWD/host/bin:$PATH" host/spectrum/build/w1700k-spectrum
```

### Testing

```sh
uv run build.py check                    # Full test suite -> tests/build/report.html (no hardware needed)
uv run tools/dev_sandbox.py              # Hardware-free local multi-service Hub + SPAs on http://127.0.0.1:8080/
uv run tools/dev_sandbox.py --smoke --json  # CI end-to-end smoke check across Hub, Radar, DDC, SigWatch, ESB-Video, Mesh & GNSS
uv run build.py sweep                    # Live sweep of every band/rate/packing on a connected unit
uv run build.py bench                    # Measure host UDP loss, CPU, and IRQ load beside a live stream
```

---

## Read Before Use

- **Receive-only default vs `--with-tx`:** The default build (`uv run build.py`) is strictly receive-only and omits all TX binaries and configs. The opt-in `--with-tx` path installs `w1700k-txd` / `w1700k-tx`, which still boots silent (`TX_ENABLE=0`) and defaults to non-radiating on-die loopback (`TX_MODE=loopback`, ePA OFF). Always use a 50 Ω load or attenuator before cabling antenna ports to sensitive lab gear.
- **No eFuse writes:** Our ROM patch never writes MT7996 eFuses (unlike stock MediaTek patches since 2025).
- **Keep your NAND backup:** `init/install.py` saves the full factory NAND and calibration EEPROM to `~/.local/share/w1700k/units/<SERIAL>/`. `init/restore` returns the unit to stock firmware.
- **Register hazards:** Undocumented MT7996/AN7581 accesses can hang the SoC or wedge the radio until power cycle; check `HAZARD:` notes in `include/hw/`.

---

## Community & License

- **Community:** Questions, captures, and development discussion on the [SDR Labs Discord](https://discord.com/invite/AGDYSdUPsz).
- **License:** MIT, except the Linux driver, kernel patches, `sdr-recv`, and `tools/r8152-rtl8159` (GPL-2.0-only), U-Boot patches (GPL-2.0+), the driver UAPI header (`GPL-2.0 WITH Linux-syscall-note`), and files derived from MediaTek's `mt76` driver (`BSD-3-Clause-Clear`). See [LICENSE](LICENSE).
