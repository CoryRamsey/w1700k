# Agentic Coding Best Practices & Engineering Playbook

This playbook documents the engineering standards, verification gates, hardware/RF boundaries, and multi-agent workflows for **`t0x0/w1700k`**. The concise auto-loaded summary lives in [`AGENTS.md`](../AGENTS.md); this guide provides the exact commands, root-cause explanations, and checklists behind every rule.

---

## 1. Git, Branching, Privacy & PR Discipline

Clean version control is essential for reviewability, bisection, and CI gating across 21+ on-unit C11 daemons, RISC-V firmware, a Linux kernel module, and Python build/tooling scripts.

### 1.1 Branching & PR Workflow
1. **Never commit directly to `main` and never force-push `main`.**
2. Always create a scoped branch from a clean `main`:
   - `feat/<short-topic>` — new capability or service
   - `fix/<short-topic>` — bug fix or regression fix
   - `perf/<short-topic>` — measured CPU/RSS/throughput optimization
   - `ci/<short-topic>` — CI pipeline, test harness, or build-gate changes
   - `docs/<short-topic>` — documentation and engineering standards
3. **Keep PRs small and single-purpose.** Separate structural refactors, DSP math changes, and CI changes when practical so failures bisect cleanly.
4. **Wait for green CI before merging.** Every PR must pass all parallel jobs in [`.github/workflows/tests.yml`](../.github/workflows/tests.yml): `hygiene`, `build-gates`, `tui`, and all 4 shards across Python `3.10` and `3.14`.

### 1.2 Commit Identity Hygiene
Container environments frequently export `GIT_AUTHOR_NAME`, `GIT_AUTHOR_EMAIL`, `GIT_COMMITTER_NAME`, and `GIT_COMMITTER_EMAIL`, which override `~/.gitconfig`. Before every `git commit`, `git merge`, or `git rebase`:

```sh
unset GIT_AUTHOR_NAME GIT_AUTHOR_EMAIL GIT_COMMITTER_NAME GIT_COMMITTER_EMAIL
git commit -m "scope: concise summary"
git log -1 --format=fuller   # verify both Author and Committer are correct
```

### 1.3 Privacy & Repository Cleanliness
- **Zero private data in code, docs, tests, fixtures, screenshots, or PRs:** Never commit or paste private LAN IPs, real GPS coordinates, Wi-Fi SSIDs, MAC/BSSIDs, unit serial numbers, SSH keys or private key paths, API/GitHub tokens, or local container/worktree paths. Use synthetic test data, `10.77.0.1` / `w1700k.local` / `127.0.0.1`, and placeholder arguments (`<unit-ip>`, `<ssh-key>`).
- **Zero scratch artifacts:** Never commit generated `.patch` files, temporary test captures, local scratch path overrides, or build outputs.
- **`.gitignore` rule:** Keep `!go.mod` directly after `*.mod` so Go module manifests (if any) are never shadowed by kernel `*.mod` ignore rules.

---

## 2. Respecting Tests & CI (The Iron Rule)

> **Iron Rule:** Never weaken an assertion, raise a tolerance without physical/mathematical justification, mark a test `skip`/`xfail`, delete a test, or silence stderr/stdout to turn CI green. Find and fix the underlying root cause, then add a targeted regression test that reproduces the bug.

### 2.1 CI Pipeline Architecture
[`.github/workflows/tests.yml`](../.github/workflows/tests.yml) runs four parallel jobs:

| Job | What it enforces |
| --- | --- |
| `hygiene` | `tools/check_hw_names.py` macro uniqueness, POSIX `sh -n` across `platform/rootfs/overlay` & `init`, `python3 -m compileall`, `tools/pkg_manager.py validate`, and fast invariant tests (`test_boot_zero_nand`, `test_init_crossplatform`, `test_network_mac`, `test_pkg_manager`, `test_tools`) |
| `build-gates` | Both `--without-tx` and `--with-tx` firmware, host C/C++ tools, strict `CC=gcc CFLAGS="-Os -Wall -Wextra -Werror"` across all 21 services + `tx`, static AArch64 musl cross-compile of all unit services via `zig cc` + `file` ELF check, and manifest/package validation |
| `tui` | Full Textual Pilot UI test suite (`tests/test_w1700k_tui.py`) on Python 3.12 with zero skips |
| `tests` | Full host + emulated AArch64 (`qemu-aarch64` + `libc6-dev-arm64-cross`) + Wireshark (`tshark`) + `numpy`/`scipy` test suite sharded 4 ways across **Python 3.10** and **Python 3.14** |

### 2.2 CI Failure-Mode Taxonomy & Permanent Guards

| Failure Mode | Root Cause | Permanent Guard |
| --- | --- | --- |
| **Fake GitHub Actions `::error::` annotations** | Calling `ci_report.main()` in unit tests without capturing stdout prints synthetic `::error::` lines that GitHub Actions parses as real PR failures. | Always wrap reporter invocations in `contextlib.redirect_stdout(io.StringIO())` in tests (see [`tests/test_tools.py`](../tests/test_tools.py)). |
| **Async `--replay` race on 1–2 vCPU runners** | Fast synthetic file replay outruns worker threads or wall-clock drop timers (`--drop-ms`) when the runner CPU is preempted. | Pace the replay producer deterministically (e.g., 1× real-time pacing strictly when `view.final && drop_s < 1e8` in [`services/esb/src/esb_pipe.c`](../services/esb/src/esb_pipe.c)) and size clutter bursts with ample margin. |
| **Wireshark / Lua version breaks** | Lua 5.3+ bitwise `&` syntax fails on Lua 5.2 Wireshark builds; Wireshark 4.x renames `wtap_encap.USER0` to `wtap.USER0`. | Use pure-Lua/bit-lib helpers (`has_bit()`) and `(wtap and wtap.USER0) or (wtap_encap and wtap_encap.USER0) or 45` in [`services/esb/tools/esb.lua`](../services/esb/tools/esb.lua); verify with live `tshark` in [`tests/test_esb.py`](../tests/test_esb.py). |
| **Python 3.10 vs 3.14 drift** | `tomllib` was added in 3.11; `shutil.rmtree(..., onerror=...)` was replaced by `onexc=` in 3.12+. | Gate version-specific stdlib calls cleanly (`sys.version_info >= (3, 12)`, `try: import tomllib`) and run tests on both 3.10 and 3.14. |
| **Env var leakage into `build.py check`** | Inherited `W1700K_PACKAGES` or host tools like `ip` alter test assumptions unpredictably. | Scrub `W1700K_PACKAGES` in test harnesses and stub external CLI tools cleanly (e.g., `ip` stub in [`tests/test_netd.py`](../tests/test_netd.py)). |
| **Missing AArch64 cross headers** | Installing `gcc-aarch64-linux-gnu` without `libc6-dev-arm64-cross` breaks QEMU AArch64 unit tests. | Keep both packages paired in `.github/workflows/tests.yml` and test `qemu-aarch64` harnesses locally when editing NEON/AArch64 paths. |
| **Silent UB / memory leaks in C daemons** | Signed left-shifts on `int`, OOB slices, or snapshot heap churn pass normal `-O2` runs but corrupt state under long-running operation. | Run ASan + UBSan + LSan on every modified C module and unit check before PR. |

---

## 3. Testing the Build Process (Mandatory Gate)

Passing unit tests alone is **not** sufficient. Whenever you touch `build.py`, any `*/build.py`, C source/headers, `platform/rootfs/overlay`, or `services/manifest.json`, run through the build verification matrix below.

### 3.1 Build Verification Matrix

| Gate | Command | What it catches |
| --- | --- | --- |
| **1. Clean native rebuild** | `uv run build.py --native clean && uv run build.py --native firmware host <svc...>` | Stale `.o` files, broken header deps, missing entries in `build.py:CLEAN` |
| **2. Strict GCC `-Os -Werror` (Buildroot parity)** | `CC=gcc CFLAGS="-Os -Wall -Wextra -Werror" python3 build.py --native <svc...>`<br>`CC=gcc CFLAGS="-Os -Wall -Wextra -Werror" python3 build.py --native --with-tx tx` | `-Wformat-truncation` on inlined `snprintf()`, `-Wmaybe-uninitialized`, and GCC `-Os` diagnostics that `clang`/`zig cc` or `-O3` do not emit |
| **3. Static AArch64 musl cross-compile (`zig cc`)** | `LDFLAGS=-s uv run --with ziglang python3 services/<svc>/build.py unit`<br>`file services/<svc>/build/unit/w1700k-*` | musl header/syscall mismatches, missing `-mcpu=cortex_a53` (underscore!), dynamic link regressions, unstripped binary bloat |
| **4. ASan + UBSan + LSan** | `CC=clang CFLAGS="-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer" LDFLAGS="-fsanitize=address,undefined" python3 services/<svc>/build.py host` | Heap/stack OOB, use-after-free, signed integer/shift UB, memory leaks |
| **5. Static hygiene & invariants** | `python3 tools/check_hw_names.py`<br>`python3 tools/pkg_manager.py validate`<br>`python3 -m compileall -q build.py host services tools init tests`<br>`find platform/rootfs/overlay init -type f -exec sh -c 'head -n1 "$1" \| grep -q "^#!/bin/sh" && sh -n "$1"' _ {} \;` | Duplicate `include/hw/` macros, broken manifest deps/profiles, Python syntax errors, non-POSIX bashisms in BusyBox `/bin/sh` scripts |
| **6. Build & boot invariant tests** | `uv run --with numpy python3 -m unittest tests.test_build_scripts tests.test_boot_zero_nand tests.test_pkg_manager tests.test_sandbox_deploy` | PEP 723 script metadata, target dependency ordering, container `mirror()`/`export()` contracts, zero boot-time NAND writes, pack safety checks |
| **7. SquashFS profile budgets** | `for p in minimal ism-esb counter-uas default; do uv run tools/sandbox_deploy.py packages budget --profile "$p"; done`<br>`uv run tools/sandbox_deploy.py packages budget --profile full --with-tx` | Exceeding `5,500,000 B` rollback-safe threshold or `7,618,560 B` UBI rootfs hard cap |

### 3.2 `zig cc` & Binary Size Rules
- **CPU flag spelling:** `zig cc` requires the underscore form **`-mcpu=cortex_a53`** (passing `-mcpu=cortex-a53` fails).
- **Strip & dead-code eliminate unit binaries:** Always build AArch64 unit daemons with `-ffunction-sections -fdata-sections` and link with `-Wl,--gc-sections` plus `-s` (`LDFLAGS=-s`). Verify `file` reports both `ARM aarch64` and `statically linked`.
- **Keep flash headroom:** The NAND rootfs UBI volume hard cap is **`7,618,560` bytes** (`~7.26 MiB`) and the OTA rollback-safe threshold is **`5,500,000` bytes** (`~5.25 MiB` so `/durable` can hold the rollback image on 256 KiB-block NAND). Avoid pulling unnecessary libraries (`libm` bloat, C++ stdlib, large embedded assets) into static unit binaries.

### 3.3 Cross-Script Service Synchronization Checklist
When adding, renaming, or changing the artifacts/configs of any on-unit service, verify all **8** registration points stay in lockstep:

1. [`services/manifest.json`](../services/manifest.json) — package entry, `binaries`, `built_artifacts`, `overlay_files`, `inittab_entries`, `depends_on`, `radio_owner`, `est_squashfs_bytes`, and `profiles`.
2. [`build.py`](../build.py) — `TARGETS`, `SERVICE_TARGETS`, `LINUX_ONLY`, `CLEAN`, `DISTCLEAN`, and `ARTIFACTS`.
3. [`platform/linux/sdr.py`](../platform/linux/sdr.py) — unit service cross-compile list.
4. [`platform/rootfs/build.py`](../platform/rootfs/build.py) — rootfs install, optional service pruning, and `inittab` filtering.
5. [`tools/sandbox_deploy.py`](../tools/sandbox_deploy.py) — `RX_SERVICES`/`TX_SERVICES`, `OVERLAY_SCRIPTS`, `OVERLAY_CONFS`.
6. [`init/initkit/provision.py`](../init/initkit/provision.py) — `UNIT_CONFIGS` preservation during provisioning/OTA.
7. [`.github/workflows/tests.yml`](../.github/workflows/tests.yml) — `build-gates` and `tests` service target lists.
8. [`tests/test_boot_zero_nand.py`](../tests/test_boot_zero_nand.py) — static and dynamic boot-path zero-NAND audit.

### 3.4 SquashFS Pack & Container/WSL Build Checks
- **`tools/sandbox_deploy.py` 5 pre-flash safety gates:**
  1. Always invokes `mksquashfs` with **`-all-root`** (non-root `uid=1000` ownership breaks Dropbear SSH public-key authentication on `root/.ssh/authorized_keys`).
  2. Verifies via `unsquashfs -ll` that **100%** of SquashFS entries are `root/root`.
  3. Verifies `root/.ssh/authorized_keys` and `etc/w1700k/network.conf` match the unit's provisioned backups byte-for-byte.
  4. Enforces total image size `<= 7,618,560` bytes.
  5. Verifies remote SHA-256 after upload before `system-update stage`, reboot, and `confirm`.
- **Container mirror (`build.py:mirror()`):** Keep the `filecmp.cmp(here, there, shallow=False)` fallback intact. Without it, same-size edits (e.g., changing `"16"` to `"32"`) inside the 2-second mtime tolerance are skipped in persistent Docker/Podman build volumes. Always update `ARTIFACTS` when adding a new binary so container builds copy outputs back to the checkout.
- **Full container / Buildroot verification:** When modifying `platform/docker/Dockerfile`, kernel patches, or Buildroot configs, test the container path (`uv run build.py --docker firmware host <svc...>` or `uv run build.py --docker sdr rootfs images`) and run the hardware-free multi-service smoke check (`uv run tools/dev_sandbox.py --smoke --json`) plus sharded CI parity (`python3 tools/test_report.py --shard 1/4 --exclude test_w1700k_tui.py`).
- **WSL & case-sensitive filesystem guards (`platform/rootfs/build.py`):** Keep `clean_buildroot_path()` (strips whitespace entries like WSL `/mnt/c/Program Files`, empty entries, and `.` that break Buildroot) and `check_case_sensitive()` (fails fast on case-insensitive drvfs mounts like `/mnt/c` before Linux/Buildroot silently corrupts headers).

---

## 4. RF, DSP, PHY & Hardware Hard Boundaries

### 4.1 Single `/dev/w1700k-sdr` Radio Owner
Only **one** service may open and own the `/dev/w1700k-sdr` capture DMA ring at any time:
- **Radio owners (mutually exclusive):** `w1700k-sniffer`, `w1700k-elrs`, `w1700k-esb`, `w1700k-droneid`, `w1700k-spectrum`, `w1700k-radar`, `w1700k-ddc`, `w1700k-fpv`, `w1700k-auracast`, `w1700k-ism`, `w1700k-soapyremote`, `w1700k-sdr`, and opt-in `w1700k-tx`.
- **Non-owners (always-on or companion):** `w1700k-hubd`, `w1700k-netd`, `w1700k-meshd`, `w1700k-gpsd` (`/dev/ttyS2`), `w1700k-sigwatchd` (TCP `:57012` + `/dev/ttyS1`), `w1700k-esb-videod` (`unix:///tmp/esb.sock`), `w1700k-wfbd` (TCP `:57012`), and `w1700k-tapd` (`AF_PACKET`).

Always stop conflicting radio owners before starting a live hardware test (`w1700k-sniffer stop`, etc., or via Control Hub `Stop All`).

### 4.2 Dual-RX 128-Bit Beat Geometry & 0.839 s Ring Horizon
- Each DMA ring slice is **`8,192` bytes** (`131,072` slices = **`1 GiB`** total ring, see [`include/uapi/w1700k_sdr.h`](../include/uapi/w1700k_sdr.h)).
- **Single-RX (`RADIO_STREAM_PATHS_ONE`):** 1 complex sample = 4 bytes → `slice_samples = 2048` samples/slice → `131,072 × 2048 / 160e6 = 1.678 s` ring horizon at 160 Msps.
- **Dual-RX (`RADIO_STREAM_PATHS_TWO`):** Chains 0 and 1 are interleaved in 128-bit (`16 B`) beats → **`slice_samples = 1024`** samples/slice per path → `131,072 × 1024 / 160e6 = 0.839 s` ring horizon at 160 Msps.
- **Hard rule:** Never hardcode `2048` in sample-to-slice or slice-to-time math. Always query `slice_samples` from the stream view, and budget detector + DDC + worker latency well inside `0.839 s` (target `< 250 ms` worst-case lag) so workers never get lapped.

### 4.3 DC Estimation, Coherent MRC & Demodulator Verification Gates
- **Coprime odd DC-estimation strides:** When subsampling an IQ window to estimate and remove per-burst DC offset, choose an **odd stride coprime to 5** (and to the sample-rate/channel-spacing ratio). Naive power-of-2 or round strides (e.g., `step = 160` at 80 Msps) alias `0.5 / 1.0 / 1.5 MHz` carriers directly onto DC, subtracting signal energy and corrupting GFSK/LoRa demodulation (see [`services/esb/src/esb_ddc.c`](../services/esb/src/esb_ddc.c)).
- **Post-dechirp vs baseband MRC:**
  - For **LoRa (`elrs`)**, combine chains **post-dechirp** using Cauchy-Schwarz optimal weighting (`elrs_lora_demod_dual_ex`) with `Gamma(12,1)` / `Gamma(4,1)` CFAR thresholds and single-chain fallback paths. Pre-dechirp baseband combining suffers from phase estimation noise at negative SNR.
  - For **FLRC / GFSK / Meshtastic**, apply segmented post-resampler baseband MRC so phase drift across longer frames stays tracked.
- **Mandatory MRC acceptance gates (must be verified in tests):**
  1. **Phase invariance:** `+2.3` to `+3.0 dB` SNR gain across **`0°`, `90°`, `135°`, and `180°`** relative inter-chain phase.
  2. **Dead / degraded antenna safety:** `0 dB` regression (no degradation vs single-RX) when RX1 is disconnected (noise-only) or has `3×` elevated noise floor.
  3. **Zero false-positive gate:** `0` false packet detections on pure AWGN and wideband Wi-Fi/BLE clutter floods.

### 4.4 Front-End Gain Ladders & Staggered Fractional Mesh LOs
- **Wideband-safe LPF-first `GAIN_AUTO`:** On MT7976/MT7977 front ends, step baseband LPF gain down **before** dropping LNA gain (e.g., `{4,9} → {4,7} → {4,5} → {3,7} → ...` in [`services/elrs/src/main.c`](../services/elrs/src/main.c)). Dropping LNA first degrades system noise figure unnecessarily when strong adjacent-channel Wi-Fi only clips the ADC/LPF stage.
- **Staggered fractional mesh LOs:** Full-band FHSS protocols like ExpressLRS hop across all 80 channels (`2400.4..2479.4 MHz`) with sync channels near mid-band (`2440.4/2441.4 MHz`). Splitting nodes into narrow sub-bands blinds non-center nodes to sync channels. Instead, run `elrs-div` full-band with staggered `.9 MHz` LOs (`2437.9`, `2435.9`, `2443.9 MHz` in [`services/mesh/src/partition.c`](../services/mesh/src/partition.c)) so DC spurs land between 1 MHz channels while providing spatial diversity.

### 4.5 AG3352Q GNSS Boundaries
- **Volatile `$PAIR` only — NEVER send `$PAIR513`:** All `$PAIR` commands are RAM-only unless `$PAIR513*3D` commits them to AG3352Q internal flash. Automated daemons must never emit `$PAIR513`; power-cycling (`w1700k-gps off && w1700k-gps on`) must always return cleanly to factory defaults (see [`docs/ag3352.md`](ag3352.md)).
- **Shared NMEA mirror:** Consumers should attach to `w1700k-gpsd`'s clean NMEA mirror (`/run/w1700k-gpsview/nmea.sock` or `127.0.0.1:57021`) so binary RTCM3 streaming on `:57020` never starves or corrupts NMEA consumers.
- **SDR-to-GPS L1 desensitization:** Active MT7996 SDR capture induces **~3–10 dB** L1 C/N0 desensitization indoors (~3–6 dB typical with `w1700k-sniffd`, higher under heavy wideband activity). Do not mistake SDR-induced C/N0 drops for GNSS driver bugs; test baseline GNSS sensitivity with MT7996 idle.

### 4.6 Cortex-A53 Microarchitecture & RT Scheduling
- **32 KiB L1D in-order dual-issue core:** Hot DSP loops must minimize L1D thrashing and pointer chasing. Prefer tile-scattered buffers, `vld4q_s16` / `vfmaq_laneq_f32` NEON kernels, explicit DRAM prefetching, zero-allocation hot paths, and `O(1)` open-addressed tables over per-packet heap allocations.
- **No `SCHED_FIFO` on IQ workers & respect `pump_cpu`:** Never set `SCHED_FIFO` on user-space IQ streaming/DDC worker threads, and exclude `pump_cpu` from user-space stream/kernel-export thread affinity masks. Putting a busy IQ loop on `SCHED_FIFO` or colliding with `pump_cpu` starves the kernel DMA pump and triggers mid-stream freezes or `-ENOBUFS` drops.

### 4.7 MT7996 & AN7581 Silicon Hazards
- **MT7996 TX `17.78 Msps` ceiling:** Per-band `TONEGEN` IQ register writes (`BN +0xfc08`) traverse a non-pipelined 160 MHz PHY register bridge (`9` PHY cycles = `36.00` DSP cycles at 640 MHz → **`17.78 Msps`** hard service-time ceiling; see [`docs/tx-sdr.md`](tx-sdr.md)). Do not expect write-buffer pipelining to exceed `17.78 Msps`.
- **MT7996 `1 MiB` `ICAP0` circular pool:** `ICAP0` streams into a 1 MiB UMAC circular pool with a `128 KiB` overrun safety guard (`819 µs` at 320 Msps). `ICAP1` is 16 KiB SYSRAM snapshot-only (no continuous DMA; see [`docs/sdr-capabilities-and-limitations.md`](sdr-capabilities-and-limitations.md)).
- **`HAZARD:` register comments & zero eFuse writes:** Always read `HAZARD:` notes in [`include/hw/`](../include/hw/) before adding MMIO accesses. Never add MT7996 eFuse writes to ROM patches or tools.
- **AN7581 NPU `0x1e900000..0x1ebfffff` A53 hard-lock:** Any Cortex-A53 read inside `0x1e900000..0x1ebfffff` (NPU `+0..+0x2fffff`) **hard-locks the entire SoC until power cycle** (no kernel panic, no watchdog reset). Preserve the 3-layer defense in [`services/common/src/npu_ddc.c`](../services/common/src/npu_ddc.c) and [`docs/npu-ddc.md`](npu-ddc.md): map only `0x1ec00000` (`0x13000` bytes), keep compile-time `_Static_assert` checks, and keep runtime address whitelists before any dereference.

---

## 5. Live Hardware Profiling, Hot-Swap Testing & OTA Safety

### 5.1 The `Profile → Fix → Test → Profile` Loop
1. **Profile baseline on real Cortex-A53 hardware** (capture per-thread CPU %, RSS, `slices_lost`, queue drops/laps, decoded packets/sec, and temperature).
2. **Fix the top measured bottleneck** (never optimize blindly from x86 host intuition).
3. **Test on host** (unit tests, strict GCC `-Os -Werror`, ASan+UBSan+LSan, static AArch64 musl build).
4. **Re-profile on the exact same unit & workload** and record quantitative before/after deltas.

### 5.2 Safe `/tmp/` + `mount --bind` Hot-Swap Workflow
For fast iterative testing without flashing NAND:

```sh
# 1. Cross-compile stripped static AArch64 binary on host
LDFLAGS=-s uv run --with ziglang python3 services/esb/build.py unit
scp -i <ssh-key> services/esb/build/unit/w1700k-esbd root@10.77.0.1:/tmp/w1700k-esbd.new

# 2. On unit: ALWAYS check & umount any existing bind mount BEFORE binding
ssh -i <ssh-key> root@10.77.0.1 '
  w1700k-esb stop
  grep -q " /usr/sbin/w1700k-esbd " /proc/mounts && umount /usr/sbin/w1700k-esbd
  chmod 0755 /tmp/w1700k-esbd.new
  mount --bind /tmp/w1700k-esbd.new /usr/sbin/w1700k-esbd
  grep /usr/sbin/w1700k-esbd /proc/mounts   # verify exactly 1 mount (zero stacking)
  w1700k-esb start
'
```

- **Never stack bind mounts:** Repeatedly running `mount --bind` without `umount` hides earlier mounts, leaks tmpfs RAM, and confuses rollback.
- **Clean up after testing:** Stop the service, `umount /usr/sbin/<bin>`, remove `/tmp/<bin>.new`, and verify `/proc/mounts` is clean.

### 5.3 Zero Boot-Time NAND Writes (`verify-storage`)
`/usr/sbin/verify-storage` verifies at boot that Linux has **`erase_completed=0`**, **`program_completed=0`**, and **`/durable` (UBI 1) detached**. Even calling `durable-run` to *read* a file attaches MTD RW and mounts UBIFS RW, triggering background PEB erasures that fail `verify-storage` and OTA confirmation.
- Never invoke `durable-run`, `durable-open`, `ubiattach`, `ubiformat`, `nandwrite`, `flash_erase`, `fw_setenv`, or `system-update` from `rcS`, `inittab`, or daemon boot paths.
- Gate any persistent `/durable` operations behind explicit post-boot operator actions (like `w1700k-mesh save-key` / `load-key`), and verify with `tests/test_boot_zero_nand.py`.

### 5.4 Protecting Active Services & Safe OTA Deployment
- **Leave non-conflicting daemons alone:** During RF/DSP testing, never kill or reconfigure active `w1700k-gpsd` (including active RTK streams), `w1700k-hubd`, `w1700k-netd`, or `w1700k-meshd` unless your task explicitly targets them.
- **Use `sandbox_deploy.py` exclusively for sandbox OTA:**
  ```sh
  uv run tools/sandbox_deploy.py build <services...>
  uv run tools/sandbox_deploy.py pack --profile <profile> [--prune-unselected]
  uv run tools/sandbox_deploy.py push --ip 10.77.0.1 --key <ssh-key>
  ```
  Never run ad-hoc `mksquashfs` commands (easy to forget `-all-root` and lock yourself out of Dropbear SSH) or multi-step raw SSH flash pipelines. For full Buildroot rootfs OTA images, use `uv run init/flash.py --rootfs --ssh --device-ip 10.77.0.1`.

---

## 6. Multi-Agent Swarm Coordination Protocol

For non-trivial features, cross-service refactors, or performance optimization campaigns, use structured multi-agent execution rather than uncoordinated parallel edits.

### 6.1 Pre-Flight RFC (Before Writing Code)
Every multi-file change starts with a short written RFC agreed on by the team:
1. **Problem & Goal:** Exact defect or target metric (e.g., dual-RX ELRS det CPU `< 65%`, `0` drops/laps, `+2.5 dB` MRC gain).
2. **Design & Interfaces:** Data structures, ABI/JSON changes, memory & SquashFS budgets, hardware hazards checked.
3. **Disjoint File Ownership Map:** Explicit list of which agent owns which files — no two writers edit the same file concurrently.
4. **Verification Plan:** Exact host unit/sanitizer tests, build gates, and live Cortex-A53 A/B benchmarks.

### 6.2 Role Separation

| Role | Responsibility | Write Scope |
| --- | --- | --- |
| **`coder`** | Implements the RFC cleanly in assigned files; writes focused unit tests alongside code. | Owned source/test files only |
| **`host-tester`** | Runs clean builds, strict GCC `-Os -Werror`, static AArch64 `zig cc`, ASan/UBSan/LSan, `test_build_scripts`, `test_boot_zero_nand`, and synthetic RF/DSP sweeps. | Read-only (or test fixtures if assigned) |
| **`device-tester`** | Profiles baseline and candidate static AArch64 binaries on real Cortex-A53 hardware via `/tmp/` + `mount --bind` (respecting single radio owner and zero stacked mounts). | Read-only in repo; `/tmp/` on unit |
| **`adversarial-reviewer`** | Independently audits diffs against RFC, silicon hazards, privacy rules, build-process parity, test integrity (Iron Rule), and quantitative proof; hunts for edge cases, race conditions, and UB. | Read-only |

### 6.3 Evidence Packet & Mandatory `APPROVED` Gate
No branch is committed, pushed for PR, or OTA-flashed until:
1. **Quantitative before/after proof** is recorded (e.g., CPU %, RSS MiB, packet/slice drops, sensitivity dB, binary & SquashFS bytes, sanitizer pass counts).
2. **All build & test gates** in Section 3 pass with zero skipped/weakened tests.
3. **`adversarial-reviewer`** issues an explicit **`APPROVED`** verdict after reviewing the final diff and test output. Any `CHANGES_REQUESTED` finding loops back to `coder` → re-verify → re-review.
