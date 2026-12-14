# Agent Operating Contract (`t0x0/w1700k`)

High-signal rules for coding agents working in `t0x0/w1700k`. For full recipes, CI failure-mode tables, DSP/silicon math, and swarm templates, see [`docs/agent-best-practices.md`](docs/agent-best-practices.md).

---

## 1. Git, Branching & PR Discipline
- **Branch off clean `main`; never commit directly to or force-push `main`.**
  - Use scoped branch prefixes: `feat/<topic>`, `fix/<topic>`, `perf/<topic>`, `ci/<topic>`, `docs/<topic>`.
- **Keep PRs small, focused, and CI-gated.**
  - Separate refactors, DSP changes, and CI updates when practical.
  - Wait for all CI jobs (`hygiene`, `build-gates`, `tui`, and all `tests` shards) to pass before merging.
- **Verify commit identity before committing.**
  - Container environments may export `GIT_AUTHOR_*` / `GIT_COMMITTER_*` overrides that shadow `~/.gitconfig`.
  - Run `unset GIT_AUTHOR_NAME GIT_AUTHOR_EMAIL GIT_COMMITTER_NAME GIT_COMMITTER_EMAIL` before every `git commit`, `git merge`, or `git rebase`, then verify with `git log -1 --format=fuller`.
- **Zero private data & zero scratch artifacts.**
  - Never commit private LAN IPs, real GPS coordinates, Wi-Fi SSIDs, MAC/BSSIDs, device serials, SSH keys/paths, tokens, local container paths, generated `.patch` files, or local scratch overrides.
- **`.gitignore` hygiene:** Keep `!go.mod` directly after `*.mod`.

---

## 2. Respecting Tests & CI (Iron Rule)
- **Never weaken, skip, `xfail`, delete, or silence failing tests to get green.**
  - Diagnose and fix the root cause, then add a targeted regression test that reproduces the defect.
- **Never leak GitHub Actions workflow commands from tests.**
  - Capture `stdout` (e.g., `contextlib.redirect_stdout()`) when testing reporters such as `tools/ci_report.py` so synthetic `::error::` / `::warning::` lines never surface as fake PR annotations.
- **Keep `--replay` tests deterministic under 1–2 vCPU CI contention.**
  - Pace or deterministically synchronize async replay paths (e.g., 1× real-time pacing strictly under `--replay --drop-ms`) rather than racing wall-clock timers.
- **Maintain cross-version compatibility:**
  - **Lua 5.2 + Wireshark 3.x/4.x:** Keep `services/esb/tools/esb.lua` free of Lua 5.3+ bitwise `&` syntax and resolve `USER0` via `(wtap and wtap.USER0) or (wtap_encap and wtap_encap.USER0) or 45`.
  - **Python 3.10 + 3.14:** All scripts and tests must run cleanly on both versions (preserve `tomllib` and `shutil.rmtree` `onexc`/`onerror` compatibility).

---

## 3. Testing the Build Process (Mandatory Gate)
Whenever you modify build scripts, C services, overlays, or `services/manifest.json`, verify all affected build paths end-to-end:

### 3.1 Clean Builds & Strict Buildroot-Parity C Compile
- **Clean rebuild:** Run `uv run build.py --native clean` followed by a fresh build of touched targets to catch stale objects, missing headers, or incomplete `CLEAN` entries.
- **Strict GCC `-Os -Werror`:** Buildroot compiles with `aarch64-buildroot-linux-musl-gcc -Os -Wall -Wextra -Werror`, catching `-Wformat-truncation` on inlined `snprintf()` calls that `clang`/`zig cc` or `-O3` miss:
  ```sh
  CC=gcc CFLAGS="-Os -Wall -Wextra -Werror" python3 build.py --native <service...>
  CC=gcc CFLAGS="-Os -Wall -Wextra -Werror" python3 build.py --native --with-tx tx
  ```
- **Sanitizers for modified C code:** Run ASan + UBSan + LSan on affected C unit harnesses and daemons (`-fsanitize=address,undefined -fno-omit-frame-pointer`).

### 3.2 Static AArch64 musl Cross-Compile (`zig cc`)
- **CPU flag:** Always use underscore `-mcpu=cortex_a53` (never hyphen `-mcpu=cortex-a53`).
- **Strip & dead-code eliminate:** Link unit binaries with `-s` and `--gc-sections`, then verify ELF headers with `file` (`ARM aarch64` and `statically linked`):
  ```sh
  LDFLAGS=-s uv run --with ziglang python3 services/<svc>/build.py unit
  file services/<svc>/build/unit/w1700k-*
  ```

### 3.3 Build-System, Manifest & Cross-Script Parity
Run static hygiene and build invariant suites:
```sh
python3 tools/check_hw_names.py
python3 tools/pkg_manager.py validate
uv run --with numpy python3 -m unittest tests.test_build_scripts tests.test_boot_zero_nand
```
Verify POSIX syntax (`sh -n`) on any touched scripts in `platform/rootfs/overlay` and `init`. Keep service registrations synchronized across all 8 files:
1. `services/manifest.json`
2. `build.py` (`TARGETS`, `SERVICE_TARGETS`, `LINUX_ONLY`, `CLEAN`, `DISTCLEAN`, `ARTIFACTS`)
3. `platform/linux/sdr.py`
4. `platform/rootfs/build.py`
5. `tools/sandbox_deploy.py` (`RX_SERVICES`/`TX_SERVICES`, `OVERLAY_SCRIPTS`, `OVERLAY_CONFS`)
6. `init/initkit/provision.py` (`UNIT_CONFIGS`)
7. `.github/workflows/tests.yml` (`build-gates` and `tests` service lists)
8. `tests/test_boot_zero_nand.py` (boot-path zero-NAND audit)

### 3.4 SquashFS Budgets, Pack Gates & Container/WSL Portability
- **SquashFS budgets:** Check `minimal`, `ism-esb`, `counter-uas`, `default`, and `full --with-tx` against the **`5,500,000 B`** rollback-safe threshold and strict **`7,618,560 B`** UBI rootfs hard cap:
  ```sh
  uv run tools/sandbox_deploy.py packages budget --profile <name>
  ```
- **`sandbox_deploy.py` pack safety gates:** Always pack with `mksquashfs -all-root`, confirm 100% `root/root` via `unsquashfs -ll` (non-root ownership breaks Dropbear SSH auth), and confirm byte-for-byte match on `root/.ssh/authorized_keys` and `etc/w1700k/network.conf`.
- **Container & WSL parity:** Keep `build.py`'s `mirror()` `filecmp.cmp(..., shallow=False)` fallback (prevents skipped same-size edits inside the 2 s mtime window) and `ARTIFACTS` sync intact; preserve `platform/rootfs/build.py`'s `clean_buildroot_path()` (WSL spaces in `PATH`) and `check_case_sensitive()` (rejects `/mnt/c` drvfs).

---

## 4. RF, DSP & Hardware Hard Rules
- **Single `/dev/w1700k-sdr` radio owner:** Only one service may hold `/dev/w1700k-sdr` at a time (`w1700k-sniffer`, `w1700k-elrs`, `w1700k-esb`, `w1700k-droneid`, `w1700k-spectrum`, `w1700k-radar`, `w1700k-ddc`, `w1700k-fpv`, `w1700k-auracast`, `w1700k-ism`, `w1700k-soapyremote`, `w1700k-sdr`, opt-in `w1700k-tx`). Stop conflicting services before live tests.
- **Dual-RX beat geometry & DMA horizon:**
  - Dual-RX packs paired RX0/RX1 samples into 128-bit beats: **`slice_samples = 1024`** per path vs `2048` single-RX in 8 KiB slices.
  - Across the 1 GiB ring (`131,072` slices), 160 Msps dual-RX has a **`0.839 s`** horizon (`1.678 s` single-RX). Always derive sample offsets from `slice_samples`, never hardcode `2048`.
- **DC estimation & coherent MRC gates:**
  - Use coprime odd strides for DC estimation so 0.5/1.0/1.5 MHz carriers never alias onto DC.
  - Use post-dechirp Cauchy-Schwarz MRC (`Gamma(12,1)`/`Gamma(4,1)` CFAR) for LoRa and segmented post-resampler baseband MRC for GFSK/FLRC/Meshtastic.
  - Validate every MRC change across: `0°/90°/135°/180°` relative phase (+2.3..+3.0 dB), dead or 3×-noisy RX1 fallback (`0 dB` regression vs single-RX), and `0` false-positive clutter gates.
- **Gain ladders & mesh LOs:**
  - Use wideband-safe **LPF-first `GAIN_AUTO`** ladders (attenuate LPF before dropping LNA to protect noise figure).
  - Use staggered fractional `.9 MHz` full-band mesh LOs (`elrs-div`: `2437.9 / 2435.9 / 2443.9 MHz`) to avoid DC spurs without blinding FHSS sync channels.
- **AG3352Q GNSS:**
  - Keep all `$PAIR` commands volatile — **never** emit `$PAIR513` flash commits from automated daemons.
  - Account for **~3–10 dB** L1 GPS C/N0 desensitization while MT7996 SDR capture is active.
- **Cortex-A53 & RT scheduling:**
  - Design hot DSP kernels for an in-order **32 KiB L1D** core (tile scatter, NEON prefetch, zero-alloc loops).
  - **Never** run IQ worker threads under `SCHED_FIFO` or pin stream/export workers onto `pump_cpu` (causes kernel stalls and `-ENOBUFS` drops).
- **MT7996 limits & hazards:**
  - DSP TX is hardware-bounded at **`17.78 Msps`** (`160 MHz / 9` PHY register bridge).
  - `ICAP0` circular pool is **`1 MiB`** (`128 KiB` overrun safety margin); `ICAP1` is 16 KiB snapshot-only.
  - Check `HAZARD:` notes in `include/hw/` before MMIO edits; **never** write MT7996 eFuses.
- **AN7581 NPU hard-lock prohibition:**
  - **NEVER** allow Cortex-A53 reads of **`0x1e900000..0x1ebfffff`** — it hard-locks the entire SoC until power cycle.
  - Map only `+0x300000` (`0x1ec00000+`) behind compile-time `_Static_assert` and runtime whitelist guards.

---

## 5. Live Hardware Profiling & OTA Safety
- **Closed-loop profiling:** Always follow **`Profile → Fix → Test → Profile`** on real Cortex-A53 hardware; host x86 timings do not reflect A53 L1D/NEON/bus bottlenecks.
- **Bind-mount hot-swap hygiene:** Stage binaries in `/tmp/` and `mount --bind` over `/usr/sbin/<bin>`. **Always `umount` before re-binding** and verify `/proc/mounts` has zero stacked mounts.
- **Zero boot-time NAND writes:** `/usr/sbin/verify-storage` requires `erase_completed=0`, `program_completed=0`, and `/durable` detached at boot. Never invoke `durable-run`, `durable-open`, or `ubiattach` from `rcS`, `inittab`, or daemon boot paths.
- **Preserve control & GNSS services:** Do not disturb active `w1700k-gpsd`/RTK, `w1700k-hubd`, `w1700k-netd`, or `w1700k-meshd` during unrelated RF tests.
- **OTA exclusively via `sandbox_deploy.py`:** Use `uv run tools/sandbox_deploy.py` (`build`, `pack`, `push`) or `uv run init/flash.py` — never run ad-hoc `mksquashfs` or raw SSH flash one-liners.

---

## 6. Swarm & Multi-Agent Discipline
- **RFC before big edits:** Write a short RFC (goal, interfaces, memory/flash budgets, file ownership, acceptance metrics) before large multi-file work.
- **Role separation & disjoint ownership:** Separate `coder`, `host-tester`, `device-tester`, and `adversarial-reviewer` with disjoint file ownership per writer.
- **Quantitative proof & review gate:** Require before/after measurements (CPU %, RSS, drops/laps, sensitivity dB, binary/SquashFS bytes, sanitizer & unit results) and an explicit `adversarial-reviewer` **`APPROVED`** verdict before commit, PR, or OTA flash.
