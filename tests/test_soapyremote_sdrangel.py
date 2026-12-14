# SPDX-License-Identifier: MIT
"""Automated host tests for SDRangel compatibility, SSDP auto-discovery,
BB session reset, upstream SoapySDR+SoapyRemote client integration, and
ddc_decim.h accuracy/tail/throughput regressions.
"""
from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

import test_ddc_iiod as iiod_mod  # noqa: E402
import test_soapyremote as sr  # noqa: E402

ROOT = TESTS_DIR.parent
SERVICE_DIR = ROOT / 'services' / 'soapyremote'
HOST_BIN = SERVICE_DIR / 'build' / 'host' / 'w1700k-soapyremoted'
DDC_DIR = ROOT / 'services' / 'ddc'
DDC_HOST_BIN = DDC_DIR / 'build' / 'host' / 'w1700k-ddcd'

CALL_WRITE_CHANNEL_SETTING = 1403
CALL_READ_CHANNEL_SETTING = 1404

UPSTREAM_SOAPY_INST = Path(os.environ.get('W1700K_UPSTREAM_SOAPY_INST', '/tmp/soapy-test/inst'))
UPSTREAM_SOAPY_UTIL = UPSTREAM_SOAPY_INST / 'bin' / 'SoapySDRUtil'
UPSTREAM_SOAPY_INC = UPSTREAM_SOAPY_INST / 'include'
UPSTREAM_SOAPY_LIB = UPSTREAM_SOAPY_INST / 'lib'

SSDP_MCAST_ADDR = '239.255.255.250'
SSDP_TARGET = 'urn:schemas-pothosware-com:service:soapyRemote:1'
MOCK_UUID = '77313730-306b-4d6f-836b-736f61707930'
MOCK_SERIAL = 'w1700k-mock'


def _find_free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(('127.0.0.1', 0))
        return int(s.getsockname()[1])


def _upstream_soapy_available() -> bool:
    return (
        UPSTREAM_SOAPY_UTIL.is_file()
        and (UPSTREAM_SOAPY_INC / 'SoapySDR' / 'Device.hpp').is_file()
        and (UPSTREAM_SOAPY_LIB / 'libSoapySDR.so').exists()
        and bool(list((UPSTREAM_SOAPY_LIB / 'SoapySDR').glob('modules*/libremoteSupport.so')))
    )


def _upstream_soapy_env() -> dict[str, str]:
    env = dict(os.environ)
    ld = env.get('LD_LIBRARY_PATH', '')
    env['LD_LIBRARY_PATH'] = f'{UPSTREAM_SOAPY_LIB}:{ld}' if ld else str(UPSTREAM_SOAPY_LIB)
    mods = sorted((UPSTREAM_SOAPY_LIB / 'SoapySDR').glob('modules*'))
    if mods:
        env['SOAPY_SDR_PLUGIN_PATH'] = str(mods[0])
    return env


def _parse_http_headers_exact_case(raw: bytes) -> tuple[str, dict[str, str]]:
    """Parse HTTP/1.1 start line and headers preserving exact key casing
    (upstream SoapyHTTPHeader::getField uses case-sensitive header lookups).
    """
    text = raw.decode('latin-1')
    lines = text.split('\r\n')
    start_line = lines[0]
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line:
            break
        if ':' in line:
            k, v = line.split(':', 1)
            headers[k] = v.strip()
    return start_line, headers


def _build_msearch(st: str = SSDP_TARGET, man: str = '"ssdp:discover"',
                   host: str = f'{SSDP_MCAST_ADDR}:1900',
                   lower_keys: bool = False) -> bytes:
    if lower_keys:
        return (
            f'M-SEARCH * HTTP/1.1\r\n'
            f'host: {host}\r\n'
            f'man: {man}\r\n'
            f'mx: 1\r\n'
            f'st: {st}\r\n'
            f'\r\n'
        ).encode('ascii')
    return (
        f'M-SEARCH * HTTP/1.1\r\n'
        f'HOST: {host}\r\n'
        f'MAN: {man}\r\n'
        f'MX: 1\r\n'
        f'ST: {st}\r\n'
        f'\r\n'
    ).encode('ascii')


def _start_custom_daemon(binary: Path, bind_addr: str, extra_args: list[str],
                         env: dict[str, str] | None = None) -> tuple[subprocess.Popen[bytes], int, Path, Path]:
    tmp = Path(tempfile.mkdtemp(prefix='w1700k-sr2-'))
    port_file = tmp / 'rpc.port'
    status_file = tmp / 'status.json'
    cmd = [
        str(binary),
        '--bind', bind_addr,
        '--port', '0',
        '--port-file', str(port_file),
        '--status', str(status_file),
        '--mock',
        *extra_args,
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env)
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            err = proc.stderr.read().decode('utf-8', 'replace') if proc.stderr else ''
            shutil.rmtree(tmp, ignore_errors=True)
            raise AssertionError(f'{binary.name} exited early ({proc.returncode}):\n{err}')
        if port_file.is_file():
            txt = port_file.read_text(encoding='utf-8').strip()
            if txt.isdigit() and int(txt) > 0:
                return proc, int(txt), status_file, tmp
        time.sleep(0.02)
    proc.kill()
    proc.wait(timeout=2)
    shutil.rmtree(tmp, ignore_errors=True)
    raise AssertionError(f'{binary.name} did not write port file within 5s')


def _stop_custom_daemon(proc: subprocess.Popen[bytes] | None, tmp: Path) -> tuple[int, str]:
    rc = 0
    err = ''
    if proc is not None:
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2.0)
        rc = proc.returncode if proc.returncode is not None else -1
        if proc.stderr is not None:
            err = proc.stderr.read().decode('utf-8', 'replace')
            proc.stderr.close()
    shutil.rmtree(tmp, ignore_errors=True)
    return rc, err


def _compile_upstream_harness(tmp: Path) -> Path:
    """Compile a C++17 test harness linked against real upstream libSoapySDR."""
    gxx = shutil.which('g++')
    if not gxx:
        raise unittest.SkipTest('needs g++')
    src = tmp / 'upstream_soapy_check.cpp'
    exe = tmp / 'upstream_soapy_check'
    src.write_text(
        r'''
#include <SoapySDR/Device.hpp>
#include <SoapySDR/Formats.hpp>
#include <SoapySDR/Errors.hpp>
#include <SoapySDR/Types.hpp>
#include <cmath>
#include <complex>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

static void check(bool cond, const char* msg) {
    if (!cond) {
        fprintf(stderr, "CHECK FAILED: %s\n", msg);
        std::exit(1);
    }
}

static void verify_fft_tone(const std::vector<std::complex<double>>& x,
                            double fs_hz, double expect_hz, const char* tag) {
    const size_t N = 1024;
    check(x.size() >= N + 128, "need >= 1152 samples for FFT");
    const size_t start = 128; // skip filter settle transient
    const double two_pi = 6.28318530717958647692;
    double best_mag = -1.0;
    int best_bin = 0;
    double noise_sum = 0.0;
    size_t noise_cnt = 0;
    int expect_bin = (int)std::llround(expect_hz * (double)N / fs_hz);
    if (expect_bin < 0) expect_bin += (int)N;

    for (int k = 0; k < (int)N; k++) {
        std::complex<double> acc(0.0, 0.0);
        double w = -two_pi * (double)k / (double)N;
        for (size_t n = 0; n < N; n++) {
            // Hann window
            double win = 0.5 * (1.0 - std::cos(two_pi * (double)n / (double)N));
            double ang = w * (double)n;
            acc += (x[start + n] * win) * std::complex<double>(std::cos(ang), std::sin(ang));
        }
        double mag = std::abs(acc) / (double)N;
        if (mag > best_mag) {
            best_mag = mag;
            best_bin = k;
        }
        int dist = std::abs(k - expect_bin);
        if (dist > (int)N / 2) dist = (int)N - dist;
        if (dist > 4) {
            noise_sum += mag * mag;
            noise_cnt++;
        }
    }
    double best_freq = (best_bin <= (int)N / 2 ? best_bin : best_bin - (int)N) * (fs_hz / (double)N);
    double noise_rms = std::sqrt(noise_sum / (double)(noise_cnt ? noise_cnt : 1));
    double snr_db = 20.0 * std::log10((best_mag + 1e-12) / (noise_rms + 1e-12));
    printf("FFT[%s]: expect=%.1f Hz got=%.1f Hz (bin %d vs %d) SNR=%.1f dB\n",
           tag, expect_hz, best_freq, best_bin, expect_bin, snr_db);
    check(std::fabs(best_freq - expect_hz) <= (fs_hz / (double)N) * 1.5,
          "FFT peak frequency mismatch");
    check(snr_db > 38.0, "FFT SNR too low");
}

static std::vector<std::complex<double>> capture_stream(
    SoapySDR::Device* dev, const std::string& fmt, const std::string& prot,
    const std::string& remote_fmt, size_t want_elems) {
    SoapySDR::Kwargs sargs;
    if (!prot.empty()) sargs["remote:prot"] = prot;
    if (!remote_fmt.empty()) sargs["remote:format"] = remote_fmt;
    std::vector<size_t> chans = {0};
    SoapySDR::Stream* st = dev->setupStream(SOAPY_SDR_RX, fmt, chans, sargs);
    check(st != nullptr, "setupStream returned null");
    size_t mtu = dev->getStreamMTU(st);
    check(mtu > 0, "MTU must be > 0");
    size_t elem_sz = SoapySDR::formatToSize(fmt);
    std::vector<char> buf(mtu * elem_sz);
    void* buffs[1] = { buf.data() };
    check(dev->activateStream(st) == 0, "activateStream failed");

    std::vector<std::complex<double>> out;
    out.reserve(want_elems + mtu);
    int flags = 0;
    long long timeNs = 0;
    for (int iter = 0; iter < 200 && out.size() < want_elems; iter++) {
        int ret = dev->readStream(st, buffs, mtu, flags, timeNs, 500000);
        if (ret == SOAPY_SDR_TIMEOUT) continue;
        check(ret > 0, "readStream returned error");
        if (fmt == "CS16") {
            const int16_t* p = reinterpret_cast<const int16_t*>(buf.data());
            for (int k = 0; k < ret; k++)
                out.emplace_back((double)p[2*k] / 32768.0, (double)p[2*k+1] / 32768.0);
        } else if (fmt == "CF32") {
            const float* p = reinterpret_cast<const float*>(buf.data());
            for (int k = 0; k < ret; k++)
                out.emplace_back((double)p[2*k], (double)p[2*k+1]);
        }
    }
    check(dev->deactivateStream(st) == 0, "deactivateStream failed");
    dev->closeStream(st);
    check(out.size() >= want_elems, "did not receive enough stream samples");
    return out;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s tcp://127.0.0.1:PORT\n", argv[0]);
        return 2;
    }
    std::string uri = argv[1];

    // 1. enumerate({"driver":"remote", "remote":uri})
    SoapySDR::Kwargs findArgs;
    findArgs["driver"] = "remote";
    findArgs["remote"] = uri;
    auto found = SoapySDR::Device::enumerate(findArgs);
    check(found.size() == 1, "enumerate must find exactly 1 remote device");
    check(found[0].count("serial") && found[0]["serial"] == "w1700k-mock",
          "enumerate must include serial=w1700k-mock");
    check(found[0].count("driver") && found[0]["driver"] == "remote",
          "remote wrapper driver key");
    check(found[0].count("remote:driver") && found[0]["remote:driver"] == "w1700k",
          "remote:driver must be w1700k");

    // 2. make() with wrong serial must fail cleanly
    bool threw_wrong = false;
    try {
        SoapySDR::Kwargs bad = findArgs;
        bad["serial"] = "w1700k-wrong";
        SoapySDR::Device* d = SoapySDR::Device::make(bad);
        if (d) SoapySDR::Device::unmake(d);
    } catch (const std::exception&) {
        threw_wrong = true;
    }
    check(threw_wrong, "make() with wrong serial must throw");

    // 3. Session 1: make() with discovered serial, DeviceSoapySDRParams calls, BB=+2M, UDP CS16 FFT
    SoapySDR::Kwargs makeArgs = findArgs;
    makeArgs["serial"] = found[0]["serial"];
    SoapySDR::Device* dev1 = SoapySDR::Device::make(makeArgs);
    check(dev1 != nullptr, "make() session 1 failed");

    // Exact DeviceSoapySDRParams::fillParams() calls
    auto settings = dev1->getSettingInfo();
    check(dev1->getNumChannels(SOAPY_SDR_RX) == 1, "nbRx == 1");
    check(dev1->getNumChannels(SOAPY_SDR_TX) == 0, "nbTx == 0");
    auto hw = dev1->getHardwareInfo();
    check(hw.count("serial") && hw["serial"] == "w1700k-mock", "hwInfo serial");
    auto sargs = dev1->getStreamArgsInfo(SOAPY_SDR_RX, 0);
    auto ants = dev1->listAntennas(SOAPY_SDR_RX, 0);
    check(!ants.empty(), "antennas non-empty");
    (void)dev1->hasDCOffsetMode(SOAPY_SDR_RX, 0);
    (void)dev1->hasDCOffset(SOAPY_SDR_RX, 0);
    (void)dev1->hasIQBalance(SOAPY_SDR_RX, 0);
    (void)dev1->hasFrequencyCorrection(SOAPY_SDR_RX, 0);
    check(dev1->hasGainMode(SOAPY_SDR_RX, 0), "hasGainMode");
    (void)dev1->getGainRange(SOAPY_SDR_RX, 0);
    auto gains = dev1->listGains(SOAPY_SDR_RX, 0);
    for (const auto& g : gains) (void)dev1->getGainRange(SOAPY_SDR_RX, 0, g);
    auto freqs = dev1->listFrequencies(SOAPY_SDR_RX, 0);
    check(freqs.size() >= 2 && freqs[0] == "RF" && freqs[1] == "BB", "RF+BB freqs");
    for (const auto& f : freqs) (void)dev1->getFrequencyRange(SOAPY_SDR_RX, 0, f);
    (void)dev1->getFrequencyArgsInfo(SOAPY_SDR_RX, 0);
    auto rates = dev1->getSampleRateRange(SOAPY_SDR_RX, 0);
    auto bws = dev1->getBandwidthRange(SOAPY_SDR_RX, 0);
    check(!rates.empty() && !bws.empty() && !sargs.empty() && !settings.empty(),
          "DeviceSoapySDRParams ranges/info non-empty");

    // Session 1 sets RF=2442 MHz, BB=+2 MHz at 5 Msps (mock tone is +3.25 MHz -> +1.25 MHz after BB=+2M!)
    dev1->setAntenna(SOAPY_SDR_RX, 0, "2.4G");
    dev1->setSampleRate(SOAPY_SDR_RX, 0, 5e6);
    dev1->setBandwidth(SOAPY_SDR_RX, 0, 20e6);
    dev1->setFrequency(SOAPY_SDR_RX, 0, "RF", 2442e6);
    dev1->setFrequency(SOAPY_SDR_RX, 0, "BB", 2e6);
    check(std::fabs(dev1->getFrequency(SOAPY_SDR_RX, 0) - 2444e6) < 1.0,
          "session 1 getFrequency must equal 2444e6");
    check(std::fabs(dev1->getFrequency(SOAPY_SDR_RX, 0, "BB") - 2e6) < 1.0,
          "session 1 BB must equal 2e6");

    double fsScale = 0.0;
    std::string natFmt = dev1->getNativeStreamFormat(SOAPY_SDR_RX, 0, fsScale);
    check(natFmt == "CS16" && fsScale == 32768.0, "native stream format CS16/32768");

    auto s1_udp = capture_stream(dev1, "CS16", "udp", "", 2048);
    verify_fft_tone(s1_udp, 5e6, 1.25e6, "session1_udp_5Msps_BB+2M");

    SoapySDR::Device::unmake(dev1);

    // 4. Session 2: fresh make -> setFrequency("RF", 2442e6) ONLY -> verify BB reset to 0!
    SoapySDR::Device* dev2 = SoapySDR::Device::make(makeArgs);
    check(dev2 != nullptr, "make() session 2 failed");
    dev2->setSampleRate(SOAPY_SDR_RX, 0, 10e6);
    dev2->setFrequency(SOAPY_SDR_RX, 0, "RF", 2442e6);
    double f2 = dev2->getFrequency(SOAPY_SDR_RX, 0);
    double bb2 = dev2->getFrequency(SOAPY_SDR_RX, 0, "BB");
    printf("Session 2 after BB reset: total=%.1f Hz BB=%.1f Hz\n", f2, bb2);
    check(std::fabs(f2 - 2442e6) < 1.0, "session 2 getFrequency must equal 2442e6 (BB reset)");
    check(std::fabs(bb2) < 1.0, "session 2 BB must be reset to 0");

    // Verify streaming FFT tone at 10 Msps with BB=0 (mock tone +3.25 MHz -> +3.25 MHz!)
    auto s2_udp_cs12 = capture_stream(dev2, "CS16", "udp", "CS12", 2048);
    verify_fft_tone(s2_udp_cs12, 10e6, 3.25e6, "session2_udp_10Msps_CS12_BB0");

    auto s2_tcp_cf32 = capture_stream(dev2, "CF32", "tcp", "CS16", 2048);
    verify_fft_tone(s2_tcp_cf32, 10e6, 3.25e6, "session2_tcp_10Msps_CF32_BB0");

    SoapySDR::Device::unmake(dev2);
    printf("UPSTREAM_SOAPY_CHECK: ALL PASS\n");
    return 0;
}
''',
        encoding='utf-8',
    )
    r = subprocess.run(
        [gxx, '-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror',
         f'-I{UPSTREAM_SOAPY_INC}', str(src),
         f'-L{UPSTREAM_SOAPY_LIB}', f'-Wl,-rpath,{UPSTREAM_SOAPY_LIB}',
         '-lSoapySDR', '-o', str(exe)],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        raise AssertionError(f'failed to build upstream C++ harness:\n{r.stderr}')
    return exe


# ---------------------------------------------------------------------------
# 1. SSDP Discovery, Serial Identity & BB Session Reset Tests
# ---------------------------------------------------------------------------
@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build')
class SoapyRemoteSsdpAndSerialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        r = subprocess.run(
            [sys.executable, str(SERVICE_DIR / 'build.py'), 'host'],
            capture_output=True, text=True,
        )
        if r.returncode != 0:
            raise AssertionError('soapyremote host build failed:\n' + r.stderr)

    def _query_ssdp(self, ssdp_port: int, payload: bytes, timeout: float = 1.0) -> bytes | None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(payload, ('127.0.0.1', ssdp_port))
            try:
                data, _ = s.recvfrom(4096)
                return data
            except socket.timeout:
                return None

    def test_ssdp_msearch_unicast_headers_and_matching(self):
        ssdp_port = _find_free_udp_port()
        proc, rpc_port, _, tmp = _start_custom_daemon(
            HOST_BIN, '127.0.0.1',
            ['--ssdp-port', str(ssdp_port), '--mock-tone-hz', '3250000'],
        )
        self.addCleanup(_stop_custom_daemon, proc, tmp)

        # 1. Exact upstream SoapyRemote target ST
        raw = self._query_ssdp(ssdp_port, _build_msearch(st=SSDP_TARGET, host=f'{SSDP_MCAST_ADDR}:{ssdp_port}'))
        self.assertIsNotNone(raw, 'no SSDP 200 OK reply to valid M-SEARCH')
        start, hdrs = _parse_http_headers_exact_case(raw)
        self.assertEqual(start, 'HTTP/1.1 200 OK')
        self.assertEqual(hdrs.get('ST'), SSDP_TARGET)
        self.assertEqual(hdrs.get('USN'), f'uuid:{MOCK_UUID}::{SSDP_TARGET}')
        self.assertEqual(hdrs.get('LOCATION'), f'tcp://127.0.0.1:{rpc_port}')
        self.assertIn('CACHE-CONTROL', hdrs)
        self.assertTrue(hdrs['CACHE-CONTROL'].startswith('max-age='))
        self.assertIn('EXT', hdrs)
        self.assertIn('DATE', hdrs)
        self.assertTrue(hdrs['DATE'].endswith('GMT'))
        self.assertEqual(hdrs.get('SERVER'), 'W1700K-SoapyRemote/1.0')

        # 2. Case-insensitive incoming headers + ssdp:all
        raw_all = self._query_ssdp(
            ssdp_port,
            _build_msearch(st='ssdp:all', man='"SSDP:DISCOVER"', lower_keys=True),
        )
        self.assertIsNotNone(raw_all, 'ssdp:all with lowercase header keys must match')
        start_all, hdrs_all = _parse_http_headers_exact_case(raw_all)
        self.assertEqual(start_all, 'HTTP/1.1 200 OK')
        self.assertEqual(hdrs_all.get('ST'), SSDP_TARGET)

        # 3. Direct UUID ST query
        raw_uuid = self._query_ssdp(ssdp_port, _build_msearch(st=f'uuid:{MOCK_UUID}'))
        self.assertIsNotNone(raw_uuid, 'uuid:<server_uuid> ST query must match')
        self.assertEqual(_parse_http_headers_exact_case(raw_uuid)[0], 'HTTP/1.1 200 OK')

        # 4. Non-matching ST, wrong MAN, wrong method must NOT reply
        self.assertIsNone(self._query_ssdp(ssdp_port, _build_msearch(st='urn:schemas-upnp-org:device:MediaServer:1'), timeout=0.25))
        self.assertIsNone(self._query_ssdp(ssdp_port, _build_msearch(man='"ssdp:other"'), timeout=0.25))
        self.assertIsNone(self._query_ssdp(ssdp_port, b'GET / HTTP/1.1\r\nHost: x\r\n\r\n', timeout=0.25))

    def test_ssdp_malformed_packets_and_rate_limit(self):
        ssdp_port = _find_free_udp_port()
        proc, rpc_port, _, tmp = _start_custom_daemon(
            HOST_BIN, '127.0.0.1',
            ['--ssdp-port', str(ssdp_port), '--mock-tone-hz', '3250000'],
        )
        self.addCleanup(_stop_custom_daemon, proc, tmp)

        malformed = [
            b'',
            b'\x00\x01\x02\xff\xfe',
            b'M-SEARCH * HTTP/1.1\r\n\x00MAN: "ssdp:discover"\r\nST: ssdp:all\r\n\r\n',
            b'M-SEARCH * HTTP/1.1',
            b'M-SEARCH * HTTP/1.1\r\nMAN: "ssdp:discover"\r\nST: ' + b'A' * 300 + b'\r\n\r\n',
            b'M-SEARCH * HTTP/1.1\r\nMAN: "ssdp:discover"\r\nST: ssdp:all\r\nX-Pad: ' + b'Z' * 2048 + b'\r\n\r\n',
        ]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(0.15)
            for pkt in malformed:
                s.sendto(pkt, ('127.0.0.1', ssdp_port))
            # None of the malformed packets should produce a reply
            with self.assertRaises(socket.timeout):
                s.recvfrom(4096)

        # Daemon still answers valid M-SEARCH after malformed barrage
        ok = self._query_ssdp(ssdp_port, _build_msearch())
        self.assertIsNotNone(ok)
        self.assertTrue(ok.startswith(b'HTTP/1.1 200 OK\r\n'))

        # Rate-limit check: flood 32 valid M-SEARCH packets inside a single 1s window;
        # token bucket is 16/s (already spent 1 above -> expect <= 16 replies).
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            req = _build_msearch()
            for _ in range(32):
                s.sendto(req, ('127.0.0.1', ssdp_port))
            replies = 0
            s.settimeout(0.25)
            deadline = time.monotonic() + 0.5
            while time.monotonic() < deadline:
                try:
                    data, _ = s.recvfrom(4096)
                    if data.startswith(b'HTTP/1.1 200 OK'):
                        replies += 1
                except socket.timeout:
                    break
        self.assertGreaterEqual(replies, 1)
        self.assertLessEqual(replies, 16)

        # RPC still completely healthy
        with sr.SoapyRemoteClient('127.0.0.1', rpc_port) as cli:
            self.assertEqual(cli.get_server_id(), MOCK_UUID)
            cli.hangup()

    def test_ssdp_multicast_notify_and_byebye(self):
        ssdp_port = _find_free_udp_port()
        # Bind multicast observer BEFORE starting daemon so we can capture startup NOTIFY + byebye
        mcast_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        self.addCleanup(mcast_sock.close)
        mcast_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, 'SO_REUSEPORT'):
            try:
                mcast_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except OSError:
                pass
        mcast_joined = False
        try:
            # Bind specifically to the multicast group address so this observer NEVER
            # competes via SO_REUSEPORT hash-balancing for unicast 127.0.0.1 M-SEARCH.
            mcast_sock.bind((SSDP_MCAST_ADDR, ssdp_port))
            mreq = struct.pack('=4s4s', socket.inet_aton(SSDP_MCAST_ADDR), socket.inet_aton('0.0.0.0'))
            mcast_sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
            mcast_joined = True
        except OSError:
            pass

        proc, rpc_port, _, tmp = _start_custom_daemon(
            HOST_BIN, '0.0.0.0',
            ['--ssdp-port', str(ssdp_port), '--mock-tone-hz', '3250000'],
        )
        try:
            # Send unicast M-SEARCH on loopback (works even if multicast unavailable)
            raw = self._query_ssdp(ssdp_port, _build_msearch(host=f'{SSDP_MCAST_ADDR}:{ssdp_port}'))
            self.assertIsNotNone(raw)
            start, hdrs = _parse_http_headers_exact_case(raw)
            self.assertEqual(start, 'HTTP/1.1 200 OK')
            self.assertTrue(hdrs.get('LOCATION', '').endswith(f':{rpc_port}'))

            if mcast_joined:
                # Drain any startup NOTIFY ssdp:alive and also send multicast M-SEARCH
                saw_alive = False
                mcast_sock.settimeout(0.4)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as q:
                    q.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
                    try:
                        q.sendto(_build_msearch(host=f'{SSDP_MCAST_ADDR}:{ssdp_port}'), (SSDP_MCAST_ADDR, ssdp_port))
                    except OSError:
                        pass
                deadline = time.monotonic() + 0.8
                while time.monotonic() < deadline:
                    try:
                        pkt, _ = mcast_sock.recvfrom(4096)
                    except socket.timeout:
                        break
                    sline, h = _parse_http_headers_exact_case(pkt)
                    if sline == 'NOTIFY * HTTP/1.1' and h.get('NTS') == 'ssdp:alive' and h.get('NT') == SSDP_TARGET:
                        self.assertIn('LOCATION', h)
                        self.assertIn('CACHE-CONTROL', h)
                        self.assertEqual(h.get('USN'), f'uuid:{MOCK_UUID}::{SSDP_TARGET}')
                        saw_alive = True
                        break

                # Clean shutdown must emit ssdp:byebye (omitting CACHE-CONTROL & LOCATION)
                rc, _ = _stop_custom_daemon(proc, tmp)
                proc = None
                self.assertEqual(rc, 0)
                if saw_alive:
                    saw_byebye = False
                    mcast_sock.settimeout(0.5)
                    deadline = time.monotonic() + 1.0
                    while time.monotonic() < deadline:
                        try:
                            pkt, _ = mcast_sock.recvfrom(4096)
                        except socket.timeout:
                            break
                        sline, h = _parse_http_headers_exact_case(pkt)
                        if sline == 'NOTIFY * HTTP/1.1' and h.get('NTS') == 'ssdp:byebye':
                            self.assertEqual(h.get('NT'), SSDP_TARGET)
                            self.assertNotIn('LOCATION', h)
                            self.assertNotIn('CACHE-CONTROL', h)
                            saw_byebye = True
                            break
                    self.assertTrue(saw_byebye, 'clean SIGTERM must emit NOTIFY ssdp:byebye')
        finally:
            if proc is not None:
                _stop_custom_daemon(proc, tmp)

    def test_no_ssdp_flag_and_find_make_serial(self):
        proc, rpc_port, _, tmp = _start_custom_daemon(
            HOST_BIN, '127.0.0.1', ['--no-ssdp', '--mock-tone-hz', '3250000'],
        )
        self.addCleanup(_stop_custom_daemon, proc, tmp)

        with sr.SoapyRemoteClient('127.0.0.1', rpc_port) as cli:
            found = cli.find({})
            self.assertEqual(len(found), 1)
            self.assertEqual(found[0].get('driver'), 'w1700k')
            self.assertEqual(found[0].get('hardware'), 'W1700K')
            self.assertEqual(found[0].get('serial'), MOCK_SERIAL)
            self.assertEqual(found[0].get('remote:prot'), 'udp')

            self.assertEqual(len(cli.find({'serial': MOCK_SERIAL})), 1)
            self.assertEqual(cli.find({'serial': 'w1700k-mismatch'}), [])

            with self.assertRaises(sr.SoapyRemoteError):
                cli.make({'serial': 'w1700k-mismatch'})

            cli.make({'serial': MOCK_SERIAL})
            hw = cli.get_hardware_info()
            self.assertEqual(hw.get('serial'), MOCK_SERIAL)
            self.assertEqual(cli.get_server_id(), MOCK_UUID)
            cli.unmake()
            cli.hangup()

    def test_bb_offset_reset_across_sessions_and_probe_isolation(self):
        proc, rpc_port, status_file, tmp = _start_custom_daemon(
            HOST_BIN, '127.0.0.1', ['--no-ssdp', '--mock-tone-hz', '3250000'],
        )
        self.addCleanup(_stop_custom_daemon, proc, tmp)

        # Session 1: set BB=+2 MHz -> verify 2444 MHz -> clean UNMAKE
        with sr.SoapyRemoteClient('127.0.0.1', rpc_port) as c1:
            c1.make({'serial': MOCK_SERIAL})
            c1.set_sample_rate(sr.SOAPY_SDR_RX, 0, 5e6)
            c1.set_frequency_component(sr.SOAPY_SDR_RX, 0, 'RF', 2442e6)
            c1.set_frequency_component(sr.SOAPY_SDR_RX, 0, 'BB', 2e6)
            self.assertAlmostEqual(c1.get_frequency(sr.SOAPY_SDR_RX, 0), 2444e6, delta=1.0)
            self.assertAlmostEqual(c1.get_frequency_component(sr.SOAPY_SDR_RX, 0, 'BB'), 2e6, delta=1.0)
            c1.unmake()
            c1.hangup()

        # Session 2: fresh MAKE -> set RF=2442 MHz (no BB) -> must be 2442 MHz, NOT 2444 MHz!
        c2 = sr.SoapyRemoteClient('127.0.0.1', rpc_port)
        c2.make({'serial': MOCK_SERIAL})
        c2.set_frequency_component(sr.SOAPY_SDR_RX, 0, 'RF', 2442e6)
        self.assertAlmostEqual(c2.get_frequency(sr.SOAPY_SDR_RX, 0), 2442e6, delta=1.0)
        self.assertAlmostEqual(c2.get_frequency_component(sr.SOAPY_SDR_RX, 0, 'BB'), 0.0, delta=1.0)

        # Start a stream so status becomes "streaming", then probe with a second FIND+HANGUP client;
        # the probe disconnecting MUST NOT clobber status.json to "idle"!
        sid, ds, ss, _ = c2.setup_udp_stream(sr.SOAPY_SDR_RX, 'CS16', [0], mtu=1500)
        try:
            self.assertEqual(c2.activate_stream(sid), 0)
            with sr.SoapyRemoteClient('127.0.0.1', rpc_port) as probe:
                self.assertEqual(len(probe.find({})), 1)
                probe.hangup()
            time.sleep(0.05)
            st_mid = json.loads(status_file.read_text(encoding='utf-8'))
            self.assertEqual(st_mid.get('state'), 'streaming')

            # Now set BB=-3 MHz and abruptly drop TCP without UNMAKE
            c2.set_frequency_component(sr.SOAPY_SDR_RX, 0, 'BB', -3e6)
            self.assertAlmostEqual(c2.get_frequency(sr.SOAPY_SDR_RX, 0), 2439e6, delta=1.0)
        finally:
            ds.close()
            ss.close()
            c2.close()

        # Wait for daemon to detect abrupt disconnect -> status returns to "idle" & BB resets to 0
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            try:
                st = json.loads(status_file.read_text(encoding='utf-8'))
                if st.get('state') == 'idle':
                    break
            except (OSError, json.JSONDecodeError):
                pass
            time.sleep(0.03)
        self.assertEqual(json.loads(status_file.read_text(encoding='utf-8')).get('state'), 'idle')

        with sr.SoapyRemoteClient('127.0.0.1', rpc_port) as c3:
            c3.make({'serial': MOCK_SERIAL})
            c3.set_frequency_component(sr.SOAPY_SDR_RX, 0, 'RF', 2442e6)
            self.assertAlmostEqual(c3.get_frequency(sr.SOAPY_SDR_RX, 0), 2442e6, delta=1.0)
            self.assertAlmostEqual(c3.get_frequency_component(sr.SOAPY_SDR_RX, 0, 'BB'), 0.0, delta=1.0)
            c3.unmake()
            c3.hangup()

    def test_channel_settings_rpc_1403_1404(self):
        """A4: SOAPY_REMOTE_WRITE_CHANNEL_SETTING (1403) & READ_CHANNEL_SETTING (1404)."""
        proc, rpc_port, _, tmp = _start_custom_daemon(
            HOST_BIN, '127.0.0.1', ['--no-ssdp', '--mock-tone-hz', '3250000'],
        )
        self.addCleanup(_stop_custom_daemon, proc, tmp)

        with sr.SoapyRemoteClient('127.0.0.1', rpc_port) as cli:
            cli.make({'serial': MOCK_SERIAL})
            # 1403: char dir, int32 ch, string key, string val -> VOID
            u_wr = cli._call(
                sr.RpcPacker()
                .pack_call(CALL_WRITE_CHANNEL_SETTING)
                .pack_char(sr.SOAPY_SDR_RX)
                .pack_int32(0)
                .pack_string('rf_port')
                .pack_string('2.4G')
            )
            u_wr.assert_done()

            # 1404: char dir, int32 ch, string key -> string ""
            u_rd = cli._call(
                sr.RpcPacker()
                .pack_call(CALL_READ_CHANNEL_SETTING)
                .pack_char(sr.SOAPY_SDR_RX)
                .pack_int32(0)
                .pack_string('rf_port')
            )
            val = u_rd.unpack_string()
            u_rd.assert_done()
            self.assertEqual(val, '')
            cli.unmake()
            cli.hangup()

    def test_udp_gratuitous_ack_small_window_nat_remap_and_live_rate_switch(self):
        """A1 + A5: UDP gratuitous ACK pinhole wait, small-window cap, NAT port remap,
        and live setSampleRate() wideband <-> DDC transition while streaming.
        """
        proc, rpc_port, _, tmp = _start_custom_daemon(
            HOST_BIN, '127.0.0.1', ['--no-ssdp', '--mock-tone-hz', '3250000'],
        )
        self.addCleanup(_stop_custom_daemon, proc, tmp)

        with sr.SoapyRemoteClient('127.0.0.1', rpc_port) as cli:
            cli.make({'serial': MOCK_SERIAL})
            # Start wideband 40 Msps (DDC disengaged)
            cli.set_sample_rate(sr.SOAPY_SDR_RX, 0, 40e6)
            sid, ds, ss, srv_data_port = cli.setup_udp_stream(sr.SOAPY_SDR_RX, 'CS16', [0], mtu=1500)
            nat_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                self.assertEqual(cli.activate_stream(sid), 0)

                # 1. Pinhole wait: NO packets should arrive before gratuitous ACK (check 80ms)
                ds.settimeout(0.08)
                with self.assertRaises(socket.timeout):
                    ds.recv(2048)

                # 2. NAT source-port remap + small macOS-style window (max_in_flight=4):
                # Send gratuitous ACK from a DIFFERENT local UDP port (`nat_sock`)
                nat_sock.connect(('127.0.0.1', srv_data_port))
                nat_sock.send(sr.pack_flow_ack(0, 4))
                nat_sock.settimeout(2.0)

                # Drain packets without advancing ACK; window=4 must bound in-flight burst!
                got_seqs = []
                nat_sock.settimeout(0.25)
                deadline = time.monotonic() + 0.4
                while time.monotonic() < deadline:
                    try:
                        pkt = nat_sock.recv(2048)
                    except socket.timeout:
                        break
                    _, seq, elems, _, _ = sr.parse_stream_header(pkt)
                    self.assertGreater(elems, 0)
                    got_seqs.append(seq)
                self.assertGreaterEqual(len(got_seqs), 1, 'server did not deliver UDP to NAT-remapped port')
                self.assertLessEqual(len(got_seqs), 8, f'small window=4 burst exceeded cap: {len(got_seqs)} pkts')

                # 3. Advance ACK and switch sample rate live 40 Msps -> 5 Msps (engages DDC!) -> 40 Msps
                last_seq = got_seqs[-1]
                cli.set_sample_rate(sr.SOAPY_SDR_RX, 0, 5e6)
                self.assertAlmostEqual(cli.get_sample_rate(sr.SOAPY_SDR_RX, 0), 5e6, delta=1.0)
                nat_sock.send(sr.pack_flow_ack(last_seq, 32))
                nat_sock.settimeout(3.0)
                post_ddc_pkts = 0
                for _ in range(4):
                    pkt = nat_sock.recv(2048)
                    _, seq, elems, _, _ = sr.parse_stream_header(pkt)
                    self.assertGreater(elems, 0)
                    last_seq = seq
                    post_ddc_pkts += 1
                    nat_sock.send(sr.pack_flow_ack(last_seq, 32))
                self.assertEqual(post_ddc_pkts, 4)

                # Switch back 5 Msps -> 40 Msps live while streaming
                cli.set_sample_rate(sr.SOAPY_SDR_RX, 0, 40e6)
                self.assertAlmostEqual(cli.get_sample_rate(sr.SOAPY_SDR_RX, 0), 40e6, delta=1.0)
                nat_sock.send(sr.pack_flow_ack(last_seq, 32))
                pkt_wb = nat_sock.recv(2048)
                _, _, elems_wb, _, _ = sr.parse_stream_header(pkt_wb)
                self.assertGreater(elems_wb, 0)

                self.assertEqual(cli.deactivate_stream(sid), 0)
                cli.close_stream(sid)
            finally:
                nat_sock.close()
                ds.close()
                ss.close()
            cli.unmake()
            cli.hangup()


# ---------------------------------------------------------------------------
# 2. Real Upstream SoapySDR + SoapyRemote Client Integration Tests
# ---------------------------------------------------------------------------
@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build')
@unittest.skipUnless(_upstream_soapy_available(), 'upstream SoapySDR+SoapyRemote build not present in /tmp/soapy-test/inst')
class UpstreamSoapySdrClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        r = subprocess.run(
            [sys.executable, str(SERVICE_DIR / 'build.py'), 'host'],
            capture_output=True, text=True,
        )
        if r.returncode != 0:
            raise AssertionError('soapyremote host build failed:\n' + r.stderr)

    def test_upstream_soapysdrutil_find_and_probe(self):
        proc, rpc_port, _, tmp = _start_custom_daemon(
            HOST_BIN, '127.0.0.1', ['--no-ssdp', '--mock-tone-hz', '3250000'],
        )
        self.addCleanup(_stop_custom_daemon, proc, tmp)
        env = _upstream_soapy_env()

        r_find = subprocess.run(
            [str(UPSTREAM_SOAPY_UTIL), f'--find=driver=remote,remote=tcp://127.0.0.1:{rpc_port}'],
            capture_output=True, text=True, env=env, timeout=10,
        )
        self.assertEqual(r_find.returncode, 0, r_find.stderr)
        self.assertIn('remote:driver = w1700k', r_find.stdout)
        self.assertIn(f'serial = {MOCK_SERIAL}', r_find.stdout)

        r_probe = subprocess.run(
            [str(UPSTREAM_SOAPY_UTIL), f'--probe=driver=remote,remote=tcp://127.0.0.1:{rpc_port},serial={MOCK_SERIAL}'],
            capture_output=True, text=True, env=env, timeout=10,
        )
        self.assertEqual(r_probe.returncode, 0, r_probe.stderr)
        self.assertIn('driver=w1700k', r_probe.stdout)
        self.assertIn(f'serial={MOCK_SERIAL}', r_probe.stdout)

    def test_upstream_cpp_sdrangel_flow_bb_reset_and_fft(self):
        build_tmp = Path(tempfile.mkdtemp(prefix='w1700k-up-soapy-'))
        self.addCleanup(shutil.rmtree, build_tmp, True)
        harness = _compile_upstream_harness(build_tmp)

        proc, rpc_port, _, tmp = _start_custom_daemon(
            HOST_BIN, '127.0.0.1', ['--no-ssdp', '--mock-tone-hz', '3250000'],
        )
        self.addCleanup(_stop_custom_daemon, proc, tmp)

        run = subprocess.run(
            [str(harness), f'tcp://127.0.0.1:{rpc_port}'],
            capture_output=True, text=True, env=_upstream_soapy_env(), timeout=20,
        )
        self.assertEqual(run.returncode, 0, f'stdout:\n{run.stdout}\nstderr:\n{run.stderr}')
        self.assertIn('UPSTREAM_SOAPY_CHECK: ALL PASS', run.stdout)


# ---------------------------------------------------------------------------
# 3. ddc_decim.h Accuracy, Phase Continuity, Tail Lengths & Throughput Tests
# ---------------------------------------------------------------------------
@unittest.skipUnless(sys.platform == 'linux', 'Linux host toolchain')
class DdcDecimRegressionTests(unittest.TestCase):
    _C_HARNESS = r'''
#define _GNU_SOURCE
#define DDC_DECIM_IMPLEMENTATION
#include "ddc_decim.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CHECK(cond) do { \
	if (!(cond)) { \
		fprintf(stderr, "CHECK FAILED at line %d: %s\n", __LINE__, #cond); \
		exit(1); \
	} \
} while (0)

static uint32_t pack_raw14_word(int16_t si, int16_t sq, uint32_t spare_bits)
{
	/* MT7996 raw14 format: I in [29:16], Q in [13:0]; spare top bits must be ignored */
	uint32_t ui = ((uint32_t)si) & 0x3fffu;
	uint32_t uq = ((uint32_t)sq) & 0x3fffu;
	return (ui << 16) | uq | (spare_bits & 0xc000c000u);
}

static void gen_raw14_tone(uint32_t *words, size_t n, double fs_hz, double tone_hz, double amp)
{
	const double two_pi = 6.28318530717958647692;
	for (size_t k = 0; k < n; k++) {
		double ph = two_pi * (tone_hz / fs_hz) * (double)k;
		int16_t si = (int16_t)llround(amp * cos(ph));
		int16_t sq = (int16_t)llround(amp * sin(ph));
		/* Inject alternating garbage in spare bits [31:30] and [15:14] */
		uint32_t spare = ((k & 1u) ? 0xc000c000u : 0x80004000u);
		words[k] = pack_raw14_word(si, sq, spare);
	}
}

static void test_fft_peak_and_stopband(void)
{
	const double fs_in = 40e6;
	const size_t n_in = 16384u;
	uint32_t *words = malloc(n_in * sizeof(uint32_t));
	int16_t *out = malloc(n_in * 2u * sizeof(int16_t));
	CHECK(words && out);

	/* 1) Passband FFT peak: +3.25 MHz tone, offset +2.0 MHz, decim=8 (5 Msps) -> +1.25 MHz */
	gen_raw14_tone(words, n_in, fs_in, 3.25e6, 4096.0);
	struct ddc_decim_engine eng;
	ddc_decim_init(&eng, fs_in, 2.0e6, 8u);
	size_t n_out = ddc_decim_process_raw14(&eng, words, n_in, out, n_in);
	CHECK(n_out == n_in / 8u);

	const size_t skip = 128u;
	const size_t N = 1024u;
	const double fs_out = 5.0e6;
	const double two_pi = 6.28318530717958647692;
	double best_mag = -1.0;
	int best_bin = 0;
	double noise_pwr = 0.0;
	size_t noise_cnt = 0;
	int expect_bin = (int)llround(1.25e6 * (double)N / fs_out);

	for (int k = 0; k < (int)N; k++) {
		double re = 0.0, im = 0.0;
		double w = -two_pi * (double)k / (double)N;
		for (size_t n = 0; n < N; n++) {
			double win = 0.5 * (1.0 - cos(two_pi * (double)n / (double)N));
			double ii = (double)out[2u * (skip + n)] * win;
			double qq = (double)out[2u * (skip + n) + 1u] * win;
			double c = cos(w * (double)n);
			double s = sin(w * (double)n);
			re += ii * c - qq * s;
			im += ii * s + qq * c;
		}
		double mag = hypot(re, im) / (double)N;
		if (mag > best_mag) {
			best_mag = mag;
			best_bin = k;
		}
		int dist = abs(k - expect_bin);
		if (dist > (int)N / 2) dist = (int)N - dist;
		if (dist > 4) {
			noise_pwr += mag * mag;
			noise_cnt++;
		}
	}
	double snr_db = 20.0 * log10((best_mag + 1e-12) / (sqrt(noise_pwr / (double)noise_cnt) + 1e-12));
	CHECK(best_bin == expect_bin);
	CHECK(snr_db > 55.0);

	/* 2) Stopband attenuation: decim=8 (5 Msps), offset +2.0 MHz, interferer at +6.5 MHz (+4.5 MHz offset > 2.5 MHz Nyquist) */
	gen_raw14_tone(words, n_in, fs_in, 6.5e6, 4096.0);
	ddc_decim_init(&eng, fs_in, 2.0e6, 8u);
	n_out = ddc_decim_process_raw14(&eng, words, n_in, out, n_in);
	CHECK(n_out == n_in / 8u);
	double rej_pwr = 0.0;
	for (size_t k = skip; k < n_out; k++) {
		double ii = (double)out[2u * k];
		double qq = (double)out[2u * k + 1u];
		rej_pwr += ii * ii + qq * qq;
	}
	double rej_rms = sqrt(rej_pwr / (double)(n_out - skip));
	double rej_db = 20.0 * log10(4096.0 / (rej_rms + 1e-12));
	CHECK(rej_db > 55.0);

	/* 3) Stopband attenuation at decim=2 (40 -> 20 Msps): interferer at +16 MHz (> 10 MHz Nyquist) */
	gen_raw14_tone(words, n_in, fs_in, 16.0e6, 4096.0);
	ddc_decim_init(&eng, fs_in, 0.0, 2u);
	n_out = ddc_decim_process_raw14(&eng, words, n_in, out, n_in);
	CHECK(n_out == n_in / 2u);
	rej_pwr = 0.0;
	for (size_t k = skip; k < n_out; k++) {
		double ii = (double)out[2u * k];
		double qq = (double)out[2u * k + 1u];
		rej_pwr += ii * ii + qq * qq;
	}
	double rej2_db = 20.0 * log10(4096.0 / (sqrt(rej_pwr / (double)(n_out - skip)) + 1e-12));
	CHECK(rej2_db > 55.0);

	printf("FFT_STOPBAND: peak_bin=%d snr=%.1fdB rej8=%.1fdB rej2=%.1fdB\n",
	       best_bin, snr_db, rej_db, rej2_db);

	free(words);
	free(out);
}

static void test_phase_continuity_and_odd_tails(void)
{
	const double fs_in = 80e6;
	const size_t n_in = 8192u;
	uint32_t *words = malloc(n_in * sizeof(uint32_t));
	int16_t *ref = malloc(n_in * 2u * sizeof(int16_t));
	int16_t *chk = malloc(n_in * 2u * sizeof(int16_t));
	CHECK(words && ref && chk);

	gen_raw14_tone(words, n_in, fs_in, 3.125e6, 3500.0);

	const unsigned decs[] = { 1u, 2u, 4u, 8u, 16u, 32u, 64u, 128u };
	const double offsets[] = { 0.0, 2.5e6, -4.25e6 };
	const size_t tails[] = { 1u, 3u, 5u, 7u, 15u, 17u, 1023u, 2u, 4u, 13u, 255u, 257u };

	for (size_t di = 0; di < sizeof(decs) / sizeof(decs[0]); di++) {
		for (size_t oi = 0; oi < sizeof(offsets) / sizeof(offsets[0]); oi++) {
			struct ddc_decim_engine e_ref, e_chk;
			ddc_decim_init(&e_ref, fs_in, offsets[oi], decs[di]);
			ddc_decim_init(&e_chk, fs_in, offsets[oi], decs[di]);

			size_t n_ref = ddc_decim_process_raw14(&e_ref, words, n_in, ref, n_in);
			CHECK(n_ref == n_in / decs[di]);

			size_t pos = 0, out_pos = 0, ti = 0;
			while (pos < n_in) {
				size_t step = tails[ti % (sizeof(tails) / sizeof(tails[0]))];
				ti++;
				if (step > n_in - pos) step = n_in - pos;
				size_t got = ddc_decim_process_raw14(
					&e_chk, words + pos, step,
					chk + out_pos * 2u, n_in - out_pos);
				out_pos += got;
				pos += step;
			}
			CHECK(out_pos == n_ref);
			int max_diff = 0;
			for (size_t k = 0; k < n_ref * 2u; k++) {
				int diff = abs((int)ref[k] - (int)chk[k]);
				if (diff > max_diff) max_diff = diff;
			}
			CHECK(max_diff <= 1);
		}
	}

	/* Verify strict out_max_samples truncation bounds (ASan guards exact allocation) */
	for (size_t cap = 1u; cap <= 17u; cap += 2u) {
		int16_t *small = malloc(cap * 2u * sizeof(int16_t));
		CHECK(small);
		struct ddc_decim_engine eng;
		ddc_decim_init(&eng, fs_in, 1.5e6, 4u);
		size_t got = ddc_decim_process_raw14(&eng, words, 1024u, small, cap);
		CHECK(got <= cap);
		free(small);
	}

	free(words);
	free(ref);
	free(chk);
	printf("TAIL_CONTINUITY: PASS\n");
}

static void test_packers_all_tail_lengths(void)
{
	const size_t lens[] = { 0u, 1u, 3u, 5u, 7u, 15u, 17u, 1023u };
	for (size_t li = 0; li < sizeof(lens) / sizeof(lens[0]); li++) {
		size_t n = lens[li];
		int16_t *in = calloc(n ? n * 2u : 2u, sizeof(int16_t));
		int16_t *cs16 = calloc(n ? n * 2u : 2u, sizeof(int16_t));
		uint8_t *cs12 = calloc(n ? n * 3u : 3u, sizeof(uint8_t));
		float *cf32 = calloc(n ? n * 2u : 2u, sizeof(float));
		CHECK(in && cs16 && cs12 && cf32);

		for (size_t k = 0; k < n; k++) {
			int16_t vi = (k == 0) ? -8192 : (k == 1 ? 8191 : (int16_t)(((int)(k * 37u) % 16384) - 8192));
			int16_t vq = (k == 0) ? 8191 : (k == 1 ? -8192 : (int16_t)(((int)(k * 53u) % 16384) - 8192));
			in[2u * k] = vi;
			in[2u * k + 1u] = vq;
		}
		ddc_decim_pack_cs16(in, n, cs16);
		ddc_decim_pack_cs12(in, n, cs12);
		ddc_decim_pack_cf32(in, n, cf32);

		for (size_t k = 0; k < n; k++) {
			/* CS16 shifts 14-bit left by 2 (with -8192 -> -32768, 8191 -> 32764) */
			CHECK(cs16[2u * k] == (int16_t)((uint16_t)in[2u * k] << 2));
			CHECK(cs16[2u * k + 1u] == (int16_t)((uint16_t)in[2u * k + 1u] << 2));
			/* CF32 divides by 8192.0f */
			CHECK(fabsf(cf32[2u * k] - ((float)in[2u * k] / 8192.0f)) < 1e-6f);
			CHECK(fabsf(cf32[2u * k + 1u] - ((float)in[2u * k + 1u] / 8192.0f)) < 1e-6f);
			/* CS12 unpack matching upstream ClientStreamData.cpp */
			uint8_t b0 = cs12[3u * k];
			uint8_t b1 = cs12[3u * k + 1u];
			uint8_t b2 = cs12[3u * k + 2u];
			int16_t ui = (int16_t)(((uint16_t)b1 << 12) | ((uint16_t)b0 << 4));
			int16_t uq = (int16_t)(((uint16_t)b2 << 8) | ((uint16_t)b1 & 0xf0u));
			int16_t exp_i = (int16_t)((uint16_t)(in[2u * k] >> 2) << 4);
			int16_t exp_q = (int16_t)((uint16_t)(in[2u * k + 1u] >> 2) << 4);
			CHECK(ui == exp_i && uq == exp_q);
		}
		free(in);
		free(cs16);
		free(cs12);
		free(cf32);
	}
	printf("PACKERS_TAILS: PASS\n");
}

static void test_throughput_regression(void)
{
	const size_t chunk = 2048u;
	const size_t iters = 1000u; /* 2.048M input samples */
	uint32_t *words = malloc(chunk * sizeof(uint32_t));
	int16_t *out = malloc(chunk * 2u * sizeof(int16_t));
	CHECK(words && out);
	gen_raw14_tone(words, chunk, 40e6, 3.25e6, 4096.0);

	const unsigned decs[] = { 8u, 2u };
	for (size_t di = 0; di < 2u; di++) {
		struct ddc_decim_engine eng;
		ddc_decim_init(&eng, 40e6, 2.0e6, decs[di]);
		struct timespec t0, t1;
		clock_gettime(CLOCK_MONOTONIC, &t0);
		size_t tot_out = 0;
		for (size_t i = 0; i < iters; i++)
			tot_out += ddc_decim_process_raw14(&eng, words, chunk, out, chunk);
		clock_gettime(CLOCK_MONOTONIC, &t1);
		double dt = (double)(t1.tv_sec - t0.tv_sec) + 1e-9 * (double)(t1.tv_nsec - t0.tv_nsec);
		double in_msps = ((double)(chunk * iters) / 1e6) / (dt > 1e-9 ? dt : 1e-9);
		CHECK(tot_out == (chunk * iters) / decs[di]);
		printf("THROUGHPUT[decim=%u]: %.1f Msps_in (%.2f Msps_out)\n",
		       decs[di], in_msps, in_msps / (double)decs[di]);
	}
	free(words);
	free(out);
}

int main(void)
{
	test_fft_peak_and_stopband();
	test_phase_continuity_and_odd_tails();
	test_packers_all_tail_lengths();
	test_throughput_regression();
	printf("DDC_DECIM_CHECK: ALL PASS\n");
	return 0;
}
'''

    def test_ddc_decim_strict_asan_and_aarch64_neon_compile(self):
        gcc = shutil.which('gcc')
        if not gcc:
            self.skipTest('needs gcc')
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-ddc-decim-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        src = tmp / 'ddc_decim_check.c'
        src.write_text(self._C_HARNESS, encoding='utf-8')
        inc = f'-I{ROOT / "services/common/src"}'

        # 1. Strict GCC -Os -Wall -Wextra -Werror -Wstack-usage=16384
        strict_bin = tmp / 'ddc_decim_strict'
        r1 = subprocess.run(
            [gcc, '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror', '-Wstack-usage=16384',
             inc, str(src), '-lm', '-o', str(strict_bin)],
            capture_output=True, text=True,
        )
        self.assertEqual(r1.returncode, 0, r1.stderr)
        run1 = subprocess.run([str(strict_bin)], capture_output=True, text=True, timeout=20)
        self.assertEqual(run1.returncode, 0, f'stdout:\n{run1.stdout}\nstderr:\n{run1.stderr}')
        self.assertIn('DDC_DECIM_CHECK: ALL PASS', run1.stdout)

        # 2. ASan + UBSan (-fno-sanitize-recover=all)
        asan_bin = tmp / 'ddc_decim_asan'
        r2 = subprocess.run(
            [gcc, '-std=gnu11', '-O1', '-g', '-fsanitize=address,undefined',
             '-fno-sanitize-recover=all', '-fno-omit-frame-pointer',
             '-Wall', '-Wextra', '-Werror', inc, str(src), '-lm', '-o', str(asan_bin)],
            capture_output=True, text=True,
        )
        self.assertEqual(r2.returncode, 0, r2.stderr)
        env = dict(os.environ, ASAN_OPTIONS='detect_leaks=1:halt_on_error=1',
                   UBSAN_OPTIONS='print_stacktrace=1:halt_on_error=1')
        run2 = subprocess.run([str(asan_bin)], capture_output=True, text=True, env=env, timeout=30)
        self.assertEqual(run2.returncode, 0, f'stdout:\n{run2.stdout}\nstderr:\n{run2.stderr}')
        self.assertIn('DDC_DECIM_CHECK: ALL PASS', run2.stdout)

        # 3. Cross-compile AArch64 NEON path with zig cc -target aarch64-linux-musl -mcpu=cortex_a53
        uv = shutil.which('uv')
        if uv:
            arm_bin = tmp / 'ddc_decim_arm64'
            r3 = subprocess.run(
                [uv, 'run', '--with', 'ziglang', 'python3', '-m', 'ziglang', 'cc',
                 '-target', 'aarch64-linux-musl', '-mcpu=cortex_a53', '-static',
                 '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror',
                 inc, str(src), '-lm', '-o', str(arm_bin)],
                capture_output=True, text=True,
            )
            self.assertEqual(r3.returncode, 0, r3.stderr)
            self.assertTrue(arm_bin.is_file() and arm_bin.stat().st_size > 0)


# ---------------------------------------------------------------------------
# 4. ASan + UBSan Full Daemon Lifecycle (SSDP + Serial + BB Reset + Upstream)
# ---------------------------------------------------------------------------
@unittest.skipUnless(sys.platform == 'linux', 'Linux host toolchain')
class SoapyRemoteAsanUbsanSdrangelTests(unittest.TestCase):
    def test_asan_ubsan_ssdp_bb_reset_and_upstream(self):
        gcc = shutil.which('gcc')
        if not gcc:
            self.skipTest('needs gcc')
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-sr2-asan-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        asan_bin = tmp / 'w1700k-soapyremoted-asan'
        srcs = [
            str(SERVICE_DIR / 'src' / s)
            for s in ('main.c', 'soapy_rpc.c', 'soapy_conv.c', 'soapy_radio.c',
                      'soapy_stream.c', 'soapy_ssdp.c')
        ] + [str(ROOT / 'services' / 'common' / 'src' / 'radio.c')]
        incs = [
            f'-I{ROOT / p}'
            for p in ('services/soapyremote/src', 'services/common/src',
                      'include', 'include/uapi', 'firmware')
        ]
        r = subprocess.run(
            [gcc, '-std=gnu11', '-O1', '-g', '-fsanitize=address,undefined',
             '-fno-sanitize-recover=all', '-fno-omit-frame-pointer',
             '-Wall', '-Wextra', '-Werror', *incs, *srcs, '-pthread', '-lm',
             '-o', str(asan_bin)],
            capture_output=True, text=True,
        )
        self.assertEqual(r.returncode, 0, r.stderr)

        asan_env = dict(
            os.environ,
            ASAN_OPTIONS='detect_leaks=1:halt_on_error=1',
            UBSAN_OPTIONS='print_stacktrace=1:halt_on_error=1',
        )
        ssdp_port = _find_free_udp_port()
        proc, rpc_port, _, dtmp = _start_custom_daemon(
            asan_bin, '127.0.0.1',
            ['--ssdp-port', str(ssdp_port), '--mock-tone-hz', '3250000'],
            env=asan_env,
        )
        try:
            # Exercise SSDP valid + malformed + rate limit under ASan/UBSan
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(1.0)
                s.sendto(b'\x00bad\xff', ('127.0.0.1', ssdp_port))
                s.sendto(b'M-SEARCH * HTTP/1.1\r\nX: ' + b'A' * 2000 + b'\r\n\r\n', ('127.0.0.1', ssdp_port))
                s.sendto(_build_msearch(st=SSDP_TARGET, host=f'{SSDP_MCAST_ADDR}:{ssdp_port}'), ('127.0.0.1', ssdp_port))
                reply, _ = s.recvfrom(4096)
                self.assertTrue(reply.startswith(b'HTTP/1.1 200 OK\r\n'))
                self.assertIn(f'LOCATION: tcp://127.0.0.1:{rpc_port}\r\n'.encode('ascii'), reply)

            # Exercise BB reset + serial matching under ASan/UBSan
            with sr.SoapyRemoteClient('127.0.0.1', rpc_port) as c1:
                self.assertEqual(c1.find({})[0].get('serial'), MOCK_SERIAL)
                c1.make({'serial': MOCK_SERIAL})
                c1.set_sample_rate(sr.SOAPY_SDR_RX, 0, 5e6)
                c1.set_frequency_component(sr.SOAPY_SDR_RX, 0, 'RF', 2442e6)
                c1.set_frequency_component(sr.SOAPY_SDR_RX, 0, 'BB', 2e6)
                self.assertAlmostEqual(c1.get_frequency(sr.SOAPY_SDR_RX, 0), 2444e6, delta=1.0)
                c1.unmake()
                c1.hangup()

            with sr.SoapyRemoteClient('127.0.0.1', rpc_port) as c2:
                c2.make({'serial': MOCK_SERIAL})
                c2.set_frequency_component(sr.SOAPY_SDR_RX, 0, 'RF', 2442e6)
                self.assertAlmostEqual(c2.get_frequency(sr.SOAPY_SDR_RX, 0), 2442e6, delta=1.0)
                c2.unmake()
                c2.hangup()

            # If upstream SoapySDR is available, run full real upstream C++ client against ASan daemon!
            if _upstream_soapy_available():
                harness = _compile_upstream_harness(tmp)
                run = subprocess.run(
                    [str(harness), f'tcp://127.0.0.1:{rpc_port}'],
                    capture_output=True, text=True, env=_upstream_soapy_env(), timeout=25,
                )
                self.assertEqual(run.returncode, 0, f'stdout:\n{run.stdout}\nstderr:\n{run.stderr}')
                self.assertIn('UPSTREAM_SOAPY_CHECK: ALL PASS', run.stdout)
        finally:
            rc, stderr_text = _stop_custom_daemon(proc, dtmp)

        self.assertEqual(rc, 0, f'ASan/UBSan daemon exited {rc}:\n{stderr_text}')
        self.assertNotIn('Sanitizer', stderr_text)
        self.assertNotIn('runtime error:', stderr_text)


# ---------------------------------------------------------------------------
# 5. libiio / iiod Protocol Compat (B1/B2/B3/B4) & ASan/UBSan Tests
# ---------------------------------------------------------------------------
@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build')
class IiodLibiioProtocolCompatTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        r = subprocess.run(
            [sys.executable, str(DDC_DIR / 'build.py'), 'host'],
            capture_output=True, text=True,
        )
        if r.returncode != 0:
            raise AssertionError('ddc host build failed:\n' + r.stderr)

    def _start_ddcd_bin(self, binary: Path, extra_args: list[str],
                        env: dict[str, str] | None = None) -> tuple[subprocess.Popen[bytes], int, int, Path]:
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-iiod-compat-'))
        port_file = tmp / 'http.port'
        status_file = tmp / 'status.json'
        proc = subprocess.Popen(
            [str(binary), '--listen', '127.0.0.1', '--http-port', '0',
             '--vfo-base-port', '0', '--rtltcp-port', '0', '--iiod-port', '0',
             '--rate', '80', '--lo', '2442e6',
             '--port-file', str(port_file), '--status', str(status_file),
             *extra_args],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env,
        )
        deadline = time.monotonic() + 5.0
        http_port = 0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                err = proc.stderr.read().decode('utf-8', 'replace') if proc.stderr else ''
                shutil.rmtree(tmp, ignore_errors=True)
                raise AssertionError(f'{binary.name} exited early ({proc.returncode}):\n{err}')
            if port_file.is_file():
                txt = port_file.read_text(encoding='utf-8').strip()
                if txt.isdigit() and int(txt) > 0:
                    http_port = int(txt)
                    break
            time.sleep(0.03)
        if http_port <= 0:
            proc.kill()
            proc.wait(timeout=2)
            shutil.rmtree(tmp, ignore_errors=True)
            raise AssertionError(f'{binary.name} did not bind HTTP port')
        code, raw = iiod_mod.http_req(http_port, 'GET', '/api/status')
        self.assertEqual(code, 200)
        iiod_port = int(json.loads(raw)['iiod']['port'])
        self.assertGreater(iiod_port, 0)
        return proc, http_port, iiod_port, tmp

    def _exercise_iiod_compat(self, iiod_port: int) -> None:
        with iiod_mod.StrictIiodClient('127.0.0.1', iiod_port) as ctrl:
            # B2: ZPRINT MUST return exact -EINVAL (-22), NOT -ENOSYS (-38)
            self.assertEqual(ctrl.zprint(), -iiod_mod.EINVAL)

            # B3 + B4: Validate XML filename attrs, TX_LO altvoltage1, cf-ad9361-dds-core-lpc, path rates
            _, root = ctrl.print_xml()
            devs = {d.attrib.get('name'): d for d in root.findall('device')}
            self.assertIn('ad9361-phy', devs)
            self.assertIn('cf-ad9361-lpc', devs)
            self.assertIn('cf-ad9361-dds-core-lpc', devs)

            # Every <attribute> inside every <channel> must carry non-empty filename="..."
            chan_attr_count = 0
            for dev in root.findall('device'):
                for ch in dev.findall('channel'):
                    for attr in ch.findall('attribute'):
                        chan_attr_count += 1
                        fname = attr.attrib.get('filename', '')
                        self.assertTrue(
                            bool(fname),
                            f'missing filename on {dev.attrib.get("name")}/{ch.attrib.get("id")}/{attr.attrib.get("name")}',
                        )
            self.assertGreaterEqual(chan_attr_count, 18)

            # Verify TX_LO altvoltage1 + libad9361 stubs read/write cleanly
            phy = devs['ad9361-phy']
            ch_ids = {(c.attrib.get('id'), c.attrib.get('name', ''), c.attrib.get('type')) for c in phy.findall('channel')}
            self.assertIn(('altvoltage1', 'TX_LO', 'output'), ch_ids)

            rc, val = ctrl.read_attr('iio:device0', 'rx_path_rates')
            self.assertGreater(rc, 0)
            self.assertIn('RXSAMP:', val)
            rc, val = ctrl.read_attr('iio:device0', 'tx_path_rates')
            self.assertGreater(rc, 0)
            self.assertIn('TXSAMP:', val)
            rc, val = ctrl.read_attr('iio:device0', 'filter_fir_config')
            self.assertGreater(rc, 0)
            self.assertGreater(ctrl.write_attr('iio:device0', 'filter_fir_config', 'RX 3 GAIN -6 DEC 1'), 0)
            self.assertGreater(ctrl.write_attr('iio:device0', 'rx_path_rates', val), 0)

            rc, val = ctrl.read_attr('iio:device0', 'powerdown', kind='OUTPUT', chn='altvoltage1')
            self.assertGreater(rc, 0)
            self.assertEqual(val, '1')
            self.assertGreater(ctrl.write_attr('iio:device0', 'frequency', '2445000000', kind='OUTPUT', chn='altvoltage1'), 0)
            rc, val = ctrl.read_attr('iio:device0', 'frequency', kind='OUTPUT', chn='altvoltage1')
            self.assertGreater(rc, 0)
            self.assertEqual(val, '2445000000')

            rc, val = ctrl.read_attr('iio:device2', 'sampling_frequency')
            self.assertGreater(rc, 0)
            self.assertTrue(val.isdigit())

            # Negative hardwaregain clamping (SDR++ default -1.0 dB -> 0 dB, 999 -> -EINVAL)
            self.assertGreater(ctrl.write_attr('iio:device0', 'gain_control_mode', 'manual', kind='INPUT', chn='voltage0'), 0)
            self.assertGreater(ctrl.write_attr('iio:device0', 'hardwaregain', '-1.0 dB', kind='INPUT', chn='voltage0'), 0)
            rc, gval = ctrl.read_attr('iio:device0', 'hardwaregain', kind='INPUT', chn='voltage0')
            self.assertGreater(rc, 0)
            self.assertTrue(gval.startswith('0.'), f'expected clamped 0 dB, got {gval!r}')
            self.assertEqual(ctrl.write_attr('iio:device0', 'hardwaregain', '999', kind='INPUT', chn='voltage0'), -iiod_mod.EINVAL)

            # Configure 5 Msps + tune RX_LO to 2445.75 MHz (tone at +5 MHz => +1.25 MHz baseband!)
            self.assertGreater(ctrl.write_attr('iio:device0', 'sampling_frequency', '5000000', kind='INPUT', chn='voltage0'), 0)
            self.assertGreater(ctrl.write_attr('iio:device0', 'frequency', '2445750000', kind='OUTPUT', chn='altvoltage0'), 0)

            # B1: Single-chunk large READBUF (16 KiB, 64 KiB, 131072 B) matching Linux libiio network_get_buffer!
            with iiod_mod.StrictIiodClient('127.0.0.1', iiod_port) as buf:
                self.assertEqual(buf.timeout_cmd(5000), 0)
                self.assertEqual(buf.set_buffers_count('iio:device1', 4), 0)
                self.assertEqual(buf.open_buf('iio:device1', 32768, '00000003'), 0)
                try:
                    for req_bytes in (16384, 65536, 131072):
                        n, mask, raw_iq, chunks = buf.readbuf('iio:device1', req_bytes, timeout=5.0)
                        self.assertEqual(n, req_bytes)
                        self.assertEqual(mask, '00000003')
                        self.assertEqual(len(raw_iq), req_bytes)
                        self.assertEqual(
                            chunks, [req_bytes],
                            f'READBUF {req_bytes} B was split into chunks={chunks} (breaks Linux libiio network_get_buffer!)',
                        )
                        # Verify zero framing drift immediately after single-chunk READBUF
                        self.assertEqual(buf.timeout_cmd(5000), 0)
                    # FFT peak check on the 131072-byte (32768-sample) single-chunk capture
                    peak_hz, snr_db = iiod_mod.estimate_complex_tone_hz(raw_iq, 5_000_000.0)
                    self.assertAlmostEqual(peak_hz, 1_250_000.0, delta=50_000.0)
                    self.assertGreater(snr_db, 40.0)
                finally:
                    self.assertEqual(buf.close_buf('iio:device1'), 0)

    def test_iiod_zprint_einval_single_chunk_large_readbuf_and_pluto_xml(self):
        proc, _, iiod_port, tmp = self._start_ddcd_bin(
            DDC_HOST_BIN, ['--synth-tone-hz', '5000000', '--decim', '16', '--format', 'cs16'],
        )
        self.addCleanup(_stop_custom_daemon, proc, tmp)
        self._exercise_iiod_compat(iiod_port)

    def test_iiod_asan_ubsan_full_lifecycle(self):
        gcc = shutil.which('gcc')
        if not gcc:
            self.skipTest('needs gcc')
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-ddcd-asan-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        asan_bin = tmp / 'w1700k-ddcd-asan'
        srcs = [
            str(DDC_DIR / 'src' / s)
            for s in ('main.c', 'ddc_dsp.c', 'rtltcp.c', 'ddc_http.c', 'iiod.c')
        ] + [
            str(ROOT / 'services' / 'common' / 'src' / 'radio.c'),
            str(DDC_DIR / 'build' / 'host' / 'web_assets.c'),
        ]
        incs = [
            f'-I{ROOT / p}'
            for p in ('services/ddc/src', 'services/common/src', 'include', 'include/uapi', 'firmware')
        ]
        r = subprocess.run(
            [gcc, '-std=gnu11', '-O1', '-g', '-fsanitize=address,undefined',
             '-fno-sanitize-recover=all', '-fno-omit-frame-pointer',
             '-Wall', '-Wextra', '-Werror', *incs, *srcs, '-pthread', '-lm',
             '-o', str(asan_bin)],
            capture_output=True, text=True,
        )
        self.assertEqual(r.returncode, 0, r.stderr)

        asan_env = dict(
            os.environ,
            ASAN_OPTIONS='detect_leaks=1:halt_on_error=1',
            UBSAN_OPTIONS='print_stacktrace=1:halt_on_error=1',
        )
        proc, _, iiod_port, dtmp = self._start_ddcd_bin(
            asan_bin, ['--synth-tone-hz', '5000000', '--decim', '16', '--format', 'cs16'],
            env=asan_env,
        )
        try:
            self._exercise_iiod_compat(iiod_port)
        finally:
            rc, stderr_text = _stop_custom_daemon(proc, dtmp)

        self.assertEqual(rc, 0, f'ASan/UBSan ddcd exited {rc}:\n{stderr_text}')
        self.assertNotIn('Sanitizer', stderr_text)
        self.assertNotIn('runtime error:', stderr_text)


if __name__ == '__main__':
    unittest.main()
