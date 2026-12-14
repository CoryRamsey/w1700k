# SPDX-License-Identifier: MIT
"""Independent wire-exact protocol, streaming, compiler, kernel-framer, and adversarial tests
for w1700k-soapyremote (pure-C11 SoapyRemote v0x000400 RPC daemon + kernel export.c framer).

The Python SoapyRemote client below is implemented directly from upstream
pothosware/SoapyRemote wire definitions (SoapyRemoteDefs.hpp, SoapyRPCPacker.cpp,
SoapyRPCUnpacker.cpp, SoapyStreamEndpoint.cpp, ClientHandler.cpp, Streaming.cpp,
ClientStreamData.cpp) — independent of the C daemon under test.
"""
from __future__ import annotations

import cmath
import json
import math
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SERVICE_DIR = ROOT / 'services' / 'soapyremote'
HOST_BIN = SERVICE_DIR / 'build' / 'host' / 'w1700k-soapyremoted'
UNIT_BIN = SERVICE_DIR / 'build' / 'unit' / 'w1700k-soapyremoted'
KERNEL_DIR = ROOT / 'kernel' / 'w1700k_sdr'
KERNEL_TESTS = KERNEL_DIR / 'tests'
OVERLAY_SCRIPT = ROOT / 'platform' / 'rootfs' / 'overlay' / 'usr' / 'sbin' / 'w1700k-soapyremote'
MANIFEST_PATH = ROOT / 'services' / 'manifest.json'
DOC_PATH = ROOT / 'docs' / 'soapyremote.md'

# ---------------------------------------------------------------------------
# Upstream pothosware/SoapyRemote v0x000400 wire-protocol constants
# ---------------------------------------------------------------------------
SOAPY_RPC_VERSION = 0x000400
SOAPY_RPC_HEADER_WORD = 0x53525043  # "SRPC"
SOAPY_RPC_TRAILER_WORD = 0x43505253  # "CPRS"

# SoapySDR/Constants.h
SOAPY_SDR_TX = 0
SOAPY_SDR_RX = 1
SOAPY_SDR_END_BURST = 1 << 1
SOAPY_SDR_HAS_TIME = 1 << 2

# StreamEndpoint constants (SoapyStreamEndpoint.cpp)
PROTO_HEADER_SIZE = 40 + 8  # IPv6 + UDP
STREAM_HEADER_SIZE = 24     # !IIIiq

# SoapyRemoteTypes (SoapyRemoteDefs.hpp)
T_CHAR = 0
T_BOOL = 1
T_INT32 = 2
T_INT64 = 3
T_FLOAT64 = 4
T_COMPLEX128 = 5
T_STRING = 6
T_RANGE = 7
T_RANGE_LIST = 8
T_STRING_LIST = 9
T_FLOAT64_LIST = 10
T_KWARGS = 11
T_KWARGS_LIST = 12
T_EXCEPTION = 13
T_VOID = 14
T_CALL = 15
T_SIZE_LIST = 16
T_ARG_INFO = 17
T_ARG_INFO_LIST = 18

# SoapyRemoteCalls (SoapyRemoteDefs.hpp)
CALL_FIND = 0
CALL_MAKE = 1
CALL_UNMAKE = 2
CALL_HANGUP = 3
CALL_GET_SERVER_ID = 20
CALL_START_LOG_FORWARDING = 21
CALL_STOP_LOG_FORWARDING = 22
CALL_GET_DRIVER_KEY = 100
CALL_GET_HARDWARE_KEY = 101
CALL_GET_HARDWARE_INFO = 102
CALL_GET_NUM_CHANNELS = 202
CALL_GET_FULL_DUPLEX = 203
CALL_GET_CHANNEL_INFO = 204
CALL_SETUP_STREAM = 300
CALL_CLOSE_STREAM = 301
CALL_ACTIVATE_STREAM = 302
CALL_DEACTIVATE_STREAM = 303
CALL_GET_STREAM_FORMATS = 304
CALL_GET_NATIVE_STREAM_FORMAT = 305
CALL_GET_STREAM_ARGS_INFO = 306
CALL_LIST_ANTENNAS = 500
CALL_SET_ANTENNA = 501
CALL_GET_ANTENNA = 502
CALL_LIST_GAINS = 700
CALL_SET_GAIN_MODE = 701
CALL_GET_GAIN_MODE = 702
CALL_SET_GAIN = 703
CALL_SET_GAIN_ELEMENT = 704
CALL_GET_GAIN = 705
CALL_GET_GAIN_ELEMENT = 706
CALL_GET_GAIN_RANGE = 707
CALL_GET_GAIN_RANGE_ELEMENT = 708
CALL_HAS_GAIN_MODE = 709
CALL_SET_FREQUENCY = 800
CALL_SET_FREQUENCY_COMPONENT = 801
CALL_GET_FREQUENCY = 802
CALL_GET_FREQUENCY_COMPONENT = 803
CALL_LIST_FREQUENCIES = 804
CALL_GET_FREQUENCY_RANGE = 805
CALL_GET_FREQUENCY_RANGE_COMPONENT = 806
CALL_SET_SAMPLE_RATE = 900
CALL_GET_SAMPLE_RATE = 901
CALL_LIST_SAMPLE_RATES = 902
CALL_SET_BANDWIDTH = 903
CALL_GET_BANDWIDTH = 904
CALL_LIST_BANDWIDTHS = 905
CALL_GET_BANDWIDTH_RANGE = 906
CALL_GET_SAMPLE_RATE_RANGE = 907
CALL_HAS_HARDWARE_TIME = 1100
CALL_GET_HARDWARE_TIME = 1101
CALL_WRITE_SETTING = 1400
CALL_READ_SETTING = 1401
CALL_GET_SETTING_INFO = 1402

DBL_MANT_DIG = 53


class SoapyRemoteError(RuntimeError):
    """Raised when server replies with SOAPY_REMOTE_EXCEPTION."""


@dataclass
class SoapyRange:
    minimum: float
    maximum: float
    step: float = 0.0


@dataclass
class SoapyArgInfo:
    key: str
    value: str
    name: str
    description: str
    units: str
    type: int
    range: SoapyRange
    options: list[str] = field(default_factory=list)
    option_names: list[str] = field(default_factory=list)


def recv_exact(sock: socket.socket, n: int, timeout: float = 5.0) -> bytes:
    sock.settimeout(timeout)
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f'connection closed after {len(buf)}/{n} bytes')
        buf.extend(chunk)
    return bytes(buf)


class RpcPacker:
    """Byte-exact encoder matching upstream SoapyRPCPacker.cpp."""

    def __init__(self, version: int = SOAPY_RPC_VERSION):
        self.version = version
        self.buf = bytearray()

    def pack_type(self, t: int) -> RpcPacker:
        self.buf.append(t & 0xFF)
        return self

    def pack_char(self, v: int) -> RpcPacker:
        self.pack_type(T_CHAR)
        self.buf.extend(struct.pack('!b', v))
        return self

    def pack_bool(self, v: bool) -> RpcPacker:
        self.pack_type(T_BOOL)
        self.buf.append(1 if v else 0)
        return self

    def pack_int32(self, v: int) -> RpcPacker:
        self.pack_type(T_INT32)
        self.buf.extend(struct.pack('!i', v))
        return self

    def pack_int64(self, v: int) -> RpcPacker:
        self.pack_type(T_INT64)
        self.buf.extend(struct.pack('!q', v))
        return self

    def pack_float64(self, v: float) -> RpcPacker:
        # SoapyRPCPacker.cpp:105-113: frexp + ldexp(x, DBL_MANT_DIG=53)
        self.pack_type(T_FLOAT64)
        x, exp = math.frexp(float(v))
        man = int(math.ldexp(x, DBL_MANT_DIG))
        self.pack_int32(exp)
        self.pack_int64(man)
        return self

    def pack_string(self, s: str | bytes) -> RpcPacker:
        raw = s.encode('utf-8') if isinstance(s, str) else s
        self.pack_type(T_STRING)
        self.pack_int32(len(raw))
        self.buf.extend(raw)
        return self

    def pack_kwargs(self, d: dict[str, str]) -> RpcPacker:
        self.pack_type(T_KWARGS)
        self.pack_int32(len(d))
        for k, v in d.items():
            self.pack_string(k)
            self.pack_string(v)
        return self

    def pack_size_list(self, vals: list[int]) -> RpcPacker:
        self.pack_type(T_SIZE_LIST)
        self.pack_int32(len(vals))
        for v in vals:
            self.pack_int32(v)
        return self

    def pack_call(self, call_id: int) -> RpcPacker:
        self.pack_type(T_CALL)
        self.pack_int32(call_id)
        return self

    def frame(self, *, header_word: int = SOAPY_RPC_HEADER_WORD,
              trailer_word: int = SOAPY_RPC_TRAILER_WORD,
              version: int | None = None,
              length_override: int | None = None) -> bytes:
        ver = self.version if version is None else version
        total = 12 + len(self.buf) + 4 if length_override is None else length_override
        hdr = struct.pack('!III', header_word, ver, total)
        trl = struct.pack('!I', trailer_word)
        return hdr + bytes(self.buf) + trl


class RpcUnpacker:
    """Byte-exact decoder matching upstream SoapyRPCUnpacker.cpp."""

    def __init__(self, sock: socket.socket, timeout: float = 5.0):
        hdr = recv_exact(sock, 12, timeout=timeout)
        hword, ver, length = struct.unpack('!III', hdr)
        if hword != SOAPY_RPC_HEADER_WORD:
            raise ValueError(f'bad RPC header word 0x{hword:08x}')
        if length <= 16:
            raise ValueError(f'invalid RPC length {length}')
        body_and_trl = recv_exact(sock, length - 12, timeout=timeout)
        (tword,) = struct.unpack('!I', body_and_trl[-4:])
        if tword != SOAPY_RPC_TRAILER_WORD:
            raise ValueError(f'bad RPC trailer word 0x{tword:08x}')
        self.remote_version = ver
        self.payload = body_and_trl[:-4]
        self.off = 0

        # Auto-consume VOID or raise on EXCEPTION (SoapyRPCUnpacker.cpp:130-144)
        first = self._peek()
        if first == T_VOID:
            self._take(1)
        elif first == T_EXCEPTION:
            self._take(1)
            msg = self.unpack_string()
            self.assert_done()
            raise SoapyRemoteError(msg)

    def _peek(self) -> int:
        if self.off >= len(self.payload):
            raise ValueError('unexpected EOF in RPC payload')
        return self.payload[self.off]

    def _take(self, n: int) -> bytes:
        if self.off + n > len(self.payload):
            raise ValueError(f'RPC over-consume: need {n} at {self.off}/{len(self.payload)}')
        out = self.payload[self.off:self.off + n]
        self.off += n
        return out

    def _expect(self, expected: int) -> None:
        got = self._take(1)[0]
        if got != expected:
            raise ValueError(f'RPC type mismatch: expected {expected}, got {got}')

    def assert_done(self) -> None:
        if self.off != len(self.payload):
            raise AssertionError(f'unconsumed RPC payload bytes: {len(self.payload) - self.off}')

    def unpack_char(self) -> int:
        self._expect(T_CHAR)
        return struct.unpack('!b', self._take(1))[0]

    def unpack_bool(self) -> bool:
        self._expect(T_BOOL)
        return self._take(1)[0] != 0

    def unpack_int32(self) -> int:
        self._expect(T_INT32)
        return struct.unpack('!i', self._take(4))[0]

    def unpack_int64(self) -> int:
        self._expect(T_INT64)
        return struct.unpack('!q', self._take(8))[0]

    def unpack_float64(self) -> float:
        self._expect(T_FLOAT64)
        exp = self.unpack_int32()
        man = self.unpack_int64()
        return math.ldexp(float(man), exp - DBL_MANT_DIG)

    def unpack_string(self) -> str:
        self._expect(T_STRING)
        n = self.unpack_int32()
        if n < 0:
            raise ValueError(f'negative string length {n}')
        return self._take(n).decode('utf-8')

    def unpack_range(self) -> SoapyRange:
        self._expect(T_RANGE)
        lo = self.unpack_float64()
        hi = self.unpack_float64()
        step = self.unpack_float64() if self.remote_version >= SOAPY_RPC_VERSION else 0.0
        return SoapyRange(lo, hi, step)

    def unpack_range_list(self) -> list[SoapyRange]:
        self._expect(T_RANGE_LIST)
        n = self.unpack_int32()
        return [self.unpack_range() for _ in range(n)]

    def unpack_string_list(self) -> list[str]:
        self._expect(T_STRING_LIST)
        n = self.unpack_int32()
        return [self.unpack_string() for _ in range(n)]

    def unpack_float64_list(self) -> list[float]:
        self._expect(T_FLOAT64_LIST)
        n = self.unpack_int32()
        return [self.unpack_float64() for _ in range(n)]

    def unpack_kwargs(self) -> dict[str, str]:
        self._expect(T_KWARGS)
        n = self.unpack_int32()
        out: dict[str, str] = {}
        for _ in range(n):
            k = self.unpack_string()
            v = self.unpack_string()
            out[k] = v
        return out

    def unpack_kwargs_list(self) -> list[dict[str, str]]:
        self._expect(T_KWARGS_LIST)
        n = self.unpack_int32()
        return [self.unpack_kwargs() for _ in range(n)]

    def unpack_arg_info(self) -> SoapyArgInfo:
        self._expect(T_ARG_INFO)
        return SoapyArgInfo(
            key=self.unpack_string(),
            value=self.unpack_string(),
            name=self.unpack_string(),
            description=self.unpack_string(),
            units=self.unpack_string(),
            type=self.unpack_int32(),
            range=self.unpack_range(),
            options=self.unpack_string_list(),
            option_names=self.unpack_string_list(),
        )

    def unpack_arg_info_list(self) -> list[SoapyArgInfo]:
        self._expect(T_ARG_INFO_LIST)
        n = self.unpack_int32()
        return [self.unpack_arg_info() for _ in range(n)]


class SoapyRemoteClient:
    """Independent SoapyRemote v0x000400 RPC + Stream client."""

    def __init__(self, host: str, port: int, timeout: float = 5.0):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass

    def __enter__(self) -> SoapyRemoteClient:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def _call(self, packer: RpcPacker) -> RpcUnpacker:
        self.sock.sendall(packer.frame())
        return RpcUnpacker(self.sock, timeout=self.timeout)

    def find(self, args: dict[str, str] | None = None) -> list[dict[str, str]]:
        u = self._call(RpcPacker().pack_call(CALL_FIND).pack_kwargs(args or {}))
        res = u.unpack_kwargs_list()
        u.assert_done()
        return res

    def make(self, args: dict[str, str] | None = None) -> None:
        u = self._call(RpcPacker().pack_call(CALL_MAKE).pack_kwargs(args or {}))
        u.assert_done()

    def unmake(self) -> None:
        u = self._call(RpcPacker().pack_call(CALL_UNMAKE))
        u.assert_done()

    def hangup(self) -> None:
        u = self._call(RpcPacker().pack_call(CALL_HANGUP))
        u.assert_done()

    def get_server_id(self) -> str:
        u = self._call(RpcPacker().pack_call(CALL_GET_SERVER_ID))
        res = u.unpack_string()
        u.assert_done()
        return res

    def start_log_forwarding(self) -> None:
        u = self._call(RpcPacker().pack_call(CALL_START_LOG_FORWARDING))
        u.assert_done()

    def stop_log_forwarding(self) -> None:
        u = self._call(RpcPacker().pack_call(CALL_STOP_LOG_FORWARDING))
        u.assert_done()

    def get_driver_key(self) -> str:
        u = self._call(RpcPacker().pack_call(CALL_GET_DRIVER_KEY))
        res = u.unpack_string()
        u.assert_done()
        return res

    def get_hardware_key(self) -> str:
        u = self._call(RpcPacker().pack_call(CALL_GET_HARDWARE_KEY))
        res = u.unpack_string()
        u.assert_done()
        return res

    def get_hardware_info(self) -> dict[str, str]:
        u = self._call(RpcPacker().pack_call(CALL_GET_HARDWARE_INFO))
        res = u.unpack_kwargs()
        u.assert_done()
        return res

    def get_num_channels(self, direction: int) -> int:
        u = self._call(RpcPacker().pack_call(CALL_GET_NUM_CHANNELS).pack_char(direction))
        res = u.unpack_int32()
        u.assert_done()
        return res

    def get_full_duplex(self, direction: int, chan: int = 0) -> bool:
        u = self._call(RpcPacker().pack_call(CALL_GET_FULL_DUPLEX).pack_char(direction).pack_int32(chan))
        res = u.unpack_bool()
        u.assert_done()
        return res

    def get_channel_info(self, direction: int, chan: int = 0) -> dict[str, str]:
        u = self._call(RpcPacker().pack_call(CALL_GET_CHANNEL_INFO).pack_char(direction).pack_int32(chan))
        res = u.unpack_kwargs()
        u.assert_done()
        return res

    def list_antennas(self, direction: int, chan: int = 0) -> list[str]:
        u = self._call(RpcPacker().pack_call(CALL_LIST_ANTENNAS).pack_char(direction).pack_int32(chan))
        res = u.unpack_string_list()
        u.assert_done()
        return res

    def set_antenna(self, direction: int, chan: int, name: str) -> None:
        u = self._call(RpcPacker().pack_call(CALL_SET_ANTENNA).pack_char(direction).pack_int32(chan).pack_string(name))
        u.assert_done()

    def get_antenna(self, direction: int, chan: int = 0) -> str:
        u = self._call(RpcPacker().pack_call(CALL_GET_ANTENNA).pack_char(direction).pack_int32(chan))
        res = u.unpack_string()
        u.assert_done()
        return res

    def list_frequencies(self, direction: int, chan: int = 0) -> list[str]:
        u = self._call(RpcPacker().pack_call(CALL_LIST_FREQUENCIES).pack_char(direction).pack_int32(chan))
        res = u.unpack_string_list()
        u.assert_done()
        return res

    def get_frequency_range(self, direction: int, chan: int = 0) -> list[SoapyRange]:
        u = self._call(RpcPacker().pack_call(CALL_GET_FREQUENCY_RANGE).pack_char(direction).pack_int32(chan))
        res = u.unpack_range_list()
        u.assert_done()
        return res

    def set_frequency(self, direction: int, chan: int, freq_hz: float, args: dict[str, str] | None = None) -> None:
        u = self._call(
            RpcPacker().pack_call(CALL_SET_FREQUENCY)
            .pack_char(direction).pack_int32(chan).pack_float64(freq_hz).pack_kwargs(args or {})
        )
        u.assert_done()

    def get_frequency(self, direction: int, chan: int = 0) -> float:
        u = self._call(RpcPacker().pack_call(CALL_GET_FREQUENCY).pack_char(direction).pack_int32(chan))
        res = u.unpack_float64()
        u.assert_done()
        return res

    def set_frequency_component(self, direction: int, chan: int, name: str, freq_hz: float,
                                args: dict[str, str] | None = None) -> None:
        u = self._call(
            RpcPacker().pack_call(CALL_SET_FREQUENCY_COMPONENT)
            .pack_char(direction).pack_int32(chan).pack_string(name)
            .pack_float64(freq_hz).pack_kwargs(args or {})
        )
        u.assert_done()

    def get_frequency_component(self, direction: int, chan: int, name: str) -> float:
        u = self._call(
            RpcPacker().pack_call(CALL_GET_FREQUENCY_COMPONENT)
            .pack_char(direction).pack_int32(chan).pack_string(name)
        )
        res = u.unpack_float64()
        u.assert_done()
        return res

    def set_sample_rate(self, direction: int, chan: int, rate_hz: float) -> None:
        u = self._call(
            RpcPacker().pack_call(CALL_SET_SAMPLE_RATE)
            .pack_char(direction).pack_int32(chan).pack_float64(rate_hz)
        )
        u.assert_done()

    def get_sample_rate(self, direction: int, chan: int = 0) -> float:
        u = self._call(RpcPacker().pack_call(CALL_GET_SAMPLE_RATE).pack_char(direction).pack_int32(chan))
        res = u.unpack_float64()
        u.assert_done()
        return res

    def list_sample_rates(self, direction: int, chan: int = 0) -> list[float]:
        u = self._call(RpcPacker().pack_call(CALL_LIST_SAMPLE_RATES).pack_char(direction).pack_int32(chan))
        res = u.unpack_float64_list()
        u.assert_done()
        return res

    def get_sample_rate_range(self, direction: int, chan: int = 0) -> list[SoapyRange]:
        u = self._call(RpcPacker().pack_call(CALL_GET_SAMPLE_RATE_RANGE).pack_char(direction).pack_int32(chan))
        res = u.unpack_range_list()
        u.assert_done()
        return res

    def set_bandwidth(self, direction: int, chan: int, bw_hz: float) -> None:
        u = self._call(
            RpcPacker().pack_call(CALL_SET_BANDWIDTH)
            .pack_char(direction).pack_int32(chan).pack_float64(bw_hz)
        )
        u.assert_done()

    def get_bandwidth(self, direction: int, chan: int = 0) -> float:
        u = self._call(RpcPacker().pack_call(CALL_GET_BANDWIDTH).pack_char(direction).pack_int32(chan))
        res = u.unpack_float64()
        u.assert_done()
        return res

    def list_bandwidths(self, direction: int, chan: int = 0) -> list[float]:
        u = self._call(RpcPacker().pack_call(CALL_LIST_BANDWIDTHS).pack_char(direction).pack_int32(chan))
        res = u.unpack_float64_list()
        u.assert_done()
        return res

    def get_bandwidth_range(self, direction: int, chan: int = 0) -> list[SoapyRange]:
        u = self._call(RpcPacker().pack_call(CALL_GET_BANDWIDTH_RANGE).pack_char(direction).pack_int32(chan))
        res = u.unpack_range_list()
        u.assert_done()
        return res

    def has_gain_mode(self, direction: int, chan: int = 0) -> bool:
        u = self._call(RpcPacker().pack_call(CALL_HAS_GAIN_MODE).pack_char(direction).pack_int32(chan))
        res = u.unpack_bool()
        u.assert_done()
        return res

    def set_gain_mode(self, direction: int, chan: int, automatic: bool) -> None:
        u = self._call(
            RpcPacker().pack_call(CALL_SET_GAIN_MODE)
            .pack_char(direction).pack_int32(chan).pack_bool(automatic)
        )
        u.assert_done()

    def get_gain_mode(self, direction: int, chan: int = 0) -> bool:
        u = self._call(RpcPacker().pack_call(CALL_GET_GAIN_MODE).pack_char(direction).pack_int32(chan))
        res = u.unpack_bool()
        u.assert_done()
        return res

    def list_gains(self, direction: int, chan: int = 0) -> list[str]:
        u = self._call(RpcPacker().pack_call(CALL_LIST_GAINS).pack_char(direction).pack_int32(chan))
        res = u.unpack_string_list()
        u.assert_done()
        return res

    def set_gain(self, direction: int, chan: int, value: float) -> None:
        u = self._call(
            RpcPacker().pack_call(CALL_SET_GAIN)
            .pack_char(direction).pack_int32(chan).pack_float64(value)
        )
        u.assert_done()

    def get_gain(self, direction: int, chan: int = 0) -> float:
        u = self._call(RpcPacker().pack_call(CALL_GET_GAIN).pack_char(direction).pack_int32(chan))
        res = u.unpack_float64()
        u.assert_done()
        return res

    def get_gain_range(self, direction: int, chan: int = 0) -> SoapyRange:
        u = self._call(RpcPacker().pack_call(CALL_GET_GAIN_RANGE).pack_char(direction).pack_int32(chan))
        res = u.unpack_range()
        u.assert_done()
        return res

    def set_gain_element(self, direction: int, chan: int, name: str, value: float) -> None:
        u = self._call(
            RpcPacker().pack_call(CALL_SET_GAIN_ELEMENT)
            .pack_char(direction).pack_int32(chan).pack_string(name).pack_float64(value)
        )
        u.assert_done()

    def get_gain_element(self, direction: int, chan: int, name: str) -> float:
        u = self._call(
            RpcPacker().pack_call(CALL_GET_GAIN_ELEMENT)
            .pack_char(direction).pack_int32(chan).pack_string(name)
        )
        res = u.unpack_float64()
        u.assert_done()
        return res

    def get_stream_formats(self, direction: int, chan: int = 0) -> list[str]:
        u = self._call(RpcPacker().pack_call(CALL_GET_STREAM_FORMATS).pack_char(direction).pack_int32(chan))
        res = u.unpack_string_list()
        u.assert_done()
        return res

    def get_native_stream_format(self, direction: int, chan: int = 0) -> tuple[str, float]:
        u = self._call(RpcPacker().pack_call(CALL_GET_NATIVE_STREAM_FORMAT).pack_char(direction).pack_int32(chan))
        fmt = u.unpack_string()
        full_scale = u.unpack_float64()
        u.assert_done()
        return fmt, full_scale

    def get_stream_args_info(self, direction: int, chan: int = 0) -> list[SoapyArgInfo]:
        u = self._call(RpcPacker().pack_call(CALL_GET_STREAM_ARGS_INFO).pack_char(direction).pack_int32(chan))
        res = u.unpack_arg_info_list()
        u.assert_done()
        return res

    def has_hardware_time(self, what: str = '') -> bool:
        u = self._call(RpcPacker().pack_call(CALL_HAS_HARDWARE_TIME).pack_string(what))
        res = u.unpack_bool()
        u.assert_done()
        return res

    def get_hardware_time(self, what: str = '') -> int:
        u = self._call(RpcPacker().pack_call(CALL_GET_HARDWARE_TIME).pack_string(what))
        res = u.unpack_int64()
        u.assert_done()
        return res

    def get_setting_info(self) -> list[SoapyArgInfo]:
        u = self._call(RpcPacker().pack_call(CALL_GET_SETTING_INFO))
        res = u.unpack_arg_info_list()
        u.assert_done()
        return res

    def write_setting(self, key: str, value: str) -> None:
        u = self._call(RpcPacker().pack_call(CALL_WRITE_SETTING).pack_string(key).pack_string(value))
        u.assert_done()

    def read_setting(self, key: str) -> str:
        u = self._call(RpcPacker().pack_call(CALL_READ_SETTING).pack_string(key))
        res = u.unpack_string()
        u.assert_done()
        return res

    def setup_udp_stream(
        self,
        direction: int,
        fmt: str,
        channels: list[int] | None = None,
        mtu: int = 1500,
        window: int = 4 * 1024 * 1024,
        extra_args: dict[str, str] | None = None,
    ) -> tuple[int, socket.socket, socket.socket, int]:
        chans = channels if channels is not None else [0]
        stream_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        status_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            stream_sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, window)
            stream_sock.bind(('127.0.0.1', 0))
            status_sock.bind(('127.0.0.1', 0))
            client_port = str(stream_sock.getsockname()[1])
            status_port = str(status_sock.getsockname()[1])

            args = {
                'remote:prot': 'udp',
                'remote:mtu': str(mtu),
                'remote:window': str(window),
            }
            if extra_args:
                args.update(extra_args)

            p = (
                RpcPacker()
                .pack_call(CALL_SETUP_STREAM)
                .pack_char(direction)
                .pack_string(fmt)
                .pack_size_list(chans)
                .pack_kwargs(args)
                .pack_string(client_port)
                .pack_string(status_port)
            )
            u = self._call(p)
            stream_id = u.unpack_int32()
            server_bind_port = int(u.unpack_string())
            u.assert_done()

            stream_sock.connect((self.host, server_bind_port))
            return stream_id, stream_sock, status_sock, server_bind_port
        except Exception:
            stream_sock.close()
            status_sock.close()
            raise

    def setup_tcp_stream(
        self,
        direction: int,
        fmt: str,
        channels: list[int] | None = None,
        mtu: int = 4096,
        window: int = 4 * 1024 * 1024,
    ) -> tuple[int, socket.socket, socket.socket, int]:
        chans = channels if channels is not None else [0]
        args = {
            'remote:prot': 'tcp',
            'remote:mtu': str(mtu),
            'remote:window': str(window),
        }
        p = (
            RpcPacker()
            .pack_call(CALL_SETUP_STREAM)
            .pack_char(direction)
            .pack_string(fmt)
            .pack_size_list(chans)
            .pack_kwargs(args)
            .pack_string('')
            .pack_string('')
        )
        self.sock.sendall(p.frame())

        # Step 1 (ClientHandler.cpp:405-409): server sends intermediate serverBindPort
        u_mid = RpcUnpacker(self.sock, timeout=self.timeout)
        mid_port = int(u_mid.unpack_string())
        u_mid.assert_done()

        stream_sock = socket.create_connection((self.host, mid_port), timeout=self.timeout)
        status_sock = socket.create_connection((self.host, mid_port), timeout=self.timeout)
        try:
            stream_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            status_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

            # Step 2 (ClientHandler.cpp:429-430): server sends (streamId, serverBindPort)
            u_fin = RpcUnpacker(self.sock, timeout=self.timeout)
            stream_id = u_fin.unpack_int32()
            fin_port = int(u_fin.unpack_string())
            u_fin.assert_done()
            if fin_port != mid_port:
                raise AssertionError(f'TCP setup port mismatch: mid={mid_port} fin={fin_port}')
            return stream_id, stream_sock, status_sock, fin_port
        except Exception:
            stream_sock.close()
            status_sock.close()
            raise

    def activate_stream(self, stream_id: int, flags: int = 0, time_ns: int = 0, num_elems: int = 0) -> int:
        u = self._call(
            RpcPacker().pack_call(CALL_ACTIVATE_STREAM)
            .pack_int32(stream_id).pack_int32(flags).pack_int64(time_ns).pack_int32(num_elems)
        )
        res = u.unpack_int32()
        u.assert_done()
        return res

    def deactivate_stream(self, stream_id: int, flags: int = 0, time_ns: int = 0) -> int:
        u = self._call(
            RpcPacker().pack_call(CALL_DEACTIVATE_STREAM)
            .pack_int32(stream_id).pack_int32(flags).pack_int64(time_ns)
        )
        res = u.unpack_int32()
        u.assert_done()
        return res

    def close_stream(self, stream_id: int) -> None:
        u = self._call(RpcPacker().pack_call(CALL_CLOSE_STREAM).pack_int32(stream_id))
        u.assert_done()


# ---------------------------------------------------------------------------
# Stream datagram helpers (matching SoapyStreamEndpoint.cpp + ClientStreamData.cpp)
# ---------------------------------------------------------------------------
def pack_flow_ack(last_recv_seq: int, max_in_flight: int) -> bytes:
    return struct.pack('!IIIiq', STREAM_HEADER_SIZE, last_recv_seq & 0xFFFFFFFF, max_in_flight & 0xFFFFFFFF, 0, 0)


def parse_stream_header(raw: bytes) -> tuple[int, int, int, int, int]:
    return struct.unpack('!IIIiq', raw[:STREAM_HEADER_SIZE])


def format_elem_size(fmt: str) -> int:
    return {'CS12': 3, 'CS16': 4, 'CF32': 8}[fmt]


def expected_stream_mtu_elems(mtu: int, fmt: str, num_chans: int = 1) -> int:
    """Client-local SoapyStreamEndpoint::getBuffSize() (SoapyStreamEndpoint.cpp:42-45)."""
    xfer_size = mtu - PROTO_HEADER_SIZE
    return ((xfer_size - STREAM_HEADER_SIZE) // num_chans) // format_elem_size(fmt)


def unpack_cs12_to_cs16(payload: bytes) -> list[tuple[int, int]]:
    """Exact upstream pothosware/SoapyRemote ClientStreamData.cpp CONVERT_CS16_CS12."""
    assert len(payload) % 3 == 0
    out: list[tuple[int, int]] = []
    for off in range(0, len(payload), 3):
        b0 = payload[off]
        b1 = payload[off + 1]
        b2 = payload[off + 2]
        ui = ((b1 << 12) | (b0 << 4)) & 0xFFFF
        uq = ((b2 << 8) | (b1 & 0xF0)) & 0xFFFF
        si = ui - 0x10000 if ui >= 0x8000 else ui
        sq = uq - 0x10000 if uq >= 0x8000 else uq
        out.append((si, sq))
    return out


def unpack_cs16(payload: bytes) -> list[tuple[int, int]]:
    assert len(payload) % 4 == 0
    n = len(payload) // 4
    vals = struct.unpack(f'<{2 * n}h', payload)
    return [(vals[2 * k], vals[2 * k + 1]) for k in range(n)]


def unpack_cf32(payload: bytes) -> list[tuple[float, float]]:
    assert len(payload) % 8 == 0
    n = len(payload) // 8
    vals = struct.unpack(f'<{2 * n}f', payload)
    return [(vals[2 * k], vals[2 * k + 1]) for k in range(n)]


def tone_power_db(samples: list[complex], tone_hz: float, sample_rate_hz: float) -> float:
    """Coherent DFT bin magnitude (in dB relative to full-scale 1.0) at tone_hz."""
    n = len(samples)
    assert n > 0
    w = -2.0 * math.pi * tone_hz / sample_rate_hz
    acc = 0j
    for k, s in enumerate(samples):
        acc += s * cmath.exp(1j * w * k)
    mag = abs(acc) / n
    return 20.0 * math.log10(max(mag, 1e-12))


# ---------------------------------------------------------------------------
# Daemon lifecycle helper
# ---------------------------------------------------------------------------
class DaemonRunner:
    def __init__(self, binary: Path, extra_args: list[str], env: dict[str, str] | None = None):
        self.binary = binary
        self.extra_args = extra_args
        self.env = env
        self.tmp = Path(tempfile.mkdtemp(prefix='w1700k-sr-test-'))
        self.port_file = self.tmp / 'rpc.port'
        self.status_file = self.tmp / 'status.json'
        self.proc: subprocess.Popen[bytes] | None = None
        self.port: int = 0
        self.stderr_text: str = ''

    def start(self) -> int:
        cmd = [
            str(self.binary),
            '--bind', '127.0.0.1',
            '--port', '0',
            '--port-file', str(self.port_file),
            '--status', str(self.status_file),
            '--mock',
            *self.extra_args,
        ]
        self.proc = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            env=self.env,
        )
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                err = self.proc.stderr.read().decode('utf-8', 'replace') if self.proc.stderr else ''
                raise AssertionError(f'{self.binary.name} exited early ({self.proc.returncode}):\n{err}')
            if self.port_file.is_file():
                txt = self.port_file.read_text(encoding='utf-8').strip()
                if txt.isdigit() and int(txt) > 0:
                    self.port = int(txt)
                    return self.port
            time.sleep(0.02)
        raise AssertionError(f'{self.binary.name} did not write port file within 5s')

    def stop(self) -> int:
        rc = 0
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.send_signal(signal.SIGTERM)
                try:
                    self.proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=2.0)
            rc = self.proc.returncode if self.proc.returncode is not None else -1
            if self.proc.stderr is not None:
                self.stderr_text = self.proc.stderr.read().decode('utf-8', 'replace')
                self.proc.stderr.close()
            self.proc = None
        shutil.rmtree(self.tmp, ignore_errors=True)
        return rc


# ---------------------------------------------------------------------------
# 1. Compilation, Sanitizer, Cross-Compile, Kernel Framer & Hygiene Tests
# ---------------------------------------------------------------------------
@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build')
class SoapyRemoteBuildAndKernelTests(unittest.TestCase):
    def test_host_gcc_strict_os_werror(self):
        gcc = shutil.which('gcc')
        if not gcc:
            self.skipTest('needs gcc')
        env = dict(os.environ, CC=gcc, CFLAGS='-Os -Wall -Wextra -Werror')
        r = subprocess.run(
            [sys.executable, str(SERVICE_DIR / 'build.py'), 'host'],
            capture_output=True, text=True, env=env,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(HOST_BIN.is_file())

    def test_unit_aarch64_zig_cross_compile(self):
        uv = shutil.which('uv')
        if not uv:
            self.skipTest('needs uv')
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-sr-zig-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        out_bin = tmp / 'w1700k-soapyremoted-aarch64'
        srcs = [
            str(SERVICE_DIR / 'src' / s)
            for s in ('main.c', 'soapy_rpc.c', 'soapy_conv.c', 'soapy_radio.c', 'soapy_stream.c', 'soapy_ssdp.c')
        ] + [str(ROOT / 'services' / 'common' / 'src' / 'radio.c')]
        incs = [
            f'-I{ROOT / p}'
            for p in ('services/soapyremote/src', 'services/common/src', 'include', 'include/uapi', 'firmware')
        ]
        cmd = [
            uv, 'run', '--with', 'ziglang', 'python3', '-m', 'ziglang', 'cc',
            '-target', 'aarch64-linux-musl', '-mcpu=cortex_a53',
            '-std=gnu11', '-Os', '-Wall', '-Wextra', '-Werror', '-static',
            *incs, *srcs, '-pthread', '-lm', '-o', str(out_bin),
        ]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        elf = out_bin.read_bytes()
        self.assertEqual(elf[:4], b'\x7fELF')
        self.assertEqual(elf[4], 2, 'expected 64-bit ELF')
        self.assertEqual(elf[5], 1, 'expected little-endian ELF')
        (e_machine,) = struct.unpack_from('<H', elf, 18)
        self.assertEqual(e_machine, 183, f'expected EM_AARCH64 (183), got {e_machine}')

    def test_kernel_soapy_frame_c_unit_strict_and_asan(self):
        gcc = shutil.which('gcc')
        if not gcc:
            self.skipTest('needs gcc')
        test_src = KERNEL_TESTS / 'soapy-frame-test.c'
        self.assertTrue(test_src.is_file(), f'missing {test_src}')
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-sf-'))
        self.addCleanup(shutil.rmtree, tmp, True)

        strict_bin = tmp / 'soapy_frame_strict'
        r1 = subprocess.run(
            [gcc, '-std=c11', '-Os', '-Wall', '-Wextra', '-Werror',
             '-I', str(KERNEL_DIR), '-I', str(KERNEL_TESTS),
             '-I', str(ROOT / 'include'), '-I', str(ROOT / 'include' / 'uapi'),
             str(test_src), '-o', str(strict_bin)],
            capture_output=True, text=True,
        )
        self.assertEqual(r1.returncode, 0, r1.stderr)
        run1 = subprocess.run([str(strict_bin)], capture_output=True, text=True, timeout=15)
        self.assertEqual(run1.returncode, 0, run1.stdout + run1.stderr)

        asan_bin = tmp / 'soapy_frame_asan'
        r2 = subprocess.run(
            [gcc, '-std=c11', '-O1', '-g', '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
             '-Wall', '-Wextra', '-Werror',
             '-I', str(KERNEL_DIR), '-I', str(KERNEL_TESTS),
             '-I', str(ROOT / 'include'), '-I', str(ROOT / 'include' / 'uapi'),
             str(test_src), '-o', str(asan_bin)],
            capture_output=True, text=True,
        )
        self.assertEqual(r2.returncode, 0, r2.stderr)
        run2 = subprocess.run([str(asan_bin)], capture_output=True, text=True, timeout=15)
        self.assertEqual(run2.returncode, 0, run2.stdout + run2.stderr)

    def test_manifest_overlay_and_docs(self):
        manifest = json.loads(MANIFEST_PATH.read_text(encoding='utf-8'))
        packages = manifest.get('packages', [])
        names = {p.get('id') for p in packages if isinstance(p, dict)}
        self.assertIn('soapyremote', names)

        self.assertTrue(OVERLAY_SCRIPT.is_file(), f'missing {OVERLAY_SCRIPT}')
        sh_check = subprocess.run(['sh', '-n', str(OVERLAY_SCRIPT)], capture_output=True, text=True)
        self.assertEqual(sh_check.returncode, 0, sh_check.stderr)
        self.assertTrue(DOC_PATH.is_file(), f'missing {DOC_PATH}')


# ---------------------------------------------------------------------------
# 2. Full SoapyRemote v0x000400 RPC Protocol Lifecycle Tests
# ---------------------------------------------------------------------------
@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build')
class SoapyRemoteRpcTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        r = subprocess.run([sys.executable, str(SERVICE_DIR / 'build.py'), 'host'],
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise AssertionError('host build failed:\n' + r.stderr)

    def _start(self, *extra: str) -> DaemonRunner:
        runner = DaemonRunner(HOST_BIN, list(extra))
        runner.start()
        self.addCleanup(runner.stop)
        return runner

    def test_full_rpc_lifecycle(self):
        runner = self._start('--mock-tone-hz', '5000000')
        with SoapyRemoteClient('127.0.0.1', runner.port) as cli:
            # Server ID & discovery
            sid = cli.get_server_id()
            self.assertGreaterEqual(len(sid), 16)

            found = cli.find({})
            self.assertGreaterEqual(len(found), 1)
            self.assertEqual(found[0].get('driver'), 'w1700k')

            # Device creation & identification
            cli.make({'driver': 'w1700k'})
            self.assertEqual(cli.get_driver_key(), 'w1700k')
            self.assertEqual(cli.get_hardware_key(), 'W1700K')
            hw_info = cli.get_hardware_info()
            self.assertIn('remote:version', hw_info)

            # Channels (RX-only)
            self.assertGreaterEqual(cli.get_num_channels(SOAPY_SDR_RX), 1)
            self.assertEqual(cli.get_num_channels(SOAPY_SDR_TX), 0)
            self.assertFalse(cli.get_full_duplex(SOAPY_SDR_RX, 0))
            ch_info = cli.get_channel_info(SOAPY_SDR_RX, 0)
            self.assertIsInstance(ch_info, dict)

            # Antennas
            ants = cli.list_antennas(SOAPY_SDR_RX, 0)
            self.assertIn('2.4G', ants)
            self.assertIn('5G', ants)
            for ant in ('2.4G', '5G', '6G'):
                if ant in ants:
                    cli.set_antenna(SOAPY_SDR_RX, 0, ant)
                    self.assertEqual(cli.get_antenna(SOAPY_SDR_RX, 0), ant)

            # Frequency
            freq_names = cli.list_frequencies(SOAPY_SDR_RX, 0)
            self.assertGreaterEqual(len(freq_names), 1)
            freq_ranges = cli.get_frequency_range(SOAPY_SDR_RX, 0)
            self.assertGreaterEqual(len(freq_ranges), 1)
            for f_hz in (2442.0e6, 5250.0e6, 6105.0e6):
                cli.set_frequency(SOAPY_SDR_RX, 0, f_hz)
                self.assertAlmostEqual(cli.get_frequency(SOAPY_SDR_RX, 0), f_hz, delta=1e3)
            cli.set_frequency_component(SOAPY_SDR_RX, 0, freq_names[0], 2437.0e6)
            self.assertAlmostEqual(cli.get_frequency_component(SOAPY_SDR_RX, 0, freq_names[0]), 2437.0e6, delta=1e3)

            # Sample rate
            rates = cli.list_sample_rates(SOAPY_SDR_RX, 0)
            self.assertIn(40e6, rates)
            self.assertIn(80e6, rates)
            sr_ranges = cli.get_sample_rate_range(SOAPY_SDR_RX, 0)
            self.assertGreaterEqual(len(sr_ranges), 1)
            for rate in (40e6, 80e6, 160e6):
                cli.set_sample_rate(SOAPY_SDR_RX, 0, rate)
                self.assertAlmostEqual(cli.get_sample_rate(SOAPY_SDR_RX, 0), rate, delta=1.0)

            # Bandwidth
            bws = cli.list_bandwidths(SOAPY_SDR_RX, 0)
            self.assertGreaterEqual(len(bws), 1)
            bw_ranges = cli.get_bandwidth_range(SOAPY_SDR_RX, 0)
            self.assertGreaterEqual(len(bw_ranges), 1)
            for bw in (20e6, 40e6, 80e6):
                cli.set_bandwidth(SOAPY_SDR_RX, 0, bw)
                self.assertAlmostEqual(cli.get_bandwidth(SOAPY_SDR_RX, 0), bw, delta=1.0)

            # Gain & AGC
            self.assertTrue(cli.has_gain_mode(SOAPY_SDR_RX, 0))
            cli.set_gain_mode(SOAPY_SDR_RX, 0, False)
            self.assertFalse(cli.get_gain_mode(SOAPY_SDR_RX, 0))
            gain_names = cli.list_gains(SOAPY_SDR_RX, 0)
            self.assertGreaterEqual(len(gain_names), 1)
            gr = cli.get_gain_range(SOAPY_SDR_RX, 0)
            self.assertGreater(gr.maximum, gr.minimum)
            target_gain = min(max(30.0, gr.minimum), gr.maximum)
            cli.set_gain(SOAPY_SDR_RX, 0, target_gain)
            self.assertAlmostEqual(cli.get_gain(SOAPY_SDR_RX, 0), target_gain, delta=3.0)
            for gname in gain_names:
                cli.set_gain_element(SOAPY_SDR_RX, 0, gname, 12.0)
                gval = cli.get_gain_element(SOAPY_SDR_RX, 0, gname)
                self.assertIsInstance(gval, float)
            cli.set_gain_mode(SOAPY_SDR_RX, 0, True)
            self.assertTrue(cli.get_gain_mode(SOAPY_SDR_RX, 0))

            # Stream formats, native format, stream args info, client-local getStreamMTU
            fmts = cli.get_stream_formats(SOAPY_SDR_RX, 0)
            for f in ('CS12', 'CS16', 'CF32'):
                self.assertIn(f, fmts)
            nat_fmt, nat_scale = cli.get_native_stream_format(SOAPY_SDR_RX, 0)
            self.assertEqual(nat_fmt, 'CS16')
            self.assertAlmostEqual(nat_scale, 32768.0, delta=1.0)
            stream_args = cli.get_stream_args_info(SOAPY_SDR_RX, 0)
            self.assertIsInstance(stream_args, list)
            # Client-local getStreamMTU check (SoapyStreamEndpoint::getBuffSize)
            self.assertEqual(expected_stream_mtu_elems(1500, 'CS16'), 357)
            self.assertEqual(expected_stream_mtu_elems(1500, 'CS12'), 476)
            self.assertEqual(expected_stream_mtu_elems(9000, 'CS12'), 2976)

            # Hardware time
            self.assertTrue(cli.has_hardware_time(''))
            t1 = cli.get_hardware_time('')
            time.sleep(0.01)
            t2 = cli.get_hardware_time('')
            self.assertGreater(t1, 0)
            self.assertGreaterEqual(t2, t1)

            # Log forwarding & settings
            cli.start_log_forwarding()
            cli.stop_log_forwarding()
            settings = cli.get_setting_info()
            self.assertIsInstance(settings, list)

            # Teardown
            cli.unmake()
            cli.hangup()

    def test_native_format_cs12_flag(self):
        runner = self._start('--native-format', 'cs12')
        with SoapyRemoteClient('127.0.0.1', runner.port) as cli:
            cli.make({})
            nat_fmt, nat_scale = cli.get_native_stream_format(SOAPY_SDR_RX, 0)
            self.assertEqual(nat_fmt, 'CS12')
            self.assertAlmostEqual(nat_scale, 2048.0, delta=1.0)
            cli.unmake()
            cli.hangup()


# ---------------------------------------------------------------------------
# 3. End-to-End UDP (MTU 1500 & Jumbo 9000) and TCP Stream Tests
# ---------------------------------------------------------------------------
@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build')
class SoapyRemoteStreamTests(unittest.TestCase):
    TONE_HZ = 5_000_000.0
    RATE_HZ = 40_000_000.0

    @classmethod
    def setUpClass(cls):
        r = subprocess.run([sys.executable, str(SERVICE_DIR / 'build.py'), 'host'],
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise AssertionError('host build failed:\n' + r.stderr)

    def _start(self, *extra: str) -> DaemonRunner:
        runner = DaemonRunner(HOST_BIN, ['--mock-tone-hz', str(int(self.TONE_HZ)), *extra])
        runner.start()
        self.addCleanup(runner.stop)
        return runner

    def _collect_udp(
        self,
        cli: SoapyRemoteClient,
        fmt: str,
        mtu: int,
        min_packets: int = 24,
    ) -> tuple[list[tuple[int, int, int, int, int]], bytes]:
        elem_sz = format_elem_size(fmt)
        max_elems = expected_stream_mtu_elems(mtu, fmt)
        max_dgram = mtu - PROTO_HEADER_SIZE

        stream_id, data_sock, status_sock, _ = cli.setup_udp_stream(SOAPY_SDR_RX, fmt, [0], mtu=mtu)
        try:
            self.assertEqual(cli.activate_stream(stream_id), 0)
            data_sock.settimeout(3.0)

            # Send gratuitous flow-control ACK (SoapyStreamEndpoint.cpp:105,169)
            max_in_flight = 128
            data_sock.send(pack_flow_ack(0, max_in_flight))

            headers: list[tuple[int, int, int, int, int]] = []
            payload = bytearray()
            expected_seq: int | None = None
            last_ack_seq = 0

            for _ in range(min_packets):
                pkt = data_sock.recv(max_dgram + 256)
                self.assertGreaterEqual(len(pkt), STREAM_HEADER_SIZE)
                nbytes, seq, elems, flags, t_ns = parse_stream_header(pkt)
                self.assertEqual(nbytes, len(pkt))
                self.assertLessEqual(nbytes, max_dgram)
                self.assertGreater(elems, 0)
                self.assertLessEqual(elems, max_elems)
                self.assertEqual(nbytes, STREAM_HEADER_SIZE + elems * elem_sz)
                self.assertTrue(flags & SOAPY_SDR_HAS_TIME, f'expected SOAPY_SDR_HAS_TIME in flags=0x{flags:x}')
                self.assertGreater(t_ns, 0)

                if expected_seq is None:
                    expected_seq = seq
                else:
                    self.assertEqual(seq, expected_seq, f'UDP sequence discontinuity: got {seq}, expected {expected_seq}')
                    self.assertGreaterEqual(t_ns, headers[-1][4], 'timestamps must be monotonic')
                expected_seq = (seq + 1) & 0xFFFFFFFF

                headers.append((nbytes, seq, elems, flags, t_ns))
                payload.extend(pkt[STREAM_HEADER_SIZE:])

                if ((expected_seq - last_ack_seq) & 0xFFFFFFFF) >= 8:
                    data_sock.send(pack_flow_ack(expected_seq, max_in_flight))
                    last_ack_seq = expected_seq

            self.assertEqual(cli.deactivate_stream(stream_id), 0)
            cli.close_stream(stream_id)
            return headers, bytes(payload)
        finally:
            data_sock.close()
            status_sock.close()

    def _collect_tcp(
        self,
        cli: SoapyRemoteClient,
        fmt: str,
        mtu: int = 4096,
        min_packets: int = 16,
    ) -> tuple[list[tuple[int, int, int, int, int]], bytes]:
        elem_sz = format_elem_size(fmt)
        max_elems = expected_stream_mtu_elems(mtu, fmt)
        max_dgram = mtu - PROTO_HEADER_SIZE

        stream_id, data_sock, status_sock, _ = cli.setup_tcp_stream(SOAPY_SDR_RX, fmt, [0], mtu=mtu)
        try:
            self.assertEqual(cli.activate_stream(stream_id), 0)
            max_in_flight = 64
            data_sock.sendall(pack_flow_ack(0, max_in_flight))

            headers: list[tuple[int, int, int, int, int]] = []
            payload = bytearray()
            expected_seq: int | None = None
            last_ack_seq = 0

            for _ in range(min_packets):
                hdr_raw = recv_exact(data_sock, STREAM_HEADER_SIZE, timeout=3.0)
                nbytes, seq, elems, flags, t_ns = parse_stream_header(hdr_raw)
                self.assertGreater(nbytes, STREAM_HEADER_SIZE)
                self.assertLessEqual(nbytes, max_dgram)
                self.assertGreater(elems, 0)
                self.assertLessEqual(elems, max_elems)
                self.assertEqual(nbytes, STREAM_HEADER_SIZE + elems * elem_sz)
                self.assertTrue(flags & SOAPY_SDR_HAS_TIME)
                self.assertGreater(t_ns, 0)

                body = recv_exact(data_sock, nbytes - STREAM_HEADER_SIZE, timeout=3.0)
                if expected_seq is None:
                    expected_seq = seq
                else:
                    self.assertEqual(seq, expected_seq)
                    self.assertGreaterEqual(t_ns, headers[-1][4])
                expected_seq = (seq + 1) & 0xFFFFFFFF

                headers.append((nbytes, seq, elems, flags, t_ns))
                payload.extend(body)

                if ((expected_seq - last_ack_seq) & 0xFFFFFFFF) >= 8:
                    data_sock.sendall(pack_flow_ack(expected_seq, max_in_flight))
                    last_ack_seq = expected_seq

            self.assertEqual(cli.deactivate_stream(stream_id), 0)
            cli.close_stream(stream_id)
            return headers, bytes(payload)
        finally:
            data_sock.close()
            status_sock.close()

    def _assert_tone_and_scale(self, fmt: str, raw: bytes) -> float:
        """Verify positive +5 MHz complex tone dominates -5 MHz image by >30 dB and return peak amplitude."""
        if fmt == 'CS12':
            pairs = unpack_cs12_to_cs16(raw)
            # ClientStreamData.cpp left-justifies 12-bit into int16 -> low 4 bits are 0
            for i16, q16 in pairs[:256]:
                self.assertEqual(i16 & 0xF, 0)
                self.assertEqual(q16 & 0xF, 0)
            cpx = [complex(i / 32768.0, q / 32768.0) for i, q in pairs[:2048]]
        elif fmt == 'CS16':
            pairs = unpack_cs16(raw)
            cpx = [complex(i / 32768.0, q / 32768.0) for i, q in pairs[:2048]]
        elif fmt == 'CF32':
            pairs_f = unpack_cf32(raw)
            cpx = [complex(i, q) for i, q in pairs_f[:2048]]
        else:
            raise AssertionError(fmt)

        self.assertGreaterEqual(len(cpx), 1024)
        pos_db = tone_power_db(cpx, +self.TONE_HZ, self.RATE_HZ)
        neg_db = tone_power_db(cpx, -self.TONE_HZ, self.RATE_HZ)
        dc_db = tone_power_db(cpx, 0.0, self.RATE_HZ)
        self.assertGreater(pos_db, -20.0, f'{fmt}: weak +5 MHz tone ({pos_db:.1f} dBFS)')
        self.assertGreater(pos_db - neg_db, 30.0,
                           f'{fmt}: poor image rejection (+5MHz={pos_db:.1f} vs -5MHz={neg_db:.1f} dB; I/Q swapped?)')
        self.assertGreater(pos_db - dc_db, 25.0,
                           f'{fmt}: strong DC leak (+5MHz={pos_db:.1f} vs DC={dc_db:.1f} dB)')
        return pos_db

    def test_udp_mtu1500_cs12_cs16_cf32_and_cross_format_match(self):
        runner = self._start()
        tone_levels: dict[str, float] = {}
        with SoapyRemoteClient('127.0.0.1', runner.port) as cli:
            cli.make({})
            cli.set_sample_rate(SOAPY_SDR_RX, 0, self.RATE_HZ)
            for fmt in ('CS12', 'CS16', 'CF32'):
                with self.subTest(fmt=fmt):
                    headers, raw = self._collect_udp(cli, fmt, mtu=1500, min_packets=24)
                    # Timestamp delta check: at least one advance matching elems / rate
                    dt_ns = headers[-1][4] - headers[0][4]
                    self.assertGreater(dt_ns, 0)
                    tone_levels[fmt] = self._assert_tone_and_scale(fmt, raw)
            cli.unmake()
            cli.hangup()

        # CS12, CS16, and CF32 must agree in normalized amplitude within 0.5 dB
        self.assertAlmostEqual(tone_levels['CS12'], tone_levels['CS16'], delta=0.5)
        self.assertAlmostEqual(tone_levels['CF32'], tone_levels['CS16'], delta=0.5)

    def test_udp_jumbo_mtu9000_cs12_and_cs16(self):
        runner = self._start()
        with SoapyRemoteClient('127.0.0.1', runner.port) as cli:
            cli.make({})
            cli.set_sample_rate(SOAPY_SDR_RX, 0, self.RATE_HZ)
            for fmt in ('CS12', 'CS16'):
                with self.subTest(fmt=fmt):
                    headers, raw = self._collect_udp(cli, fmt, mtu=9000, min_packets=16)
                    # Verify jumbo datagrams genuinely exceed standard 1500B Ethernet payload
                    max_seen_bytes = max(h[0] for h in headers)
                    max_seen_elems = max(h[2] for h in headers)
                    self.assertGreater(max_seen_bytes, 4096, f'{fmt} jumbo dgram too small: {max_seen_bytes}B')
                    self.assertGreater(max_seen_elems, 1500, f'{fmt} jumbo elems too small: {max_seen_elems}')
                    self._assert_tone_and_scale(fmt, raw)
            cli.unmake()
            cli.hangup()

    def test_tcp_stream_cs12_cs16_cf32(self):
        runner = self._start()
        with SoapyRemoteClient('127.0.0.1', runner.port) as cli:
            cli.make({})
            cli.set_sample_rate(SOAPY_SDR_RX, 0, self.RATE_HZ)
            for fmt in ('CS12', 'CS16', 'CF32'):
                with self.subTest(fmt=fmt):
                    headers, raw = self._collect_tcp(cli, fmt, mtu=4096, min_packets=12)
                    self.assertEqual(len(headers), 12)
                    self._assert_tone_and_scale(fmt, raw)
            cli.unmake()
            cli.hangup()


# ---------------------------------------------------------------------------
# 4. Adversarial / Malformed Input, Concurrency & ASan+UBSan Tests
# ---------------------------------------------------------------------------
@unittest.skipUnless(sys.platform == 'linux', 'Linux host daemon build')
class SoapyRemoteAdversarialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        r = subprocess.run([sys.executable, str(SERVICE_DIR / 'build.py'), 'host'],
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise AssertionError('host build failed:\n' + r.stderr)

    def _start(self, binary: Path = HOST_BIN, extra: list[str] | None = None,
               env: dict[str, str] | None = None) -> DaemonRunner:
        runner = DaemonRunner(binary, extra or ['--mock-tone-hz', '5000000'], env=env)
        runner.start()
        self.addCleanup(runner.stop)
        return runner

    def _send_raw_and_expect_clean_drop(self, port: int, blob: bytes) -> None:
        with socket.create_connection(('127.0.0.1', port), timeout=3.0) as s:
            s.settimeout(1.5)
            s.sendall(blob)
            s.shutdown(socket.SHUT_WR)
            try:
                _ = s.recv(4096)
            except (socket.timeout, ConnectionResetError, BrokenPipeError):
                pass

    def _exercise_adversarial_cases(self, port: int) -> None:
        # 1. Truncated RPC header (< 12 bytes)
        self._send_raw_and_expect_clean_drop(port, b'SRP')

        # 2. Truncated RPC payload (valid 12B header claiming 128 bytes, only 6 bytes follow)
        self._send_raw_and_expect_clean_drop(
            port, struct.pack('!III', SOAPY_RPC_HEADER_WORD, SOAPY_RPC_VERSION, 128) + b'\x0f\x02\x00\x00\x00\x00'
        )

        # 3. Bad header magic
        bad_magic = RpcPacker().pack_call(CALL_GET_SERVER_ID).frame(header_word=0x4E4F5045)
        self._send_raw_and_expect_clean_drop(port, bad_magic)

        # 4. Bad trailer word
        bad_trl = RpcPacker().pack_call(CALL_GET_SERVER_ID).frame(trailer_word=0x58585858)
        self._send_raw_and_expect_clean_drop(port, bad_trl)

        # 5. Bogus lengths (0, 12, 16, huge 0x7fffffff, 0xffffffff)
        for bad_len in (0, 12, 16, 0x7FFFFFFF, 0xFFFFFFFF):
            self._send_raw_and_expect_clean_drop(
                port, struct.pack('!III', SOAPY_RPC_HEADER_WORD, SOAPY_RPC_VERSION, bad_len)
            )

        # 6. Oversized inner string length inside small valid-framed packet (OOB read trap)
        evil = bytearray()
        evil.append(T_CALL)
        evil.append(T_INT32)
        evil.extend(struct.pack('!i', CALL_FIND))
        evil.append(T_KWARGS)
        evil.append(T_INT32)
        evil.extend(struct.pack('!i', 1))
        evil.append(T_STRING)
        evil.append(T_INT32)
        evil.extend(struct.pack('!i', 0x40000000))  # claims 1 GiB string!
        evil_frame = (
            struct.pack('!III', SOAPY_RPC_HEADER_WORD, SOAPY_RPC_VERSION, 12 + len(evil) + 4)
            + bytes(evil)
            + struct.pack('!I', SOAPY_RPC_TRAILER_WORD)
        )
        self._send_raw_and_expect_clean_drop(port, evil_frame)

        # 6b. Extreme FLOAT64 exponent (INT32_MIN) must not trigger signed overflow UB in exp - 53
        with SoapyRemoteClient('127.0.0.1', port) as cli_ub:
            cli_ub.make({})
            p_ub = RpcPacker().pack_call(CALL_SET_FREQUENCY).pack_char(SOAPY_SDR_RX).pack_int32(0)
            p_ub.pack_type(T_FLOAT64).pack_int32(-2147483648).pack_int64(1).pack_kwargs({})
            try:
                cli_ub._call(p_ub)
            except (SoapyRemoteError, EOFError, OSError):
                pass
            try:
                cli_ub.unmake()
                cli_ub.hangup()
            except (SoapyRemoteError, EOFError, OSError):
                pass

        # 7. Device call BEFORE MAKE -> SOAPY_REMOTE_EXCEPTION
        with SoapyRemoteClient('127.0.0.1', port) as cli:
            with self.assertRaises(SoapyRemoteError):
                cli.get_driver_key()

            # 8. Unknown RPC opcode -> SOAPY_REMOTE_EXCEPTION
            with self.assertRaises(SoapyRemoteError):
                cli._call(RpcPacker().pack_call(9999))

            # 9. TX stream rejection -> SOAPY_REMOTE_EXCEPTION
            cli.make({})
            with self.assertRaises(SoapyRemoteError):
                cli.setup_udp_stream(SOAPY_SDR_TX, 'CS16', [0], mtu=1500)

            # 10. Server still healthy after all rejections
            self.assertEqual(cli.get_driver_key(), 'w1700k')
            cli.unmake()
            cli.hangup()

    def test_malformed_and_exception_handling(self):
        runner = self._start()
        self._exercise_adversarial_cases(runner.port)

    def test_cli_cpu_bounds_and_min_mtu_boundary(self):
        # Reject --cpu >= CPU_SETSIZE cleanly instead of stack OOB in CPU_SET()
        r = subprocess.run(
            [str(HOST_BIN), '--mock', '--cpu', '99999'],
            capture_output=True, text=True, timeout=5,
        )
        self.assertNotEqual(r.returncode, 0)

        # Minimum exact MTU boundary: 75B for CS12 (1 elem) and 76B for CS16 (1 elem)
        runner = self._start()
        with SoapyRemoteClient('127.0.0.1', runner.port) as cli:
            cli.make({})
            for fmt, min_mtu in (('CS12', 75), ('CS16', 76)):
                with self.subTest(fmt=fmt, mtu=min_mtu):
                    sid, ds, ss, _ = cli.setup_udp_stream(SOAPY_SDR_RX, fmt, [0], mtu=min_mtu)
                    try:
                        self.assertEqual(cli.activate_stream(sid), 0)
                        ds.send(pack_flow_ack(0, 32))
                        ds.settimeout(3.0)
                        pkt = ds.recv(256)
                        nbytes, _, elems, _, _ = parse_stream_header(pkt)
                        self.assertEqual(elems, 1)
                        self.assertEqual(nbytes, STREAM_HEADER_SIZE + format_elem_size(fmt))
                        self.assertEqual(cli.deactivate_stream(sid), 0)
                        cli.close_stream(sid)
                    finally:
                        ds.close()
                        ss.close()
            # Finite burst + immediate re-activate must not lose active state
            sid, ds, ss, _ = cli.setup_udp_stream(SOAPY_SDR_RX, 'CS16', [0], mtu=1500)
            try:
                self.assertEqual(cli.activate_stream(sid, flags=SOAPY_SDR_END_BURST, num_elems=512), 0)
                ds.send(pack_flow_ack(0, 64))
                ds.settimeout(3.0)
                got_elems = 0
                while got_elems < 512:
                    pkt = ds.recv(2048)
                    _, _, elems, _, _ = parse_stream_header(pkt)
                    got_elems += elems
                # Re-activate immediately after finite burst completion
                self.assertEqual(cli.activate_stream(sid, flags=0, num_elems=0), 0)
                ds.send(pack_flow_ack(10, 64))
                pkt2 = ds.recv(2048)
                self.assertGreater(len(pkt2), STREAM_HEADER_SIZE)
                self.assertEqual(cli.deactivate_stream(sid), 0)
                cli.close_stream(sid)
            finally:
                ds.close()
                ss.close()
            cli.unmake()
            cli.hangup()

    def test_concurrent_clients_and_abrupt_disconnect_recovery(self):
        runner = self._start()
        errors: list[Exception] = []

        # Client A owns device and starts an active UDP stream
        cli_a = SoapyRemoteClient('127.0.0.1', runner.port)
        cli_a.make({})
        cli_a.set_sample_rate(SOAPY_SDR_RX, 0, 40e6)
        sid_a, dsock_a, ssock_a, _ = cli_a.setup_udp_stream(SOAPY_SDR_RX, 'CS12', [0], mtu=1500)
        self.assertEqual(cli_a.activate_stream(sid_a), 0)
        dsock_a.send(pack_flow_ack(0, 64))
        dsock_a.settimeout(3.0)
        pkt = dsock_a.recv(2048)
        self.assertGreater(len(pkt), STREAM_HEADER_SIZE)

        # Concurrent Clients B1..B4 run FIND and GET_SERVER_ID while A is streaming
        def worker():
            try:
                with SoapyRemoteClient('127.0.0.1', runner.port) as c:
                    self.assertGreaterEqual(len(c.get_server_id()), 16)
                    self.assertGreaterEqual(len(c.find({})), 1)
                    c.hangup()
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5.0)
        self.assertEqual(errors, [])

        # Second client attempting MAKE while A holds exclusive radio gets clean exception
        with SoapyRemoteClient('127.0.0.1', runner.port) as cli_b:
            with self.assertRaises(SoapyRemoteError):
                cli_b.make({})
            cli_b.hangup()

        # Abruptly drop Client A without DEACTIVATE/CLOSE/UNMAKE
        dsock_a.close()
        ssock_a.close()
        cli_a.close()

        # Give daemon a brief moment to detect EOF and release device
        deadline = time.monotonic() + 3.0
        acquired = False
        while time.monotonic() < deadline:
            try:
                with SoapyRemoteClient('127.0.0.1', runner.port) as cli_c:
                    cli_c.make({})
                    sid_c, dsock_c, ssock_c, _ = cli_c.setup_udp_stream(SOAPY_SDR_RX, 'CS16', [0], mtu=1500)
                    try:
                        self.assertEqual(cli_c.activate_stream(sid_c), 0)
                        dsock_c.send(pack_flow_ack(0, 64))
                        dsock_c.settimeout(3.0)
                        pkt_c = dsock_c.recv(2048)
                        self.assertGreater(len(pkt_c), STREAM_HEADER_SIZE)
                        self.assertEqual(cli_c.deactivate_stream(sid_c), 0)
                        cli_c.close_stream(sid_c)
                    finally:
                        dsock_c.close()
                        ssock_c.close()
                    cli_c.unmake()
                    cli_c.hangup()
                    acquired = True
                    break
            except SoapyRemoteError:
                time.sleep(0.05)
        self.assertTrue(acquired, 'server did not release device after abrupt client disconnect')

    def test_asan_ubsan_full_daemon_lifecycle(self):
        gcc = shutil.which('gcc')
        if not gcc:
            self.skipTest('needs gcc')
        tmp = Path(tempfile.mkdtemp(prefix='w1700k-sr-asan-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        asan_bin = tmp / 'w1700k-soapyremoted-asan'
        srcs = [
            str(SERVICE_DIR / 'src' / s)
            for s in ('main.c', 'soapy_rpc.c', 'soapy_conv.c', 'soapy_radio.c', 'soapy_stream.c', 'soapy_ssdp.c')
        ] + [str(ROOT / 'services' / 'common' / 'src' / 'radio.c')]
        incs = [
            f'-I{ROOT / p}'
            for p in ('services/soapyremote/src', 'services/common/src', 'include', 'include/uapi', 'firmware')
        ]
        r = subprocess.run(
            [gcc, '-std=gnu11', '-O1', '-g', '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
             '-Wall', '-Wextra', '-Werror', *incs, *srcs, '-pthread', '-lm', '-o', str(asan_bin)],
            capture_output=True, text=True,
        )
        self.assertEqual(r.returncode, 0, r.stderr)

        env = dict(os.environ, ASAN_OPTIONS='detect_leaks=1:halt_on_error=1',
                   UBSAN_OPTIONS='print_stacktrace=1:halt_on_error=1')
        runner = DaemonRunner(asan_bin, ['--mock-tone-hz', '5000000'], env=env)
        runner.start()
        try:
            self._exercise_adversarial_cases(runner.port)
            with SoapyRemoteClient('127.0.0.1', runner.port) as cli:
                cli.make({})
                cli.set_sample_rate(SOAPY_SDR_RX, 0, 40e6)
                # UDP CS12 burst
                sid, ds, ss, _ = cli.setup_udp_stream(SOAPY_SDR_RX, 'CS12', [0], mtu=1500)
                try:
                    self.assertEqual(cli.activate_stream(sid), 0)
                    ds.send(pack_flow_ack(0, 64))
                    ds.settimeout(3.0)
                    for _ in range(8):
                        pkt = ds.recv(2048)
                        self.assertGreater(len(pkt), STREAM_HEADER_SIZE)
                    self.assertEqual(cli.deactivate_stream(sid), 0)
                    cli.close_stream(sid)
                finally:
                    ds.close()
                    ss.close()
                # TCP CS16 burst
                sid2, ts, tss, _ = cli.setup_tcp_stream(SOAPY_SDR_RX, 'CS16', [0], mtu=4096)
                try:
                    self.assertEqual(cli.activate_stream(sid2), 0)
                    ts.sendall(pack_flow_ack(0, 64))
                    for _ in range(4):
                        hdr = recv_exact(ts, STREAM_HEADER_SIZE, timeout=3.0)
                        nbytes, _, _, _, _ = parse_stream_header(hdr)
                        _ = recv_exact(ts, nbytes - STREAM_HEADER_SIZE, timeout=3.0)
                    self.assertEqual(cli.deactivate_stream(sid2), 0)
                    cli.close_stream(sid2)
                finally:
                    ts.close()
                    tss.close()
                cli.unmake()
                cli.hangup()

            # Slowloris client (sends 1 byte and stalls) must not block clean SIGTERM / cause UAF
            slow_sock = socket.create_connection(('127.0.0.1', runner.port), timeout=3.0)
            try:
                slow_sock.sendall(b'S')
                time.sleep(0.05)
                rc = runner.stop()
            finally:
                slow_sock.close()
        finally:
            if runner.proc is not None:
                rc = runner.stop()
        self.assertEqual(rc, 0, f'ASan/UBSan daemon exited {rc}:\n{runner.stderr_text}')
        self.assertNotIn('Sanitizer', runner.stderr_text)
        self.assertNotIn('runtime error:', runner.stderr_text)


if __name__ == '__main__':
    unittest.main()
