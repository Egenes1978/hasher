"""
hasher.crypto - Native/python kripto cekirdekleri (MD4/NTLM/libxcrypt) ve aninda-dogrulama (JWT/NetNTLMv2/krb5/...) fonksiyonlari.

Bu dosya, split_hasher.py/build_package.py araclariyla eski tek-dosya
hasher.py surumunden OTOMATIK olarak uretilmistir; tum fonksiyon govdeleri
kaynagiyla BIREBIR aynidir (sadece modul sinirlari ve importlar eklendi).
"""
import argparse
import base64
import datetime
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
from html.parser import HTMLParser
import itertools
import json
import os
import pty
import re
import select
import shutil
import signal
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import ctypes
import ctypes.util

from .constants import MYSQL5_RE, __version__
from .ui import C, has_hashcat, hlog



try:
    hashlib.new("md4", b"")
    _MD4_NATIVE = True
except Exception:
    _MD4_NATIVE = False

_UNPACK_16I = struct.Struct("<16I").unpack_from
_PACK_4I = struct.Struct("<4I").pack
_PACK_Q = struct.Struct("<Q").pack

_CRYPT64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_CRYPT64_IDX = {ch: i for i, ch in enumerate(_CRYPT64)}


def _md4_bytes(data) -> bytes:
    """OpenSSL 3 sistemlerde md4 kapali olsa bile yuksek hizda calisan unrolled RFC 1320 MD4 cekirdegi."""
    if _MD4_NATIVE:
        return hashlib.new("md4", data).digest()

    orig_len = len(data)
    if orig_len < 56:
        msg = bytes(data) + b"\x80" + (b"\x00" * (55 - orig_len)) + _PACK_Q(orig_len * 8)
        msg_len = 64
    else:
        bmsg = bytearray(data)
        bmsg.append(0x80)
        rem = len(bmsg) % 64
        pad = (56 - rem) if rem <= 56 else (120 - rem)
        bmsg.extend(b"\x00" * pad)
        bmsg.extend(_PACK_Q(orig_len * 8))
        msg = bytes(bmsg)
        msg_len = len(msg)

    a0, b0, c0, d0 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    M = 0xFFFFFFFF

    for offset in range(0, msg_len, 64):
        X0, X1, X2, X3, X4, X5, X6, X7, X8, X9, X10, X11, X12, X13, X14, X15 = _UNPACK_16I(msg, offset)
        a, b, c, d = a0, b0, c0, d0

        # Round 1
        v = (a + (d ^ (b & (c ^ d))) + X0) & M;  a = ((v << 3) & M) | (v >> 29)
        v = (d + (c ^ (a & (b ^ c))) + X1) & M;  d = ((v << 7) & M) | (v >> 25)
        v = (c + (b ^ (d & (a ^ b))) + X2) & M;  c = ((v << 11) & M) | (v >> 21)
        v = (b + (a ^ (c & (d ^ a))) + X3) & M;  b = ((v << 19) & M) | (v >> 13)
        v = (a + (d ^ (b & (c ^ d))) + X4) & M;  a = ((v << 3) & M) | (v >> 29)
        v = (d + (c ^ (a & (b ^ c))) + X5) & M;  d = ((v << 7) & M) | (v >> 25)
        v = (c + (b ^ (d & (a ^ b))) + X6) & M;  c = ((v << 11) & M) | (v >> 21)
        v = (b + (a ^ (c & (d ^ a))) + X7) & M;  b = ((v << 19) & M) | (v >> 13)
        v = (a + (d ^ (b & (c ^ d))) + X8) & M;  a = ((v << 3) & M) | (v >> 29)
        v = (d + (c ^ (a & (b ^ c))) + X9) & M;  d = ((v << 7) & M) | (v >> 25)
        v = (c + (b ^ (d & (a ^ b))) + X10) & M; c = ((v << 11) & M) | (v >> 21)
        v = (b + (a ^ (c & (d ^ a))) + X11) & M; b = ((v << 19) & M) | (v >> 13)
        v = (a + (d ^ (b & (c ^ d))) + X12) & M; a = ((v << 3) & M) | (v >> 29)
        v = (d + (c ^ (a & (b ^ c))) + X13) & M; d = ((v << 7) & M) | (v >> 25)
        v = (c + (b ^ (d & (a ^ b))) + X14) & M; c = ((v << 11) & M) | (v >> 21)
        v = (b + (a ^ (c & (d ^ a))) + X15) & M; b = ((v << 19) & M) | (v >> 13)

        # Round 2
        v = (a + ((b & (c | d)) | (c & d)) + X0 + 0x5A827999) & M;  a = ((v << 3) & M) | (v >> 29)
        v = (d + ((a & (b | c)) | (b & c)) + X4 + 0x5A827999) & M;  d = ((v << 5) & M) | (v >> 27)
        v = (c + ((d & (a | b)) | (a & b)) + X8 + 0x5A827999) & M;  c = ((v << 9) & M) | (v >> 23)
        v = (b + ((c & (d | a)) | (d & a)) + X12 + 0x5A827999) & M; b = ((v << 13) & M) | (v >> 19)
        v = (a + ((b & (c | d)) | (c & d)) + X1 + 0x5A827999) & M;  a = ((v << 3) & M) | (v >> 29)
        v = (d + ((a & (b | c)) | (b & c)) + X5 + 0x5A827999) & M;  d = ((v << 5) & M) | (v >> 27)
        v = (c + ((d & (a | b)) | (a & b)) + X9 + 0x5A827999) & M;  c = ((v << 9) & M) | (v >> 23)
        v = (b + ((c & (d | a)) | (d & a)) + X13 + 0x5A827999) & M; b = ((v << 13) & M) | (v >> 19)
        v = (a + ((b & (c | d)) | (c & d)) + X2 + 0x5A827999) & M;  a = ((v << 3) & M) | (v >> 29)
        v = (d + ((a & (b | c)) | (b & c)) + X6 + 0x5A827999) & M;  d = ((v << 5) & M) | (v >> 27)
        v = (c + ((d & (a | b)) | (a & b)) + X10 + 0x5A827999) & M; c = ((v << 9) & M) | (v >> 23)
        v = (b + ((c & (d | a)) | (d & a)) + X14 + 0x5A827999) & M; b = ((v << 13) & M) | (v >> 19)
        v = (a + ((b & (c | d)) | (c & d)) + X3 + 0x5A827999) & M;  a = ((v << 3) & M) | (v >> 29)
        v = (d + ((a & (b | c)) | (b & c)) + X7 + 0x5A827999) & M;  d = ((v << 5) & M) | (v >> 27)
        v = (c + ((d & (a | b)) | (a & b)) + X11 + 0x5A827999) & M; c = ((v << 9) & M) | (v >> 23)
        v = (b + ((c & (d | a)) | (d & a)) + X15 + 0x5A827999) & M; b = ((v << 13) & M) | (v >> 19)

        # Round 3
        v = (a + (b ^ c ^ d) + X0 + 0x6ED9EBA1) & M;  a = ((v << 3) & M) | (v >> 29)
        v = (d + (a ^ b ^ c) + X8 + 0x6ED9EBA1) & M;  d = ((v << 9) & M) | (v >> 23)
        v = (c + (d ^ a ^ b) + X4 + 0x6ED9EBA1) & M;  c = ((v << 11) & M) | (v >> 21)
        v = (b + (c ^ d ^ a) + X12 + 0x6ED9EBA1) & M; b = ((v << 15) & M) | (v >> 17)
        v = (a + (b ^ c ^ d) + X2 + 0x6ED9EBA1) & M;  a = ((v << 3) & M) | (v >> 29)
        v = (d + (a ^ b ^ c) + X10 + 0x6ED9EBA1) & M; d = ((v << 9) & M) | (v >> 23)
        v = (c + (d ^ a ^ b) + X6 + 0x6ED9EBA1) & M;  c = ((v << 11) & M) | (v >> 21)
        v = (b + (c ^ d ^ a) + X14 + 0x6ED9EBA1) & M; b = ((v << 15) & M) | (v >> 17)
        v = (a + (b ^ c ^ d) + X1 + 0x6ED9EBA1) & M;  a = ((v << 3) & M) | (v >> 29)
        v = (d + (a ^ b ^ c) + X9 + 0x6ED9EBA1) & M;  d = ((v << 9) & M) | (v >> 23)
        v = (c + (d ^ a ^ b) + X5 + 0x6ED9EBA1) & M;  c = ((v << 11) & M) | (v >> 21)
        v = (b + (c ^ d ^ a) + X13 + 0x6ED9EBA1) & M; b = ((v << 15) & M) | (v >> 17)
        v = (a + (b ^ c ^ d) + X3 + 0x6ED9EBA1) & M;  a = ((v << 3) & M) | (v >> 29)
        v = (d + (a ^ b ^ c) + X11 + 0x6ED9EBA1) & M; d = ((v << 9) & M) | (v >> 23)
        v = (c + (d ^ a ^ b) + X7 + 0x6ED9EBA1) & M;  c = ((v << 11) & M) | (v >> 21)
        v = (b + (c ^ d ^ a) + X15 + 0x6ED9EBA1) & M; b = ((v << 15) & M) | (v >> 17)

        a0 = (a0 + a) & M
        b0 = (b0 + b) & M
        c0 = (c0 + c) & M
        d0 = (d0 + d) & M

    return _PACK_4I(a0, b0, c0, d0)


def _rc4_crypt(key: bytes, data: bytes) -> bytes:
    S = list(range(256))
    j = 0
    klen = len(key)
    for i in range(256):
        j = (j + S[i] + key[i % klen]) & 0xFF
        S[i], S[j] = S[j], S[i]
    out = bytearray(len(data))
    i = j = 0
    for idx, b in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        out[idx] = b ^ S[(S[i] + S[j]) & 0xFF]
    return bytes(out)


def _decode_md5crypt_digest(b64_22: str):
    if len(b64_22) != 22:
        return None
    try:
        vals = [_CRYPT64_IDX[c] for c in b64_22]
    except KeyError:
        return None
    out = bytearray(16)
    groups = ((0, 6, 12), (1, 7, 13), (2, 8, 14), (3, 9, 15), (4, 10, 5))
    for g_idx, (i0, i1, i2) in enumerate(groups):
        off = g_idx * 4
        v = vals[off] | (vals[off + 1] << 6) | (vals[off + 2] << 12) | (vals[off + 3] << 18)
        out[i0] = (v >> 16) & 0xFF
        out[i1] = (v >> 8) & 0xFF
        out[i2] = v & 0xFF
    out[11] = (vals[20] | (vals[21] << 6)) & 0xFF
    return bytes(out)


# --- Yuksek Hizli NTLM, Native C libxcrypt & Kurumsal Kripto Cekirdekleri (v1.6.0) ---
def _ntlm_hex(pw_str: str) -> str:
    return _md4_bytes(pw_str.encode("utf-16le", errors="ignore")).hex()


def _encode_crypt64(raw_bytes: bytes, count: int) -> str:
    out = []
    i = 0
    while i < count:
        val = raw_bytes[i]
        i += 1
        out.append(_CRYPT64[val & 0x3F])
        if i < count:
            val |= raw_bytes[i] << 8
        out.append(_CRYPT64[(val >> 6) & 0x3F])
        if i >= count:
            break
        i += 1
        if i < count:
            val |= raw_bytes[i] << 16
        out.append(_CRYPT64[(val >> 12) & 0x3F])
        if i >= count:
            break
        i += 1
        out.append(_CRYPT64[(val >> 18) & 0x3F])
    return "".join(out)


class _LibXCryptEngine:
    """Bazzite/Linux libcrypt.so.2 (libxcrypt) crypt_r uzerinden C hizinda cok cekirdekli dogrulama."""

    def __init__(self):
        self.lib = None
        self.lib_name = None
        self.supported = set()
        self.yescrypt_sample = b"$y$j9T$5salt5salt5salt5salt5s$"
        self._tls = threading.local()
        self._init_lib()

    def _init_lib(self):
        candidates = ["libcrypt.so.2", "libcrypt.so.1"]
        found = ctypes.util.find_library("crypt")
        if found and found not in candidates:
            candidates.append(found)
        for name in candidates:
            try:
                lib = ctypes.CDLL(name)
                if hasattr(lib, "crypt_r"):
                    lib.crypt_r.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p]
                    lib.crypt_r.restype = ctypes.c_char_p
                    if hasattr(lib, "crypt_gensalt_rn"):
                        lib.crypt_gensalt_rn.argtypes = [
                            ctypes.c_char_p, ctypes.c_ulong,
                            ctypes.c_char_p, ctypes.c_int,
                            ctypes.c_char_p, ctypes.c_int,
                        ]
                        lib.crypt_gensalt_rn.restype = ctypes.c_char_p
                    self.lib = lib
                    self.lib_name = name
                    break
            except OSError:
                continue
        if not self.lib:
            return
        self.yescrypt_sample = self.gensalt(b"$y$", count=0) or b"$y$j9T$5salt5salt5salt5salt5s$"
        probes = [
            ("$1$",  b"$1$saltsalt$"),
            ("$5$",  b"$5$rounds=1000$saltsalt$"),
            ("$6$",  b"$6$rounds=1000$saltsalt$"),
            ("$2b$", b"$2b$04$abcdefghijklmnopqrstuu"),
            ("$y$",  self.yescrypt_sample),
        ]
        for pref, setting in probes:
            try:
                res = self.hash_raw(b"probe", setting)
                if res and res.startswith(pref.encode("ascii")) and not res.startswith(b"*"):
                    self.supported.add(pref)
                    if pref == "$2b$":
                        self.supported.update({"$2a$", "$2y$", "$2x$"})
                    if pref == "$y$":
                        self.supported.add("$gy$")
            except Exception:
                pass

    def gensalt(self, prefix: bytes, count: int = 0):
        if not self.lib or not hasattr(self.lib, "crypt_gensalt_rn"):
            return None
        out = ctypes.create_string_buffer(256)
        rbytes = b"0123456789abcdef0123456789abcdef"
        res = self.lib.crypt_gensalt_rn(prefix, count, rbytes, 16, out, 256)
        return res if res else None

    def hash_raw(self, pw_bytes: bytes, setting_bytes: bytes):
        if not self.lib:
            return None
        buf = getattr(self._tls, "buf", None)
        if buf is None:
            buf = ctypes.create_string_buffer(131072)
            self._tls.buf = buf
        return self.lib.crypt_r(pw_bytes, setting_bytes, buf)

    def supports_hash(self, hash_value: str) -> bool:
        return bool(self.lib) and any(hash_value.startswith(p) for p in self.supported)

    def verify_parallel(self, hash_value: str, candidates, max_cands=2000, budget_sec=3.5):
        if not self.supports_hash(hash_value):
            return None
        target_b = hash_value.encode("utf-8", errors="ignore")
        cand_list = candidates if isinstance(candidates, list) else list(itertools.islice(candidates, max_cands))
        if not cand_list:
            return None

        if hash_value.startswith(("$2a$", "$2b$", "$2y$", "$2x$", "$y$", "$gy$")):
            limit = min(len(cand_list), 256)
            budget_sec = min(budget_sec, 2.5)
        elif hash_value.startswith(("$6$", "$5$")):
            limit = min(len(cand_list), 1500)
        else:
            limit = min(len(cand_list), max_cands)

        workers = max(2, min(os.cpu_count() or 4, 16))
        t_start = time.monotonic()

        def _check(w):
            try:
                res = self.hash_raw(w.encode("utf-8", errors="ignore"), target_b)
                return w if (res is not None and hmac.compare_digest(res, target_b)) else None
            except Exception:
                return None

        if limit <= 16:
            for w in cand_list[:limit]:
                hit = _check(w)
                if hit is not None:
                    return hit
            return None

        chunk = max(16, workers * 4)
        with ThreadPoolExecutor(max_workers=workers) as ex:
            for off in range(0, limit, chunk):
                if off > 0 and (time.monotonic() - t_start) >= budget_sec:
                    break
                for res in ex.map(_check, cand_list[off:off + chunk]):
                    if res is not None:
                        return res
        return None


_LIBXCRYPT = _LibXCryptEngine()
_LAST_PY_EXHAUSTED = {"exhausted": False, "modes": set()}


def _verify_phpass_python(hash_value, candidates):
    if len(hash_value) != 34 or not hash_value.startswith(("$P$", "$H$")):
        return None
    log2_cnt = _CRYPT64_IDX.get(hash_value[3])
    if log2_cnt is None or not (7 <= log2_cnt <= 24):
        return None
    iters = 1 << log2_cnt
    salt_b = hash_value[4:12].encode("ascii", errors="ignore")
    target_tail = hash_value[12:34]
    md5 = hashlib.md5
    cand_list = candidates if isinstance(candidates, list) else list(itertools.islice(candidates, 600))
    limit = min(len(cand_list), 600 if iters <= 16384 else 150)
    t0 = time.monotonic()
    for w in cand_list[:limit]:
        if (time.monotonic() - t0) > 3.0:
            break
        pw_b = w.encode("utf-8", errors="ignore")
        d = md5(salt_b + pw_b).digest()
        for _ in range(iters):
            d = md5(d + pw_b).digest()
        if _encode_crypt64(d, 16) == target_tail:
            return w
    return None


def _verify_drupal7_python(hash_value, candidates):
    if len(hash_value) != 55 or not hash_value.startswith("$S$"):
        return None
    log2_cnt = _CRYPT64_IDX.get(hash_value[3])
    if log2_cnt is None or not (7 <= log2_cnt <= 24):
        return None
    iters = 1 << log2_cnt
    salt_b = hash_value[4:12].encode("ascii", errors="ignore")
    target_tail = hash_value[12:55]
    sha512 = hashlib.sha512
    cand_list = candidates if isinstance(candidates, list) else list(itertools.islice(candidates, 400))
    limit = min(len(cand_list), 400 if iters <= 32768 else 120)
    t0 = time.monotonic()
    for w in cand_list[:limit]:
        if (time.monotonic() - t0) > 3.0:
            break
        pw_b = w.encode("utf-8", errors="ignore")
        d = sha512(salt_b + pw_b).digest()
        for _ in range(iters):
            d = sha512(d + pw_b).digest()
        if _encode_crypt64(d, 64)[:43] == target_tail:
            return w
    return None


def _verify_dcc2_python(hash_value, candidates):
    if not hash_value.startswith("$DCC2$"):
        return None
    body = hash_value[6:]
    parts = body.split("#")
    if len(parts) != 3:
        return None
    try:
        iters = int(parts[0])
        user_u16 = parts[1].lower().encode("utf-16le")
        target_b = bytes.fromhex(parts[2])
    except Exception:
        return None
    cand_list = candidates if isinstance(candidates, list) else list(itertools.islice(candidates, 1500))
    if not cand_list:
        return None
    workers = max(2, min(os.cpu_count() or 4, 16))
    t0 = time.monotonic()

    def _check(w):
        nt = _md4_bytes(w.encode("utf-16le", errors="ignore"))
        dcc1 = _md4_bytes(nt + user_u16)
        dk = hashlib.pbkdf2_hmac("sha1", dcc1, user_u16, iters, dklen=16)
        return w if hmac.compare_digest(dk, target_b) else None

    chunk = max(16, workers * 4)
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for off in range(0, min(len(cand_list), 1500), chunk):
            if off > 0 and (time.monotonic() - t0) > 4.0:
                break
            for res in ex.map(_check, cand_list[off:off + chunk]):
                if res is not None:
                    return res
    return None


def _verify_mssql_python(hash_value, candidates):
    low = hash_value.lower()
    if low.startswith("0x0100") and len(low) in (54, 94):
        try:
            salt_b = bytes.fromhex(low[6:14])
            target_b = bytes.fromhex(low[14:54])
        except ValueError:
            return None
        sha1 = hashlib.sha1
        for w in candidates:
            if sha1(w.encode("utf-16le", errors="ignore") + salt_b).digest() == target_b:
                return w
        return None
    if low.startswith("0x0200") and len(low) == 142:
        try:
            salt_b = bytes.fromhex(low[6:14])
            target_b = bytes.fromhex(low[14:142])
        except ValueError:
            return None
        sha512 = hashlib.sha512
        for w in candidates:
            if sha512(w.encode("utf-16le", errors="ignore") + salt_b).digest() == target_b:
                return w
        return None
    return None


def _verify_werkzeug_python(hash_value, candidates):
    parts = hash_value.split("$")
    if len(parts) != 3:
        return None
    header, salt_s, hex_d = parts
    try:
        salt_b = salt_s.encode("utf-8")
        target_b = bytes.fromhex(hex_d)
    except Exception:
        return None

    cand_list = candidates if isinstance(candidates, list) else list(itertools.islice(candidates, 1500))
    if not cand_list:
        return None
    workers = max(2, min(os.cpu_count() or 4, 16))
    t0 = time.monotonic()

    if header.startswith("pbkdf2:"):
        h_parts = header.split(":")
        alg = h_parts[1] if len(h_parts) >= 2 else "sha256"
        iters = int(h_parts[2]) if len(h_parts) >= 3 else 260000
        def _check_pb(w):
            dk = hashlib.pbkdf2_hmac(alg, w.encode("utf-8", errors="ignore"), salt_b, iters, dklen=len(target_b))
            return w if hmac.compare_digest(dk, target_b) else None
        limit = min(len(cand_list), 1500)
        fn = _check_pb
    elif header.startswith("scrypt:") and hasattr(hashlib, "scrypt"):
        h_parts = header.split(":")
        if len(h_parts) != 4:
            return None
        n_val, r_val, p_val = int(h_parts[1]), int(h_parts[2]), int(h_parts[3])
        maxmem = max(64 * 1024 * 1024, 128 * n_val * r_val * 2)
        def _check_sc(w):
            try:
                dk = hashlib.scrypt(w.encode("utf-8", errors="ignore"), salt=salt_b, n=n_val, r=r_val, p=p_val, maxmem=maxmem, dklen=len(target_b))
                return w if hmac.compare_digest(dk, target_b) else None
            except Exception:
                return None
        limit = min(len(cand_list), 250)
        fn = _check_sc
    else:
        return None

    chunk = max(8, workers * 2)
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for off in range(0, limit, chunk):
            if off > 0 and (time.monotonic() - t0) > 4.0:
                break
            for res in ex.map(fn, cand_list[off:off + chunk]):
                if res is not None:
                    return res
    return None


def run_benchmark():
    hlog(f"{C.BOLD}{C.CYAN}=== hasher v{__version__} Performans & Motor Benchmark (--bench) ==={C.RESET}\n")
    sample_words = [f"benchmark_pass_{i}" for i in range(50000)]

    t0 = time.perf_counter()
    for w in sample_words:
        hashlib.md5(w.encode()).digest()
    dt_md5 = max(time.perf_counter() - t0, 1e-6)
    hlog(f"  {C.GREEN}[PY-C]{C.RESET}  MD5 (hashlib C)     : {len(sample_words)/dt_md5:,.0f} H/s")

    t0 = time.perf_counter()
    for w in sample_words[:20000]:
        _md4_bytes(w.encode("utf-16le"))
    dt_ntlm = max(time.perf_counter() - t0, 1e-6)
    tag = "OpenSSL C" if _MD4_NATIVE else "Unrolled RFC-1320"
    hlog(f"  {C.GREEN}[PY]{C.RESET}    NTLM ({tag:<17}): {20000/dt_ntlm:,.0f} H/s")

    if _LIBXCRYPT.lib:
        for lbl, setting in [
            ("sha512crypt ($6$)", b"$6$rounds=5000$saltsalt$"),
            ("yescrypt ($y$)",    getattr(_LIBXCRYPT, "yescrypt_sample", b"$y$j9T$5salt5salt5salt5salt5s$")),
            ("bcrypt ($2b$05)",   b"$2b$05$abcdefghijklmnopqrstuu"),
        ]:
            pref = setting[:3].decode()
            if pref not in _LIBXCRYPT.supported and setting[:4].decode() not in _LIBXCRYPT.supported:
                continue
            t0 = time.perf_counter()
            n_bench = 32 if ("$y$" in lbl or "$2b$" in lbl) else 128
            workers = max(2, min(os.cpu_count() or 4, 16))
            with ThreadPoolExecutor(max_workers=workers) as ex:
                list(ex.map(lambda i: _LIBXCRYPT.hash_raw(f"pw{i}".encode(), setting), range(n_bench)))
            dt = max(time.perf_counter() - t0, 1e-6)
            hlog(f"  {C.GREEN}[LIBC]{C.RESET}  {lbl:<20}: {n_bench/dt:,.1f} H/s ({workers}x CPU)")

    if has_hashcat():
        hlog(f"\n{C.BOLD}[*] Hashcat GPU/CPU Hizli Benchmark (MD5 -m 0 / NTLM -m 1000):{C.RESET}")
        for m_id, m_lbl in ((0, "MD5"), (1000, "NTLM")):
            try:
                res = subprocess.run(
                    ["hashcat", "-b", "-m", str(m_id), "--machine-readable"],
                    capture_output=True, text=True, timeout=25, errors="replace"
                )
                spd_lines = [l for l in res.stdout.splitlines() if ":" in l and l.split(":")[0].isdigit()]
                if spd_lines:
                    parts = spd_lines[-1].split(":")
                    if len(parts) >= 6:
                        h_s = float(parts[5])
                        hlog(f"  {C.CYAN}[GPU]{C.RESET}   {m_lbl:<6} (-m {m_id:<4})   : {h_s/1e9:.2f} GH/s ({h_s:,.0f} H/s)")
            except Exception as exc:
                hlog(f"  {C.YELLOW}[UYARI]{C.RESET} {m_lbl} benchmark alinamadi: {exc}")
    hlog()


# --- Anlik Python Dogrulama Cekirdekleri ---
def _verify_jwt_python(jwt_token, candidates):
    parts = jwt_token.split(".")
    if len(parts) != 3:
        return None
    try:
        hdr_pad = parts[0] + "=" * (-len(parts[0]) % 4)
        hdr = json.loads(base64.urlsafe_b64decode(hdr_pad).decode("utf-8", errors="ignore"))
        alg = hdr.get("alg", "HS256")
        digest_map = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
        digest_fn = digest_map.get(alg)
        if not digest_fn:
            return None
        sig_pad = parts[2] + "=" * (-len(parts[2]) % 4)
        target_sig = base64.urlsafe_b64decode(sig_pad)
        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    except Exception:
        return None

    for w in candidates:
        pw_b = w.encode("utf-8", errors="ignore")
        if hmac.compare_digest(hmac.new(pw_b, signing_input, digest_fn).digest(), target_sig):
            return w
    return None


def _verify_netntlmv2_python(hash_value, candidates):
    parts = hash_value.split(":")
    if len(parts) != 6:
        return None
    user, _, domain, srv_chal_hex, proof_hex, blob_hex = parts
    try:
        user_dom = (user.upper() + domain).encode("utf-16le")
        chal_blob = bytes.fromhex(srv_chal_hex + blob_hex)
        target_proof = bytes.fromhex(proof_hex)
    except Exception:
        return None

    for w in candidates:
        nt_hash = _md4_bytes(w.encode("utf-16le", errors="ignore"))
        resp_key = hmac.new(nt_hash, user_dom, hashlib.md5).digest()
        if hmac.compare_digest(hmac.new(resp_key, chal_blob, hashlib.md5).digest(), target_proof):
            return w
    return None


def _verify_krb5tgs23_python(hash_value, candidates):
    if not hash_value.startswith("$krb5tgs$23$"):
        return None
    parts = hash_value.split("$")
    if len(parts) < 5:
        return None
    try:
        checksum = bytes.fromhex(parts[-2])
        edata2 = bytes.fromhex(parts[-1])
        if len(checksum) != 16 or len(edata2) < 16:
            return None
    except Exception:
        return None

    usage_bytes = b"\x02\x00\x00\x00"
    for w in candidates:
        nt_hash = _md4_bytes(w.encode("utf-16le", errors="ignore"))
        k1 = hmac.new(nt_hash, usage_bytes, hashlib.md5).digest()
        k3 = hmac.new(k1, checksum, hashlib.md5).digest()
        dec = _rc4_crypt(k3, edata2)
        if hmac.compare_digest(hmac.new(k1, dec, hashlib.md5).digest(), checksum):
            return w
    return None


def _verify_krb5asrep23_python(hash_value, candidates):
    if not hash_value.startswith("$krb5asrep$23$"):
        return None
    body = hash_value[len("$krb5asrep$23$"):]
    rest = body.split(":", 1)[1] if ":" in body else body
    if "$" not in rest:
        return None
    chk_hex, ed_hex = rest.split("$", 1)
    try:
        checksum = bytes.fromhex(chk_hex)
        edata2 = bytes.fromhex(ed_hex)
        if len(checksum) != 16 or len(edata2) < 16:
            return None
    except Exception:
        return None

    usage_bytes = b"\x08\x00\x00\x00"
    for w in candidates:
        nt_hash = _md4_bytes(w.encode("utf-16le", errors="ignore"))
        k1 = hmac.new(nt_hash, usage_bytes, hashlib.md5).digest()
        k3 = hmac.new(k1, checksum, hashlib.md5).digest()
        dec = _rc4_crypt(k3, edata2)
        if hmac.compare_digest(hmac.new(k1, dec, hashlib.md5).digest(), checksum):
            return w
    return None


def _verify_mysql5_python(hash_value, candidates):
    if not MYSQL5_RE.fullmatch(hash_value):
        return None
    target_b = bytes.fromhex(hash_value[1:])
    sha1 = hashlib.sha1
    for w in candidates:
        if sha1(sha1(w.encode("utf-8", errors="ignore")).digest()).digest() == target_b:
            return w
    return None


def _verify_ldap_sha_python(hash_value, candidates):
    if not hash_value.startswith("{SHA}"):
        return None
    try:
        target_b = base64.b64decode(hash_value[5:])
    except Exception:
        return None
    if len(target_b) != 20:
        return None
    sha1 = hashlib.sha1
    for w in candidates:
        if sha1(w.encode("utf-8", errors="ignore")).digest() == target_b:
            return w
    return None


def _verify_ldap_ssha_python(hash_value, candidates):
    if not hash_value.startswith("{SSHA}"):
        return None
    try:
        raw = base64.b64decode(hash_value[6:])
    except Exception:
        return None
    if len(raw) <= 20:
        return None
    target_b, salt_b = raw[:20], raw[20:]
    sha1 = hashlib.sha1
    for w in candidates:
        if sha1(w.encode("utf-8", errors="ignore") + salt_b).digest() == target_b:
            return w
    return None


def _verify_django_pbkdf2_python(hash_value, candidates):
    """OpenSSL GIL-free PBKDF2 cekirdegini tum CPU cekirdeklerinde paralel calistirir."""
    parts = hash_value.split("$")
    if len(parts) != 4 or parts[0] not in ("pbkdf2_sha256", "pbkdf2_sha1", "pbkdf2_sha512"):
        return None
    alg = parts[0].split("_", 1)[1]
    try:
        iters = int(parts[1])
        salt_b = parts[2].encode("utf-8")
        target_b = base64.b64decode(parts[3])
    except Exception:
        return None

    cand_list = candidates if isinstance(candidates, list) else list(candidates)
    if not cand_list:
        return None

    workers = max(2, min(os.cpu_count() or 4, 16))
    max_cands = min(len(cand_list), 2000)
    budget_sec = 4.5
    t_start = time.monotonic()
    chunk_size = max(16, workers * 4)

    def _check_one(w):
        dk = hashlib.pbkdf2_hmac(alg, w.encode("utf-8", errors="ignore"), salt_b, iters)
        return w if hmac.compare_digest(dk, target_b) else None

    if max_cands <= 12:
        for w in cand_list[:max_cands]:
            hit = _check_one(w)
            if hit is not None:
                return hit
        return None

    with ThreadPoolExecutor(max_workers=workers) as ex:
        for offset in range(0, max_cands, chunk_size):
            if offset > 0 and (time.monotonic() - t_start) >= budget_sec:
                break
            batch = cand_list[offset:offset + chunk_size]
            for res in ex.map(_check_one, batch):
                if res is not None:
                    return res
    return None


def _verify_md5crypt_python(hash_value, candidates, magic_bytes):
    parts = hash_value.split("$")
    if len(parts) != 4:
        return None
    salt_b = parts[2][:8].encode("utf-8", errors="ignore")
    target_b = _decode_md5crypt_digest(parts[3])
    if target_b is None:
        return None

    md5 = hashlib.md5
    checked = 0
    for w in candidates:
        if checked >= 1500:
            break
        checked += 1
        pw_b = w.encode("utf-8", errors="ignore")
        pw_len = len(pw_b)
        alt = md5(pw_b + salt_b + pw_b).digest()
        ctx = md5(pw_b + magic_bytes + salt_b)
        pl = pw_len
        while pl > 0:
            ctx.update(alt[:16 if pl > 16 else pl])
            pl -= 16
        i = pw_len
        while i > 0:
            ctx.update(b"\x00" if (i & 1) else pw_b[:1])
            i >>= 1
        final = ctx.digest()
        for r in range(1000):
            c = md5()
            if r & 1:
                c.update(pw_b)
            else:
                c.update(final)
            if r % 3:
                c.update(salt_b)
            if r % 7:
                c.update(pw_b)
            if r & 1:
                c.update(final)
            else:
                c.update(pw_b)
            final = c.digest()
        if final == target_b:
            return w
    return None
