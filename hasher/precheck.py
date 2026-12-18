"""
hasher.precheck - Python-ici hizli on-tarama (mask/mutasyon) motorlari (hashcat'e gitmeden once).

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

from .constants import BUILTIN_FAST_CANDIDATES, WERKZEUG_RE, _LEET_TABLE_1, _LEET_TABLE_2, _MASK_CHARSETS
from .crypto import _LAST_PY_EXHAUSTED, _LIBXCRYPT, _MD4_NATIVE, _md4_bytes, _verify_dcc2_python, _verify_django_pbkdf2_python, _verify_drupal7_python, _verify_jwt_python, _verify_krb5asrep23_python, _verify_krb5tgs23_python, _verify_ldap_sha_python, _verify_ldap_ssha_python, _verify_md5crypt_python, _verify_mssql_python, _verify_mysql5_python, _verify_netntlmv2_python, _verify_phpass_python, _verify_werkzeug_python
from .potfile import append_potfile
from .wordlists import load_wordlist_prefix_cached
from .hash_parsing import format_hash_for_mode




def _parse_mask_tokens(mask):
    tokens = []
    i = 0
    n = len(mask)
    total_space = 1
    while i < n:
        ch = mask[i]
        if ch == "?" and i + 1 < n:
            nxt = mask[i + 1]
            if nxt == "?":
                tokens.append((True, b"?"))
                i += 2
            elif nxt in _MASK_CHARSETS:
                cs = _MASK_CHARSETS[nxt]
                tokens.append((False, cs))
                total_space *= len(cs)
                i += 2
            else:
                return None, 0
        else:
            b = ch.encode("utf-8")
            if len(b) != 1:
                return None, 0
            tokens.append((True, b))
            i += 1
    return tokens, total_space


def python_fast_mask_precheck(hash_value, info, modes, masks, use_cache=True):
    if not masks or info.get("salt_type") not in (None, "hash:salt"):
        return None

    supported = {0, 100, 900, 1000, 1400, 1700, 2600, 4500, 10, 20, 110, 120, 1410, 1420}
    target_modes = [m for m in modes if m[0] in supported]
    if not target_modes:
        return None

    stype = info.get("salt_type")
    try:
        if stype == "hash:salt":
            raw_part, salt_part = hash_value.split(":", 1)
            target_bytes = bytes.fromhex(raw_part)
            salt_b = salt_part.encode("utf-8", errors="ignore")
        else:
            target_bytes = bytes.fromhex(hash_value)
            salt_b = b""
    except ValueError:
        return None

    for mask in masks:
        tokens, total_space = _parse_mask_tokens(mask)
        if not tokens or total_space <= 1:
            continue

        template = bytearray(len(tokens))
        positions = []
        charsets = []
        for idx, (is_lit, val) in enumerate(tokens):
            if is_lit:
                template[idx] = val[0]
            else:
                positions.append(idx)
                charsets.append(tuple(val))

        if not positions:
            continue

        for mode_id, mode_name, _ in target_modes:
            cap = 100000 if (mode_id in (900, 1000) and not _MD4_NATIVE) else 200000
            if total_space > cap:
                continue

            if mode_id == 1000 and stype is None:
                u16_buf = bytearray(len(tokens) * 2)
                for idx, (is_lit, val) in enumerate(tokens):
                    if is_lit:
                        u16_buf[idx * 2] = val[0]
                u16_pos = [p * 2 for p in positions]
                for combo in itertools.product(*charsets):
                    for pos, ch_b in zip(u16_pos, combo):
                        u16_buf[pos] = ch_b
                    if _md4_bytes(u16_buf) == target_bytes:
                        plain = bytes(u16_buf).decode("utf-16le")
                        if use_cache:
                            append_potfile(format_hash_for_mode(hash_value, mode_id), plain)
                        return mode_id, mode_name, plain, mask
                continue

            if mode_id == 900 and stype is None:
                buf = bytearray(template)
                for combo in itertools.product(*charsets):
                    for pos, ch_b in zip(positions, combo):
                        buf[pos] = ch_b
                    if _md4_bytes(buf) == target_bytes:
                        plain = buf.decode("utf-8")
                        if use_cache:
                            append_potfile(format_hash_for_mode(hash_value, mode_id), plain)
                        return mode_id, mode_name, plain, mask
                continue

            if mode_id in (2600, 4500) and stype is None:
                hfn = hashlib.md5 if mode_id == 2600 else hashlib.sha1
                buf = bytearray(template)
                for combo in itertools.product(*charsets):
                    for pos, ch_b in zip(positions, combo):
                        buf[pos] = ch_b
                    if hfn(hfn(buf).hexdigest().encode("ascii")).digest() == target_bytes:
                        plain = buf.decode("utf-8")
                        if use_cache:
                            append_potfile(format_hash_for_mode(hash_value, mode_id), plain)
                        return mode_id, mode_name, plain, mask
                continue

            hash_fn_map = {
                0: hashlib.md5, 10: hashlib.md5, 20: hashlib.md5,
                100: hashlib.sha1, 110: hashlib.sha1, 120: hashlib.sha1,
                1400: hashlib.sha256, 1410: hashlib.sha256, 1420: hashlib.sha256,
                1700: hashlib.sha512,
            }
            hfn = hash_fn_map.get(mode_id)
            if not hfn:
                continue

            buf = bytearray(template)
            if stype is None:
                for combo in itertools.product(*charsets):
                    for pos, ch_b in zip(positions, combo):
                        buf[pos] = ch_b
                    if hfn(buf).digest() == target_bytes:
                        plain = buf.decode("utf-8")
                        if use_cache:
                            append_potfile(format_hash_for_mode(hash_value, mode_id), plain)
                        return mode_id, mode_name, plain, mask
            else:
                salt_first = mode_id in (20, 120, 1420)
                for combo in itertools.product(*charsets):
                    for pos, ch_b in zip(positions, combo):
                        buf[pos] = ch_b
                    payload = (salt_b + buf) if salt_first else (buf + salt_b)
                    if hfn(payload).digest() == target_bytes:
                        plain = buf.decode("utf-8")
                        if use_cache:
                            append_potfile(format_hash_for_mode(hash_value, mode_id), plain)
                        return mode_id, mode_name, plain, mask

    return None


def _build_username_candidates(username, context_text=""):
    """Kullanici adi, e-posta parcalari ve baglam kelimelerinden yuksek olasilikli turevler uretir."""
    seeds = []

    def _add_seed(val):
        v = val.strip()
        if len(v) >= 2 and v not in seeds:
            seeds.append(v)

    if username:
        u_clean = username.strip()
        _add_seed(u_clean)
        if "@" in u_clean:
            local_part, domain_part = u_clean.split("@", 1)
            _add_seed(local_part)
            dom_root = domain_part.split(".", 1)[0]
            if dom_root.lower() not in ("gmail", "hotmail", "outlook", "yahoo", "proton", "icloud", "example"):
                _add_seed(dom_root)
            for p in re.split(r"[._-]+", local_part):
                _add_seed(p)
            joined = re.sub(r"[._-]+", "", local_part)
            _add_seed(joined)
        elif any(sep in u_clean for sep in (".", "_", "-")):
            for p in re.split(r"[._-]+", u_clean):
                _add_seed(p)

    if context_text:
        for tok in re.findall(r"[A-Za-z0-9_-]{3,24}", context_text):
            if tok.lower() not in ("find", "crack", "hash", "user", "password", "ntlm", "md5", "sha1", "sha256", "sha512"):
                _add_seed(tok)
                if len(seeds) >= 6:
                    break

    if not seeds:
        return []

    out = []
    suffixes = (
        "1", "!", "12", "123", "1234", "123!", "1!", "!1", "@", "@123", "01", "99", "!@#",
        "2020", "2021", "2022", "2023", "2024", "2025", "2026", "2027",
        "2020!", "2021!", "2022!", "2023!", "2024!", "2025!", "2026!", "2027!",
        "@2024", "@2025", "@2026", "_2024", "_2025", "_2026",
    )

    for u in seeds[:6]:
        ul = u.lower()
        uc = ul.capitalize()
        uu = ul.upper()
        out.extend([u, ul, uc, uu, ul[::-1], uc[::-1]])

        l1 = ul.translate(_LEET_TABLE_1)
        l2 = ul.translate(_LEET_TABLE_2)
        for lv in (l1, l2):
            if lv != ul:
                out.extend([lv, lv.capitalize(), lv + "1", lv + "!", lv.capitalize() + "1", lv.capitalize() + "!"])

        for base in dict.fromkeys((u, ul, uc, uu)):
            for suf in suffixes:
                out.append(base + suf)

    return list(dict.fromkeys(out))


def _iter_fast_mutations(words, mutation_priority=None):
    if not mutation_priority:
        for w in words:
            if not w:
                continue
            cw = w.capitalize()
            yield cw
            yield w.upper()
            yield w[::-1]
            yield w + "1"
            yield w + "!"
            yield w + "123"
            yield cw + "1"
            yield cw + "!"
            yield cw + "123"
            yield cw + "2025"
            yield cw + "2026"
            l1 = w.translate(_LEET_TABLE_1)
            if l1 != w:
                yield l1
                yield l1.capitalize()
        return

    cats = set(c.strip().lower() for c in mutation_priority.split(",") if c.strip())
    for w in words:
        if not w:
            continue
        if "reverse" in cats:
            rw = w[::-1]
            yield rw
            yield rw.capitalize()
            yield rw.upper()
            yield rw + "1"
            yield rw + "!"
        if "repeat" in cats:
            yield w * 2
            yield w * 3
            yield w * 4
            cw = w.capitalize()
            yield cw * 2
        if "case" in cats:
            yield w.capitalize()
            yield w.upper()
            yield w.swapcase()
        if "leet" in cats:
            l1 = w.translate(_LEET_TABLE_1)
            l2 = w.translate(_LEET_TABLE_2)
            if l1 != w:
                yield l1
                yield l1.capitalize()
            if l2 != w and l2 != l1:
                yield l2
                yield l2.capitalize()
        if "border" in cats:
            cw = w.capitalize()
            for suf in ("1", "!", "123", "2024", "2025", "2026", "01", "99", "@"):
                yield w + suf
                yield cw + suf


def _match_candidates_for_mode(mode_id, hash_value, stype, candidates):
    if mode_id == 300 and stype == "mysql5":
        return _verify_mysql5_python(hash_value, candidates)
    if mode_id == 101 and stype == "ldap_sha":
        return _verify_ldap_sha_python(hash_value, candidates)
    if mode_id == 111 and stype == "ldap_ssha":
        return _verify_ldap_ssha_python(hash_value, candidates)
    if mode_id == 10000 and hash_value.startswith("pbkdf2_sha"):
        return _verify_django_pbkdf2_python(hash_value, candidates)
    if mode_id == 1600 and hash_value.startswith("$apr1$"):
        return _verify_md5crypt_python(hash_value, candidates, b"$apr1$")
    if mode_id in (500, 1800, 3200, 7400, -102) and _LIBXCRYPT.supports_hash(hash_value):
        return _LIBXCRYPT.verify_parallel(hash_value, candidates)
    if mode_id == 500 and hash_value.startswith("$1$"):
        return _verify_md5crypt_python(hash_value, candidates, b"$1$")
    if mode_id == 400 and hash_value.startswith(("$P$", "$H$")):
        return _verify_phpass_python(hash_value, candidates)
    if mode_id == 7900 and hash_value.startswith("$S$"):
        return _verify_drupal7_python(hash_value, candidates)
    if mode_id == 2100 and hash_value.startswith("$DCC2$"):
        return _verify_dcc2_python(hash_value, candidates)
    if mode_id in (131, 1731) and hash_value.lower().startswith(("0x0100", "0x0200")):
        return _verify_mssql_python(hash_value, candidates)
    if mode_id == -106 and WERKZEUG_RE.fullmatch(hash_value):
        return _verify_werkzeug_python(hash_value, candidates)
    if mode_id == 16500 and stype == "jwt":
        return _verify_jwt_python(hash_value, candidates)
    if mode_id == 5600 and stype == "netntlmv2":
        return _verify_netntlmv2_python(hash_value, candidates)
    if mode_id == 13100 and hash_value.startswith("$krb5tgs$23$"):
        return _verify_krb5tgs23_python(hash_value, candidates)
    if mode_id == 18200 and hash_value.startswith("$krb5asrep$23$"):
        return _verify_krb5asrep23_python(hash_value, candidates)

    if stype == "hash:salt":
        raw_part, salt_part = hash_value.split(":", 1)
        try:
            target_b = bytes.fromhex(raw_part)
        except ValueError:
            return None
        salt_b = salt_part.encode("utf-8", errors="ignore")

        for w in candidates:
            pw_b = w.encode("utf-8", errors="ignore")
            if mode_id in (10, 12):
                d = hashlib.md5(pw_b + salt_b).digest()
            elif mode_id == 20:
                d = hashlib.md5(salt_b + pw_b).digest()
            elif mode_id == 50:
                d = hmac.new(pw_b, salt_b, hashlib.md5).digest()
            elif mode_id == 60:
                d = hmac.new(salt_b, pw_b, hashlib.md5).digest()
            elif mode_id == 110:
                d = hashlib.sha1(pw_b + salt_b).digest()
            elif mode_id == 120:
                d = hashlib.sha1(salt_b + pw_b).digest()
            elif mode_id == 150:
                d = hmac.new(pw_b, salt_b, hashlib.sha1).digest()
            elif mode_id == 160:
                d = hmac.new(salt_b, pw_b, hashlib.sha1).digest()
            elif mode_id == 1410:
                d = hashlib.sha256(pw_b + salt_b).digest()
            elif mode_id == 1420:
                d = hashlib.sha256(salt_b + pw_b).digest()
            elif mode_id == 1450:
                d = hmac.new(pw_b, salt_b, hashlib.sha256).digest()
            elif mode_id == 1460:
                d = hmac.new(salt_b, pw_b, hashlib.sha256).digest()
            elif mode_id == 1710:
                d = hashlib.sha512(pw_b + salt_b).digest()
            elif mode_id == 1720:
                d = hashlib.sha512(salt_b + pw_b).digest()
            elif mode_id == 1750:
                d = hmac.new(pw_b, salt_b, hashlib.sha512).digest()
            elif mode_id == 1760:
                d = hmac.new(salt_b, pw_b, hashlib.sha512).digest()
            else:
                return None
            if d == target_b:
                return w
        return None

    if stype is None:
        try:
            target_b = bytes.fromhex(hash_value)
        except ValueError:
            return None

        if mode_id == 0:
            md5 = hashlib.md5
            for w in candidates:
                if md5(w.encode("utf-8", errors="ignore")).digest() == target_b:
                    return w
        elif mode_id == 2600:
            md5 = hashlib.md5
            for w in candidates:
                if md5(md5(w.encode("utf-8", errors="ignore")).hexdigest().encode("ascii")).digest() == target_b:
                    return w
        elif mode_id == 100:
            sha1 = hashlib.sha1
            for w in candidates:
                if sha1(w.encode("utf-8", errors="ignore")).digest() == target_b:
                    return w
        elif mode_id == 4500:
            sha1 = hashlib.sha1
            for w in candidates:
                if sha1(sha1(w.encode("utf-8", errors="ignore")).hexdigest().encode("ascii")).digest() == target_b:
                    return w
        elif mode_id == 1400:
            sha256 = hashlib.sha256
            for w in candidates:
                if sha256(w.encode("utf-8", errors="ignore")).digest() == target_b:
                    return w
        elif mode_id == 1700:
            sha512 = hashlib.sha512
            for w in candidates:
                if sha512(w.encode("utf-8", errors="ignore")).digest() == target_b:
                    return w
        elif mode_id == 1000:
            for w in candidates:
                if _md4_bytes(w.encode("utf-16le", errors="ignore")) == target_b:
                    return w
        elif mode_id == 900:
            for w in candidates:
                if _md4_bytes(w.encode("utf-8", errors="ignore")) == target_b:
                    return w
        elif mode_id == 17400:
            fn = hashlib.sha3_256
            for w in candidates:
                if fn(w.encode("utf-8", errors="ignore")).digest() == target_b:
                    return w
        elif mode_id == 17600:
            fn = hashlib.sha3_512
            for w in candidates:
                if fn(w.encode("utf-8", errors="ignore")).digest() == target_b:
                    return w
        elif mode_id == 600:
            fn = hashlib.blake2b
            for w in candidates:
                if fn(w.encode("utf-8", errors="ignore"), digest_size=64).digest() == target_b:
                    return w
        elif mode_id == 31000:
            fn = hashlib.blake2s
            for w in candidates:
                if fn(w.encode("utf-8", errors="ignore"), digest_size=32).digest() == target_b:
                    return w
    return None


def python_fast_precheck(hash_value, info, modes, candidate_wordlists, use_cache=True, mutation_priority=None, username=None, context_text=""):
    _LAST_PY_EXHAUSTED["exhausted"] = False
    _LAST_PY_EXHAUSTED["modes"] = set()
    supported_py_modes = {
        0, 100, 101, 111, 131, 300, 400, 500, 900, 1000, 1400, 1600, 1700, 1731,
        1800, 2100, 2600, 3200, 4500, 7400, 7900, 10000, 17400, 17600, 600, 31000,
        10, 12, 20, 50, 60, 110, 120, 150, 160,
        1410, 1420, 1450, 1460, 1710, 1720, 1750, 1760,
        5600, 13100, 18200, 16500, -102, -106,
    }

    py_modes = [m for m in modes if m[0] in supported_py_modes]
    if not py_modes:
        return None

    stype = info.get("salt_type")
    slow_kdf_ids = {400, 500, 1600, 1800, 2100, 3200, 7400, 7900, 10000, -102, -106}
    fast_non_kdf = [m for m in py_modes if m[0] not in slow_kdf_ids]

    # 0. Bos parola kontrolu
    for mode_id, mode_name, _ in fast_non_kdf:
        hit = _match_candidates_for_mode(mode_id, hash_value, stype, [""])
        if hit is not None:
            if use_cache:
                append_potfile(format_hash_for_mode(hash_value, mode_id), hit)
            return mode_id, mode_name, hit, "Anlik Bos Parola Kontrolu"

    # 1. Dahili CTF / Varsayilan Parola Havuzu
    for mode_id, mode_name, _ in py_modes:
        hit = _match_candidates_for_mode(mode_id, hash_value, stype, BUILTIN_FAST_CANDIDATES)
        if hit is not None:
            if use_cache:
                append_potfile(format_hash_for_mode(hash_value, mode_id), hit)
            return mode_id, mode_name, hit, "Dahili CTF / Varsayilan Parola Havuzu"

    # 2. Kullanici adi / e-posta & baglam turevleri
    user_cands = _build_username_candidates(username, context_text)
    if user_cands:
        for mode_id, mode_name, _ in py_modes:
            cands_slice = user_cands[:12] if mode_id == 10000 else user_cands
            hit = _match_candidates_for_mode(mode_id, hash_value, stype, cands_slice)
            if hit is not None:
                if use_cache:
                    append_potfile(format_hash_for_mode(hash_value, mode_id), hit)
                lbl = f"Kullanici/Baglam Turev Tarama (user: {username})" if username else "Baglam Kelime Turev Tarama"
                return mode_id, mode_name, hit, lbl

    uses_pure_md4 = (not _MD4_NATIVE) and any(m[0] in (900, 1000, 5600, 13100, 18200) for m in py_modes)
    if py_modes[0][0] in (3200, -102):
        word_cap = 256
    elif py_modes[0][0] in (400, 7900):
        word_cap = 400
    elif py_modes[0][0] in (10000, 2100, -106):
        word_cap = 2000
    elif py_modes[0][0] in (500, 1600, 1800, 7400):
        word_cap = 1500
    elif uses_pure_md4:
        word_cap = 50000
    else:
        word_cap = 100000

    candidates = []
    seen_w = set()
    for wl_path in candidate_wordlists:
        for w in load_wordlist_prefix_cached(wl_path, word_cap):
            if w not in seen_w:
                seen_w.add(w)
                candidates.append(w)

    if not candidates:
        return None

    n_cands = len(candidates)
    top_lbl = f"Top-{n_cands // 1000}K" if n_cands >= 1000 else f"Top-{n_cands}"

    # 3. Paralel PBKDF2 / Top-50K..100K ham tarama
    for mode_id, mode_name, _ in py_modes:
        hit = _match_candidates_for_mode(mode_id, hash_value, stype, candidates)
        if hit is not None:
            if use_cache:
                append_potfile(format_hash_for_mode(hash_value, mode_id), hit)
            if mode_id in (500, 1800, 3200, 7400, -102) and _LIBXCRYPT.supports_hash(hash_value):
                eng_lbl = "Native C libxcrypt"
            elif mode_id in (10000, 2100, -106):
                eng_lbl = "Paralel PBKDF2/scrypt Motoru"
            else:
                eng_lbl = "Kurumsal Cekirdek"
            return mode_id, mode_name, hit, f"Hizli On-Tarama ({top_lbl} / {eng_lbl})"

    if fast_non_kdf and len(candidate_wordlists) == 1 and n_cands < word_cap:
        _LAST_PY_EXHAUSTED["exhausted"] = True
        _LAST_PY_EXHAUSTED["modes"] = {m[0] for m in fast_non_kdf}

    # 4. Hizli Python mutasyon taramasi
    for idx_m, (m_id, m_name, _) in enumerate(fast_non_kdf[:2]):
        base_cap = 4000 if (m_id in (900, 1000, 5600, 13100, 18200) and not _MD4_NATIVE) else 15000
        if idx_m > 0:
            base_cap //= 2
        mut_iter = _iter_fast_mutations(candidates[:base_cap], mutation_priority)
        hit = _match_candidates_for_mode(m_id, hash_value, stype, mut_iter)
        if hit is not None:
            if use_cache:
                append_potfile(format_hash_for_mode(hash_value, m_id), hit)
            m_tag = mutation_priority or "case+leet+border"
            return m_id, m_name, hit, f"Hizli On-Tarama + Python Mutasyon ({m_tag})"

    return None
