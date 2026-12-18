"""
hasher.hash_parsing - Serbest metinden hash cikarma, baglam ipucu analizi, mod tanimlama.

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

from .constants import ALGO_HINT_MAP, ARTIFACT_HELPERS, ARTIFACT_LINE_RE, B64_DIGEST_RE, BLOCK_HEADER_RE, DCC2_RE, DJANGO_PBKDF2_RE, HASH_SALT_RE, HEX_HASH_RE, INSTRUCTION_VERB_RE, JSON_NOISE_SEEDS, JWT_RE, KRB_LINE_RE, KV_HASH_RE, KV_MODE_MAP, LDAP_HASH_RE, LDAP_PREFIX_RE, MODE_NAME_BY_ID, MODE_STRUCT_RULES, MODULAR_HASH_RE, MODULAR_PREFIXES, MSSQL_RE, MYSQL5_RE, NETNTLM_RE, PG_MD5_RE, PRIORITY_MODES, RAW_FALLBACK_BY_LEN, RAW_FALLBACK_MODES, SALTED_FALLBACK_BY_LEN, SCRAM_PG_RE, SINGLE_LABEL_LINE_RE, WERKZEUG_RE
from .ui import C, has_hashcat, hlog
from .wordlists import find_wordlist_on_disk
from .john_engine import run_john_helper




def detect_artifact_kind(file_path):
    ext = os.path.splitext(file_path)[1].lower()
    try:
        with open(file_path, "rb") as f:
            head = f.read(512)
    except OSError:
        return None
    if b"PRIVATE KEY-----" in head:
        return "ssh"
    if ext in (".gpg", ".pgp") or b"-----BEGIN PGP" in head:
        return "gpg"
    if ext in (".kdbx", ".kdb") or head[:4] == b"\x03\xd9\xa2\x9a":
        return "keepass"
    if ext in (".docx", ".xlsx", ".pptx", ".doc", ".xls", ".ppt"):
        return "office"
    if ext == ".zip" or head[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return "zip"
    if ext == ".rar" or head[:4] == b"Rar!":
        return "rar"
    if ext == ".pdf" or head[:5] == b"%PDF-":
        return "pdf"
    if ext == ".7z" or head[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7z"
    if ext in (".pfx", ".p12"):
        return "pfx"
    if b"$ANSIBLE_VAULT;" in head:
        return "ansible"
    if ext in (".pcap", ".cap", ".pcapng") or head[:4] in (
        b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x0a\x0d\x0d\x0a"
    ):
        return "pcap"
    return None


def extract_tasks_from_file(file_path):
    abs_path = os.path.abspath(file_path)
    base_name = os.path.basename(abs_path)
    kind = detect_artifact_kind(abs_path)

    if kind == "pcap":
        hcx = shutil.which("hcxpcapngtool")
        hlog(f"{C.CYAN}[*]{C.RESET} Artefakt Algilandi: {C.BOLD}Wi-Fi Yakalama Dosyasi (PCAP/PCAPNG){C.RESET} ({base_name})")
        if not hcx:
            hlog(f"{C.YELLOW}[uyari]{C.RESET} PCAP -> WPA* (22000) donusumu icin 'hcxpcapngtool' gerekli (hcxtools paketi).")
            return []
        with tempfile.NamedTemporaryFile(mode="w", suffix=".22000", delete=False) as tf:
            hc22_path = tf.name
        try:
            subprocess.run([hcx, "-o", hc22_path, abs_path], capture_output=True, text=True, timeout=30)
            if os.path.isfile(hc22_path) and os.path.getsize(hc22_path) > 0:
                with open(hc22_path, "r", encoding="utf-8", errors="replace") as rf:
                    wpa_lines = [l.strip() for l in rf if l.strip().startswith("WPA*")]
                return [{
                    "hash": wl,
                    "alt_salted": None,
                    "note": f"PCAP dosyasindan hcxpcapngtool ile cikarildi ({base_name})",
                    "username": base_name,
                    "hint_modes": [(22000, "WPA-PBKDF2-PMKID+EAPOL", "Network Protocols")],
                    "lock_mode": True,
                    "context": "",
                    "source_file": base_name,
                } for wl in wpa_lines]
            hlog(f"{C.YELLOW}[uyari]{C.RESET} PCAP icinde gecerli WPA/PMKID handshake bulunamadi.")
            return []
        finally:
            if os.path.exists(hc22_path):
                os.unlink(hc22_path)

    if kind in ARTIFACT_HELPERS:
        helpers, label = ARTIFACT_HELPERS[kind]
        hlog(f"{C.CYAN}[*]{C.RESET} Artefakt Algilandi: {C.BOLD}{label}{C.RESET} ({base_name})")
        lines, err = run_john_helper(helpers, abs_path)
        if err:
            hlog(f"{C.YELLOW}[uyari]{C.RESET} {label} hash cikarma hatasi: {err}")
            return []
        tasks = []
        for ln in lines:
            clean_h = ln.strip()
            u_lbl = base_name
            if ":" in clean_h:
                parts = clean_h.split(":")
                hash_idx = next((i for i, p in enumerate(parts) if p.startswith("$")), None)
                if hash_idx is not None:
                    clean_h = parts[hash_idx]
                    if hash_idx > 0 and parts[0]:
                        u_lbl = os.path.basename(parts[0]) or base_name
            tasks.append({
                "hash": clean_h,
                "alt_salted": None,
                "note": f"{label} dosyasindan otomatik cikarildi ({helpers[0]})",
                "username": u_lbl,
                "hint_modes": [],
                "lock_mode": False,
                "context": "",
                "source_file": base_name,
            })
        return tasks

    try:
        with open(abs_path, "r", encoding="utf-8", errors="replace") as f:
            raw_text = f.read()
    except OSError as exc:
        hlog(f"{C.YELLOW}[uyari]{C.RESET} Dosya okunamadi ({file_path}): {exc}")
        return []
    return parse_smart_payload(raw_text, source_file=base_name)


def is_standard_hex_hash(val):
    return bool(HEX_HASH_RE.fullmatch(val))


def try_decode_b64_digest(val):
    if not B64_DIGEST_RE.fullmatch(val):
        return None
    try:
        raw = base64.b64decode(val, validate=True)
        if len(raw) in (16, 20, 32, 64):
            return raw.hex()
    except Exception:
        return None
    return None


def is_single_hash_token(val):
    if (
        is_standard_hex_hash(val)
        or MYSQL5_RE.fullmatch(val)
        or MODULAR_HASH_RE.fullmatch(val)
        or HASH_SALT_RE.fullmatch(val)
        or JWT_RE.fullmatch(val)
        or NETNTLM_RE.fullmatch(val)
        or MSSQL_RE.fullmatch(val)
        or DCC2_RE.fullmatch(val)
        or WERKZEUG_RE.fullmatch(val)
        or SCRAM_PG_RE.fullmatch(val)
    ):
        return True
    if val.lower().startswith("0x") and is_standard_hex_hash(val[2:]):
        return True
    if try_decode_b64_digest(val) is not None:
        return True
    return False


def format_hash_for_mode(hash_value, mode_id):
    if mode_id == 300 and isinstance(hash_value, str) and hash_value.startswith("*"):
        return hash_value[1:].lower()
    h = hash_value.strip()
    if mode_id in (600, 31000) and not h.startswith("$BLAKE2$"):
        return f"$BLAKE2${h.lower()}"
    return h


def normalize_potfile_hash(formatted_hash):
    if is_standard_hex_hash(formatted_hash):
        return formatted_hash.lower()
    if MYSQL5_RE.fullmatch(formatted_hash):
        return formatted_hash.upper()
    if HASH_SALT_RE.fullmatch(formatted_hash):
        raw_part, salt_part = formatted_hash.split(":", 1)
        return f"{raw_part.lower()}:{salt_part}"
    return formatted_hash


def _normalize_single_token(tok):
    if tok.lower().startswith("0x") and is_standard_hex_hash(tok[2:]):
        return tok[2:], "0x hex oneki temizlendi"
    b64_hex = try_decode_b64_digest(tok)
    if b64_hex:
        return b64_hex, f"Base64 digest ({tok[:12]}...) Hex formatina cevrildi"
    return tok, None


def _clean_token_wrapper(tok):
    t = tok.strip()
    changed = True
    while changed and t:
        changed = False
        if len(t) >= 4 and t.startswith("**") and t.endswith("**"):
            t = t[2:-2]
            changed = True
        elif len(t) >= 2 and t[0] == "`" and t[-1] == "`":
            t = t[1:-1]
            changed = True
        elif len(t) >= 2 and t[0] == "*" and t[-1] == "*" and not MYSQL5_RE.fullmatch(t):
            t = t[1:-1]
            changed = True
        stripped = t.strip(",;()[]\"'<>`")
        if stripped != t:
            t = stripped
            changed = True
        if t.endswith("}") and not t.startswith("{"):
            t = t[:-1]
            changed = True
        if t.startswith("{") and not LDAP_PREFIX_RE.match(t):
            t = t[1:]
            changed = True
        if t.endswith(":"):
            t = t[:-1]
            changed = True
    return t


def _make_item(h, alt_salted=None, note=None, extra_ctx="", username=None, hint_modes=None, lock_mode=False, source_file=None):
    return {
        "hash": h,
        "alt_salted": alt_salted,
        "note": note,
        "extra_ctx": extra_ctx,
        "username": username,
        "hint_modes": hint_modes or [],
        "lock_mode": lock_mode,
        "source_file": source_file,
    }


def extract_hashes_from_line(line):
    s = line.strip()
    if not s:
        return [], ""

    # URL-encoded hash satiri tespiti (orn: %246%24..., %2A..., %7BSSHA%7D...)
    if "%" in s and not s.startswith(("http://", "https://")):
        decoded_s = urllib.parse.unquote(s)
        if decoded_s != s and any(ch in decoded_s for ch in ("$", ":", "{", "*")):
            s = decoded_s

    # 0. *2john artefakt hash satiri ve WPA*
    art_m = ARTIFACT_LINE_RE.fullmatch(s)
    if art_m:
        u_prefix, art_hash = art_m.group(1), art_m.group(2)
        return [_make_item(
            art_hash,
            note=f"Artefakt hash tespit edildi ({u_prefix})" if u_prefix else "Artefakt hash tespit edildi",
            username=u_prefix,
        )], ""

    if s.startswith("WPA*") and " " not in s:
        return [_make_item(
            s,
            note="WPA/PMKID (22000) yakalamasi tespit edildi",
            hint_modes=[(22000, "WPA-PBKDF2-PMKID+EAPOL", "Network Protocols")],
            lock_mode=True,
        )], ""

    # 0B. PostgreSQL user:md5<32hex>, DCC2, MSSQL, Werkzeug/Flask, SCRAM-SHA-256
    pg_m = PG_MD5_RE.fullmatch(s)
    if pg_m:
        pg_u, pg_h = pg_m.group(1), pg_m.group(2)
        return [_make_item(
            f"{pg_h}:{pg_u}",
            note=f"PostgreSQL MD5 kaydi ayiklandi (user: {pg_u})",
            extra_ctx=pg_u,
            username=pg_u,
            hint_modes=[(12, "PostgreSQL (md5($pass.$user))", "Database Server")],
            lock_mode=True,
        )], ""

    if DCC2_RE.fullmatch(s):
        d_user = s.split("#", 2)[1]
        return [_make_item(
            s,
            note=f"Active Directory DCC2/MSCash2 tespit edildi (user: {d_user})",
            extra_ctx=d_user,
            username=d_user,
            hint_modes=[(2100, "Domain Cached Credentials 2 (DCC2/MSCash2)", "Operating System")],
            lock_mode=True,
        )], ""

    if MSSQL_RE.fullmatch(s):
        is_12 = s.lower().startswith("0x0200")
        m_t = [(1731, "MSSQL (2012, 2014)", "Database Server")] if is_12 else [(131, "MSSQL (2005)", "Database Server")]
        return [_make_item(s, note="MSSQL veritabani hash tespit edildi", hint_modes=m_t, lock_mode=True)], ""

    if WERKZEUG_RE.fullmatch(s):
        return [_make_item(
            s,
            note="Werkzeug/Flask parola hash'i tespit edildi",
            hint_modes=[(-106, "Werkzeug / Flask (PBKDF2/scrypt)", "Framework")],
            lock_mode=True,
        )], ""

    if SCRAM_PG_RE.fullmatch(s):
        return [_make_item(
            s,
            note="PostgreSQL SCRAM-SHA-256 hash'i tespit edildi",
            hint_modes=[(28600, "PostgreSQL SCRAM-SHA-256", "Database Server")],
            lock_mode=True,
        )], ""

    # 1. Kerberoast / AS-REP
    krb_m = KRB_LINE_RE.fullmatch(s)
    if krb_m:
        u_prefix, krb_hash = krb_m.group(1), krb_m.group(2)
        is_tgs = krb_hash.startswith("$krb5tgs$")
        k_kind = "Kerberoast TGS-REP" if is_tgs else "Kerberos AS-REP"
        h_mode = [(13100, "Kerberos 5, etype 23, TGS-REP", "Network Protocols")] if is_tgs else [(18200, "Kerberos 5, etype 23, AS-REP", "Network Protocols")]
        note = f"{k_kind} bileti ayiklandi (user: {u_prefix})" if u_prefix else f"{k_kind} bileti tespit edildi"
        return [_make_item(krb_hash, note=note, extra_ctx=u_prefix or "", username=u_prefix or None, hint_modes=h_mode, lock_mode=True)], ""

    # 2. NetNTLMv1 / NetNTLMv2
    if NETNTLM_RE.fullmatch(s):
        parts = s.split(":")
        is_v1 = (len(parts[3]) == 48 and len(parts[4]) == 48)
        proto_tag = "NetNTLMv1" if is_v1 else "NetNTLMv2"
        h_mode = [(5500, "NetNTLMv1", "Network Protocols")] if is_v1 else [(5600, "NetNTLMv2", "Network Protocols")]
        return [_make_item(
            s,
            note=f"{proto_tag} yakalamasi tespit edildi (user: {parts[0]}, domain: {parts[2] or '-'})",
            extra_ctx=parts[0],
            username=parts[0],
            hint_modes=h_mode,
            lock_mode=True,
        )], ""

    # 3. Windows SAM / secretsdump
    sam_match = re.match(r"^([^:\s]+):\d+:([0-9a-fA-F]{32}):([0-9a-fA-F]{32})(?:::.*)?$", s)
    if sam_match:
        raw_user, lm_hex, nt_hex = sam_match.group(1), sam_match.group(2), sam_match.group(3)
        clean_user = raw_user.split("\\")[-1] if "\\" in raw_user else raw_user
        if nt_hex.lower() == "31d6cfe0d16ae931b73c59d7e0c089c0" and lm_hex.lower() != "aad3b435b51404eeaad3b435b51404ee":
            return [_make_item(
                lm_hex,
                note=f"Windows SAM satirindan LM hash ayiklandi (user: {clean_user})",
                extra_ctx=clean_user,
                username=clean_user,
                hint_modes=[(3000, "LM", "Operating System")],
                lock_mode=True,
            )], ""
        return [_make_item(
            nt_hex,
            note=f"Windows SAM satirindan NTLM ayiklandi (user: {clean_user})",
            extra_ctx=clean_user,
            username=clean_user,
            hint_modes=[(1000, "NTLM", "Operating System")],
            lock_mode=True,
        )], ""

    # 4. Tek satir user:MySQL5 / user:Django / user:LDAP / user:Shadow / user:APR1
    if " " not in s and ":" in s:
        u_part, rest_part = s.split(":", 1)
        if not is_standard_hex_hash(u_part):
            if MYSQL5_RE.fullmatch(rest_part):
                return [_make_item(
                    rest_part,
                    note=f"MySQL 4.1/5 kaydi ayiklandi (user: {u_part})",
                    extra_ctx=u_part,
                    username=u_part,
                    hint_modes=[(300, "MySQL4.1/MySQL5", "Database Server")],
                    lock_mode=True,
                )], ""
            if DJANGO_PBKDF2_RE.fullmatch(rest_part):
                return [_make_item(
                    rest_part,
                    note=f"Django PBKDF2 kaydi ayiklandi (user: {u_part})",
                    extra_ctx=u_part,
                    username=u_part,
                    hint_modes=[(10000, "Django (PBKDF2-SHA256)", "Framework")],
                    lock_mode=True,
                )], ""
            if LDAP_HASH_RE.fullmatch(rest_part):
                is_ssha = rest_part.startswith("{SSHA}")
                h_mode = [(111, "nsldaps, SSHA-1(Base64)", "HTTP, SMTP, LDAP Server")] if is_ssha else [(101, "nsldap, SHA-1(Base64)", "HTTP, SMTP, LDAP Server")]
                return [_make_item(
                    rest_part,
                    note=f"LDAP hash kaydi ayiklandi (user: {u_part})",
                    extra_ctx=u_part,
                    username=u_part,
                    hint_modes=h_mode,
                    lock_mode=True,
                )], ""

    shadow_match = re.match(
        r"^([^:\s]+):(\$(?:1|apr1|2[abxy]?|5|6|y|gy|argon2[id]?|P|H|S|md5|sha1|BLAKE2)\$[^:\s]{8,})(?::.*)?$",
        s
    )
    if shadow_match:
        return [_make_item(
            shadow_match.group(2),
            note=f"Shadow/htpasswd satirindan ayiklandi (user: {shadow_match.group(1)})",
            extra_ctx=shadow_match.group(1),
            username=shadow_match.group(1),
        )], ""

    # 5. Tek satir algoritma etiketli hash
    if " " not in s:
        kv_full = KV_HASH_RE.fullmatch(s)
        if kv_full:
            lbl, candidate = kv_full.group(1), kv_full.group(2)
            if is_single_hash_token(candidate):
                norm_h, n_note = _normalize_single_token(candidate)
                kv_m = KV_MODE_MAP.get(lbl.lower())
                return [_make_item(
                    norm_h,
                    note=n_note or f"Algoritma etiketi ({lbl}) ayiklandi",
                    extra_ctx=lbl,
                    hint_modes=[kv_m] if kv_m else [],
                    lock_mode=bool(kv_m),
                )], ""

    # 6. Tek satir CSV: user,hash veya user,hash,salt
    if " " not in s and "," in s and not s.startswith("{"):
        csv_parts = [p.strip("\"'") for p in s.split(",")]
        if len(csv_parts) == 2 and (not is_single_hash_token(csv_parts[0])) and is_single_hash_token(csv_parts[1]):
            norm_h, n_note = _normalize_single_token(csv_parts[1])
            return [_make_item(
                norm_h,
                note=n_note or f"CSV satirindan ayiklandi (user: {csv_parts[0]})",
                extra_ctx=csv_parts[0],
                username=csv_parts[0],
            )], ""
        if len(csv_parts) == 3 and (not is_standard_hex_hash(csv_parts[0])) and is_standard_hex_hash(csv_parts[1]) and csv_parts[2]:
            return [_make_item(
                f"{csv_parts[1]}:{csv_parts[2]}",
                note=f"CSV user,hash,salt satirindan ayiklandi (user: {csv_parts[0]})",
                extra_ctx=csv_parts[0],
                username=csv_parts[0],
            )], ""

    # 7. 3-parcali kayit: user:hash:salt VEYA user:salt:hash
    if s.count(":") == 2 and " " not in s:
        p1, p2, p3 = s.split(":", 2)
        if (not is_standard_hex_hash(p1)) and is_standard_hex_hash(p2) and p3:
            return [_make_item(
                f"{p2}:{p3}",
                note=f"3-parcali user:hash:salt kaydindan ayiklandi (user: {p1}, salt: {p3})",
                extra_ctx=p1,
                username=p1,
            )], ""
        if (not is_standard_hex_hash(p1)) and (not is_standard_hex_hash(p2)) and is_standard_hex_hash(p3) and p2:
            return [_make_item(
                f"{p3}:{p2}",
                note=f"3-parcali user:salt:hash kaydindan ayiklandi (user: {p1}, salt: {p2})",
                extra_ctx=p1,
                username=p1,
            )], ""

    # 8. Tek token sol:sag
    if ":" in s and " " not in s:
        left, right = s.split(":", 1)
        if (not is_standard_hex_hash(left)) and is_standard_hex_hash(right):
            return [_make_item(
                right,
                alt_salted=f"{right}:{left}",
                note=f"'{left}' oneki ayiklandi (hem ham hash hem salt:hash olarak desteklenir)",
                extra_ctx=left,
                username=left,
            )], ""
        if HASH_SALT_RE.fullmatch(s):
            return [_make_item(s)], ""

    # 9. Coklu token tarama (JSON, Markdown, duz metin)
    json_user = None
    ju_m = re.search(r'"(?:user|username|login|account|email)"\s*:\s*"([^"\s]{2,64})"', s, re.IGNORECASE)
    if ju_m:
        json_user = ju_m.group(1)

    raw_tokens = []
    for wt in s.split():
        if "," in wt and not NETNTLM_RE.fullmatch(wt) and not MODULAR_HASH_RE.fullmatch(wt):
            sub_parts = [sp for sp in wt.split(",") if sp]
            raw_tokens.extend(sub_parts)
        else:
            raw_tokens.append(wt)

    found_items = []
    remaining = []

    for tok in raw_tokens:
        clean_tok = _clean_token_wrapper(tok)
        if not clean_tok:
            continue

        krb_tok = KRB_LINE_RE.fullmatch(clean_tok)
        if krb_tok:
            u_p, k_h = krb_tok.group(1), krb_tok.group(2)
            is_tgs = k_h.startswith("$krb5tgs$")
            h_mode = [(13100, "Kerberos 5, etype 23, TGS-REP", "Network Protocols")] if is_tgs else [(18200, "Kerberos 5, etype 23, AS-REP", "Network Protocols")]
            found_items.append(_make_item(
                k_h,
                note=f"Kerberos bileti ayiklandi (user: {u_p})" if u_p else "Kerberos bileti tespit edildi",
                extra_ctx=u_p or "",
                username=u_p or json_user,
                hint_modes=h_mode,
                lock_mode=True,
            ))
            continue

        kv_match = KV_HASH_RE.fullmatch(clean_tok)
        if kv_match:
            lbl, candidate = kv_match.group(1), _clean_token_wrapper(kv_match.group(2))
            if is_single_hash_token(candidate):
                norm_h, n_note = _normalize_single_token(candidate)
                kv_m = KV_MODE_MAP.get(lbl.lower())
                found_items.append(_make_item(
                    norm_h,
                    note=n_note or f"Algoritma etiketi ({lbl}) ayiklandi",
                    extra_ctx=lbl,
                    username=json_user,
                    hint_modes=[kv_m] if kv_m else [],
                    lock_mode=bool(kv_m),
                ))
                continue

        if ":" in clean_tok and not is_single_hash_token(clean_tok):
            l_raw, r_raw = clean_tok.split(":", 1)
            l_clean = _clean_token_wrapper(l_raw)
            r_clean = _clean_token_wrapper(r_raw)
            if l_clean.lower() in JSON_NOISE_SEEDS and is_single_hash_token(r_clean):
                norm_h, n_note = _normalize_single_token(r_clean)
                found_items.append(_make_item(
                    norm_h,
                    note=n_note or "JSON alanindan ayiklandi",
                    username=json_user,
                ))
                continue

        if clean_tok.count(":") == 2 and not is_single_hash_token(clean_tok):
            p1, p2, p3 = clean_tok.split(":", 2)
            if (not is_standard_hex_hash(p1)) and is_standard_hex_hash(p2) and p3:
                found_items.append(_make_item(
                    f"{p2}:{p3}",
                    note=f"3-parcali user:hash:salt kaydindan ayiklandi (user: {p1})",
                    extra_ctx=p1,
                    username=p1,
                ))
                continue

        if ":" in clean_tok and not is_single_hash_token(clean_tok):
            l_part, r_part = clean_tok.split(":", 1)
            if (not is_standard_hex_hash(l_part)) and is_single_hash_token(r_part):
                norm_h, n_note = _normalize_single_token(r_part)
                found_items.append(_make_item(
                    norm_h,
                    alt_salted=f"{norm_h}:{l_part}" if is_standard_hex_hash(norm_h) else None,
                    note=n_note or f"'{l_part}' oneki ayiklandi",
                    extra_ctx=l_part,
                    username=l_part,
                ))
                continue

        if is_single_hash_token(clean_tok):
            norm_h, n_note = _normalize_single_token(clean_tok)
            if not n_note and (tok.startswith("`") or tok.startswith("**")):
                n_note = "Markdown bicimlendirmesinden ayiklandi"
            elif not n_note and json_user:
                n_note = f"JSON nesnesinden ayiklandi (user: {json_user})"
            found_items.append(_make_item(
                norm_h,
                note=n_note,
                username=json_user,
            ))
        else:
            remaining.append(tok)

    rem_str = " ".join(remaining).strip()
    if found_items and s.startswith("{") and s.endswith("}"):
        rem_str = ""
    return found_items, rem_str


def _is_per_hash_label(text):
    if not text or BLOCK_HEADER_RE.match(text):
        return False
    if INSTRUCTION_VERB_RE.search(text):
        return False
    return bool(SINGLE_LABEL_LINE_RE.fullmatch(text))


def parse_smart_payload(raw_text, source_file=None):
    blocks = []
    cur_lines = []
    cur_has_hash = False

    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line:
            if cur_has_hash:
                blocks.append(cur_lines)
                cur_lines = []
                cur_has_hash = False
            continue

        if cur_has_hash and BLOCK_HEADER_RE.match(line):
            blocks.append(cur_lines)
            cur_lines = []
            cur_has_hash = False

        if line.startswith("#"):
            continue

        cur_lines.append(line)
        items, _ = extract_hashes_from_line(line)
        if items:
            cur_has_hash = True

    if cur_lines:
        blocks.append(cur_lines)

    tasks = []
    for blk in blocks:
        shared_ctx_parts = []
        active_labels = []
        line_entries = []

        for line in blk:
            items, rem_ctx = extract_hashes_from_line(line)
            if items:
                combined_line_ctx = []
                if active_labels:
                    combined_line_ctx.extend(active_labels)
                if rem_ctx:
                    combined_line_ctx.append(rem_ctx)
                line_entries.append((items, " | ".join(combined_line_ctx)))
            else:
                if rem_ctx:
                    if _is_per_hash_label(rem_ctx):
                        active_labels = [rem_ctx]
                    else:
                        active_labels = []
                        shared_ctx_parts.append(rem_ctx)

        shared_ctx = " | ".join(shared_ctx_parts).strip()
        for items, line_ctx in line_entries:
            for it in items:
                per_hash_parts = []
                if shared_ctx:
                    per_hash_parts.append(shared_ctx)
                if line_ctx:
                    per_hash_parts.append(line_ctx)
                if it["extra_ctx"]:
                    per_hash_parts.append(it["extra_ctx"])

                tasks.append({
                    "hash": it["hash"],
                    "alt_salted": it["alt_salted"],
                    "note": it["note"],
                    "username": it.get("username"),
                    "hint_modes": it.get("hint_modes", []),
                    "lock_mode": it.get("lock_mode", False),
                    "context": " | ".join(per_hash_parts).strip(),
                    "source_file": it.get("source_file") or source_file,
                })

    return tasks


def analyze_context_cues(context_text):
    cues = {
        "preferred_modes": [],
        "hard_lock_mode": False,
        "prefer_salted": False,
        "mutation_priority": None,
        "mutation_label": None,
        "url": None,
        "masks": [],
        "generic_pin": False,
        "seed": None,
        "wordlist_hint": None,
        "combinator_hint": False,
        "summary": [],
    }
    if not context_text:
        return cues

    low = context_text.lower()
    seen_m = set()

    if re.search(r"\bsalt(?:ed)?\b|\bhmac\b", low):
        cues["prefer_salted"] = True

    explicit_mod = re.search(r"(?:^|[\s(\[])(?:-m|mod(?:e)?)\s+(\d{1,6})\b", low)
    if explicit_mod:
        m_id = int(explicit_mod.group(1))
        m_name = MODE_NAME_BY_ID.get(m_id, f"Mod-{m_id}")
        cues["preferred_modes"].append((m_id, m_name, "Context Mode"))
        seen_m.add(m_id)
        cues["hard_lock_mode"] = True

    matched_algos = []
    occupied_spans = []
    for pattern, mode_list in ALGO_HINT_MAP:
        for m in re.finditer(pattern, low):
            s_idx, e_idx = m.span()
            if any(not (e_idx <= os_ or s_idx >= oe_) for os_, oe_ in occupied_spans):
                continue
            occupied_spans.append((s_idx, e_idx))
            for mt in mode_list:
                matched_algos.append((s_idx, mt))

    matched_algos.sort(key=lambda x: x[0])
    rare_first = [mt for _, mt in matched_algos if mt[0] not in (0, 100, 1000)]
    common_next = [mt for _, mt in matched_algos if mt[0] in (0, 100, 1000)]

    for mt in (rare_first + common_next):
        if mt[0] not in seen_m:
            seen_m.add(mt[0])
            cues["preferred_modes"].append(mt)

    url_m = re.search(r"https?://[^\s|\"'<>]+", context_text)
    if url_m:
        cues["url"] = url_m.group(0).rstrip(".,;)")
        cues["summary"].append(f"Hedef URL tespit edildi: {cues['url']}")

    cleaned_phone_ctx = re.sub(
        r"\b(?:question|soru|task|gorev|advice|test|bug)\s*(?:n[°o]?\s*)?\d+\b",
        " ",
        context_text,
        flags=re.IGNORECASE,
    )
    phone_mask_added = False
    has_phone_cue = (
        any(k in low for k in ("phone", "telefon", "sint maarten", "+1721", "1721"))
        or bool(re.search(r"\+\d", cleaned_phone_ctx))
    )
    if has_phone_cue:
        partial_m = re.search(r"\+(\d[\d\s().-]{0,14}?)([Xx*?#-]{2,10})\b", cleaned_phone_ctx)
        if partial_m:
            known_digits = re.sub(r"\D", "", partial_m.group(1))
            unknown_count = len(re.sub(r"[^Xx*?]", "", partial_m.group(2)))
            if known_digits and unknown_count > 0:
                cues["masks"].append(f"+{known_digits}" + ("?d" * unknown_count))
                cues["masks"].append(f"{known_digits}" + ("?d" * unknown_count))
                cues["summary"].append(f"Kismi Telefon Maskesi uretildi: {cues['masks'][0]}")
                phone_mask_added = True
        else:
            intl_m = re.search(r"\+(\d[\d\s().-]{0,14})", cleaned_phone_ctx)
            if intl_m:
                raw_digits = re.sub(r"\D", "", intl_m.group(1))
                if raw_digits:
                    prefix_digits = raw_digits[:4] if len(raw_digits) > 5 else raw_digits
                    total_len = 11 if prefix_digits.startswith("1") else 12
                    rem = max(4, total_len - len(prefix_digits))
                    cues["masks"].append(f"+{prefix_digits}" + ("?d" * rem))
                    cues["masks"].append(f"{prefix_digits}" + ("?d" * rem))
                    if rem + 1 <= 9:
                        cues["masks"].append(f"+{prefix_digits}" + ("?d" * (rem + 1)))
                    cues["summary"].append(f"Telefon/Mask kalibi uretildi: {cues['masks'][0]}")
                    phone_mask_added = True

    if not phone_mask_added:
        digit_m = re.search(
            r"\b(\d{1,2})[\s-]?(?:digit|haneli|basamakli)(?:\s+[A-Za-z0-9_-]+){0,2}\b",
            low,
        )
        if digit_m and ("hex" not in low) and ("bit" not in low):
            n_dig = int(digit_m.group(1))
            if 3 <= n_dig <= 8:
                mask_s = "?d" * n_dig
                cues["masks"].append(mask_s)
                cues["summary"].append(f"Dinamik {n_dig}-haneli PIN/Kod maskesi uretildi ({mask_s})")
        elif re.search(r"\bpin\b", low):
            cues["generic_pin"] = True
            cues["masks"].append("?d?d?d?d?d?d")
            cues["summary"].append("Genel PIN/Rakam maskesi tespit edildi (4-6 hane)")

    seed_scan_ctx = re.sub(r"\{[^{}]*:[^{}]*\}", " ", context_text)
    double_quoted = re.findall(r"[\"«]([^\"»]{2,40})[\"»](?!\s*:)", seed_scan_ctx)
    single_quoted = re.findall(r"(?:^|\s)'([^'\n]{2,40})'(?=\s|$|[.,;:!?])", seed_scan_ctx)
    valid_seeds = [
        q.strip() for q in (double_quoted + single_quoted)
        if not q.strip().startswith("http")
        and q.strip().lower() not in JSON_NOISE_SEEDS
        and not re.match(r"^advice\b", q.strip(), re.IGNORECASE)
        and not is_single_hash_token(q.strip())
    ]
    if valid_seeds:
        cues["seed"] = " ".join(valid_seeds)
        cues["summary"].append(f"Tirnak ici hedef kelime/isim: '{cues['seed']}'")

    wl_file_m = re.search(r"\b([A-Za-z0-9_-]+\.(?:txt|lst|dic))\b", context_text)
    if wl_file_m:
        found_wl = find_wordlist_on_disk(wl_file_m.group(1))
        if found_wl:
            cues["wordlist_hint"] = found_wl
            cues["summary"].append(f"Wordlist bulundu: {os.path.basename(found_wl)}")
    else:
        for keyword, candidates in [
            ("male name", ["malenames.txt", "male-names.txt", "names.txt"]),
            ("female name", ["femalenames.txt", "female-names.txt", "names.txt"]),
            ("adele", ["adele.txt"]),
        ]:
            if keyword in low:
                for cand in candidates:
                    found_wl = find_wordlist_on_disk(cand)
                    if found_wl:
                        cues["wordlist_hint"] = found_wl
                        cues["summary"].append(f"Konu bazli wordlist secildi: {os.path.basename(found_wl)}")
                        break

    if any(k in low for k in ("reverse", "backwards", "order mutation", "ters")):
        cues["mutation_priority"] = "reverse,case"
        cues["mutation_label"] = "Order / Reverse + Case Mutasyonu"
    elif any(k in low for k in ("repetition", "repeat", "twice", "four times", "tekrar")):
        cues["mutation_priority"] = "repeat,case"
        cues["mutation_label"] = "Repetition (2x-4x) + Case Mutasyonu"
    elif any(k in low for k in ("freak", "leet", "1337", "substitute")):
        cues["mutation_priority"] = "leet,chained"
        cues["mutation_label"] = "Freak / Tam Leetspeak Matrisi + Zincirli Mutasyon"
    elif any(k in low for k in ("case mutation", "uppercase", "lowercase", "toggle", "capitalize")):
        cues["mutation_priority"] = "case,chained"
        cues["mutation_label"] = "Case + Zincirli Mutasyon"
    elif any(k in low for k in ("border", "prefix", "suffix", "append", "prepend", "special char", "2-digit", "year")):
        cues["mutation_priority"] = "border,chained"
        cues["mutation_label"] = "Border (Rakam/Yil/Sembol Sinir) Mutasyonu"
    elif any(k in low for k in ("combinator", "combine", "hyphen", "two words", "iki kelime")):
        cues["combinator_hint"] = True
        cues["summary"].append("Combinator / Iki kelime birlestirme onceligi aktif")

    if cues["mutation_label"]:
        cues["summary"].append(f"Mutasyon ipucu -> {cues['mutation_label']}")

    return cues


def analyze_hash_structure(hash_value):
    if MYSQL5_RE.fullmatch(hash_value):
        return {"salted": False, "salt_type": "mysql5", "raw_len": len(hash_value), "salt_len": 0, "is_hex": False}
    if LDAP_HASH_RE.fullmatch(hash_value):
        stype = "ldap_ssha" if hash_value.startswith("{SSHA}") else "ldap_sha"
        return {"salted": (stype == "ldap_ssha"), "salt_type": stype, "raw_len": len(hash_value), "salt_len": 0, "is_hex": False}
    if JWT_RE.fullmatch(hash_value):
        return {"salted": True, "salt_type": "jwt", "raw_len": len(hash_value), "salt_len": 0, "is_hex": False}
    if NETNTLM_RE.fullmatch(hash_value):
        parts = hash_value.split(":")
        stype = "netntlmv1" if (len(parts[3]) == 48 and len(parts[4]) == 48) else "netntlmv2"
        return {"salted": True, "salt_type": stype, "raw_len": len(hash_value), "salt_len": len(parts[2]), "is_hex": False}

    is_modular = hash_value.startswith(MODULAR_PREFIXES)
    has_colon_salt = (not is_modular) and (":" in hash_value)
    if has_colon_salt:
        raw_part, salt_part = hash_value.split(":", 1)
        is_hex = bool(re.fullmatch(r"[0-9a-fA-F]+", raw_part))
        return {"salted": True, "salt_type": "hash:salt", "raw_len": len(raw_part), "salt_len": len(salt_part), "is_hex": is_hex}

    is_hex = bool(re.fullmatch(r"[0-9a-fA-F]+", hash_value))
    return {"salted": is_modular, "salt_type": "modular" if is_modular else None, "raw_len": len(hash_value), "salt_len": 0, "is_hex": is_hex}


def is_mode_compatible(mode_id, hash_value, info):
    rule = MODE_STRUCT_RULES.get(mode_id)
    if not rule:
        return True
    exp_len, req_colon_salt, exp_prefixes = rule

    if exp_prefixes is not None:
        stype = info.get("salt_type")
        if stype in exp_prefixes:
            return True
        return any(hash_value.startswith(p) for p in exp_prefixes)

    if info.get("salt_type") in ("modular", "jwt", "netntlmv1", "netntlmv2", "mysql5", "ldap_sha", "ldap_ssha"):
        return False
    if req_colon_salt is not None:
        has_colon = (info.get("salt_type") == "hash:salt")
        if req_colon_salt != has_colon:
            return False
    if exp_len is not None and info.get("raw_len") != exp_len:
        return False
    return True


def filter_compatible_modes(mode_list, hash_value, info):
    return [m for m in mode_list if is_mode_compatible(m[0], hash_value, info)]


def sort_by_priority(modes):
    priority_map = {m_id: idx for idx, m_id in enumerate(PRIORITY_MODES)}
    return sorted(modes, key=lambda x: (priority_map.get(x[0], 9999), x[0]))


def identify_hash(hash_value, info, max_modes=5, preferred_modes=None, hard_lock=False, use_all_modes=False):
    stype = info.get("salt_type")
    if stype == "mysql5":
        return [(300, "MySQL4.1/MySQL5", "Database Server")]
    if stype == "ldap_sha":
        return [(101, "nsldap, SHA-1(Base64)", "HTTP, SMTP, LDAP Server")]
    if stype == "ldap_ssha":
        return [(111, "nsldaps, SSHA-1(Base64)", "HTTP, SMTP, LDAP Server")]
    if stype == "jwt":
        return [(16500, "JWT (JSON Web Token)", "Network Protocols")]
    if stype == "netntlmv2":
        return [(5600, "NetNTLMv2", "Network Protocols")]
    if stype == "netntlmv1":
        return [(5500, "NetNTLMv1", "Network Protocols")]
    if hash_value.startswith("$krb5tgs$17$"):
        return [(19600, "Kerberos 5, etype 17, TGS-REP (AES128)", "Network Protocols")]
    if hash_value.startswith("$krb5tgs$18$"):
        return [(19700, "Kerberos 5, etype 18, TGS-REP (AES256)", "Network Protocols")]
    if hash_value.startswith("$krb5tgs$"):
        return [(13100, "Kerberos 5, etype 23, TGS-REP", "Network Protocols")]
    if hash_value.startswith("$DCC2$"):
        return [(2100, "Domain Cached Credentials 2 (DCC2/MSCash2)", "Operating System")]
    if MSSQL_RE.fullmatch(hash_value):
        if hash_value.lower().startswith("0x0200"):
            return [(1731, "MSSQL (2012, 2014)", "Database Server")]
        return [(131, "MSSQL (2005)", "Database Server")]
    if WERKZEUG_RE.fullmatch(hash_value):
        return [(-106, "Werkzeug / Flask (PBKDF2/scrypt)", "Framework")]
    if SCRAM_PG_RE.fullmatch(hash_value):
        return [(28600, "PostgreSQL SCRAM-SHA-256", "Database Server")]
    if hash_value.startswith("$bitlocker$"):
        return [(22100, "BitLocker", "Full-Disk Encryption")]
    if hash_value.startswith("$ml$"):
        return [(7100, "macOS v10.8+ (PBKDF2-SHA512)", "Operating System")]
    if hash_value.startswith("$8$"):
        return [(9200, "Cisco-IOS $8$ (PBKDF2-SHA256)", "Operating System")]
    if hash_value.startswith("$9$"):
        return [(9300, "Cisco-IOS $9$ (scrypt)", "Operating System")]
    if hash_value.startswith("$ansible$"):
        return [(-105, "Ansible Vault", "Archive")]
    if hash_value.startswith("$krb5asrep$"):
        return [(18200, "Kerberos 5, etype 23, AS-REP", "Network Protocols")]
    if hash_value.startswith("pbkdf2_sha256$"):
        return [(10000, "Django (PBKDF2-SHA256)", "Framework")]
    if hash_value.startswith("$apr1$"):
        return [(1600, "Apache $apr1$ MD5", "HTTP, SMTP, LDAP Server")]
    if hash_value.startswith(("$2a$", "$2b$", "$2x$", "$2y$", "$2$")):
        return [(3200, "bcrypt", "Generic KDF")]
    if hash_value.startswith("$6$"):
        return [(1800, "sha512crypt", "Operating System")]
    if hash_value.startswith("$5$"):
        return [(7400, "sha256crypt", "Operating System")]
    if hash_value.startswith("$1$"):
        return [(500, "md5crypt", "Operating System")]
    if hash_value.startswith(("$P$", "$H$")):
        return [(400, "phpass", "Forums, CMS, E-Commerce")]
    if hash_value.startswith("$S$"):
        return [(7900, "Drupal7", "Forums, CMS, E-Commerce")]
    if hash_value.startswith(("$y$", "$gy$")):
        return [(-102, "Linux yescrypt ($y$)", "Operating System")]
    if hash_value.startswith(("$pkzip2$", "$pkzip$")):
        body = hash_value.split("$", 2)[2]
        pk_parts = body.split("*")
        cnt = pk_parts[0] if pk_parts else "1"
        comp = pk_parts[3] if len(pk_parts) > 3 else ""
        if cnt != "1":
            return [
                (17220, "PKZIP (Compressed Multi-File)", "Archive"),
                (17225, "PKZIP (Mixed Multi-File)", "Archive"),
                (17230, "PKZIP (Multi-File Checksum-Only)", "Archive"),
                (17200, "PKZIP (Compressed)", "Archive"),
            ]
        if comp == "0":
            return [
                (17210, "PKZIP (Uncompressed)", "Archive"),
                (17200, "PKZIP (Compressed)", "Archive"),
            ]
        return [
            (17200, "PKZIP (Compressed)", "Archive"),
            (17210, "PKZIP (Uncompressed)", "Archive"),
        ]
    if hash_value.startswith("$office$"):
        if "*2007*" in hash_value:
            return [(9400, "MS Office 2007", "Document")]
        if "*2010*" in hash_value:
            return [(9500, "MS Office 2010", "Document")]
        return [(9600, "MS Office 2013", "Document")]
    if hash_value.startswith("$pdf$"):
        if hash_value.startswith(("$pdf$1*", "$pdf$2*")):
            return [(10400, "PDF 1.1-1.3", "Document")]
        if hash_value.startswith("$pdf$5*5*"):
            return [(10600, "PDF 1.7 Level 3", "Document")]
        if hash_value.startswith("$pdf$5*6*"):
            return [(10700, "PDF 1.7 Level 8", "Document")]
        return [(10500, "PDF 1.4-1.6", "Document")]
    for _pref, _mt in (
        ("$sshng$",   (-100, "SSH Private Key (ssh2john)", "Private Key")),
        ("$gpg$",     (-101, "GPG / PGP Private Key",      "Private Key")),
        ("$argon2",   (-103, "Argon2",                     "Generic KDF")),
        ("$pfxng$",   (-104, "PFX / PKCS#12",              "Certificate")),
        ("$zip2$",    (13600, "WinZip ($zip2$)",           "Archive")),
        ("$keepass$", (13400, "KeePass 1/2",               "Password Manager")),
        ("$RAR3$",    (12500, "RAR3-hp",                   "Archive")),
        ("$rar5$",    (13000, "RAR5",                      "Archive")),
        ("$7z$",      (11600, "7-Zip",                     "Archive")),
        ("WPA*",      (22000, "WPA-PBKDF2-PMKID+EAPOL",    "Network Protocols")),
    ):
        if hash_value.startswith(_pref):
            return [_mt]

    valid_pref = filter_compatible_modes(preferred_modes or [], hash_value, info)
    if valid_pref and hard_lock:
        return valid_pref[:1]

    modes = []
    seen = set()
    for pm in valid_pref:
        if pm[0] not in seen:
            seen.add(pm[0])
            modes.append(pm)

    deterministic_used = False
    if not use_all_modes:
        if stype is None and info["is_hex"] and info["raw_len"] in RAW_FALLBACK_BY_LEN:
            for m_id, m_name, m_cat in RAW_FALLBACK_BY_LEN[info["raw_len"]]:
                if m_id not in seen:
                    seen.add(m_id)
                    modes.append((m_id, m_name, m_cat))
            deterministic_used = True
        elif stype == "hash:salt" and info["is_hex"] and info["raw_len"] in SALTED_FALLBACK_BY_LEN:
            for m_id, m_name, m_cat in SALTED_FALLBACK_BY_LEN[info["raw_len"]]:
                if m_id not in seen:
                    seen.add(m_id)
                    modes.append((m_id, m_name, m_cat))
            deterministic_used = True

    if not deterministic_used and has_hashcat():
        try:
            result = subprocess.run(["hashcat", "--identify", hash_value], capture_output=True, text=True, timeout=20)
            output = result.stdout + "\n" + result.stderr
        except subprocess.TimeoutExpired:
            output = ""

        for line in output.splitlines():
            m = re.match(r"^\s*(\d{1,6})\s*\|\s*([^|]+?)\s*\|\s*(.+?)\s*$", line)
            if m:
                mode_id = int(m.group(1))
                if mode_id not in seen:
                    seen.add(mode_id)
                    modes.append((mode_id, m.group(2).strip(), m.group(3).strip()))

    if not modes:
        modes = RAW_FALLBACK_MODES

    pref_ids = {pm[0] for pm in valid_pref}
    rest = sort_by_priority([m for m in modes if m[0] not in pref_ids])
    sorted_modes = list(valid_pref) + rest

    if max_modes and max_modes > 0:
        return sorted_modes[:max_modes]
    return sorted_modes
