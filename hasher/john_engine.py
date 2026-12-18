from . import constants
"""
hasher.john_engine - John the Ripper / *2john yardimci surec entegrasyonu.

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

from .ui import C, has_john, hlog
# NOT: potfile.py -> hash_parsing.py -> john_engine.py -> potfile.py dongusunu
# kirmak icin append_potfile burada modul-seviyesinde degil, fonksiyon ICINDE
# (gecikmeli/lazy) import ediliyor; bkz. try_crack_john().




def find_john_helper(candidate_names):
    for name in candidate_names:
        found = shutil.which(name)
        if found:
            return found
        for base in constants.JOHN_HELPER_DIRS:
            p = os.path.join(base, name)
            if os.path.isfile(p):
                return p
    return None


def run_john_helper(candidate_names, target_path):
    helper = find_john_helper(candidate_names)
    if not helper:
        return None, f"Yardimci arac bulunamadi ({'/'.join(candidate_names)}). John the Ripper kurun."
    if helper.endswith(".py"):
        cmd = [sys.executable, helper, target_path]
    elif helper.endswith(".pl"):
        cmd = ["perl", helper, target_path]
    else:
        cmd = [helper, target_path]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=30, errors="replace")
    except Exception as exc:
        return None, f"{os.path.basename(helper)} calistirilamadi: {exc}"
    out = (res.stdout or "").strip()
    err = (res.stderr or "").strip()
    if not out:
        return None, err or f"{os.path.basename(helper)} hash uretemedi (dosya sifresiz olabilir)."
    return [l.strip() for l in out.splitlines() if l.strip()], None


def _parse_john_show_output(stdout_text, tagged=False):
    for raw_line in stdout_text.splitlines():
        line = raw_line.rstrip("\r\n")
        if not line or ("password hash" in line and "cracked" in line):
            continue
        if tagged and line.startswith("hasher_target:"):
            return line[len("hasher_target:"):]
        if ":" in line:
            parts = line.split(":")
            if len(parts) >= 2:
                return parts[1]
    return None


def _john_show(hash_file, pot_path, jtr_format=None, tagged=False):
    cmd = ["john", "--show", f"--pot={pot_path}"]
    if jtr_format:
        cmd.append(f"--format={jtr_format}")
    cmd.append(hash_file)
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=15, errors="replace")
        return _parse_john_show_output(res.stdout, tagged=tagged)
    except Exception:
        return None


def try_crack_john(hash_value, jtr_format=None, wordlist=None, use_rules=False, check_cache=True, status=None):
    from .potfile import append_potfile  # gecikmeli import: dongu kirma (yukaridaki NOT'a bkz.)
    if not has_john():
        return None, False, "john sistemde kurulu degil."
    os.makedirs(constants.CONFIG_DIR, exist_ok=True)
    raw_h = hash_value.strip()
    tagged = (":" not in raw_h)
    jtr_line = f"hasher_target:{raw_h}" if tagged else raw_h

    with tempfile.NamedTemporaryFile(mode="w", suffix=".jtr", delete=False, encoding="utf-8") as f:
        f.write(jtr_line + "\n")
        hash_file = f.name

    cold_pot = None
    if check_cache:
        active_pot = constants.JOHN_POTFILE
    else:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".pot", delete=False) as pf:
            cold_pot = pf.name
        active_pot = cold_pot

    fork_n = 0
    if wordlist and os.path.isfile(wordlist):
        try:
            if os.path.getsize(wordlist) > 1_000_000:
                fork_n = min(os.cpu_count() or 1, 8)
        except OSError:
            pass

    try:
        if check_cache and os.path.isfile(active_pot) and os.path.getsize(active_pot) > 0:
            hit = _john_show(hash_file, active_pot, jtr_format, tagged=tagged)
            if hit is None and jtr_format:
                hit = _john_show(hash_file, active_pot, None, tagged=tagged)
            if hit is not None:
                append_potfile(hash_value, hit)
                return hit, True, None

        def _exec(fmt_arg, n_fork):
            cmd = ["john", f"--pot={active_pot}"]
            if fmt_arg:
                cmd.append(f"--format={fmt_arg}")
            if n_fork > 1:
                cmd.append(f"--fork={n_fork}")
            if wordlist:
                cmd.append(f"--wordlist={wordlist}")
            if use_rules:
                cmd.append("--rules")
            cmd.append(hash_file)
            return subprocess.run(cmd, capture_output=True, text=True, errors="replace")

        r_tag = " + rules" if use_rules else ""
        f_tag = f" | {fork_n}x CPU" if fork_n > 1 else ""
        hlog(f"  {C.DIM}[John]{C.RESET} Deneniyor: {C.BLUE}{jtr_format or 'auto'}{C.RESET}{r_tag}{C.DIM}{f_tag}{C.RESET}")

        res = _exec(jtr_format, fork_n)
        combined = (res.stdout or "") + "\n" + (res.stderr or "")
        if fork_n > 1 and res.returncode != 0 and ("--fork" in combined or "Invalid options" in combined):
            fork_n = 0
            res = _exec(jtr_format, 0)
            combined = (res.stdout or "") + "\n" + (res.stderr or "")
        if jtr_format and ("Unknown ciphertext format" in combined or "No password hashes loaded" in combined):
            _exec(None, fork_n)
            jtr_format = None

        plain = _john_show(hash_file, active_pot, jtr_format, tagged=tagged)
        if plain is None and jtr_format:
            plain = _john_show(hash_file, active_pot, None, tagged=tagged)
        if plain is not None:
            if check_cache:
                append_potfile(hash_value, plain)
            return plain, False, None
        return None, False, None
    finally:
        if os.path.exists(hash_file):
            os.unlink(hash_file)
        if cold_pot and os.path.exists(cold_pot):
            os.unlink(cold_pot)
