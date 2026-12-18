from . import constants
"""
hasher.potfile - hasher.pot onbellegi: indeksleme, ekleme, hizli arama.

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

from .hash_parsing import normalize_potfile_hash




_POT_INDEX_CACHE = {}


def _get_pot_index(pot_path=constants.POTFILE):
    if not pot_path or not os.path.isfile(pot_path):
        return {}
    try:
        st = os.stat(pot_path)
        sig = (st.st_mtime_ns, st.st_size)
    except OSError:
        return {}
    cached = _POT_INDEX_CACHE.get(pot_path)
    if cached and cached[0] == sig:
        return cached[1]
    idx = {}
    try:
        with open(pot_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                s = line.rstrip("\r\n")
                if ":" not in s:
                    continue
                if s.count(":") == 1:
                    h_part, pw_part = s.split(":", 1)
                    idx[h_part] = pw_part
                else:
                    h_full, pw_tail = s.rsplit(":", 1)
                    idx[h_full] = pw_tail
    except OSError:
        return {}
    _POT_INDEX_CACHE[pot_path] = (sig, idx)
    return idx


def append_potfile(formatted_hash, plain):
    os.makedirs(constants.CONFIG_DIR, exist_ok=True)
    norm_h = normalize_potfile_hash(formatted_hash)
    idx = _get_pot_index(constants.POTFILE)
    if idx.get(norm_h) == plain:
        return
    entry = f"{norm_h}:{plain}"
    try:
        with open(constants.POTFILE, "a", encoding="utf-8") as f:
            f.write(entry + "\n")
        st = os.stat(constants.POTFILE)
        idx[norm_h] = plain
        if formatted_hash != norm_h:
            idx[formatted_hash] = plain
        _POT_INDEX_CACHE[constants.POTFILE] = ((st.st_mtime_ns, st.st_size), idx)
    except OSError:
        pass


def lookup_potfile_fast(formatted_hash, pot_path=constants.POTFILE):
    idx = _get_pot_index(pot_path)
    if not idx:
        return None
    norm_h = normalize_potfile_hash(formatted_hash)
    hit = idx.get(norm_h)
    if hit is not None:
        return hit
    if formatted_hash != norm_h:
        return idx.get(formatted_hash)
    return None


def check_potfile(hash_file, mode_id, formatted_hash=None, pot_path=constants.POTFILE):
    if not pot_path or not os.path.isfile(pot_path) or os.path.getsize(pot_path) == 0:
        return None

    if formatted_hash:
        hit = lookup_potfile_fast(formatted_hash, pot_path)
        if hit is not None:
            return hit

    show = subprocess.run(
        ["hashcat", "-m", str(mode_id), hash_file, "--show",
         "--outfile-format", "2", "--quiet", "--potfile-path", pot_path],
        capture_output=True, text=True
    )
    if show.returncode == 0 and show.stdout.strip():
        return show.stdout.splitlines()[0]
    return None
