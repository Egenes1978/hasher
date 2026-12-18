from . import constants
"""
hasher.wordlists - Sozluk dilimleme/onbellekleme, dinamik tohum/kazima sozluk uretimi, sozluk cozumleme.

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

from .constants import __version__
from .ui import C, fail, hlog
from .hardware import _WL_MEM_CACHE
from .setup import load_config




def find_wordlist_on_disk(name_or_path):
    if not name_or_path:
        return None
    if os.path.isfile(name_or_path):
        return os.path.abspath(name_or_path)
    for base in constants.EXTRA_WORDLIST_DIRS:
        if not os.path.isdir(base):
            continue
        candidate = os.path.join(base, name_or_path)
        if os.path.isfile(candidate):
            return os.path.abspath(candidate)
    return None


def resolve_wordlist(arg_wordlist):
    if arg_wordlist:
        found = find_wordlist_on_disk(arg_wordlist)
        if found:
            return found
        path = os.path.join(constants.WORDLIST_DIR, arg_wordlist)
    else:
        cfg = load_config()
        saved_wl = cfg.get("default_wordlist")
        if saved_wl and os.path.isfile(saved_wl):
            return saved_wl
        found = find_wordlist_on_disk(constants.DEFAULT_WORDLIST_NAME)
        if found:
            return found
        path = os.path.join(constants.WORDLIST_DIR, constants.DEFAULT_WORDLIST_NAME)

    if not os.path.isfile(path):
        fail(
            f"Wordlist bulunamadi: {path}\n"
            f"       Kalici olarak degistirmek icin: hasher --set-wordlist /yol/liste.txt"
        )
    return path


def build_top_slice_wordlist(wordlist_path, limit=100000, max_word_len=None):
    os.makedirs(constants.CACHE_DIR, exist_ok=True)
    try:
        st = os.stat(wordlist_path)
    except OSError:
        return None, 0, False

    sig = hashlib.sha1(
        f"{os.path.abspath(wordlist_path)}:{st.st_mtime_ns}:{st.st_size}:{limit}:{max_word_len}".encode()
    ).hexdigest()[:16]
    cached_slice = os.path.join(constants.CACHE_DIR, f"slice_{limit}_{max_word_len or 'any'}_{sig}.txt")

    if os.path.isfile(cached_slice) and os.path.getsize(cached_slice) > 0:
        with open(cached_slice, "r", encoding="utf-8", errors="ignore") as f:
            cnt = sum(1 for _ in f)
        return (cached_slice, cnt, False) if cnt >= 2 else (None, 0, False)

    lines = []
    try:
        with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.rstrip("\r\n")
                if not s:
                    continue
                if max_word_len and not (2 <= len(s) <= max_word_len):
                    continue
                lines.append(s)
                if len(lines) >= limit:
                    break
    except OSError:
        return None, 0, False

    if len(lines) < 2:
        return None, 0, False

    with open(cached_slice, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return cached_slice, len(lines), False


def load_wordlist_prefix_cached(wl_path, limit):
    if not wl_path or not os.path.isfile(wl_path):
        return []
    try:
        st = os.stat(wl_path)
        key = (os.path.abspath(wl_path), st.st_mtime_ns, st.st_size, limit)
    except OSError:
        return []

    if key in _WL_MEM_CACHE:
        return _WL_MEM_CACHE[key]

    words = []
    try:
        with open(wl_path, "r", encoding="utf-8", errors="ignore") as f:
            for idx, line in enumerate(f):
                if idx >= limit:
                    break
                w = line.rstrip("\r\n")
                if w:
                    words.append(w)
    except OSError:
        return []

    _WL_MEM_CACHE[key] = words
    return words


# --- Dinamik Sozluk & Web Kaziyici ---
def build_seed_wordlist(seed_text):
    raw_tokens = [t.strip() for t in re.split(r"[,;\s]+", seed_text) if t.strip()]
    if not raw_tokens:
        fail("--seed parametresi icin en az bir kelime belirtin.")

    words = []
    lower_tokens = [t.lower() for t in raw_tokens]

    for t in raw_tokens:
        words.extend([t, t.lower(), t.upper(), t.capitalize()])

    if len(lower_tokens) >= 2:
        for perm in itertools.permutations(lower_tokens, min(len(lower_tokens), 3)):
            for sep in ("", "_", "-", "."):
                joined = sep.join(perm)
                words.append(joined)
                words.append(sep.join(p.capitalize() for p in perm))
            first_init = perm[0][0]
            for sep in ("", ".", "_", "-"):
                words.append(f"{first_init}{sep}{perm[1]}")
                words.append(f"{first_init.upper()}{sep}{perm[1].capitalize()}")

    deduped = list(dict.fromkeys(w for w in words if w))
    tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".seed.txt", delete=False, encoding="utf-8")
    tmp.write("\n".join(deduped) + "\n")
    tmp.close()
    return tmp.name, len(deduped)


class _TextExtractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self._skip = False
        self.chunks = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() in ("script", "style", "noscript", "svg"):
            self._skip = True

    def handle_endtag(self, tag):
        if tag.lower() in ("script", "style", "noscript", "svg"):
            self._skip = False

    def handle_data(self, data):
        if not self._skip and data.strip():
            self.chunks.append(data)


def scrape_url_wordlist(url, min_len=4):
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    req = urllib.request.Request(
        url,
        headers={"User-Agent": f"Mozilla/5.0 (X11; Linux x86_64) hasher/{__version__}"}
    )
    try:
        with urllib.request.urlopen(req, timeout=15, context=ctx) as resp:
            html_bytes = resp.read()
            charset = resp.headers.get_content_charset() or "utf-8"
            html_text = html_bytes.decode(charset, errors="replace")
    except Exception as exc:
        hlog(f"{C.YELLOW}[uyari]{C.RESET} Web sayfasi cekilemedi ({url}): {exc}")
        return None, 0

    parser = _TextExtractor()
    parser.feed(html_text)
    full_text = " ".join(parser.chunks)

    tokens = re.findall(r"[A-Za-z0-9À-ÖØ-öø-ÿ_-]+", full_text)
    words = []
    for tok in tokens:
        clean = tok.strip("-_")
        if len(clean) >= min_len:
            words.append(clean)
            words.append(clean.lower())

    deduped = list(dict.fromkeys(words))
    if not deduped:
        return None, 0

    tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".scrape.txt", delete=False, encoding="utf-8")
    tmp.write("\n".join(deduped) + "\n")
    tmp.close()
    return tmp.name, len(deduped)
