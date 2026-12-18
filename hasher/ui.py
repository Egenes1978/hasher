"""
hasher.ui - Terminal renkleri, akilli loglama (--quiet/--log-file), canli GPU durumu, kirilma karti.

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





class C:
    USE = sys.stdout.isatty()
    RESET = "\033[0m" if USE else ""
    BOLD = "\033[1m" if USE else ""
    DIM = "\033[2m" if USE else ""
    RED = "\033[91m" if USE else ""
    GREEN = "\033[92m" if USE else ""
    YELLOW = "\033[93m" if USE else ""
    BLUE = "\033[94m" if USE else ""
    CYAN = "\033[96m" if USE else ""
    MAGENTA = "\033[95m" if USE else ""


_QUIET_MODE = False
_LOG_FILE_HANDLE = None
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def _strip_ansi(s):
    return _ANSI_RE.sub("", s)


def init_logging(quiet=False, log_file_path=None):
    """
    --quiet / --log-file kurulumu (v1.6.2, akilli loglama).

    Hicbir print() cagrisini agir bir 'logging' formatterina cevirmiyoruz: bu,
    run_hashcat_interactive()/LiveStatus'un terminalde kullandigi \r bazli canli GPU
    durum satirini bozardi (logging satir satir, zaman damgali ve \r-siz calisir).
    Bunun yerine ince bir sarmalayici (hlog) kullaniyoruz:
      --quiet     : stdout'a sadece kirilan "hash:sifre" satirlari yazilir (pipe-dostu);
                    geri kalan tum bilgilendirme ciktisi bastirilir. Hata/uyarilar
                    (file=sys.stderr) her zaman gosterilir.
      --log-file  : ekrana yazilan (veya --quiet ile bastirilan) her satirin ANSI renk
                    kodlarindan arindirilmis bir kopyasi belirtilen dosyaya da yazilir.
    LiveStatus.update()/clear() bu fonksiyonlari hic kullanmaz (dogrudan sys.stdout.write
    ile calisir), bu yuzden canli GPU durum satiri --quiet/--log-file'dan etkilenmez.
    """
    global _QUIET_MODE, _LOG_FILE_HANDLE
    _QUIET_MODE = bool(quiet)
    if log_file_path:
        try:
            _LOG_FILE_HANDLE = open(log_file_path, "a", encoding="utf-8")
        except OSError as exc:
            print(f"{C.YELLOW}[uyari]{C.RESET} --log-file acilamadi ({log_file_path}): {exc}", file=sys.stderr)
            _LOG_FILE_HANDLE = None


def hlog(*args, sep=" ", end="\n", file=None, flush=False):
    """print() yerine gecen akilli sarmalayici: bkz. init_logging() docstring'i."""
    text = sep.join(str(a) for a in args)
    target = file or sys.stdout
    if target is sys.stderr or not _QUIET_MODE:
        print(text, end=end, file=target, flush=flush)
    if _LOG_FILE_HANDLE is not None:
        try:
            _LOG_FILE_HANDLE.write(_strip_ansi(text) + end)
            if flush:
                _LOG_FILE_HANDLE.flush()
        except Exception:
            pass


def _quiet_result(line):
    """--quiet modunda BILE her zaman basilmasi gereken satir: kirilan hash:sifre."""
    print(line, file=sys.stdout, flush=True)
    if _LOG_FILE_HANDLE is not None:
        try:
            _LOG_FILE_HANDLE.write(_strip_ansi(line) + "\n")
        except Exception:
            pass


def fail(msg, code=2):
    hlog(f"{C.RED}[hata]{C.RESET} {msg}", file=sys.stderr)
    sys.exit(code)


def has_hashcat():
    return bool(shutil.which("hashcat"))


def has_john():
    return bool(shutil.which("john"))


def check_hashcat():
    if not has_hashcat() and not has_john():
        fail("Ne hashcat ne de john sistemde bulunamadi. En az birini kurun.")


class LiveStatus:
    FRAMES = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏")

    def __init__(self, verbose=False):
        self.verbose = verbose
        self.tty = sys.stdout.isatty()
        self._idx = 0
        self._last_len = 0
        self._last_msg = ""

    def update(self, msg):
        if not msg:
            return
        if not self.tty:
            if self.verbose and msg != self._last_msg:
                hlog(f"    [*] {msg}")
                self._last_msg = msg
            return
        ch = self.FRAMES[self._idx % len(self.FRAMES)]
        self._idx += 1
        line = f"  {C.CYAN}{ch}{C.RESET} {msg}"
        pad = max(0, self._last_len - len(msg) - 4)
        sys.stdout.write(f"\r{line}{' ' * pad}")
        sys.stdout.flush()
        self._last_len = len(msg) + 4
        self._last_msg = msg

    def clear(self):
        if self.tty and self._last_len > 0:
            sys.stdout.write("\r" + (" " * (self._last_len + 6)) + "\r")
            sys.stdout.flush()
            self._last_len = 0


def print_crack_card(hash_value, plain, mode_lbl, stage_lbl, elapsed, username=None, source_file=None):
    pw_disp = format_plain_display(plain)
    # --quiet: boru hatti (pipe) icin TEK satirlik hash:sifre, her zaman basilir (ekrandaki
    # renkli/detayli kart --quiet altinda bastirilir, bu satir asla bastirilmaz).
    _quiet_result(f"{hash_value}:{plain}")
    from_cache = "Potfile" in (stage_lbl or "")
    if from_cache:
        source_note = f" ({stage_lbl})"
    elif elapsed < 1.0:
        source_note = f" ({elapsed:.3f} sn)"
    else:
        source_note = f" ({elapsed:.2f} sn)"
    hlog(f"\n{C.GREEN}{C.BOLD}[+] HASH KIRILDI!{C.RESET}{C.DIM}{source_note}{C.RESET}")
    if username:
        hlog(f"    {C.BOLD}Kullanici :{C.RESET} {C.CYAN}{username}{C.RESET}")
    if source_file:
        hlog(f"    {C.BOLD}Kaynak    :{C.RESET} {source_file}")
    if stage_lbl and not from_cache:
        hlog(f"    {C.BOLD}Asama     :{C.RESET} {stage_lbl}")
    hlog(f"    {C.BOLD}Mod       :{C.RESET} {mode_lbl}")
    hlog(f"    {C.BOLD}Sifre     :{C.RESET} {C.GREEN}{C.BOLD}{pw_disp}{C.RESET}\n")


def format_plain_display(plain):
    return '"" (Bos parola)' if plain == "" else plain
