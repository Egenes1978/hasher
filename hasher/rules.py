from . import constants
"""
hasher.rules - Hashcat kural paketi kesfi, SHA256/TOFU butunluk dogrulamasi, mutasyon kurali uretimi.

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




def get_rule_search_dirs():
    dirs = [
        constants.RULES_DIR,
        "/usr/share/hashcat/rules",
        "/usr/local/share/hashcat/rules",
        "/var/usrlocal/share/hashcat/rules",
        "/home/linuxbrew/.linuxbrew/share/hashcat/rules",
        "/opt/hashcat/rules",
    ]
    hc_bin = shutil.which("hashcat")
    if hc_bin:
        for candidate_bin in (hc_bin, os.path.realpath(hc_bin)):
            prefix = os.path.dirname(os.path.dirname(candidate_bin))
            rel_rules = os.path.join(prefix, "share", "hashcat", "rules")
            if rel_rules not in dirs:
                dirs.insert(1, rel_rules)
    return dirs


def discover_all_system_rules():
    found = {}
    for d in get_rule_search_dirs():
        if not os.path.isdir(d):
            continue
        try:
            for fn in sorted(os.listdir(d)):
                if fn.endswith(".rule") and fn not in found:
                    found[fn] = os.path.join(d, fn)
        except OSError:
            pass
    return found


def find_best_base_rule():
    for name in ("best64.rule", "best66.rule"):
        p = find_rule_file(name)
        if p:
            return p, name
    return None, None


def _load_rule_pins():
    if os.path.isfile(constants.RULES_PINS_FILE):
        try:
            with open(constants.RULES_PINS_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}
    return {}


def _save_rule_pins(pins):
    try:
        os.makedirs(constants.CONFIG_DIR, exist_ok=True)
        with open(constants.RULES_PINS_FILE, "w", encoding="utf-8") as f:
            json.dump(pins, f, indent=2, sort_keys=True)
    except Exception:
        pass


def sync_rule_packs(quiet=False, force_resync=False):
    """
    Kural paketi indirme + butunluk dogrulama.

    Her paket icin DEFAULT_RULE_PACKS'teki 3. alan (expected_sha256) None degilse,
    indirilen icerigin SHA256'si bu degerle BIREBIR eslesmek zorundadir; eslesmezse
    dosya DISK'E YAZILMAZ ve acik bir guvenlik uyarisi basilir (ornegin upstream'in ele
    gecirilmis/degistirilmis olabilecegi bir senaryo). expected_sha256 None ise (henuz
    elle sabitlenmemisse) "Guvenilen Ilk Kullanim" (TOFU) uygulanir: ilk indirmede
    hesaplanan SHA256, ~/.hasher/rules/rules_pins.json icine kaydedilir ve ekrana basilir;
    sonraki her calistirmada indirilen icerik o kayitli degerle karsilastirilir, upstream
    sessizce degisirse (dosya zaten diskte olsa bile, --no-cache/force_resync ile yeniden
    cekilirse) kullaniciya acikca haber verilir.
    """
    os.makedirs(constants.RULES_DIR, exist_ok=True)
    ctx = ssl.create_default_context()
    installed = 0
    skipped = 0
    failed = 0
    pins = _load_rule_pins()
    pins_dirty = False

    for fname, url, expected_sha256 in constants.DEFAULT_RULE_PACKS:
        dest = os.path.join(constants.RULES_DIR, fname)
        effective_url = url
        if "COMMIT_SHA_HERE" in url:
            effective_url = url.replace("COMMIT_SHA_HERE", "master")
            if not quiet:
                hlog(f"  {C.RED}[UYARI-GUVENLIK]{C.RESET} {fname:<25} henuz bir commit'e SABITLENMEMIS, "
                      f"degisebilen 'master' dalindan cekiliyor. DEFAULT_RULE_PACKS icinde COMMIT_SHA_HERE "
                      f"yerine gercek commit SHA'sini yazin.")

        if os.path.isfile(dest) and os.path.getsize(dest) > 64 and not force_resync:
            skipped += 1
            if not quiet:
                hlog(f"  {C.DIM}[MEVCUT]{C.RESET} {fname:<28} -> {dest}")
            continue
        try:
            req = urllib.request.Request(effective_url, headers={"User-Agent": f"hasher/{__version__}"})
            with urllib.request.urlopen(req, timeout=20, context=ctx) as resp:
                data = resp.read()
            if len(data) < 64 or data.lstrip().startswith((b"<!DOCTYPE", b"<html")):
                raise ValueError("Gecersiz kural dosyasi icerigi")

            actual_sha256 = hashlib.sha256(data).hexdigest()
            pinned = expected_sha256 or pins.get(fname)

            if pinned and actual_sha256 != pinned:
                failed += 1
                if not quiet:
                    hlog(f"  {C.RED}[BUTUNLUK HATASI]{C.RESET} {fname:<25} SHA256 uyusmazligi!")
                    hlog(f"      Beklenen : {pinned}")
                    hlog(f"      Alinan   : {actual_sha256}")
                    hlog(f"      Dosya GUVENLIK nedeniyle yazilmadi. Upstream degismis olabilir, elle kontrol edin.")
                continue

            with open(dest, "wb") as f:
                f.write(data)

            if not pinned:
                pins[fname] = actual_sha256
                pins_dirty = True
                if not quiet:
                    hlog(f"  {C.YELLOW}[TOFU-ILK-KULLANIM]{C.RESET} {fname:<25} SHA256 kaydedildi: {actual_sha256}")

            cnt = sum(1 for l in data.splitlines() if l.strip() and not l.startswith(b"#"))
            installed += 1
            if not quiet:
                hlog(f"  {C.GREEN}[INDIRILDI]{C.RESET} {fname:<25} ({cnt:>6} kural) sha256={actual_sha256[:12]}...")
        except Exception as exc:
            failed += 1
            if not quiet:
                hlog(f"  {C.YELLOW}[UYARI]{C.RESET} {fname:<28} indirilemedi: {exc}")

    if pins_dirty:
        _save_rule_pins(pins)

    return installed, skipped, failed


def find_rule_file(rule_arg):
    if os.path.isfile(rule_arg):
        return os.path.abspath(rule_arg)

    targets = ["best64.rule", "best66.rule"] if rule_arg == "auto" else [rule_arg]
    for target_name in targets:
        for base_dir in get_rule_search_dirs():
            candidate = os.path.join(base_dir, target_name)
            if os.path.isfile(candidate):
                return candidate
    return None


def resolve_rules(rule_args):
    if not rule_args:
        return []
    resolved = []
    for r in rule_args:
        found = find_rule_file(r)
        if not found:
            target_name = "best64.rule" if r == "auto" else r
            fail(f"Rule dosyasi bulunamadi: {target_name}. Indirmek icin: hasher --setup")
        resolved.append(found)
    return resolved


def list_available_rules():
    rules_map = discover_all_system_rules()
    if not rules_map:
        hlog(f"{C.YELLOW}[*]{C.RESET} Kurulu .rule dosyasi bulunamadi. Indirmek icin: {C.BOLD}hasher --setup{C.RESET}")
        return
    hlog(f"{C.BOLD}{C.CYAN}=== Kullanilabilir Hashcat Kural Dosyalari ({len(rules_map)} adet) ==={C.RESET}\n")
    for name, path in rules_map.items():
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                cnt = sum(1 for l in f if l.strip() and not l.startswith("#"))
        except OSError:
            cnt = 0
        hlog(f"  {C.GREEN}{name:<34}{C.RESET} {C.DIM}({cnt:>6} kural){C.RESET}  {path}")
    hlog()


# --- Tam Matematiksel Leetspeak & Onbellekli CTF Mutasyon Motoru ---
def _build_all_leet_combos():
    core_subs = ["sa@", "se3", "si1", "so0", "ss$", "st7"]
    combos = []
    for r in range(1, len(core_subs) + 1):
        for subset in itertools.combinations(core_subs, r):
            combos.append(" ".join(subset))
    combos.extend([
        "sa4", "ss5", "sg9", "sb8", "sl1", "sz2",
        "sa4 so0", "sa4 se3", "sa4 si1", "sa4 ss5", "sa4 ss$", "sa4 st7",
        "ss5 se3", "ss5 so0", "ss5 si1",
        "sa4 se3 si1", "sa4 se3 so0", "sa4 so0 ss5", "ss5 se3 sa4",
        "sa4 se3 si1 so0", "sa4 se3 si1 so0 ss5", "sa4 se3 si1 so0 ss$",
    ])
    return list(dict.fromkeys(combos))


def generate_mutation_rules(categories):
    os.makedirs(constants.CACHE_DIR, exist_ok=True)
    cats = sorted(set(c.strip().lower() for c in categories.split(",") if c.strip()))
    if "all" in cats:
        cats = ["border", "case", "chained", "leet", "repeat", "reverse", "strip"]

    cache_key = f"rules_{__version__}_{'_'.join(cats)}.rule"
    cached_path = os.path.join(constants.CACHE_DIR, cache_key)
    if os.path.isfile(cached_path) and os.path.getsize(cached_path) > 0:
        with open(cached_path, "r", encoding="utf-8") as f:
            cnt = sum(1 for _ in f)
        return cached_path, cnt, False

    cat_set = set(cats)
    rules = [":"]
    leet_combos = _build_all_leet_combos()

    if "case" in cat_set:
        rules.extend([
            "l", "u", "c", "C", "t",
            "T0", "T1", "T2", "T3", "T4", "T5", "T6", "T7", "T8", "T9",
            "T0 T2", "T1 T3", "T0 T2 T4", "T1 T3 T5",
            "T0 T2 T4 T6", "T1 T3 T5 T7",
        ])

    if "reverse" in cat_set:
        rules.extend([
            "r", "r l", "r u", "r c", "c r", "t r", "u r",
            "r $1", "r $!", "r $1$2$3", "r c $1", "c r $1",
        ])

    if "repeat" in cat_set:
        rules.extend([
            "d", "p2", "p3",
            "c d", "d c", "c p2", "c p3",
            "u d", "u p2", "u p3",
            "d $1", "d $!", "c d $1", "c d $!",
        ])

    if "leet" in cat_set:
        for lc in leet_combos:
            rules.append(lc)
            rules.append(f"c {lc}")

    if "chained" in cat_set:
        popular_leet = [
            "sa@", "sa4", "se3", "si1", "so0", "ss$", "ss5",
            "sa@ so0", "sa4 so0", "sa@ se3", "sa4 se3", "sa@ ss$", "se3 si1", "se3 ss$", "si1 so0",
            "sa@ se3 si1", "sa@ se3 so0", "sa4 se3 so0", "sa@ so0 ss$", "se3 si1 so0",
            "sa@ se3 si1 so0", "sa4 se3 si1 so0", "sa@ se3 si1 so0 ss$", "sa4 se3 si1 so0 ss5",
        ]
        for lc in popular_leet:
            rules.append(f"u {lc}")
            rules.append(f"t {lc}")
            for suf in ("$1", "$!", "$1$2$3", "$2$0$2$5", "$2$0$2$6"):
                rules.append(f"{lc} {suf}")
                rules.append(f"c {lc} {suf}")
        rules.extend([
            "r sa@ se3 si1 so0 ss$",
            "r c sa@ so0",
            "r c sa@ se3 ss$",
            "d r", "r d", "c d r",
        ])

    if "strip" in cat_set:
        rules.extend([
            "[", "]", "[[", "]]", "[ ]",
            "] c", "] $1", "] $!",
        ])

    if "border" in cat_set:
        for d in "0123456789":
            rules.append(f"${d}")
            rules.append(f"c ${d}")
            rules.append(f"^{d}")
        for sym in "!@#$%^&*?._-":
            rules.append(f"${sym}")
            rules.append(f"c ${sym}")
            rules.append(f"^{sym}")
        common_suffixes = [
            "$1$2$3", "$1$2$3$4", "$1$2$3$4$5",
            "$1$!", "$!$1", "$@$", "$1$@", "$@$1", "$#$1", "$1$#",
            "$!$@", "$0$0$7", "$6$9", "$9$9", "$0$1", "$0$0",
        ]
        for suf in common_suffixes:
            rules.append(suf)
            rules.append(f"c {suf}")
        for yr in range(2020, 2029):
            yr_rule = "".join(f"${ch}" for ch in str(yr))
            for sym in ("!", "@", "#"):
                rules.append(f"{yr_rule}${sym}")
                rules.append(f"c {yr_rule}${sym}")
        for yr in range(1970, 2031):
            yr_rule = "".join(f"${ch}" for ch in str(yr))
            rules.append(yr_rule)
            rules.append(f"c {yr_rule}")
        for d1 in "0123456789":
            for d2 in "0123456789":
                rules.append(f"${d1}${d2}")
                rules.append(f"c ${d1}${d2}")

    deduped = list(dict.fromkeys(rules))
    with open(cached_path, "w", encoding="utf-8") as f:
        f.write("\n".join(deduped) + "\n")
    return cached_path, len(deduped), False
