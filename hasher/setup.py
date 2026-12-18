from . import constants
"""
hasher.setup - Yapilandirma dosyasi okuma/yazma, --setup ve --doctor komutlari.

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

from .constants import ARTIFACT_HELPERS, __version__
from .ui import C, fail, hlog
from .crypto import _LIBXCRYPT, _MD4_NATIVE
from .hardware import detect_physical_gpus, get_hardware_profile
# NOT: wordlists.py -> setup.py -> wordlists.py dongusunu kirmak icin
# find_wordlist_on_disk/resolve_wordlist burada modul-seviyesinde degil,
# ilgili fonksiyonlarin ICINDE (gecikmeli/lazy) import ediliyor.
from .rules import _load_rule_pins, discover_all_system_rules, sync_rule_packs
from .john_engine import find_john_helper




def run_setup():
    hlog(f"{C.BOLD}{C.CYAN}=== hasher v{__version__} Otomatik Kurulum & Optimizasyon (--setup) ==={C.RESET}\n")
    hlog(f"{C.BOLD}[1/2] Standart Kural Paketleri Kontrol Ediliyor ({constants.RULES_DIR}):{C.RESET}")
    inst, skip, err = sync_rule_packs(quiet=False)
    hlog(f"      Ozet: {C.GREEN}{inst} yeni{C.RESET}, {skip} mevcut, {err} hata.\n")
    hlog(f"{C.BOLD}[2/2] Donanim ve Hashcat Motoru Yenileniyor:{C.RESET}")
    get_hardware_profile(force_refresh=True)
    run_doctor()


def load_config():
    if os.path.isfile(constants.CONFIG_FILE):
        try:
            with open(constants.CONFIG_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}
    return {}


def save_config(data):
    os.makedirs(constants.CONFIG_DIR, exist_ok=True)
    with open(constants.CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def set_default_wordlist(wl_arg):
    from .wordlists import find_wordlist_on_disk  # gecikmeli import: dongu kirma (yukaridaki NOT)
    resolved = find_wordlist_on_disk(wl_arg)
    if not resolved:
        fail(f"Belirtilen wordlist dosyasi bulunamadi: {wl_arg}")

    cfg = load_config()
    cfg["default_wordlist"] = resolved
    save_config(cfg)
    hlog(f"{C.GREEN}[+]{C.RESET} Varsayilan wordlist kalici olarak guncellendi:")
    hlog(f"    {C.BOLD}{resolved}{C.RESET}")


def run_doctor():
    from .wordlists import resolve_wordlist  # gecikmeli import: dongu kirma (yukaridaki NOT)
    hlog(f"{C.BOLD}{C.CYAN}=== hasher v{__version__} Sistem & Motor Teshisi (--doctor) ==={C.RESET}\n")
    hc = shutil.which("hashcat")
    if hc:
        ver_out = subprocess.run(["hashcat", "--version"], capture_output=True, text=True).stdout.strip()
        hlog(f"  {C.GREEN}[OK]{C.RESET} Hashcat        : {hc} ({ver_out})")
    else:
        hlog(f"  {C.YELLOW}[EKSIK]{C.RESET} Hashcat     : PATH icinde bulunamadi")

    jtr = shutil.which("john")
    if jtr:
        j_helpers = [k for k, (names, _) in ARTIFACT_HELPERS.items() if find_john_helper(names)]
        hlog(f"  {C.GREEN}[OK]{C.RESET} John the Ripper: {jtr}")
        hlog(f"  {C.GREEN}[OK]{C.RESET} *2john Araclari: {len(j_helpers)}/{len(ARTIFACT_HELPERS)} ({', '.join(j_helpers) or 'yok'})")
    else:
        hlog(f"  {C.YELLOW}[EKSIK]{C.RESET} John/Ripper : Kurulu degil (id_rsa/zip/kdbx/pdf icin onerilir)")

    md4_msg = "OpenSSL Native (C hizi)" if _MD4_NATIVE else "Python Unrolled RFC-1320 (OpenSSL 3 MD4 kapali)"
    hlog(f"  {C.GREEN}[OK]{C.RESET} MD4/NTLM Motor : {md4_msg}")
    hlog(f"  {C.GREEN}[OK]{C.RESET} PBKDF2 Paralel : {max(2, min(os.cpu_count() or 4, 16))} is parcacigi (GIL-Free OpenSSL)")
    if _LIBXCRYPT.lib:
        sup_list = ", ".join(sorted(_LIBXCRYPT.supported)) or "temel"
        hlog(f"  {C.GREEN}[OK]{C.RESET} Native libxcrypt: {_LIBXCRYPT.lib_name} ({sup_list})")
    else:
        hlog(f"  {C.YELLOW}[--]{C.RESET} Native libxcrypt: Bulunamadi (Hashcat/John kullanilacak)")
    hlog(f"  {C.GREEN}[OK]{C.RESET} Batch & Loopback: Coklu-hedef O(1) + Toplu GPU + Red Team geri besleme aktif")

    try:
        wl = resolve_wordlist(None)
        sz_mb = os.path.getsize(wl) / (1024 * 1024)
        hlog(f"  {C.GREEN}[OK]{C.RESET} Varsayilan WL  : {wl} ({sz_mb:.1f} MB)")
    except SystemExit:
        hlog(f"  {C.YELLOW}[UYARI]{C.RESET} Varsayilan WL: Bulunamadi ({constants.DEFAULT_WORDLIST_NAME})")

    rules_map = discover_all_system_rules()
    if rules_map:
        hlog(f"  {C.GREEN}[OK]{C.RESET} Kural Paketleri: {len(rules_map)} adet ({', '.join(list(rules_map.keys())[:5])}{'...' if len(rules_map) > 5 else ''})")
    else:
        hlog(f"  {C.YELLOW}[EKSIK]{C.RESET} Kurallar    : 0 adet (otomatik indirmek icin: hasher --setup)")

    unpinned = [fname for fname, url, _ in constants.DEFAULT_RULE_PACKS if "COMMIT_SHA_HERE" in url or "/master/" in url or "/main/" in url]
    if unpinned:
        hlog(f"  {C.RED}[UYARI-GUVENLIK]{C.RESET} Dal-sabitli (unpinned) kural paketleri: {', '.join(unpinned)}")
        hlog(f"      Bunlar degisebilen bir git dalindan ceklilir; SHA256 TOFU korumasi devrede olsa da,")
        hlog(f"      upstream yazarinin kendisi dosyayi degistirirse yeni hash sessizce kabul edilir.")
        hlog(f"      Kalici guvenlik icin DEFAULT_RULE_PACKS'teki URL'yi belirli bir commit'e sabitleyin")
        hlog(f"      (bkz. kod icindeki yorum) ve: hasher --pin-rules")
    pins = _load_rule_pins()
    if pins:
        hlog(f"  {C.GREEN}[OK]{C.RESET} TOFU SHA256 kayitlari: {len(pins)} paket icin kaydedilmis ({constants.RULES_PINS_FILE})")

    if os.path.isfile(constants.POTFILE):
        with open(constants.POTFILE, "r", encoding="utf-8", errors="ignore") as f:
            pot_cnt = sum(1 for l in f if l.strip())
        hlog(f"  {C.GREEN}[OK]{C.RESET} Potfile        : {constants.POTFILE} ({pot_cnt} kayit)")
    else:
        hlog(f"  {C.DIM}[--]{C.RESET} Potfile        : Henuz olusturulmadi ({constants.POTFILE})")

    if hc:
        hw = get_hardware_profile(force_refresh=True)
        hlog(f"\n{C.BOLD}[*] Hashcat Hesaplama Cihazlari:{C.RESET}")
        if hw["gpus"]:
            for g in hw["gpus"]:
                hlog(f"    {C.GREEN}[GPU AKTIF]{C.RESET} {g} (otomatik -D 2 onceligi acik)")
        if hw["cpus"]:
            for c_dev in hw["cpus"]:
                tag = f"{C.DIM}[CPU YEDEK]{C.RESET}" if hw["gpus"] else f"{C.YELLOW}[SADECE CPU]{C.RESET}"
                hlog(f"    {tag} {c_dev}")
        if not hw["gpus"] and not hw["cpus"]:
            hlog(f"    {C.RED}[YOK]{C.RESET} Hashcat hicbir OpenCL/CUDA/HIP cihazi goremedi.")

        if not hw["gpus"]:
            phys = detect_physical_gpus()
            if phys:
                hlog(f"\n{C.BOLD}[*] Fiziksel GPU Tespit Edildi (Hashcat Su An Goremiyor):{C.RESET}")
                for p in phys:
                    hlog(f"    -> {C.CYAN}{p}{C.RESET}")
                joined_p = " ".join(phys).lower()
                if "nvidia" in joined_p:
                    hlog(f"    {C.YELLOW}[Bazzite/NVIDIA Ipucu]{C.RESET} Hashcat ~/.local/bin icinde container/distrobox disinda veya")
                    hlog(f"    CUDA/OpenCL ICD kutuphanesi olmadan calisiyor olabilir.")
                    hlog(f"    Kontrol: ls /etc/OpenCL/vendors && ldconfig -p | grep -iE 'cuda|opencl'")
                    hlog(f"    Hizli cozum (NVIDIA GPU destekli container): distrobox create -n sec --image kalilinux/kali-rolling --nvidia")
                elif "amd" in joined_p or "radeon" in joined_p:
                    hlog(f"    {C.YELLOW}[Bazzite/AMD Ipucu]{C.RESET} ROCm OpenCL (rocm-opencl) ICD dosyasi eksik olabilir.")
                elif "intel" in joined_p:
                    hlog(f"    {C.YELLOW}[Bazzite/Intel Ipucu]{C.RESET} Intel iGPU icin 'intel-compute-runtime' OpenCL paketi gerekir.")
    hlog()
