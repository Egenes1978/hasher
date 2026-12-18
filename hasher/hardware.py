from . import constants
"""
hasher.hardware - Donanim/GPU profili tespiti (OpenCL, Bazzite teshisi).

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



_WL_MEM_CACHE = {}
_HW_PROFILE_MEM = None


# --- Donanim / GPU Profili & Bazzite OpenCL Teshisi ---
def _get_boot_id():
    try:
        with open("/proc/sys/kernel/random/boot_id", "r", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return "default"


def get_hardware_profile(force_refresh=False):
    global _HW_PROFILE_MEM
    if _HW_PROFILE_MEM is not None and not force_refresh:
        return _HW_PROFILE_MEM

    hc_bin = shutil.which("hashcat")
    if not hc_bin:
        return {"gpus": [], "cpus": [], "has_gpu": False, "has_cpu": False}

    boot_id = _get_boot_id()
    try:
        hc_mtime = os.stat(os.path.realpath(hc_bin)).st_mtime_ns
    except OSError:
        hc_mtime = 0

    if not force_refresh and os.path.isfile(constants.HW_CACHE_FILE):
        try:
            with open(constants.HW_CACHE_FILE, "r", encoding="utf-8") as f:
                cached = json.load(f)
            if cached.get("boot_id") == boot_id and cached.get("hc_mtime") == hc_mtime:
                _HW_PROFILE_MEM = cached
                return cached
        except Exception:
            pass

    gpus = []
    cpus = []
    try:
        res = subprocess.run(["hashcat", "-I"], capture_output=True, text=True, timeout=12)
        cur_type = None
        for raw_line in (res.stdout + "\n" + res.stderr).splitlines():
            line = raw_line.strip()
            if line.startswith(("Backend Device ID", "OpenCL Platform ID", "CUDA Info", "OpenCL Info")):
                cur_type = None
            elif line.startswith("Type") and ":" in line:
                cur_type = line.split(":", 1)[1].strip().upper()
            elif line.startswith("Name") and ":" in line and cur_type:
                dev_name = line.split(":", 1)[1].strip()
                if "GPU" in cur_type:
                    gpus.append(dev_name)
                elif "CPU" in cur_type:
                    cpus.append(dev_name)
    except Exception:
        pass

    profile = {
        "boot_id": boot_id,
        "hc_mtime": hc_mtime,
        "gpus": gpus,
        "cpus": cpus,
        "has_gpu": bool(gpus),
        "has_cpu": bool(cpus),
    }
    try:
        os.makedirs(constants.CACHE_DIR, exist_ok=True)
        with open(constants.HW_CACHE_FILE, "w", encoding="utf-8") as f:
            json.dump(profile, f, indent=2)
    except OSError:
        pass

    _HW_PROFILE_MEM = profile
    return profile


def detect_physical_gpus():
    found = []
    if shutil.which("nvidia-smi"):
        try:
            r = subprocess.run(
                ["nvidia-smi", "--query-gpu=name,driver_version", "--format=csv,noheader"],
                capture_output=True, text=True, timeout=4
            )
            if r.returncode == 0:
                for l in r.stdout.splitlines():
                    if l.strip():
                        found.append(f"NVIDIA: {l.strip()}")
        except Exception:
            pass
    if shutil.which("lspci"):
        try:
            r = subprocess.run(["lspci"], capture_output=True, text=True, timeout=4)
            for l in r.stdout.splitlines():
                if any(k in l for k in ("VGA compatible controller", "3D controller", "Display controller")):
                    desc = l.split(":", 2)[-1].strip()
                    if not any(desc in f for f in found):
                        found.append(desc)
        except Exception:
            pass
    return found
