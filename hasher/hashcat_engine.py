from . import constants
"""
hasher.hashcat_engine - hashcat alt-surec yonetimi, --session/--restore oturum kalibi, try_crack/try_crack_batch.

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

from .ui import C, _QUIET_MODE, has_hashcat, hlog
from .hardware import get_hardware_profile
from .potfile import append_potfile, check_potfile, lookup_potfile_fast
from .hash_parsing import format_hash_for_mode




def run_hashcat_interactive(cmd, mode_start_time, status=None, stage_label="Hashcat"):
    master_fd, slave_fd = pty.openpty()
    output_lines = []
    status_state = {"progress": None, "speed": None, "eta": None, "status": None}
    status_event = threading.Event()
    lock = threading.Lock()

    try:
        proc = subprocess.Popen(
            cmd,
            stdin=slave_fd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            errors="replace",
            start_new_session=True,
        )
    except Exception:
        os.close(slave_fd)
        os.close(master_fd)
        raise

    os.close(slave_fd)

    def reader_worker():
        try:
            for raw_line in proc.stdout:
                line = raw_line.strip()
                if not line:
                    continue
                output_lines.append(line)

                if line.startswith("Status"):
                    with lock:
                        status_state["status"] = line.split(":", 1)[1].strip()
                elif line.startswith("Progress"):
                    with lock:
                        status_state["progress"] = line.split(":", 1)[1].strip()
                elif line.startswith("Speed.#"):
                    val = line.split(":", 1)[1].strip()
                    if not val.startswith("0 H/s"):
                        with lock:
                            status_state["speed"] = val
                elif line.startswith("Time.Estimated"):
                    with lock:
                        status_state["eta"] = line.split(":", 1)[1].strip()
                    status_event.set()
        except Exception:
            pass

    t = threading.Thread(target=reader_worker, daemon=True)
    t.start()

    can_poll_stdin = sys.stdin.isatty()
    last_auto_status = mode_start_time

    def print_live_status():
        status_event.clear()
        try:
            os.write(master_fd, b"s\n")
        except OSError:
            pass

        status_event.wait(timeout=0.5)
        elapsed = time.time() - mode_start_time
        with lock:
            prog = status_state["progress"]
            spd = status_state["speed"]
            eta = status_state["eta"]

        if status:
            if prog:
                pct_match = re.search(r"\(([\d.]+%)\)", prog)
                pct_str = pct_match.group(1) if pct_match else prog.split()[0]
                parts = [stage_label, pct_str]
                if spd:
                    parts.append(spd.split("(")[0].strip())
                if eta and "(" in eta:
                    parts.append("ETA " + eta.split("(")[-1].rstrip(")"))
                status.update(" | ".join(parts))
            else:
                status.update(f"{stage_label} ({elapsed:.1f}s)")
        elif prog:
            pct_match = re.search(r"\(([\d.]+%)\)", prog)
            pct_str = pct_match.group(1) if pct_match else prog
            parts = [f"{C.YELLOW}[durum]{C.RESET} Tamamlanan: {C.BOLD}{pct_str}{C.RESET} ({prog.split('(')[0].strip()})"]
            if spd:
                parts.append(f"Hiz: {C.CYAN}{spd}{C.RESET}")
            if eta:
                eta_short = eta.split("(")[-1].rstrip(")") if "(" in eta else eta
                parts.append(f"Kalan: {eta_short}")
            hlog("    " + " | ".join(parts))
        else:
            hlog(f"    {C.YELLOW}[durum]{C.RESET} Tarama suruyor... (Gecen sure: {elapsed:.1f} sn)")

    try:
        while proc.poll() is None:
            now = time.time()
            if can_poll_stdin:
                rlist, _, _ = select.select([sys.stdin], [], [], 0.2)
                if rlist:
                    sys.stdin.readline()
                    print_live_status()
                    last_auto_status = time.time()
                elif now - last_auto_status >= (2.0 if status else 5.0):
                    print_live_status()
                    last_auto_status = time.time()
            else:
                time.sleep(0.2)

        t.join(timeout=1.0)
        return proc.returncode, "\n".join(output_lines)

    except KeyboardInterrupt:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGINT)
        except Exception:
            proc.terminate()
        if status:
            status.clear()
        hlog(f"\n{C.YELLOW}[!]{C.RESET} Islem kullanici tarafindan durduruldu.")
        sys.exit(130)
    finally:
        try:
            os.close(master_fd)
        except OSError:
            pass


def _session_signature(formatted_hash, mode_id, attack_spec):
    """
    --session/--restore icin DETERMINISTIK kimlik: ayni hash + mod + saldiri
    (tur/wordlist/kural/maske) her zaman AYNI oturum adini uretir, boylece bir sonraki
    calistirmada hasher ayni gorevi otomatik olarak 'devam ettirilebilir' olarak tanir.
    """
    sig_obj = {
        "h": formatted_hash,
        "m": mode_id,
        "spec": {k: v for k, v in sorted(attack_spec.items()) if k != "rules" or True},
    }
    raw = json.dumps(sig_obj, sort_keys=True, default=str).encode("utf-8")
    return "hasher_" + hashlib.sha1(raw).hexdigest()[:16]


def _session_paths(session_id):
    os.makedirs(constants.SESSIONS_DIR, exist_ok=True)
    hash_path = os.path.join(constants.SESSIONS_DIR, session_id + ".hash")
    restore_path = os.path.join(constants.SESSIONS_DIR, session_id + ".restore")
    meta_path = os.path.join(constants.SESSIONS_DIR, session_id + ".meta.json")
    return hash_path, restore_path, meta_path


def _write_session_meta(meta_path, description, mode_id=None):
    try:
        with open(meta_path, "w", encoding="utf-8") as f:
            json.dump({"description": description, "mode_id": mode_id, "updated": time.time()}, f)
    except Exception:
        pass


def list_resumable_sessions():
    """SESSIONS_DIR altinda hala bir .restore dosyasi olan (yani yarim kalmis) oturumlar."""
    out = []
    if not os.path.isdir(constants.SESSIONS_DIR):
        return out
    for fn in sorted(os.listdir(constants.SESSIONS_DIR)):
        if fn.endswith(".restore"):
            session_id = fn[: -len(".restore")]
            meta_path = os.path.join(constants.SESSIONS_DIR, session_id + ".meta.json")
            desc = session_id
            if os.path.isfile(meta_path):
                try:
                    with open(meta_path, "r", encoding="utf-8") as f:
                        desc = json.load(f).get("description", session_id)
                except Exception:
                    pass
            restore_full = os.path.join(constants.SESSIONS_DIR, fn)
            out.append((session_id, desc, os.path.getmtime(restore_full)))
    out.sort(key=lambda t: t[2], reverse=True)
    return out


def resume_session(session_id, status=None):
    """
    `hasher --resume SESSION_ID` icin standalone devam ettirme. Daha once --deep/buyuk
    maske-kural taramasi sirasinda Ctrl+C ile durdurulmus bir oturumu kaldigi yerden
    devam ettirir. hashcat'in kendi --restore mekanizmasi sayesinde orijinal
    -a/-m/wordlist/kural argumanlarini TEKRAR vermemize gerek yok; hepsi restore
    dosyasinda sakli. Biz sadece --session + --restore + dosya yolunu veririz.

    Donus: (plain_or_None, error_or_None)
    """
    hash_path, restore_path, meta_path = _session_paths(session_id)
    if not os.path.isfile(restore_path):
        return None, f"Oturum bulunamadi veya zaten tamamlanmis: {session_id}"
    if not os.path.isfile(hash_path):
        return None, f"Oturumun hash dosyasi kayip: {hash_path} (restore dosyasi tek basina yeterli degil)"

    with open(hash_path, "r", encoding="utf-8") as f:
        formatted_hash = f.read().strip()
    saved_mode_id = None
    if os.path.isfile(meta_path):
        try:
            with open(meta_path, "r", encoding="utf-8") as f:
                saved_mode_id = json.load(f).get("mode_id")
        except Exception:
            pass

    cmd = ["hashcat", "--session", session_id, "--restore", "--restore-file-path", restore_path]
    rc, combined_err = run_hashcat_interactive(cmd, time.time(), status=status, stage_label=f"Resume[{session_id}]")
    if rc not in (0, 1):
        return None, combined_err or f"Resume basarisiz (kod {rc})"

    plain = check_potfile(hash_path, saved_mode_id, formatted_hash, constants.POTFILE)
    if not os.path.isfile(restore_path):
        # Tamamlandi (kirildi veya tukendi); artik ihtiyac yok.
        if os.path.exists(hash_path):
            os.unlink(hash_path)
        if os.path.exists(meta_path):
            os.unlink(meta_path)
    return plain, None


def try_crack(hash_value, mode_id, attack_spec, force=False, use_opt=True, check_cache=True, wordlist_override=None, cpu_only=False, status=None, stage_label="Hashcat", workload=3, resumable=False, session_label=None):
    if not has_hashcat():
        return None, False, None, True
    os.makedirs(constants.CONFIG_DIR, exist_ok=True)
    formatted_hash = format_hash_for_mode(hash_value, mode_id)

    # --session/--restore (v1.6.2): 'resumable=True' olan uzun/agir taramalarda (ozellikle
    # --deep) Ctrl+C sonrasi 'hasher --resume' ile kaldigi yerden devam edilebilsin diye
    # hash dosyasi gecici (tempfile) yerine KALICI bir yola (~/.hasher/sessions/) yazilir ve
    # hashcat'e sabit bir --session adi verilir. Aynen bu hash+mod+saldiri kombinasyonu icin
    # daha once yarim kalmis bir oturum varsa (restore dosyasi hala duruyorsa), build_cmd hic
    # cagrilmadan dogrudan hashcat'in kendi --restore mekanizmasiyla devam edilir.
    session_id = restore_path = meta_path = None
    resume_in_place = False
    if resumable:
        session_id = _session_signature(formatted_hash, mode_id, attack_spec)
        hash_file, restore_path, meta_path = _session_paths(session_id)
        resume_in_place = os.path.isfile(restore_path)
        with open(hash_file, "w") as f:
            f.write(formatted_hash + "\n")
        _write_session_meta(meta_path, session_label or stage_label, mode_id=mode_id)
    else:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".hash", delete=False) as f:
            f.write(formatted_hash + "\n")
            hash_file = f.name

    cold_pot_file = None
    if check_cache:
        active_pot = constants.POTFILE
    else:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".pot", delete=False) as pf:
            cold_pot_file = pf.name
        active_pot = cold_pot_file

    try:
        if check_cache:
            cached = check_potfile(hash_file, mode_id, formatted_hash, constants.POTFILE)
            if cached is not None:
                return cached, True, None, False

        if resumable and resume_in_place:
            # Bu tam hash+mod+saldiri kombinasyonu icin daha once yarim kalmis bir oturum
            # var: hashcat'in restore dosyasi -a/-m/wordlist/kural gibi her seyi zaten
            # icinde sakliyor, bu yuzden onlari TEKRAR vermiyoruz (verirsek hashcat hata
            # verir). Tek satirlik minimal komutla devam ettiriyoruz.
            if status:
                status.update(f"{stage_label} [Devam Ediyor]")
            mode_start = time.time()
            rc, combined_err = run_hashcat_interactive(
                ["hashcat", "--session", session_id, "--restore", "--restore-file-path", restore_path],
                mode_start, status=status, stage_label=f"{stage_label} [Devam]",
            )
            if rc not in (0, 1):
                return None, False, combined_err or f"Devam ettirme basarisiz (kod {rc})", False
            plain = check_potfile(hash_file, mode_id, formatted_hash, active_pot)
            return plain, False, None, False

        atype = attack_spec["type"]
        wl_to_use = wordlist_override or attack_spec.get("wordlist")
        hw = get_hardware_profile()
        prefer_gpu = (not cpu_only) and hw.get("has_gpu") and hw.get("has_cpu")

        def build_cmd(enable_opt, fast_startup=True, use_force=False, gpu_only=False, enable_session=False):
            cmd = [
                "hashcat", "-m", str(mode_id),
                "--potfile-path", active_pot,
                "-w", str(workload),
            ]
            if enable_session:
                cmd.extend(["--session", session_id, "--restore-file-path", restore_path])
            if gpu_only:
                cmd.extend(["-D", "2"])
            if fast_startup:
                cmd.extend(["--self-test-disable", "--hwmon-disable"])
            if enable_opt:
                cmd.append("-O")
            if use_force:
                cmd.append("--force")

            if atype == "straight":
                cmd.extend(["-a", "0", hash_file, wl_to_use])
                for r_path in attack_spec.get("rules", []):
                    cmd.extend(["-r", r_path])

            elif atype == "combinator":
                cmd.extend(["-a", "1", hash_file, wl_to_use, attack_spec["wordlist2"]])
                sep = attack_spec.get("sep")
                if sep:
                    j_rule = "".join(f"${ch}" for ch in sep)
                    cmd.extend(["-j", j_rule])

            elif atype == "mask":
                cmd.extend(["-a", "3", hash_file, attack_spec["mask"]])
                if attack_spec.get("increment"):
                    cmd.append("--increment")
                    if attack_spec.get("inc_min"):
                        cmd.extend(["--increment-min", str(attack_spec["inc_min"])])
                    if attack_spec.get("inc_max"):
                        cmd.extend(["--increment-max", str(attack_spec["inc_max"])])

            elif atype == "hybrid_post":
                cmd.extend(["-a", "6", hash_file, wl_to_use, attack_spec["mask"]])
                if attack_spec.get("increment"):
                    cmd.append("--increment")

            elif atype == "hybrid_pre":
                cmd.extend(["-a", "7", hash_file, attack_spec["mask"], wl_to_use])
                if attack_spec.get("increment"):
                    cmd.append("--increment")

            return cmd

        def _discard_stray_restore():
            # Ilk (oturumlu) deneme basarisiz olup yeniden denemeye duserse, hashcat'in
            # o basarisiz denemede olusturmus olabilecegi restore dosyasini temizleriz;
            # yoksa bir sonraki --resume cagrisi olu/yarim bir denemeyi devam ettirmeye
            # calisir ve hemen hata verir. Retry'lar sessiz (oturumsuz) calisir.
            if resumable and restore_path and os.path.isfile(restore_path):
                try:
                    os.unlink(restore_path)
                except OSError:
                    pass

        mode_start = time.time()
        cur_force = force
        cur_gpu_only = prefer_gpu
        if status:
            status.update(stage_label)
        _run = lambda c: run_hashcat_interactive(c, mode_start, status=status, stage_label=stage_label)
        rc, combined_err = _run(build_cmd(use_opt, True, cur_force, cur_gpu_only, enable_session=resumable))

        if cur_gpu_only and rc not in (0, 1) and any(k in combined_err for k in ("No devices found", "skipped", "Invalid device")):
            _discard_stray_restore()
            cur_gpu_only = False
            rc, combined_err = _run(build_cmd(use_opt, True, cur_force, False))

        if rc not in (0, 1) and ("unrecognized option" in combined_err or "Invalid argument" in combined_err):
            _discard_stray_restore()
            rc, combined_err = _run(build_cmd(use_opt, False, cur_force, cur_gpu_only))

        if use_opt and rc not in (0, 1) and (
            "Kernel" in combined_err
            or "Cannot convert" in combined_err
            or "max password length" in combined_err
            or "Integer overflow" in combined_err
        ):
            _discard_stray_restore()
            rc, combined_err = _run(build_cmd(False, True, cur_force, cur_gpu_only))

        if (not cur_force) and rc not in (0, 1) and ("--force" in combined_err or "OpenCL" in combined_err or "Device #" in combined_err):
            _discard_stray_restore()
            cur_force = True
            rc, combined_err = _run(build_cmd(False, True, True, False))

        format_err_phrases = (
            "No hashes loaded",
            "Token length exception",
            "Line-length exception",
            "Separator unmatched",
            "Salt-length exception",
            "Signature unmatched",
        )
        if rc not in (0, 1):
            if any(p in combined_err for p in format_err_phrases) or rc == 255:
                return None, False, None, True
            return None, False, combined_err or f"Bilinmeyen hashcat hatasi (kod {rc})", False

        plain = check_potfile(hash_file, mode_id, formatted_hash, active_pot)
        return plain, False, None, False
    finally:
        if resumable and restore_path and os.path.isfile(restore_path):
            # hashcat Ctrl+C/kesinti durumunda kendi restore dosyasini KASITLI olarak
            # SILMEZ (devam edebilmek icin). Bu durumda kalici hash dosyasini da
            # SILMEDEN birakiyoruz; aksi halde 'hasher --resume' calisirken restore
            # dosyasinin isaret ettigi hash dosyasi kaybolmus olurdu.
            if not _QUIET_MODE:
                hlog(f"    {C.YELLOW}[*] Oturum yarim kaldi, daha sonra devam etmek icin: hasher --resume {session_id}{C.RESET}")
        else:
            if os.path.exists(hash_file):
                os.unlink(hash_file)
            if meta_path and os.path.exists(meta_path):
                os.unlink(meta_path)
        if cold_pot_file and os.path.exists(cold_pot_file):
            os.unlink(cold_pot_file)


def try_crack_batch(hash_list, mode_id, attack_spec, args, use_cache=True):
    """Ayni moddaki tum benzersiz hash'leri TEK Hashcat GPU oturumunda topluca kirar."""
    if not has_hashcat() or not hash_list:
        return {}
    os.makedirs(constants.CONFIG_DIR, exist_ok=True)
    formatted_map = {}
    for orig_h in hash_list:
        fh = format_hash_for_mode(orig_h, mode_id)
        formatted_map.setdefault(fh, []).append(orig_h)

    unique_formatted = list(formatted_map.keys())
    with tempfile.NamedTemporaryFile(mode="w", suffix=".batch.hash", delete=False, encoding="utf-8") as hf:
        hf.write("\n".join(unique_formatted) + "\n")
        hash_file = hf.name

    cold_pot = None
    if use_cache:
        active_pot = constants.POTFILE
    else:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".pot", delete=False) as pf:
            cold_pot = pf.name
        active_pot = cold_pot

    try:
        atype = attack_spec["type"]
        wl_to_use = attack_spec.get("wordlist")
        hw = get_hardware_profile()
        cpu_forced = getattr(args, "cpu", False) or getattr(args, "cpu_only", False)
        prefer_gpu = (not cpu_forced) and hw.get("has_gpu") and hw.get("has_cpu")
        workload = getattr(args, "workload", 3)

        def build_cmd(enable_opt, use_force=False, gpu_only=False):
            cmd = [
                "hashcat", "-m", str(mode_id), "--potfile-path", active_pot,
                "-w", str(workload), "--self-test-disable", "--hwmon-disable", "--quiet",
            ]
            if gpu_only:
                cmd.extend(["-D", "2"])
            if enable_opt:
                cmd.append("-O")
            if use_force:
                cmd.append("--force")

            if atype == "straight":
                cmd.extend(["-a", "0", hash_file, wl_to_use])
                for r_path in attack_spec.get("rules", []):
                    cmd.extend(["-r", r_path])
            elif atype == "combinator":
                cmd.extend(["-a", "1", hash_file, wl_to_use, attack_spec["wordlist2"]])
                sep = attack_spec.get("sep")
                if sep:
                    cmd.extend(["-j", "".join(f"${ch}" for ch in sep)])
            elif atype == "mask":
                cmd.extend(["-a", "3", hash_file, attack_spec["mask"]])
            elif atype == "hybrid_post":
                cmd.extend(["-a", "6", hash_file, wl_to_use, attack_spec["mask"]])
            elif atype == "hybrid_pre":
                cmd.extend(["-a", "7", hash_file, attack_spec["mask"], wl_to_use])
            return cmd

        def _exec_hc(cmd):
            run_cmd = list(cmd)
            if "--status" not in run_cmd:
                run_cmd.extend(["--status", "--status-timer=2"])
            proc = subprocess.Popen(run_cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", bufsize=1)
            out_lines = []
            st_speed = st_prog = st_rec = ""
            showed_live = False
            try:
                for raw_ln in proc.stdout:
                    out_lines.append(raw_ln)
                    s_ln = raw_ln.strip()
                    if s_ln.startswith("Speed.#"):
                        st_speed = s_ln.split(":", 1)[1].strip().split("(")[0].strip()
                    elif s_ln.startswith("Progress"):
                        st_prog = s_ln.split(":", 1)[1].strip()
                    elif s_ln.startswith("Recovered"):
                        st_rec = s_ln.split(":", 1)[1].strip().split("Digests")[0].strip()
                    elif s_ln.startswith("Time.Estimated"):
                        p_eta = s_ln.split("(", 1)
                        st_eta = p_eta[1].rstrip(")") if len(p_eta) > 1 else s_ln.split(":", 1)[1].strip()
                        msg = f"    {C.DIM}[GPU] Hiz: {st_speed or '?'} | Ilerleme: {st_prog or '?'} | Kirilan: {st_rec or '0'} | ETA: {st_eta}{C.RESET}"
                        sys.stdout.write("\r\033[K" + msg[:120])
                        sys.stdout.flush()
                        showed_live = True
            except KeyboardInterrupt:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except Exception:
                    proc.kill()
                if showed_live:
                    sys.stdout.write("\r\033[K")
                    sys.stdout.flush()
                raise
            proc.wait()
            if showed_live:
                sys.stdout.write("\r\033[K")
                sys.stdout.flush()
            return proc.returncode, "".join(out_lines)

        cur_force = getattr(args, "force", False)
        cur_gpu = prefer_gpu
        use_opt = not getattr(args, "no_opt", False)
        rc, err = _exec_hc(build_cmd(use_opt, cur_force, cur_gpu))
        if cur_gpu and rc not in (0, 1) and any(k in err for k in ("No devices found", "skipped", "Invalid device")):
            cur_gpu = False
            rc, err = _exec_hc(build_cmd(use_opt, cur_force, False))
        if use_opt and rc not in (0, 1) and any(k in err for k in ("Kernel", "Cannot convert", "max password length", "Integer overflow")):
            rc, err = _exec_hc(build_cmd(False, cur_force, cur_gpu))
        if (not cur_force) and rc not in (0, 1) and any(k in err for k in ("--force", "OpenCL", "Device #")):
            rc, err = _exec_hc(build_cmd(False, True, False))
        if rc not in (0, 1):
            err_hint = next((ln.strip() for ln in err.splitlines() if any(k in ln for k in ("Token length", "No hashes loaded", "Line-length", "Separator unmatched", "ERROR:"))), f"rc={rc}")
            hlog(f"    {C.YELLOW}[!][Batch GPU] Mod [{mode_id}] Hashcat uyarisi: {err_hint}{C.RESET}")

        found = {}
        show = subprocess.run(
            ["hashcat", "-m", str(mode_id), hash_file, "--show", "--quiet", "--potfile-path", active_pot],
            capture_output=True, text=True, errors="replace"
        )
        lower_lookup = {fh.lower(): fh for fh in unique_formatted}
        for line in show.stdout.splitlines():
            s = line.rstrip("\r\n")
            if ":" not in s:
                continue
            matched_fh = None
            pw = None
            for fh in unique_formatted:
                if s.startswith(fh + ":"):
                    matched_fh = fh
                    pw = s[len(fh) + 1:]
                    break
            if matched_fh is None:
                low_s = s.lower()
                for l_fh, orig_fh in lower_lookup.items():
                    if low_s.startswith(l_fh + ":"):
                        matched_fh = orig_fh
                        pw = s[len(l_fh) + 1:]
                        break
            if matched_fh is not None and pw is not None:
                for orig_h in formatted_map[matched_fh]:
                    found[orig_h] = pw
                if use_cache:
                    append_potfile(matched_fh, pw)

        if os.path.isfile(active_pot):
            for fh, orig_list in formatted_map.items():
                if any(o not in found for o in orig_list):
                    hit = lookup_potfile_fast(fh, active_pot)
                    if hit is not None:
                        for o in orig_list:
                            found[o] = hit
        return found
    finally:
        if os.path.exists(hash_file):
            os.unlink(hash_file)
        if cold_pot and os.path.exists(cold_pot):
            os.unlink(cold_pot)
