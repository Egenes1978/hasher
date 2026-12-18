from . import constants
"""
hasher.batch - Coklu-hedef Batch GPU motoru (O(1) toplu tarama, Faz 1-5 pipeline).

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

from .constants import BUILTIN_FAST_CANDIDATES, JOHN_PREFERRED_MODES, MODE_NAME_BY_ID, SLOW_MODES, SMART_CORPORATE_MASKS
from .ui import C, has_hashcat, hlog, print_crack_card
from .crypto import _LIBXCRYPT, _md4_bytes
from .potfile import append_potfile, lookup_potfile_fast
from .wordlists import build_top_slice_wordlist, load_wordlist_prefix_cached, resolve_wordlist
from .rules import find_best_base_rule, generate_mutation_rules
from .hash_parsing import analyze_context_cues, analyze_hash_structure, format_hash_for_mode, identify_hash
from .precheck import _build_username_candidates, _iter_fast_mutations, _match_candidates_for_mode
from .hashcat_engine import try_crack_batch
from .planner import process_single_task





# =====================================================================
# v1.6.0 BATCH GPU MOTORU + O(1) COKLU-HEDEF TARAMA + RED TEAM LOOPBACK
# =====================================================================
def _extract_loopback_roots(cracked_passwords):
    """Temiz kokleri (orn: Ortakoy) tam sifrelerden ONCE siralar."""
    stems = []
    fulls = []
    seen = set()

    def _add(target_list, w):
        if w and len(w) <= 64 and w not in seen:
            seen.add(w)
            target_list.append(w)

    for pw in cracked_passwords:
        if not pw:
            continue
        stem = re.sub(r"[\d!@#$%^&*?_.,+-]+$", "", pw)
        if len(stem) >= 3:
            _add(stems, stem)
            _add(stems, stem.capitalize())
            _add(stems, stem.lower())
        for tok in re.split(r"[\s._-]+", pw):
            clean = re.sub(r"[\d!@#$%^&*?]+$", "", tok)
            if len(clean) >= 3:
                _add(stems, clean)
                _add(stems, clean.capitalize())
                _add(stems, clean.lower())
        _add(fulls, pw)
        _add(fulls, pw.capitalize())
        _add(fulls, pw.lower())

    return stems + fulls


def _build_loopback_candidates(roots, exact_pws=None):
    """Genislik-oncelikli (breadth-first) geri besleme adaylari uretir."""
    out = []
    seen = set()

    def _push(w):
        if w and w not in seen:
            seen.add(w)
            out.append(w)

    for w in (exact_pws or []):
        _push(w)
    for r in roots:
        _push(r)
    corp_suffixes = (
        "2026!", "2025!", "2024!", "2026", "2025", "2024", "2023",
        "123!", "123", "1!", "!", "1", "@", "#", "01", "1234", "2027!",
    )
    for sf in corp_suffixes:
        for r in roots[:40]:
            _push(r + sf)
    for m_w in _batch_fast_muts(roots[:40]):
        _push(m_w)
    return out


def _batch_load_words(wl_path, cap):
    if "load_wordlist_prefix_cached" in globals():
        return load_wordlist_prefix_cached(wl_path, cap)
    out = []
    try:
        with open(wl_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                w = line.rstrip("\r\n")
                if w:
                    out.append(w)
                    if len(out) >= cap:
                        break
    except OSError:
        pass
    return out


def _batch_fast_muts(words):
    if "_iter_fast_mutations" in globals():
        yield from _iter_fast_mutations(words)
        return
    suffixes = ("!", "1", "123", "2024", "2025", "2026", "2025!", "2026!", "123!", "@", "#")
    for w in words:
        for base in (w, w.capitalize(), w.lower()):
            yield base
            for sf in suffixes:
                yield base + sf


def _batch_o1_sweep(tasks, task_metas, uncracked_indices, candidates, stage_label, use_cache, start_time):
    """Yuzlerce ham/hizli hash'i tek geciste O(1) sozluk eslestirmesiyle kirar."""
    by_mode = {}
    for ti in uncracked_indices:
        meta = task_metas[ti]
        if meta["stype"] not in (None, "mysql5"):
            continue
        h_val = tasks[ti]["hash"]
        try:
            tb = bytes.fromhex(h_val[1:]) if meta["stype"] == "mysql5" else bytes.fromhex(h_val)
        except ValueError:
            continue
        for m_id, m_name, _ in meta["modes"]:
            if m_id in (0, 100, 300, 600, 900, 1000, 1400, 1700, 2600, 4500, 17400, 17600, 31000):
                if m_id not in by_mode:
                    by_mode[m_id] = [m_name, {}]
                by_mode[m_id][1].setdefault(tb, []).append(ti)

    if not by_mode:
        return set()

    cracked_now = set()
    hash_fns = {
        0:     lambda b, w: hashlib.md5(b).digest(),
        100:   lambda b, w: hashlib.sha1(b).digest(),
        300:   lambda b, w: hashlib.sha1(hashlib.sha1(b).digest()).digest(),
        600:   lambda b, w: hashlib.blake2b(b, digest_size=64).digest(),
        900:   lambda b, w: _md4_bytes(b),
        1000:  lambda b, w: _md4_bytes(w.encode("utf-16le", errors="ignore")),
        1400:  lambda b, w: hashlib.sha256(b).digest(),
        1700:  lambda b, w: hashlib.sha512(b).digest(),
        2600:  lambda b, w: hashlib.md5(hashlib.md5(b).hexdigest().encode("ascii")).digest(),
        4500:  lambda b, w: hashlib.sha1(hashlib.sha1(b).hexdigest().encode("ascii")).digest(),
        17400: lambda b, w: hashlib.sha3_256(b).digest(),
        17600: lambda b, w: hashlib.sha3_512(b).digest(),
        31000: lambda b, w: hashlib.blake2s(b, digest_size=32).digest(),
    }

    for m_id, (m_name, target_map) in by_mode.items():
        fn = hash_fns.get(m_id)
        if not fn or not target_map:
            continue
        remaining = len(target_map)
        for w in candidates:
            if remaining <= 0:
                break
            b = w.encode("utf-8", errors="ignore")
            dig = fn(b, w)
            hit_indices = target_map.get(dig)
            if hit_indices:
                del target_map[dig]
                remaining -= 1
                elapsed = time.time() - start_time
                for ti in hit_indices:
                    if ti in cracked_now:
                        continue
                    cracked_now.add(ti)
                    h_val = tasks[ti]["hash"]
                    if use_cache:
                        append_potfile(format_hash_for_mode(h_val, m_id), w)
                    task_metas[ti]["cracked"] = {
                        "hash": h_val,
                        "username": tasks[ti].get("username"),
                        "source_file": tasks[ti].get("source_file"),
                        "mode_id": m_id,
                        "mode_name": m_name,
                        "password": w,
                        "stage": stage_label,
                        "elapsed_sec": round(elapsed, 3),
                    }
    return cracked_now


def _print_task_result_classic(idx, total, task, meta):
    hlog("=" * 60)
    hlog(f"{C.BOLD}[Gorev {idx}/{total}]{C.RESET}")
    if task.get("note"):
        hlog(f"{C.CYAN}[*]{C.RESET} Ayiklama : {C.YELLOW}{task['note']}{C.RESET}")
    hlog(f"{C.CYAN}[*]{C.RESET} Hash     : {C.BOLD}{task['hash']}{C.RESET}")
    info = meta["info"]
    len_desc = f"{info['raw_len'] * 4}-bit Hex" if info["is_hex"] else "Karma/ASCII"
    hlog(f"{C.CYAN}[*]{C.RESET} Uzunluk  : {info['raw_len']} karakter ({len_desc})")
    res = meta.get("cracked")
    if res:
        m_lbl = f"{res['mode_name']} (-m {res['mode_id']})" if res["mode_id"] >= 0 else res["mode_name"]
        print_crack_card(
            res["hash"], res["password"], m_lbl, res["stage"],
            res["elapsed_sec"], username=res.get("username"), source_file=res.get("source_file"),
        )


def run_batch_pipeline(tasks, default_wordlist, args, results_log):
    """
    Askeri Duzey Toplu Kirma Hatti (v1.6.1):
    1. O(1) Potfile + Tum Dump'tan Kullanici/Domain Hasadi
    2. O(1) Coklu-Hedef Python + Native C libxcrypt Paralel Supurme
    2B. Anlik Pre-GPU Red Team Loopback + Cross-Protocol Propagasyon
    3. Mod Bazli Gruplanmis Tek-Oturum GPU Batch Hashcat
    4. Post-GPU Red Team Loopback Geri Besleme
    """
    start_time = time.time()
    use_cache = not getattr(args, "no_cache", False)
    total = len(tasks)
    task_metas = []
    global_user_seeds = []
    seen_us = set()

    for task in tasks:
        h = task["hash"]
        cues = analyze_context_cues(task.get("context", ""))
        info = analyze_hash_structure(h)
        combined_pref = []
        seen_pm = set()
        for pm in (task.get("hint_modes", []) + cues["preferred_modes"]):
            if pm[0] not in seen_pm:
                seen_pm.add(pm[0])
                combined_pref.append(pm)
        effective_lock = (task.get("lock_mode", False) or cues["hard_lock_mode"]) and (not getattr(args, "all_modes", False))

        if getattr(args, "mode", None) is not None:
            modes = [(args.mode, MODE_NAME_BY_ID.get(args.mode, "Manuel Secilen Mod"), "Custom")]
        else:
            limit = 0 if getattr(args, "all_modes", False) else getattr(args, "max_modes", 5)
            modes = identify_hash(
                h, info, max_modes=limit,
                preferred_modes=combined_pref, hard_lock=effective_lock,
                use_all_modes=getattr(args, "all_modes", False),
            )

        has_special_ctx = bool(
            cues["url"] or cues["masks"] or cues["seed"] or cues["wordlist_hint"]
            or cues["mutation_priority"] or cues["combinator_hint"] or task.get("alt_salted")
        )
        task_metas.append({
            "info": info,
            "stype": info.get("salt_type"),
            "modes": modes,
            "cues": cues,
            "special": has_special_ctx,
            "cracked": None,
        })
        if task.get("username"):
            for cand in _build_username_candidates(task["username"]):
                if cand not in seen_us:
                    seen_us.add(cand)
                    global_user_seeds.append(cand)

    # Faz 1: O(1) Potfile Kontrolu
    if use_cache and os.path.isfile(constants.POTFILE):
        for i, task in enumerate(tasks):
            for m_id, m_name, _ in task_metas[i]["modes"]:
                hit = lookup_potfile_fast(format_hash_for_mode(task["hash"], m_id), constants.POTFILE)
                if hit is not None:
                    task_metas[i]["cracked"] = {
                        "hash": task["hash"], "username": task.get("username"),
                        "source_file": task.get("source_file"), "mode_id": m_id,
                        "mode_name": m_name, "password": hit,
                        "stage": "Potfile Onbellegi", "elapsed_sec": 0.0,
                    }
                    break

    def _uncracked():
        return [i for i in range(total) if task_metas[i]["cracked"] is None and task_metas[i]["modes"]]

    # Faz 2: O(1) Coklu-Hedef Python + Native C libxcrypt Supurme
    can_py = (
        not getattr(args, "no_py_fast", False)
        and not getattr(args, "mask", None)
        and not getattr(args, "combine", None)
        and not getattr(args, "hybrid", None)
        and not getattr(args, "hybrid_pre", None)
        and not getattr(args, "smart_mask", False)
    )
    batch_wl_exhausted = False
    slow_wl_exhausted = False
    if can_py and _uncracked():
        _batch_o1_sweep(tasks, task_metas, _uncracked(), [""], "Anlik Bos Parola Kontrolu", use_cache, start_time)
        _batch_o1_sweep(tasks, task_metas, _uncracked(), BUILTIN_FAST_CANDIDATES, "Dahili CTF / Varsayilan Parola Havuzu", use_cache, start_time)
        if global_user_seeds:
            _batch_o1_sweep(tasks, task_metas, _uncracked(), global_user_seeds, "Toplu Kullanici/Domain Hasadi", use_cache, start_time)

        wl_words = []
        if default_wordlist:
            wl_cap = 50000
            wl_words = _batch_load_words(default_wordlist, wl_cap)
            if wl_words:
                if len(wl_words) < wl_cap:
                    batch_wl_exhausted = True
                if len(wl_words) <= 1000:
                    slow_wl_exhausted = True
                _batch_o1_sweep(tasks, task_metas, _uncracked(), wl_words, f"Batch O(1) On-Tarama (Top-{max(1, len(wl_words)//1000)}K)", use_cache, start_time)
                if (not getattr(args, "fast", False)) and _uncracked():
                    _batch_o1_sweep(tasks, task_metas, _uncracked(), _batch_fast_muts(wl_words[:8000]), "Batch O(1) Python Mutasyon", use_cache, start_time)

        base_quick = [""] + list(BUILTIN_FAST_CANDIDATES) + global_user_seeds[:120] + wl_words[:1000]
        base_quick = list(dict.fromkeys(base_quick))
        for ti in _uncracked():
            meta = task_metas[ti]
            if meta["stype"] in (None, "mysql5") and meta["modes"][0][0] in (0, 100, 300, 600, 900, 1000, 1400, 1700, 2600, 4500, 17400, 17600, 31000):
                continue
            for m_id, m_name, _ in (meta["modes"][:4] if meta["stype"] == "hash:salt" else meta["modes"][:2]):
                hit = _match_candidates_for_mode(m_id, tasks[ti]["hash"], meta["stype"], base_quick)
                if hit is not None:
                    elapsed = time.time() - start_time
                    if use_cache:
                        append_potfile(format_hash_for_mode(tasks[ti]["hash"], m_id), hit)
                    lbl = "Native C libxcrypt" if _LIBXCRYPT.supports_hash(tasks[ti]["hash"]) else "Batch Kurumsal Cekirdek"
                    meta["cracked"] = {
                        "hash": tasks[ti]["hash"], "username": tasks[ti].get("username"),
                        "source_file": tasks[ti].get("source_file"), "mode_id": m_id,
                        "mode_name": m_name, "password": hit, "stage": lbl,
                        "elapsed_sec": round(elapsed, 3),
                    }
                    break

    def _run_gpu_groups(indices_pool, custom_wl=None, custom_rules=None, stage_prefix="Batch GPU"):
        groups = {}
        resolved_rules = getattr(args, "resolved_rules", None) or []
        for ti in indices_pool:
            meta = task_metas[ti]
            if meta["cracked"] is not None or meta["special"] or not meta["modes"]:
                continue
            p_mid, p_mname, _ = meta["modes"][0]
            if p_mid < 0 or p_mid in JOHN_PREFERRED_MODES:
                continue
            if (custom_wl is None and custom_rules is None and batch_wl_exhausted
                and getattr(args, "fast", False) and not resolved_rules and not getattr(args, "mutate", None)
                and p_mid in (0, 100, 300, 600, 900, 1000, 1400, 1700, 2600, 4500, 17400, 17600, 31000)
                and meta["stype"] in (None, "mysql5")):
                continue
            groups.setdefault((p_mid, p_mname), []).append(ti)

        for (m_id, m_name), idx_list in groups.items():
            uniq_hashes = list(dict.fromkeys(tasks[i]["hash"] for i in idx_list))
            if not uniq_hashes:
                continue
            if custom_wl is not None:
                attack_stages = [(f"{stage_prefix} ({os.path.basename(custom_wl)})", {"type": "straight", "wordlist": custom_wl, "rules": custom_rules or []})]
            elif getattr(args, "mask", None):
                attack_stages = [(f"{stage_prefix} Mask ({args.mask})", {"type": "mask", "mask": args.mask})]
            elif getattr(args, "smart_mask", False):
                attack_stages = [(f"{stage_prefix} {ml} ({mp})", {"type": "mask", "mask": mp}) for ml, mp in SMART_CORPORATE_MASKS]
            elif getattr(args, "combine", None):
                wl2 = resolve_wordlist(args.combine)
                attack_stages = [(f"{stage_prefix} Combinator", {"type": "combinator", "wordlist": default_wordlist, "wordlist2": wl2, "sep": getattr(args, "sep", "")})]
            elif getattr(args, "hybrid", None):
                attack_stages = [(f"{stage_prefix} Hybrid+Mask", {"type": "hybrid_post", "wordlist": default_wordlist, "mask": args.hybrid})]
            elif getattr(args, "hybrid_pre", None):
                attack_stages = [(f"{stage_prefix} Mask+Hybrid", {"type": "hybrid_pre", "wordlist": default_wordlist, "mask": args.hybrid_pre})]
            elif getattr(args, "mutate", None) or resolved_rules:
                rls = list(resolved_rules)
                if getattr(args, "mutate", None):
                    rp, _, _ = generate_mutation_rules(args.mutate)
                    rls.append(rp)
                attack_stages = [(f"{stage_prefix} Kural/Mutasyon", {"type": "straight", "wordlist": default_wordlist, "rules": rls})]
            elif getattr(args, "fast", False):
                attack_stages = [(f"{stage_prefix} Duz Wordlist", {"type": "straight", "wordlist": default_wordlist, "rules": []})]
            else:
                attack_stages = []
                already_plain = (
                    (batch_wl_exhausted and m_id in (0, 100, 300, 600, 900, 1000, 1400, 1700, 2600, 4500, 17400, 17600, 31000))
                    or (slow_wl_exhausted and m_id in (500, 1800, 7400) and _LIBXCRYPT.lib is not None)
                )
                if not already_plain:
                    if m_id in SLOW_MODES and not getattr(args, "deep", False):
                        slow_lim = 20000 if m_id in (3200, 8900, 9200, 10900, 12000, 13400, 16800, 22000) else 100000
                        slow_wl, _, _ = build_top_slice_wordlist(default_wordlist, limit=slow_lim)
                        lbl = f"Top-{slow_lim // 1000}K KDF" if slow_wl else "Duz Wordlist"
                        attack_stages.append((f"{stage_prefix} {lbl}", {"type": "straight", "wordlist": slow_wl or default_wordlist, "rules": []}))
                    else:
                        attack_stages.append((f"{stage_prefix} Duz Wordlist", {"type": "straight", "wordlist": default_wordlist, "rules": []}))
                if m_id not in SLOW_MODES or getattr(args, "deep", False):
                    hot_wl, _, _ = build_top_slice_wordlist(default_wordlist, limit=100000)
                    if hot_wl:
                        all_r, _, _ = generate_mutation_rules("all")
                        attack_stages.append((f"{stage_prefix} Hot-100K Mutasyon", {"type": "straight", "wordlist": hot_wl, "rules": [all_r]}))
                        best_rp, best_rn = find_best_base_rule()
                        if best_rp:
                            attack_stages.append((f"{stage_prefix} Hot-100K + {best_rn}", {"type": "straight", "wordlist": hot_wl, "rules": [best_rp]}))

            if not attack_stages:
                continue
            hlog(f"{C.MAGENTA}[>]{C.RESET} {C.BOLD}[{stage_prefix}] Mod [{m_id}] {m_name} -> {len(uniq_hashes)} benzersiz hash toplu taraniyor...{C.RESET}")
            for s_name, spec in attack_stages:
                still_hashes = list(dict.fromkeys(tasks[i]["hash"] for i in idx_list if task_metas[i]["cracked"] is None))
                if not still_hashes:
                    break
                found_map = try_crack_batch(still_hashes, m_id, spec, args, use_cache=use_cache)
                if found_map:
                    elapsed = time.time() - start_time
                    for i in idx_list:
                        if task_metas[i]["cracked"] is None and tasks[i]["hash"] in found_map:
                            task_metas[i]["cracked"] = {
                                "hash": tasks[i]["hash"], "username": tasks[i].get("username"),
                                "source_file": tasks[i].get("source_file"), "mode_id": m_id,
                                "mode_name": m_name, "password": found_map[tasks[i]["hash"]],
                                "stage": s_name, "elapsed_sec": round(elapsed, 3),
                            }

    def _run_loopback_wave(allow_gpu=False):
        if getattr(args, "no_loopback", False) or not _uncracked():
            return
        cracked_pws = [m["cracked"]["password"] for m in task_metas if m["cracked"] is not None]
        if not cracked_pws:
            return
        lb_roots = _extract_loopback_roots(cracked_pws)
        if not lb_roots:
            return
        lb_cands = _build_loopback_candidates(lb_roots, exact_pws=cracked_pws)
        newly_hit = _batch_o1_sweep(
            tasks, task_metas, _uncracked(), lb_cands,
            "Red Team Loopback (Geri Besleme)", use_cache, start_time
        )
        fresh_pws = [task_metas[i]["cracked"]["password"] for i in newly_hit if task_metas[i]["cracked"]]
        slow_cands = list(dict.fromkeys(cracked_pws + fresh_pws + lb_cands[:600]))
        for ti in _uncracked():
            meta = task_metas[ti]
            for m_id, m_name, _ in (meta["modes"][:4] if meta["stype"] == "hash:salt" else meta["modes"][:2]):
                hit = _match_candidates_for_mode(m_id, tasks[ti]["hash"], meta["stype"], slow_cands)
                if hit is not None:
                    elapsed = time.time() - start_time
                    if use_cache:
                        append_potfile(format_hash_for_mode(tasks[ti]["hash"], m_id), hit)
                    meta["cracked"] = {
                        "hash": tasks[ti]["hash"], "username": tasks[ti].get("username"),
                        "source_file": tasks[ti].get("source_file"), "mode_id": m_id,
                        "mode_name": m_name, "password": hit,
                        "stage": "Red Team Loopback (Geri Besleme)",
                        "elapsed_sec": round(elapsed, 3),
                    }
                    break
        if allow_gpu and _uncracked() and has_hashcat() and getattr(args, "engine", "auto") != "john":
            with tempfile.NamedTemporaryFile(mode="w", suffix=".loopback.txt", delete=False, encoding="utf-8") as lbf:
                lbf.write("\n".join(slow_cands[:800]) + "\n")
                lb_path = lbf.name
            try:
                all_r, _, _ = generate_mutation_rules("all")
                lb_gpu_targets = _uncracked() if getattr(args, "deep", False) else [ti for ti in _uncracked() if task_metas[ti]["modes"] and task_metas[ti]["modes"][0][0] not in SLOW_MODES]
                if lb_gpu_targets:
                    _run_gpu_groups(lb_gpu_targets, custom_wl=lb_path, custom_rules=[all_r], stage_prefix="Red Team Loopback GPU")
            finally:
                if os.path.exists(lb_path):
                    os.unlink(lb_path)

    # Faz 2B: Anlik Pre-GPU Loopback
    if can_py:
        _run_loopback_wave(allow_gpu=False)

    # Faz 3A: Hizli Modlar Tek-Oturum GPU Batch Hashcat
    if _uncracked() and has_hashcat() and getattr(args, "engine", "auto") != "john":
        fast_gpu_idxs = [ti for ti in _uncracked() if task_metas[ti]["modes"] and task_metas[ti]["modes"][0][0] not in SLOW_MODES]
        if fast_gpu_idxs:
            _run_gpu_groups(fast_gpu_idxs, stage_prefix="Batch GPU")
        # Faz 3B: Ara Loopback (Hizli GPU kirilanlariyla agir KDF hedeflerini anlik dusur)
        if _uncracked():
            _run_loopback_wave(allow_gpu=False)
        # Faz 3C: Kalan Agir KDF Modlari GPU Batch
        slow_gpu_idxs = [ti for ti in _uncracked() if task_metas[ti]["modes"] and task_metas[ti]["modes"][0][0] in SLOW_MODES]
        if slow_gpu_idxs:
            _run_gpu_groups(slow_gpu_idxs, stage_prefix="Batch GPU")

    # Faz 4: Post-GPU Red Team Loopback
    if _uncracked():
        _run_loopback_wave(allow_gpu=True)

    # Faz 5: Klasik v1.3.1 Cikti Raporlama & Kalanlarin Tamamlanmasi
    cracked_count = 0
    for idx, task in enumerate(tasks, 1):
        meta = task_metas[idx - 1]
        if meta["cracked"] is not None:
            _print_task_result_classic(idx, total, task, meta)
            results_log.append(meta["cracked"])
            cracked_count += 1
        elif meta["special"] or (meta["modes"] and (meta["modes"][0][0] < 0 or meta["modes"][0][0] in JOHN_PREFERRED_MODES or len(meta["modes"]) > 1 or meta["modes"][0][0] not in SLOW_MODES)):
            hlog("=" * 60)
            hlog(f"{C.BOLD}[Gorev {idx}/{total}]{C.RESET}")
            # Faz 5 Cift Tarama Fixi: Bu gorev "duz/varsayilan" senaryoda (ozel baglam yok,
            # tek aday mod, john-disi) Faz 3A/3C Batch GPU tarafindan zaten jenerik
            # asamalardan gecirildi. O asamalari tekrar taramak yerine process_single_task'a
            # bunu bildirip dogrudan Hybrid/Combinator ve sonraki asamalara atlatiyoruz.
            already_batch_scanned = (
                not meta["special"]
                and len(meta["modes"]) == 1
                and meta["modes"][0][0] >= 0
                and meta["modes"][0][0] not in JOHN_PREFERRED_MODES
                and has_hashcat()
                and getattr(args, "engine", "auto") != "john"
            )
            if process_single_task(task, default_wordlist, args, results_log, skip_batch_stages=already_batch_scanned):
                cracked_count += 1
        else:
            _print_task_result_classic(idx, total, task, meta)
            hlog(f"\n{C.RED}[-]{C.RESET} Tum asamalar denendi, eslesme bulunamadi.\n")

    return cracked_count
