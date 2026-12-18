from . import constants
"""
hasher.planner - Tek-gorev saldiri planlayicisi (build_smart_plan_for_task) ve calistiricisi.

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

from .constants import JOHN_PREFERRED_MODES, MODE_JTR_MAP, MODE_NAME_BY_ID, MODE_NOTE_MAP, RAW_FALLBACK_BY_LEN, SALTED_FALLBACK_BY_LEN, SLOW_MODES, SMART_CORPORATE_MASKS
from .ui import C, format_plain_display, has_hashcat, has_john, hlog, print_crack_card
from .crypto import _LAST_PY_EXHAUSTED
from .hardware import get_hardware_profile
from .potfile import lookup_potfile_fast
from .wordlists import build_seed_wordlist, build_top_slice_wordlist, resolve_wordlist, scrape_url_wordlist
from .rules import discover_all_system_rules, find_best_base_rule, generate_mutation_rules
from .john_engine import try_crack_john
from .hash_parsing import analyze_context_cues, analyze_hash_structure, filter_compatible_modes, format_hash_for_mode, identify_hash
from .precheck import python_fast_mask_precheck, python_fast_precheck
from .hashcat_engine import try_crack




def build_smart_plan_for_task(args, default_wordlist, cues, primary_mode_id, temp_files, has_secondary_modes=False, skip_batch_stages=False):
    is_slow_mode = (primary_mode_id in SLOW_MODES) and (not args.deep)
    # Faz 5 Cift Tarama Fixi: skip_batch_stages=True yalnizca Batch GPU'nun (Faz 3A/3C)
    # bu gorev icin ZATEN denedigi jenerik asamalari (Duz Wordlist/Yavas-Mod dilimi,
    # Hot-100K Tum Mutasyon, Hot-100K + sistem kural paketi) atlar; cagiran taraf bunu
    # yalnizca meta["special"] False ve has_secondary_modes False iken set eder, bu da
    # asagidaki erken baglam asamalarinin (mask/dinamik sozluk/combinator-ipucu/
    # mutation_priority) hicbirinin tetiklenmedigini garanti eder. Sonuc: bu gorev
    # dogrudan Hybrid/Combinator ve sonrasina gecer, stage'ler iki kez calismaz.
    skip_generic_batch_dupe = skip_batch_stages and not has_secondary_modes

    if args.mask:
        return default_wordlist, None, [{
            "name": f"Mask Saldirisi ({args.mask})",
            "spec": {
                "type": "mask",
                "mask": args.mask,
                "increment": args.increment,
                "inc_min": args.inc_min,
                "inc_max": args.inc_max,
            },
            "primary_only": False,
            "is_full_straight": False,
        }]

    if args.combine:
        wl2 = resolve_wordlist(args.combine)
        sep_note = f" | Ayirici: '{args.sep}'" if args.sep else ""
        return default_wordlist, None, [{
            "name": f"Combinator ({os.path.basename(default_wordlist)} + {os.path.basename(wl2)}{sep_note})",
            "spec": {
                "type": "combinator",
                "wordlist": default_wordlist,
                "wordlist2": wl2,
                "sep": args.sep,
            },
            "primary_only": False,
            "is_full_straight": False,
        }]

    if args.hybrid:
        return default_wordlist, None, [{
            "name": f"Hybrid Wordlist+Mask ({os.path.basename(default_wordlist)} + {args.hybrid})",
            "spec": {
                "type": "hybrid_post",
                "wordlist": default_wordlist,
                "mask": args.hybrid,
                "increment": args.increment,
            },
            "primary_only": False,
            "is_full_straight": False,
        }]

    if args.hybrid_pre:
        return default_wordlist, None, [{
            "name": f"Hybrid Mask+Wordlist ({args.hybrid_pre} + {os.path.basename(default_wordlist)})",
            "spec": {
                "type": "hybrid_pre",
                "wordlist": default_wordlist,
                "mask": args.hybrid_pre,
                "increment": args.increment,
            },
            "primary_only": False,
            "is_full_straight": False,
        }]

    base_wl = default_wordlist
    if not args.wordlist and cues["wordlist_hint"]:
        base_wl = cues["wordlist_hint"]

    dynamic_wl = None
    explicit_dynamic = False

    if args.seed:
        dynamic_wl, cnt = build_seed_wordlist(args.seed)
        temp_files.append(dynamic_wl)
        explicit_dynamic = True
        hlog(f"{C.CYAN}[*]{C.RESET} Dinamik Seed Sozlugu: {C.BOLD}{cnt}{C.RESET} temel varyasyon uretildi.")
    elif args.scrape:
        dynamic_wl, cnt = scrape_url_wordlist(args.scrape, min_len=args.min_len)
        if dynamic_wl:
            temp_files.append(dynamic_wl)
            explicit_dynamic = True
            hlog(f"{C.CYAN}[*]{C.RESET} Web Kaziyici ({args.scrape}): {C.BOLD}{cnt}{C.RESET} kelime cikarildi.")
    elif getattr(args, "auto_seed", None):
        dynamic_wl, cnt = build_seed_wordlist(args.auto_seed)
        temp_files.append(dynamic_wl)
        hlog(f"{C.CYAN}[*]{C.RESET} Otomatik Kelime/Seed Sozlugu ('{args.auto_seed}'): {C.BOLD}{cnt}{C.RESET} varyasyon uretildi.")
    elif cues["url"]:
        dynamic_wl, cnt = scrape_url_wordlist(cues["url"], min_len=args.min_len)
        if dynamic_wl:
            temp_files.append(dynamic_wl)
            hlog(f"{C.CYAN}[*]{C.RESET} Otomatik Web Kazima ({cues['url']}): {C.BOLD}{cnt}{C.RESET} kelime cikarildi.")
    elif cues["seed"]:
        dynamic_wl, cnt = build_seed_wordlist(cues["seed"])
        temp_files.append(dynamic_wl)
        hlog(f"{C.CYAN}[*]{C.RESET} Otomatik Seed Sozlugu ('{cues['seed']}'): {C.BOLD}{cnt}{C.RESET} varyasyon uretildi.")

    active_wl = dynamic_wl if explicit_dynamic else base_wl

    if args.mutate or args.resolved_rules:
        rules = list(args.resolved_rules)
        if args.mutate:
            r_path, _, _ = generate_mutation_rules(args.mutate)
            rules.append(r_path)
        return active_wl, dynamic_wl, [{
            "name": f"Ozel Kural/Mutasyon Saldirisi ({args.mutate or 'harici rule'})",
            "spec": {"type": "straight", "wordlist": active_wl, "rules": rules},
            "primary_only": False,
            "is_full_straight": False,
        }]

    if getattr(args, "smart_mask", False):
        return active_wl, dynamic_wl, [{
            "name": f"Akilli Kurumsal Maske ({m_lbl}: {m_pat})",
            "spec": {"type": "mask", "mask": m_pat, "increment": False},
            "primary_only": True,
            "is_full_straight": False,
        } for m_lbl, m_pat in SMART_CORPORATE_MASKS]

    if args.fast:
        return active_wl, dynamic_wl, [{
            "name": "Hizli Tek Gecis: Duz Wordlist (-a 0)",
            "spec": {"type": "straight", "wordlist": active_wl, "rules": []},
            "primary_only": False,
            "is_full_straight": True,
        }]

    stages = []
    hw = get_hardware_profile()
    has_gpu = hw.get("has_gpu", False)

    top_1m, top_1m_cnt, _ = (None, 0, False)
    if active_wl and not explicit_dynamic:
        top_1m, top_1m_cnt, _ = build_top_slice_wordlist(active_wl, limit=1000000)

    mut_wl = active_wl
    mut_scope = "Tam Liste"
    if not args.deep and not explicit_dynamic and top_1m and top_1m_cnt >= 1000000:
        mut_wl = top_1m
        mut_scope = "Top-1M"

    # 1. Baglam maskeleri (PIN / telefon)
    for m_str in cues["masks"]:
        is_generic_pin = cues["generic_pin"] and (m_str == "?d?d?d?d?d?d")
        stages.append({
            "name": f"Baglam Mask Saldirisi ({m_str})",
            "spec": {
                "type": "mask",
                "mask": m_str,
                "increment": is_generic_pin,
                "inc_min": 4 if is_generic_pin else None,
                "inc_max": 6 if is_generic_pin else None,
            },
            "primary_only": True,
            "is_full_straight": False,
        })

    # 2. Dinamik sozluk (seed / web kazima) -> Duz + Tam CTF Mutasyon
    if dynamic_wl:
        all_dyn_rule, _, _ = generate_mutation_rules("all")
        stages.append({
            "name": "Hedef Sozluk (Duz + Tam CTF Mutasyonlari)",
            "spec": {"type": "straight", "wordlist": dynamic_wl, "rules": [all_dyn_rule]},
            "primary_only": True,
            "is_full_straight": False,
        })

    # 3. Combinator ipucu varsa one al
    comb_limit = 5000 if cues["combinator_hint"] else 2500
    top_slice, slice_cnt, _ = build_top_slice_wordlist(active_wl, limit=comb_limit, max_word_len=16)
    if cues["combinator_hint"] and top_slice and not is_slow_mode:
        stages.append({
            "name": f"Oncelikli Combinator (ilk {slice_cnt} kelime - bitisik)",
            "spec": {"type": "combinator", "wordlist": top_slice, "wordlist2": top_slice, "sep": None},
            "primary_only": True,
            "is_full_straight": False,
        })
        stages.append({
            "name": f"Oncelikli Combinator (ilk {slice_cnt} kelime - '-' ayiricili)",
            "spec": {"type": "combinator", "wordlist": top_slice, "wordlist2": top_slice, "sep": "-"},
            "primary_only": True,
            "is_full_straight": False,
        })

    # 4. AKILLI COKLU-MOD SUPURME (F3 darbozagini 23s -> 4s cozer!)
    # Birden fazla aday mod varsa once TUM modlarda hizli Top-1M tara, sonra tam 14.3M listeye gec.
    if has_secondary_modes and top_1m and top_1m_cnt >= 1000000 and not is_slow_mode and not explicit_dynamic:
        stages.append({
            "name": f"Hizli Coklu-Mod Tarama (Top-1M / {os.path.basename(active_wl)})",
            "spec": {"type": "straight", "wordlist": top_1m, "rules": []},
            "primary_only": False,
            "is_full_straight": False,
        })
        if cues["mutation_priority"]:
            prio_rule, r_cnt, _ = generate_mutation_rules(cues["mutation_priority"])
            stages.append({
                "name": f"{mut_scope} Baglam Saldirisi: {cues['mutation_label']} ({r_cnt} kural)",
                "spec": {"type": "straight", "wordlist": mut_wl, "rules": [prio_rule]},
                "primary_only": True,
                "is_full_straight": False,
            })
        stages.append({
            "name": f"Tam Wordlist ({os.path.basename(active_wl)})",
            "spec": {"type": "straight", "wordlist": active_wl, "rules": []},
            "primary_only": True,
            "is_full_straight": False,
        })
    elif not skip_generic_batch_dupe:
        if is_slow_mode and active_wl and not explicit_dynamic:
            s10k, s10k_cnt, _ = build_top_slice_wordlist(active_wl, limit=10000)
            if s10k and s10k_cnt >= 1000:
                stages.append({
                    "name": f"Yavas-Mod Hizli Dilim (Top-{s10k_cnt // 1000}K / {os.path.basename(active_wl)})",
                    "spec": {"type": "straight", "wordlist": s10k, "rules": []},
                    "primary_only": False,
                    "is_full_straight": False,
                })
            s100k, s100k_cnt, _ = build_top_slice_wordlist(active_wl, limit=100000)
            if s100k and s100k_cnt >= 10000:
                stages.append({
                    "name": f"Yavas-Mod Orta Dilim (Top-{s100k_cnt // 1000}K / {os.path.basename(active_wl)})",
                    "spec": {"type": "straight", "wordlist": s100k, "rules": []},
                    "primary_only": False,
                    "is_full_straight": False,
                })
        stages.append({
            "name": f"Duz Wordlist ({os.path.basename(active_wl)})",
            "spec": {"type": "straight", "wordlist": active_wl, "rules": []},
            "primary_only": False,
            "is_full_straight": True,
        })
        if explicit_dynamic and base_wl and base_wl != active_wl:
            # Explicit seed/scrape tutmazsa kullaniciyi yari yolda birakma, ana listeye otomatik dus!
            stages.append({
                "name": f"Yedek Duz Wordlist ({os.path.basename(base_wl)})",
                "spec": {"type": "straight", "wordlist": base_wl, "rules": []},
                "primary_only": True,
                "is_full_straight": False,
            })

    best_rule_path, best_rule_name = find_best_base_rule()

    if is_slow_mode:
        hot_10k, h10_cnt, _ = build_top_slice_wordlist(active_wl, limit=10000)
        if hot_10k and not explicit_dynamic:
            if best_rule_path:
                stages.append({
                    "name": f"Hizli Yavas-Mod Blitz: Hot-{h10_cnt // 1000}K + {best_rule_name}",
                    "spec": {"type": "straight", "wordlist": hot_10k, "rules": [best_rule_path]},
                    "primary_only": True,
                    "is_full_straight": False,
                })
            else:
                lite_rule, lite_cnt, _ = generate_mutation_rules("case,reverse")
                stages.append({
                    "name": f"Hizli Yavas-Mod Blitz: Hot-{h10_cnt // 1000}K ({lite_cnt} kural)",
                    "spec": {"type": "straight", "wordlist": hot_10k, "rules": [lite_rule]},
                    "primary_only": True,
                    "is_full_straight": False,
                })
        return active_wl, dynamic_wl, stages

    hot_100k, hot_cnt, _ = build_top_slice_wordlist(active_wl, limit=100000)
    all_rule, all_cnt, _ = generate_mutation_rules("all")
    if hot_100k and not explicit_dynamic and not skip_generic_batch_dupe:
        hot_label = f"Hot-{hot_cnt // 1000}K" if hot_cnt >= 1000 else f"Hot-{hot_cnt}"
        stages.append({
            "name": f"{hot_label} Blitz: Tum CTF Mutasyonlari & Tam Leet ({all_cnt} kural)",
            "spec": {"type": "straight", "wordlist": hot_100k, "rules": [all_rule]},
            "primary_only": True,
            "is_full_straight": False,
        })

    if cues["mutation_priority"] and not (has_secondary_modes and top_1m and top_1m_cnt >= 1000000):
        prio_rule, r_cnt, _ = generate_mutation_rules(cues["mutation_priority"])
        stages.append({
            "name": f"{mut_scope} Baglam Saldirisi: {cues['mutation_label']} ({r_cnt} kural)",
            "spec": {"type": "straight", "wordlist": mut_wl, "rules": [prio_rule]},
            "primary_only": True,
            "is_full_straight": False,
        })

    if best_rule_path and not skip_generic_batch_dupe:
        stages.append({
            "name": f"{mut_scope} Sistem Kural Paketi ({best_rule_name})",
            "spec": {"type": "straight", "wordlist": mut_wl, "rules": [best_rule_path]},
            "primary_only": True,
            "is_full_straight": False,
        })
    if best_rule_path and has_secondary_modes and hot_100k and not explicit_dynamic:
        stages.append({
            "name": f"Ikincil Aday Modlar Kural Taramasi (Hot-100K + {best_rule_name})",
            "spec": {"type": "straight", "wordlist": hot_100k, "rules": [best_rule_path]},
            "primary_only": False,
            "secondary_only": True,
            "is_full_straight": False,
        })

    # Hybrid Wordlist+Mask (-a 6)
    hyb_25k, hyb_cnt, _ = build_top_slice_wordlist(active_wl, limit=25000, max_word_len=14)
    if hyb_25k and not explicit_dynamic:
        stages.append({
            "name": f"Hybrid Wordlist+Mask (ilk {hyb_cnt // 1000}K + ?d?d?d?d)",
            "spec": {"type": "hybrid_post", "wordlist": hyb_25k, "mask": "?d?d?d?d", "increment": False},
            "primary_only": True,
            "is_full_straight": False,
        })
        stages.append({
            "name": f"Hybrid Wordlist+Mask (ilk {hyb_cnt // 1000}K + ?d?d?s)",
            "spec": {"type": "hybrid_post", "wordlist": hyb_25k, "mask": "?d?d?s", "increment": False},
            "primary_only": True,
            "is_full_straight": False,
        })

    if top_slice and not cues["combinator_hint"]:
        stages.append({
            "name": f"Hizli 2-Kelime Combinator (ilk {slice_cnt} kelime - bitisik)",
            "spec": {"type": "combinator", "wordlist": top_slice, "wordlist2": top_slice, "sep": None},
            "primary_only": True,
            "is_full_straight": False,
        })
        stages.append({
            "name": f"Hizli 2-Kelime Combinator (ilk {slice_cnt} kelime - '-' ayiricili)",
            "spec": {"type": "combinator", "wordlist": top_slice, "wordlist2": top_slice, "sep": "-"},
            "primary_only": True,
            "is_full_straight": False,
        })

    if not cues["mutation_priority"]:
        core_rule, core_cnt, _ = generate_mutation_rules("reverse,repeat,case,leet,chained")
        stages.append({
            "name": f"{mut_scope} Yapisal Mutasyonlar (reverse/repeat/case/leet - {core_cnt} kural)",
            "spec": {"type": "straight", "wordlist": mut_wl, "rules": [core_rule]},
            "primary_only": True,
            "is_full_straight": False,
        })

    if args.deep or primary_mode_id in (0, 100, 900, 1000, 1400):
        border_rule, border_cnt, _ = generate_mutation_rules("border")
        stages.append({
            "name": f"{mut_scope} Border Mutasyonlari (rakam/yil/sembol ekleme - {border_cnt} kural)",
            "spec": {"type": "straight", "wordlist": mut_wl, "rules": [border_rule]},
            "primary_only": True,
            "is_full_straight": False,
        })

    # Donanima gore otomatik agir kural paketi yukseltmesi (d3ad0ne / OneRuleToRuleThemAll)
    sys_rules = discover_all_system_rules()
    if args.deep:
        for heavy_name in ("rockyou-30000.rule", "d3ad0ne.rule", "OneRuleToRuleThemAll.rule"):
            if heavy_name in sys_rules:
                stages.append({
                    "name": f"Derin Sistem Kural Paketi ({heavy_name})",
                    "spec": {"type": "straight", "wordlist": mut_wl, "rules": [sys_rules[heavy_name]]},
                    "primary_only": True,
                    "is_full_straight": False,
                })
    elif primary_mode_id in (0, 100, 900, 1000, 1400) and not explicit_dynamic:
        heavy_lim = 100000 if has_gpu else 10000
        heavy_slice, heavy_cnt, _ = build_top_slice_wordlist(active_wl, limit=heavy_lim)
        if heavy_slice:
            for heavy_name in ("d3ad0ne.rule", "OneRuleToRuleThemAll.rule"):
                if heavy_name in sys_rules:
                    stages.append({
                        "name": f"Otomatik Yukseltme: Hot-{heavy_cnt // 1000}K + {heavy_name}",
                        "spec": {"type": "straight", "wordlist": heavy_slice, "rules": [sys_rules[heavy_name]]},
                        "primary_only": True,
                        "is_full_straight": False,
                    })

    return active_wl, dynamic_wl, stages


def try_alt_salted_fallback(alt_salted_hash, active_wl, args, start_time, use_cache, results_log):
    raw_part = alt_salted_hash.split(":", 1)[0]
    salted_modes = SALTED_FALLBACK_BY_LEN.get(len(raw_part), [])
    if not salted_modes:
        return False

    hlog(f"{C.MAGENTA}[>]{C.RESET} {C.BOLD}[Tuzlu Eslesme Modu] salt:hash ({alt_salted_hash.split(':', 1)[1]}){C.RESET}")

    if not args.no_py_fast:
        alt_info = analyze_hash_structure(alt_salted_hash)
        py_hit = python_fast_precheck(alt_salted_hash, alt_info, salted_modes[:4], [active_wl], use_cache=use_cache)
        if py_hit:
            m_id, m_name, plain, stage_lbl = py_hit
            elapsed = time.time() - start_time
            hlog(f"\n{C.GREEN}{C.BOLD}[+] HASH KIRILDI!{C.RESET}{C.DIM} ({elapsed:.3f} sn - Anlik Python Motoru){C.RESET}")
            hlog(f"    {C.BOLD}Asama :{C.RESET} Tuzlu Eslesme ({stage_lbl})")
            hlog(f"    {C.BOLD}Mod   :{C.RESET} {m_id} - {m_name}")
            hlog(f"    {C.BOLD}Sifre :{C.RESET} {C.GREEN}{C.BOLD}{format_plain_display(plain)}{C.RESET}\n")
            results_log.append({
                "hash": alt_salted_hash, "mode_id": m_id, "mode_name": m_name,
                "password": plain, "stage": f"Tuzlu Eslesme ({stage_lbl})", "elapsed_sec": round(elapsed, 3)
            })
            return True

    top_1m, _, _ = build_top_slice_wordlist(active_wl, limit=1000000)
    wl_for_salted = top_1m or active_wl
    hot_100k, _, _ = build_top_slice_wordlist(active_wl, limit=100000)
    all_rule, _, _ = generate_mutation_rules("all")

    for idx, (mode_id, name, category) in enumerate(salted_modes[:4], 1):
        hlog(f"  {C.DIM}[{idx}/4]{C.RESET} Deneniyor: {C.BLUE}[{mode_id}]{C.RESET} {name} {C.DIM}({category}){C.RESET}")
        plain, from_cache, _, _ = try_crack(
            alt_salted_hash,
            mode_id,
            {"type": "straight", "wordlist": wl_for_salted, "rules": []},
            force=args.force,
            use_opt=(not args.no_opt),
            check_cache=use_cache,
            cpu_only=args.cpu,
        )
        if plain is not None:
            elapsed = time.time() - start_time
            source_note = " (Potfile onbellegi)" if from_cache else f" ({elapsed:.2f} sn)"
            hlog(f"\n{C.GREEN}{C.BOLD}[+] HASH KIRILDI!{C.RESET}{C.DIM}{source_note}{C.RESET}")
            hlog(f"    {C.BOLD}Asama :{C.RESET} Tuzlu Eslesme (salt:hash)")
            hlog(f"    {C.BOLD}Mod   :{C.RESET} {mode_id} - {name}")
            hlog(f"    {C.BOLD}Sifre :{C.RESET} {C.GREEN}{C.BOLD}{format_plain_display(plain)}{C.RESET}\n")
            results_log.append({
                "hash": alt_salted_hash, "mode_id": mode_id, "mode_name": name,
                "password": plain, "stage": "Tuzlu Eslesme (salt:hash)", "elapsed_sec": round(elapsed, 3)
            })
            return True

    if hot_100k:
        for mode_id, name, category in salted_modes[:2]:
            plain, _, _, _ = try_crack(
                alt_salted_hash,
                mode_id,
                {"type": "straight", "wordlist": hot_100k, "rules": [all_rule]},
                force=args.force,
                use_opt=(not args.no_opt),
                check_cache=False,
                cpu_only=args.cpu,
            )
            if plain is not None:
                elapsed = time.time() - start_time
                hlog(f"\n{C.GREEN}{C.BOLD}[+] HASH KIRILDI!{C.RESET}{C.DIM} ({elapsed:.2f} sn){C.RESET}")
                hlog(f"    {C.BOLD}Asama :{C.RESET} Tuzlu Eslesme + Hot-100K Mutasyon")
                hlog(f"    {C.BOLD}Mod   :{C.RESET} {mode_id} - {name}")
                hlog(f"    {C.BOLD}Sifre :{C.RESET} {C.GREEN}{C.BOLD}{format_plain_display(plain)}{C.RESET}\n")
                results_log.append({
                    "hash": alt_salted_hash, "mode_id": mode_id, "mode_name": name,
                    "password": plain, "stage": "Tuzlu Eslesme + Hot-100K Mutasyon", "elapsed_sec": round(elapsed, 3)
                })
                return True

    return False


def _try_john_pipeline(hash_value, mode_id, mode_name, active_wl, args, use_cache, start_time, results_log, username, source_file, status):
    if not has_john():
        return False
    jtr_fmt = MODE_JTR_MAP.get(mode_id)
    if jtr_fmt == "-":
        jtr_fmt = None

    plain, from_cache, err = try_crack_john(
        hash_value, jtr_format=jtr_fmt, wordlist=active_wl,
        use_rules=False, check_cache=use_cache, status=status,
    )
    if plain is not None:
        elapsed = time.time() - start_time
        if status:
            status.clear()
        mode_lbl = f"{mode_name} (-m {mode_id})" if mode_id >= 0 else mode_name
        lbl = "John Potfile" if from_cache else "John the Ripper"
        print_crack_card(hash_value, plain, mode_lbl, lbl, elapsed, username=username, source_file=source_file)
        results_log.append({
            "hash": hash_value, "username": username, "source_file": source_file,
            "mode_id": mode_id, "mode_name": mode_name, "password": plain,
            "stage": lbl, "elapsed_sec": round(elapsed, 3),
        })
        return True
    if err:
        return False

    if not args.fast and active_wl:
        wl_rules = active_wl
        tmp_slice = None
        if not args.deep and "build_top_slice_wordlist" in globals():
            sl_path, _, sl_tmp = build_top_slice_wordlist(active_wl, limit=100000)
            if sl_path:
                wl_rules = sl_path
                if sl_tmp:
                    tmp_slice = sl_path
        try:
            plain, _, _ = try_crack_john(
                hash_value, jtr_format=jtr_fmt, wordlist=wl_rules,
                use_rules=True, check_cache=False, status=status,
            )
        finally:
            if tmp_slice and os.path.exists(tmp_slice):
                os.unlink(tmp_slice)
        if plain is not None:
            elapsed = time.time() - start_time
            if status:
                status.clear()
            mode_lbl = f"{mode_name} (-m {mode_id})" if mode_id >= 0 else mode_name
            print_crack_card(hash_value, plain, mode_lbl, "John the Ripper (+rules)", elapsed, username=username, source_file=source_file)
            results_log.append({
                "hash": hash_value, "username": username, "source_file": source_file,
                "mode_id": mode_id, "mode_name": mode_name, "password": plain,
                "stage": "John the Ripper (+rules)", "elapsed_sec": round(elapsed, 3),
            })
            return True
    return False


def process_single_task(task, default_wordlist, args, results_log, skip_batch_stages=False):
    hash_value = task["hash"]
    alt_salted = task["alt_salted"]
    extract_note = task["note"]
    context_text = task["context"]
    username = task.get("username")
    source_file = task.get("source_file")
    task_hint_modes = task.get("hint_modes", [])
    task_lock_mode = task.get("lock_mode", False)

    if re.match(r"^[1256aby]\d{0,2}\$", hash_value) or len(hash_value) < 8:
        hlog(f"{C.YELLOW}[uyari]{C.RESET} Hash icindeki '$' karakterleri terminal tarafindan silinmis olabilir.")
        hlog(f"        Cift tirnak (\") yerine tek tirnak (') kullanin veya direkt 'hasher' yazip yapistirin.\n")

    cues = analyze_context_cues(context_text)
    info = analyze_hash_structure(hash_value)

    combined_pref = []
    seen_pm = set()
    for pm in (task_hint_modes + cues["preferred_modes"]):
        if pm[0] not in seen_pm:
            seen_pm.add(pm[0])
            combined_pref.append(pm)

    effective_lock = (task_lock_mode or cues["hard_lock_mode"]) and (not args.all_modes)

    if args.mode is not None:
        modes = [(args.mode, MODE_NAME_BY_ID.get(args.mode, "Manuel Secilen Mod"), "Custom")]
    else:
        limit = 0 if args.all_modes else args.max_modes
        modes = identify_hash(
            hash_value, info, max_modes=limit,
            preferred_modes=combined_pref,
            hard_lock=effective_lock,
            use_all_modes=args.all_modes,
        )

    valid_pref = filter_compatible_modes(combined_pref, hash_value, info)
    if valid_pref:
        if len(valid_pref) == 1:
            lock_tag = " [KILITLI]" if effective_lock else ""
            cues["summary"].insert(0, f"Algoritma onceligi: {valid_pref[0][1]} (-m {valid_pref[0][0]}){lock_tag}")
        else:
            all_names = ", ".join(f"{m[1]} ({m[0]})" for m in valid_pref)
            cues["summary"].insert(0, f"Algoritma siralamasi: {all_names}")

    if context_text:
        hlog(f"{C.MAGENTA}[*]{C.RESET} Baglam   : {C.BOLD}{context_text}{C.RESET}")
    for s_line in cues["summary"]:
        hlog(f"{C.MAGENTA}[+]{C.RESET} Algilanan: {C.YELLOW}{s_line}{C.RESET}")
    if extract_note:
        hlog(f"{C.CYAN}[*]{C.RESET} Ayiklama : {C.YELLOW}{extract_note}{C.RESET}")

    hlog(f"{C.CYAN}[*]{C.RESET} Hash     : {C.BOLD}{hash_value}{C.RESET}")
    len_desc = f"{info['raw_len'] * 4}-bit Hex" if info["is_hex"] else "Karma/ASCII"
    hlog(f"{C.CYAN}[*]{C.RESET} Uzunluk  : {info['raw_len']} karakter ({len_desc})")

    stype = info.get("salt_type")
    if info["salted"]:
        if stype == "hash:salt":
            hlog(f"{C.CYAN}[*]{C.RESET} Yapi     : {C.YELLOW}Salted (hash:salt | Ham: {info['raw_len']} karakter, Salt: {info['salt_len']} karakter){C.RESET}")
        elif stype == "jwt":
            hlog(f"{C.CYAN}[*]{C.RESET} Yapi     : {C.YELLOW}JWT Token (HS256/HS384/HS512 Imza Dogrulama){C.RESET}")
        elif stype in ("netntlmv1", "netntlmv2"):
            hlog(f"{C.CYAN}[*]{C.RESET} Yapi     : {C.YELLOW}Active Directory Challenge/Response ({stype.upper()}){C.RESET}")
        elif stype == "ldap_ssha":
            hlog(f"{C.CYAN}[*]{C.RESET} Yapi     : {C.YELLOW}LDAP Salted SHA1 ({{SSHA}}){C.RESET}")
        else:
            hlog(f"{C.CYAN}[*]{C.RESET} Yapi     : {C.YELLOW}Salted (Kendinden Saltli / Modular Crypt){C.RESET}")
    else:
        if stype == "mysql5":
            hlog(f"{C.CYAN}[*]{C.RESET} Yapi     : {C.YELLOW}MySQL 4.1/5 Double-SHA1 (*<40-hex>){C.RESET}")
        elif stype == "ldap_sha":
            hlog(f"{C.CYAN}[*]{C.RESET} Yapi     : {C.YELLOW}LDAP Base64 SHA1 ({{SHA}}){C.RESET}")
        else:
            hlog(f"{C.CYAN}[*]{C.RESET} Yapi     : Ham (Saltsiz)")

    if info.get("is_hex") and not info.get("salted") and not info.get("salt_type") and not effective_lock:
        modes = filter_compatible_modes(modes, hash_value, info)
        existing_ids = {m[0] for m in modes}
        for cand in RAW_FALLBACK_BY_LEN.get(info["raw_len"], []):
            if cand[0] not in existing_ids:
                modes.append(cand)
                existing_ids.add(cand[0])

    if args.identify_only:
        if not modes:
            bits_txt = f" / {info['raw_len'] * 4}-bit" if info.get("is_hex") else ""
            hlog(f"\n{C.RED}[!] Taninmayan hash formati ({info['raw_len']} karakter{bits_txt}).{C.RESET}")
            hlog(f"{C.YELLOW}[!] Yanlis varsayilan (MD5/SHA1) dususu yapilmadi. Alternatif kontrol: haiti veya nth{C.RESET}\n")
            return False
        hlog(f"\n{C.BOLD}[*] Olasi Hash Formatlari / Modlari ({len(modes)} adet):{C.RESET}")
        for m_id, name, cat in modes:
            jtr_name = MODE_JTR_MAP.get(m_id, "-")
            note = MODE_NOTE_MAP.get(m_id, "")
            note_str = f" {C.YELLOW}<-- {note}{C.RESET}" if note else ""
            m_disp = f"[{m_id:>5}]" if m_id >= 0 else "[ John]"
            hlog(f"  {C.GREEN}{m_disp}{C.RESET} {name:<32} {C.DIM}({cat:<20}) | JtR: {jtr_name:<15}{C.RESET}{note_str}")
        hlog()
        return True

    if not modes:
        bits_txt = f" / {info['raw_len'] * 4}-bit" if info.get("is_hex") else ""
        hlog(f"\n{C.RED}[!] Taninmayan hash formati ({info['raw_len']} karakter{bits_txt}). Otopilot iptal edildi.{C.RESET}")
        hlog(f"{C.YELLOW}[!] Yanlis modlarla kirma denenmedi. Manuel mod icin -m kullanin veya haiti/nth ile kontrol edin.{C.RESET}\n")
        return False

    primary_modes = modes if args.all_modes else modes[:1]
    secondary_modes = modes[1:] if (len(modes) > 1 and not args.all_modes) else []
    primary_mode_id, primary_mode_name, _ = modes[0]
    use_cache = not args.no_cache
    status = None  # Klasik v1.3.1 terminal ciktisi

    temp_files = []
    try:
        active_wl, dynamic_wl, stages = build_smart_plan_for_task(
            args, default_wordlist, cues, primary_mode_id, temp_files,
            has_secondary_modes=bool(secondary_modes),
            skip_batch_stages=skip_batch_stages,
        )
        if skip_batch_stages:
            hlog(f"{C.DIM}[*] Batch GPU'nun denedigi jenerik asamalar atlandi -> dogrudan Hybrid/Combinator ve sonrasina geciliyor.{C.RESET}")

        secondary_slice = None
        if len(modes) > 1 and active_wl and not args.deep:
            secondary_slice, _, _ = build_top_slice_wordlist(active_wl, limit=1000000)

        hw = get_hardware_profile()
        if args.cpu:
            hw_lbl = "CPU (--cpu zorlandi)"
        elif hw.get("has_gpu"):
            hw_lbl = f"{C.GREEN}GPU ({hw['gpus'][0]}){C.RESET}"
        elif hw.get("has_cpu"):
            hw_lbl = f"CPU ({hw['cpus'][0]})"
        else:
            hw_lbl = "Otomatik"

        if active_wl:
            hlog(f"{C.CYAN}[*]{C.RESET} Wordlist : {active_wl}")
        hlog(f"{C.CYAN}[*]{C.RESET} Motor    : {hw_lbl}")
        if len(modes) == 1:
            hlog(f"{C.CYAN}[*]{C.RESET} Mod      : [{modes[0][0]}] {modes[0][1]}")
        else:
            hlog(f"{C.CYAN}[*]{C.RESET} Modlar   : {len(modes)} aday mod (birincil: [{modes[0][0]}] {modes[0][1]})")
        if sys.stdin.isatty():
            hlog(f"{C.DIM}    (Tarama sirasinda otomatik durum guncellenir; anlik gormek icin Enter'a basin){C.RESET}\n")
        else:
            hlog()

        start_time = time.time()

        # 0. Potfile onbellegi (0-ms)
        if use_cache and os.path.isfile(constants.POTFILE):
            for m_id, m_name, _ in modes:
                fmt_h = format_hash_for_mode(hash_value, m_id)
                plain = lookup_potfile_fast(fmt_h, constants.POTFILE)
                if plain is not None:
                    mode_lbl = f"{m_name} (-m {m_id})" if m_id >= 0 else m_name
                    print_crack_card(hash_value, plain, mode_lbl, "Potfile Onbellegi", 0.0, username=username, source_file=source_file)
                    results_log.append({
                        "hash": hash_value, "username": username, "source_file": source_file,
                        "mode_id": m_id, "mode_name": m_name,
                        "password": plain, "stage": "Potfile Onbellegi", "elapsed_sec": 0.0
                    })
                    return True

        # 1A. Genel Anlik Python Mask Motoru
        if not args.no_py_fast and not args.increment:
            if args.mask:
                fast_masks = [args.mask]
            elif cues["generic_pin"]:
                fast_masks = ["?d?d?d?d", "?d?d?d?d?d"]
            else:
                fast_masks = cues["masks"]

            if fast_masks:
                mask_hit = python_fast_mask_precheck(hash_value, info, primary_modes, fast_masks, use_cache=use_cache)
                if mask_hit:
                    m_id, m_name, plain, used_mask = mask_hit
                    elapsed = time.time() - start_time
                    print_crack_card(hash_value, plain, f"{m_name} (-m {m_id})", f"Anlik Python Mask ({used_mask})", elapsed, username=username, source_file=source_file)
                    results_log.append({
                        "hash": hash_value, "mode_id": m_id, "mode_name": m_name,
                        "password": plain, "stage": f"Hizli Mask On-Tarama ({used_mask})", "elapsed_sec": round(elapsed, 3)
                    })
                    return True

        # 1B. Bos Parola + Dahili CTF Havuzu + Kullanici/Baglam Turevleri + Paralel PBKDF2 + Top-50K/100K + Python Mutasyon
        can_use_py_fast = (
            not args.no_py_fast
            and not args.mask
            and not args.combine
            and not args.hybrid
            and not args.hybrid_pre
            and not args.mutate
            and not args.resolved_rules
        )
        if can_use_py_fast:
            py_wls = [w for w in (dynamic_wl, active_wl) if w]
            py_hit = python_fast_precheck(
                hash_value, info, modes, py_wls,
                use_cache=use_cache,
                mutation_priority=cues["mutation_priority"],
                username=username,
                context_text=context_text,
            )
            if py_hit:
                m_id, m_name, plain, stage_lbl = py_hit
                elapsed = time.time() - start_time
                print_crack_card(hash_value, plain, f"{m_name} (-m {m_id})", stage_lbl, elapsed, username=username, source_file=source_file)
                results_log.append({
                    "hash": hash_value, "mode_id": m_id, "mode_name": m_name,
                    "password": plain, "stage": stage_lbl, "elapsed_sec": round(elapsed, 3)
                })
                return True

        if alt_salted and cues["prefer_salted"] and active_wl:
            if try_alt_salted_fallback(alt_salted, active_wl, args, start_time, use_cache, results_log):
                return True

        py_exhausted = _LAST_PY_EXHAUSTED.get("exhausted", False)
        py_scanned_ids = set(_LAST_PY_EXHAUSTED.get("modes", set()))

        # 2A. John-oncelikli formatlar (SSH/GPG/yescrypt/Argon2/PFX) veya --engine john
        engine_choice = getattr(args, "engine", "auto")
        john_preferred = (
            engine_choice == "john"
            or (primary_mode_id in JOHN_PREFERRED_MODES and engine_choice != "hashcat")
            or (not has_hashcat() and has_john())
        )
        if john_preferred:
            if _try_john_pipeline(hash_value, primary_mode_id, primary_mode_name, active_wl, args, use_cache, start_time, results_log, username, source_file, status):
                return True
            if primary_mode_id < 0 or engine_choice == "john":
                if status:
                    status.clear()
                elapsed = time.time() - start_time
                if not has_john():
                    hlog(f"\n{C.YELLOW}[!]{C.RESET} Bu format ({primary_mode_name}) icin John the Ripper gerekir.")
                else:
                    hlog(f"\n{C.RED}[-]{C.RESET} John the Ripper taramasi tamamlandi, eslesme bulunamadi ({elapsed:.2f} sn).\n")
                return False

        # 2B. Tam Hashcat GPU/CPU Saldiri Asamalari
        for stage_idx, stage in enumerate(stages, 1):
            stage_name = stage["name"]
            attack_spec = stage["spec"]
            if stage.get("secondary_only"):
                target_modes = secondary_modes
            elif stage["primary_only"]:
                target_modes = primary_modes
            else:
                target_modes = modes

            if not target_modes:
                continue

            if len(stages) > 1:
                hlog(f"{C.MAGENTA}[>]{C.RESET} {C.BOLD}[Asama {stage_idx}/{len(stages)}] {stage_name}{C.RESET}")

            all_invalid_format = True
            for idx, (mode_id, name, category) in enumerate(target_modes, 1):
                if mode_id < 0:
                    continue
                if py_exhausted and mode_id in py_scanned_ids and stage.get("is_full_straight") and not args.resolved_rules:
                    all_invalid_format = False
                    continue
                wl_override = None
                slice_note = ""
                if stage.get("is_full_straight") and idx > 1 and secondary_slice:
                    wl_override = secondary_slice
                    slice_note = f" {C.DIM}[Top-1M]{C.RESET}"

                hlog(f"  {C.DIM}[{idx}/{len(target_modes)}]{C.RESET} Deneniyor: {C.BLUE}[{mode_id}]{C.RESET} {name} {C.DIM}({category}){C.RESET}{slice_note}")
                s_lbl = f"[{stage_idx}/{len(stages)}] {name} | {stage_name}"
                # --session/--restore (v1.6.2): uzun suren asamalari (--deep bayragi veya
                # buyuk bir maske/kural taramasi) devam ettirilebilir yapiyoruz, boylece
                # Ctrl+C sonrasi 'hasher --resume' ile kaldigi yerden surdurulebilir. Kisa
                # jenerik asamalari (tek -100K dilim gibi) gereksiz yere oturuma almiyoruz.
                stage_is_heavy = (
                    attack_spec.get("type") == "mask"
                    or getattr(args, "deep", False)
                    or (attack_spec.get("type") == "straight" and any(
                        "OneRuleToRuleThemAll" in r or "d3ad0ne" in r for r in attack_spec.get("rules", [])
                    ))
                )
                plain, from_cache, fatal_err, fmt_invalid = try_crack(
                    hash_value,
                    mode_id,
                    attack_spec,
                    force=args.force,
                    use_opt=(not args.no_opt),
                    check_cache=(stage_idx == 1 and use_cache),
                    wordlist_override=wl_override,
                    cpu_only=args.cpu,
                    status=status,
                    stage_label=s_lbl,
                    workload=getattr(args, "workload", 3),
                    resumable=stage_is_heavy,
                    session_label=f"{hash_value[:24]}... | mod {mode_id} | {stage_name}",
                )

                if not fmt_invalid:
                    all_invalid_format = False

                if fatal_err:
                    hlog(f"\n{C.RED}[!] HASHCAT CALISMA HATASI:{C.RESET}\n{fatal_err}\n")
                    if "No devices" in fatal_err or "OpenCL" in fatal_err:
                        hlog(f"{C.YELLOW}[ipucu]{C.RESET} Donanim teshisi icin 'hasher --doctor' calistirin veya '--cpu --force' deneyin.")
                    return False

                if plain is not None:
                    if status:
                        status.clear()
                    elapsed = time.time() - start_time
                    s_used = "Potfile Onbellegi" if from_cache else stage_name
                    print_crack_card(hash_value, plain, f"{name} (-m {mode_id})", s_used, elapsed, username=username, source_file=source_file)
                    results_log.append({
                        "hash": hash_value, "username": username, "source_file": source_file,
                        "mode_id": mode_id, "mode_name": name,
                        "password": plain, "stage": s_used, "elapsed_sec": round(elapsed, 3)
                    })
                    return True

            if all_invalid_format and len(target_modes) == 1:
                if engine_choice == "auto" and has_john() and MODE_JTR_MAP.get(primary_mode_id, "-") != "-":
                    if _try_john_pipeline(hash_value, primary_mode_id, primary_mode_name, active_wl, args, use_cache, start_time, results_log, username, source_file, status):
                        return True
                if status:
                    status.clear()
                elapsed = time.time() - start_time
                hlog(f"\n{C.YELLOW}[uyari]{C.RESET} Hashcat bu satirin formatini/uzunlugunu [{target_modes[0][0]}] modu icin gecersiz saydi ({elapsed:.2f} sn).")
                hlog(f"        {C.DIM}Hash metninin kesilmediginden veya sentetik olmadigindan emin olun.{C.RESET}\n")
                return False

        # 2C. Otomatik John the Ripper yedegi (Hashcat sonuc bulamazsa)
        if (not john_preferred) and engine_choice == "auto" and has_john() and MODE_JTR_MAP.get(primary_mode_id, "-") != "-":
            if _try_john_pipeline(hash_value, primary_mode_id, primary_mode_name, active_wl, args, use_cache, start_time, results_log, username, source_file, status):
                return True

        if alt_salted and (not cues["prefer_salted"]) and active_wl:
            if try_alt_salted_fallback(alt_salted, active_wl, args, start_time, use_cache, results_log):
                return True

        elapsed = time.time() - start_time
        hlog(f"\n{C.RED}[-]{C.RESET} Tum asamalar denendi, eslesme bulunamadi ({elapsed:.2f} sn).")
        hlog(f"    {C.DIM}Ipucu: Soru kutusundaki aciklama metnini de hash ile birlikte yapistirmayi, --deep modunu veya farkli bir wordlist (-w) vermeyi deneyin.{C.RESET}\n")
        return False

    finally:
        if status:
            status.clear()
        for tf in temp_files:
            if tf and os.path.exists(tf):
                try:
                    os.unlink(tf)
                except OSError:
                    pass
