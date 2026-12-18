from . import constants
"""
hasher.cli - Komut satiri arayuzu: argparse, ana akis (main()), disa aktarim.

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

from .constants import INSTRUCTION_VERB_RE, KV_MODE_MAP, MASK_ARG_RE, __version__
from .ui import C, LiveStatus, check_hashcat, fail, format_plain_display, hlog, init_logging
from .crypto import run_benchmark
from .hardware import get_hardware_profile
from .wordlists import find_wordlist_on_disk, resolve_wordlist
from .rules import find_rule_file, list_available_rules, resolve_rules, sync_rule_packs
from .setup import run_doctor, run_setup, set_default_wordlist
from .hash_parsing import detect_artifact_kind, extract_hashes_from_line, extract_tasks_from_file, parse_smart_payload
from .hashcat_engine import list_resumable_sessions, resume_session
from .planner import process_single_task
from .batch import run_batch_pipeline




def show_history():
    if not os.path.isfile(constants.POTFILE) or os.path.getsize(constants.POTFILE) == 0:
        hlog(f"{C.YELLOW}[*]{C.RESET} Henuz kirilmis hash gecmisi yok ({constants.POTFILE}).")
        return

    hlog(f"{C.BOLD}{C.CYAN}=== Kirilan Hash Gecmisi ({constants.POTFILE}) ==={C.RESET}\n")
    with open(constants.POTFILE, "r", encoding="utf-8", errors="replace") as f:
        lines = [line.rstrip("\r\n") for line in f if line.strip()]

    for idx, line in enumerate(lines, 1):
        parts = line.rsplit(":", 1)
        if len(parts) == 2:
            h, pw = parts
            pw_disp = '"" (Bos parola)' if pw == "" else pw
            hlog(f"  {C.DIM}{idx:>2}.{C.RESET} {h}  {C.GREEN}->{C.RESET}  {C.BOLD}{pw_disp}{C.RESET}")
        else:
            hlog(f"  {C.DIM}{idx:>2}.{C.RESET} {line}")
    hlog()


def read_interactive_paste():
    hlog(f"{C.CYAN}[*]{C.RESET} Soru/Advice ve hash metnini yapistirin (Bitirmek icin bos satirda {C.BOLD}Ctrl+D{C.RESET} veya iki kez {C.BOLD}Enter{C.RESET}):")
    lines = []
    empty_streak = 0
    while True:
        try:
            line = input()
        except EOFError:
            break
        if line.strip() == "":
            empty_streak += 1
            if empty_streak >= 2 and lines:
                break
        else:
            empty_streak = 0
            lines.append(line)
    hlog()
    return "\n".join(lines)


def write_exports(args, results_log):
    if not results_log:
        return
    if args.output:
        out_dir = os.path.dirname(os.path.abspath(args.output))
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
        with open(args.output, "w", encoding="utf-8") as f:
            for r in results_log:
                f.write(f"{r['hash']}:{r['password']}\n")
        hlog(f"{C.GREEN}[+]{C.RESET} Kirilan {len(results_log)} sonuc kaydedildi: {C.BOLD}{args.output}{C.RESET}")

    if args.json_out:
        json_dir = os.path.dirname(os.path.abspath(args.json_out))
        if json_dir:
            os.makedirs(json_dir, exist_ok=True)
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(results_log, f, indent=2, ensure_ascii=False)
        hlog(f"{C.GREEN}[+]{C.RESET} JSON raporu olusturuldu: {C.BOLD}{args.json_out}{C.RESET}")


def _classify_positional_inputs(raw_inputs, args):
    """
    Sifir-Flag Otopilot: Pozisyonel argumanlardan wordlist, .rule dosyasi,
    mask kalibi, URL ve dinamik seed kelimelerini bayraksiz olarak ayiklar.
    """
    payload_items = []
    pos_wordlist = None
    auto_rules = []
    auto_seeds = []

    has_any_hash = any(extract_hashes_from_line(x)[0] for x in raw_inputs)
    algo_words = set(KV_MODE_MAP.keys()) | {
        "bcrypt", "md5crypt", "sha512crypt", "sha256crypt", "phpass", "wordpress",
        "django", "pbkdf2", "kerberoast", "asrep", "netntlm", "netntlmv1", "netntlmv2",
        "ripemd160", "whirlpool", "keccak", "ssha", "apr1", "htpasswd", "salted", "salt", "hmac",
    }

    for tok in raw_inputs:
        items, _ = extract_hashes_from_line(tok)
        if items:
            payload_items.append(tok)
            continue

        if has_any_hash:
            if tok.endswith(".rule") and find_rule_file(tok):
                auto_rules.append(tok)
                hlog(f"{C.CYAN}[*]{C.RESET} Sifir-Flag Otopilot: Kural dosyasi algilandi -> {C.BOLD}{tok}{C.RESET}")
                continue
            if not args.mask and MASK_ARG_RE.fullmatch(tok):
                args.mask = tok
                hlog(f"{C.CYAN}[*]{C.RESET} Sifir-Flag Otopilot: Mask kalibi algilandi -> {C.BOLD}{tok}{C.RESET}")
                continue
            if not args.scrape and tok.startswith(("http://", "https://")):
                args.scrape = tok
                hlog(f"{C.CYAN}[*]{C.RESET} Sifir-Flag Otopilot: Hedef URL algilandi -> {C.BOLD}{tok}{C.RESET}")
                continue
            if not args.wordlist and not pos_wordlist:
                possible_wl = find_wordlist_on_disk(tok)
                if possible_wl:
                    pos_wordlist = possible_wl
                    hlog(f"{C.CYAN}[*]{C.RESET} Sifir-Flag Otopilot: Wordlist algilandi -> {C.BOLD}{os.path.basename(possible_wl)}{C.RESET}")
                    continue
            if (
                not args.seed
                and re.fullmatch(r"[A-Za-z0-9À-ÖØ-öø-ÿ_.-]{3,32}", tok)
                and tok.lower() not in algo_words
                and not INSTRUCTION_VERB_RE.search(tok)
            ):
                auto_seeds.append(tok)

        payload_items.append(tok)

    if auto_rules:
        args.rules = (args.rules or []) + auto_rules
    if auto_seeds and not args.seed:
        args.auto_seed = " ".join(auto_seeds)

    return "\n".join(payload_items), pos_wordlist


def main():
    parser = argparse.ArgumentParser(
        prog="hasher",
        description=f"hasher v{__version__} - Sifir-Flag Otopilot, Paralel PBKDF2 & Donanim-Farkindali GPU/CPU Hash Kirma Araci",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog=(
            "Ornek kullanimlar:\n"
            "  hasher                                            # Sifir-flag interaktif yapistirma modu\n"
            "  hasher --setup                                    # Standart kural paketlerini indir & GPU/OpenCL teshisi yap\n"
            "  hasher <hash> '2026-?d?d-?d?d'                    # Bayraksiz otomatik mask saldirisi\n"
            "  hasher <hash> best64.rule                         # Bayraksiz otomatik kural saldirisi\n"
            "  hasher <hash> https://hedef-site.com              # Bayraksiz otomatik web kazima + kirma\n"
            "  hasher 'Dark:1000:aad3b435...:7c4fe5ea...'        # Windows SAM dump (otomatik NTLM -m 1000 kilidi)\n"
            "  hasher -f dump.txt -o kirilanlar.txt --json r.json# Toplu dosya kir ve sonuclari disari aktar\n"
            "  hasher --doctor                                   # Sistem, GPU/OpenCL, PBKDF2 ve kural kontrolu\n"
            "  hasher --history"
        )
    )
    parser.add_argument("inputs", nargs="*", help="Hash, soru+hash metni, dosya yolu veya ek ipucu (wordlist/rule/mask/url)")

    wl_group = parser.add_argument_group("Wordlist ve Dinamik Sozluk Kaynaklari")
    wl_group.add_argument("-w", "--wordlist", help="Tek seferlik kullanilacak wordlist dosyasi")
    wl_group.add_argument("--set-wordlist", metavar="YOL", help="Varsayilan wordlist dosyasini kalici degistir")
    wl_group.add_argument("--seed", metavar="KELIMELER", help="Verilen isim/kelimelerden dinamik sozluk uret")
    wl_group.add_argument("--scrape", metavar="URL", help="Web sayfasindan kelimeleri kaziyip sozluk olustur")
    wl_group.add_argument("--min-len", type=int, default=4, help="--scrape icin minimum kelime uzunlugu (varsayilan: 4)")

    atk_group = parser.add_argument_group("Saldiri Modlari ve Mutasyonlar")
    atk_group.add_argument("-p", "--paste", action="store_true", help="Interaktif yapistirma modu (soru + ipucu + hash bloklari icin)")
    atk_group.add_argument("--fast", action="store_true", help="Otopilot mutasyonlarini kapat, sadece duz wordlist dene")
    atk_group.add_argument("--deep", action="store_true", help="Tum 14M+ liste uzerinde derin mutasyon ve agir sistem kurallarini calistir")
    atk_group.add_argument("-M", "--mutate", nargs="?", const="all", metavar="TURLER",
                           help="Sadece belirli mutasyonlari calistir: all, case, reverse, repeat, leet, chained, border, strip")
    atk_group.add_argument("-r", "--rules", action="append", metavar="RULE",
                           help="Harici Hashcat rule dosyasi (birden fazla kez verilebilir; 'auto' = best64.rule)")
    atk_group.add_argument("--mask", metavar="MASK", help="Mask/Brute-force saldirisi (-a 3), orn: '2026-?d?d-?d?d'")
    atk_group.add_argument("--hybrid", metavar="MASK", help="Hybrid Wordlist+Mask (-a 6), orn: '?d?d?s'")
    atk_group.add_argument("--hybrid-pre", metavar="MASK", help="Hybrid Mask+Wordlist (-a 7), orn: '?d?d'")
    atk_group.add_argument("--increment", action="store_true", help="Mask/Hybrid modlarda artan uzunluk kullan")
    atk_group.add_argument("--inc-min", type=int, help="--increment baslangic uzunlugu")
    atk_group.add_argument("--inc-max", type=int, help="--increment bitis uzunlugu")
    atk_group.add_argument("--combine", metavar="WORDLIST2", help="Ikinci wordlist ile Combinator saldirisi (-a 1)")
    atk_group.add_argument("--sep", metavar="AYIRICI", help="--combine modunda iki kelime arasina eklenecek karakter")

    sys_group = parser.add_argument_group("Hash Tanima, Donanim ve Sistem Ayarlari")
    sys_group.add_argument("-m", "--mode", type=int, help="Hashcat mod numarasini manuel zorla")
    sys_group.add_argument("-i", "--identify-only", "--format", dest="identify_only", action="store_true",
                           help="Kirmadan sadece olasi hash formatlarini goster")
    sys_group.add_argument("--max-modes", type=int, default=5, help="1. asamada denenecek maksimum mod sayisi (varsayilan: 5)")
    sys_group.add_argument("--all-modes", action="store_true", help="Algoritma kilidini ac ve tum modlarda agir tarama yap")
    sys_group.add_argument("-f", "--file", action="store_true", help="Hedefi soru/hash iceren dosya olarak oku")
    sys_group.add_argument("-o", "--output", metavar="DOSYA", help="Kirilan hash:sifre sonuclarini dosyaya yaz")
    sys_group.add_argument("--json", dest="json_out", metavar="DOSYA", help="Detayli kirma raporunu JSON olarak kaydet")
    sys_group.add_argument("--no-py-fast", action="store_true", help="Anlik Python on-taramasini kapat, dogrudan Hashcat kullan")
    sys_group.add_argument("--no-cache", action="store_true", help="Potfile onbellegini tamamen devre disi birak ve soguk tarama yap")
    sys_group.add_argument("--no-opt", action="store_true", help="Hashcat -O (Optimized Kernel) hizlandirmasini kapat")
    sys_group.add_argument("--cpu", action="store_true", help="GPU olsa bile Hashcat -D 2 zorlamasini kapatip CPU kullan")
    sys_group.add_argument("--engine", choices=["auto", "hashcat", "john"], default="auto", help="Kirma motoru secimi (varsayilan: auto)")
    sys_group.add_argument("-V", "--verbose", action="store_true", help="Tum ara asamalari ayrintili yazdir")
    sys_group.add_argument("-q", "--quiet", action="store_true", help="Stdout'a yalnizca kirilan 'hash:sifre' satirlarini yaz (boru hatti/pipe icin); hata/uyarilar yine gosterilir")
    sys_group.add_argument("--log-file", metavar="DOSYA", help="Tum ciktinin ANSI renk kodlarindan arindirilmis bir kopyasini belirtilen dosyaya ekle (append)")
    sys_group.add_argument("-W", "--workload", type=int, choices=[1, 2, 3, 4], default=None, help="Hashcat GPU is yuku profili 1-4 (varsayilan: 3, --deep+GPU: 4)")
    sys_group.add_argument("--smart-mask", action="store_true", help="Yuksek olasilikli kurumsal/CTF maske setini calistir")
    sys_group.add_argument("--no-batch", action="store_true", help="Coklu hash'lerde Batch GPU/O(1) motorunu kapatip tek tek isle")
    sys_group.add_argument("--no-loopback", action="store_true", help="Batch modunda kirilan sifre kokleriyle geri beslemeyi kapat")
    sys_group.add_argument("--bench", action="store_true", help="GPU, Native C libxcrypt ve Python cekirdek hiz testi yap")
    sys_group.add_argument("--force", action="store_true", help="Hashcat uyarilarini yoksay (--force)")
    sys_group.add_argument("--history", action="store_true", help="Daha once kirilan hash gecmisini goster")
    sys_group.add_argument("--setup", action="store_true", help="Standart kural paketlerini indir (~/.hasher/rules) ve sistemi denetle")
    sys_group.add_argument("--pin-rules", action="store_true", help="Kural paketlerini yeniden indirip SHA256 butunlugunu zorla dogrula/kaydet (TOFU yenileme)")
    sys_group.add_argument("--resume", nargs="?", const="__latest__", metavar="OTURUM_ID",
                            help="Ctrl+C ile yarim kalmis uzun/--deep bir hashcat taramasina kaldigi yerden devam et (ID verilmezse en son yarim kalani kullanir)")
    sys_group.add_argument("--list-sessions", action="store_true", help="Devam ettirilebilir (yarim kalmis) oturumlari listele")
    sys_group.add_argument("--doctor", action="store_true", help="Sistem, GPU/OpenCL cihazlari ve kural dosyalarini denetle")
    sys_group.add_argument("--list-rules", action="store_true", help="Sistemde kurulu tum .rule dosyalarini listele")
    sys_group.add_argument("-v", "--version", action="version", version=f"%(prog)s {__version__}")

    args = parser.parse_args()
    args.auto_seed = None
    init_logging(quiet=getattr(args, "quiet", False), log_file_path=getattr(args, "log_file", None))

    if args.setup:
        run_setup()
        sys.exit(0)

    if args.pin_rules:
        hlog(f"{C.BOLD}{C.CYAN}=== Kural Paketi SHA256 Dogrulama/Yenileme (--pin-rules) ==={C.RESET}\n")
        inst, skip, err = sync_rule_packs(quiet=False, force_resync=True)
        hlog(f"\n      Ozet: {C.GREEN}{inst} dogrulandi/indirildi{C.RESET}, {skip} atlandi, {err} hata.")
        hlog(f"      Kayitli TOFU hash'leri: {constants.RULES_PINS_FILE}")
        hlog(f"      Kalici sabitleme icin bu degerleri DEFAULT_RULE_PACKS tablosunun 3. alanina elle yazin.")
        sys.exit(0 if err == 0 else 1)

    if args.list_sessions:
        sessions = list_resumable_sessions()
        if not sessions:
            hlog(f"{C.DIM}Devam ettirilebilir (yarim kalmis) oturum yok.{C.RESET}")
        else:
            hlog(f"{C.BOLD}{C.CYAN}=== Devam Ettirilebilir Oturumlar ==={C.RESET}\n")
            for session_id, desc, mtime in sessions:
                when = datetime.datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M")
                hlog(f"  {C.YELLOW}{session_id}{C.RESET}  ({when})  {C.DIM}{desc}{C.RESET}")
            hlog(f"\n  Devam etmek icin: hasher --resume <OTURUM_ID>  (veya sadece 'hasher --resume' = en sonuncusu)")
        sys.exit(0)

    if args.resume:
        sessions = list_resumable_sessions()
        if not sessions:
            fail("Devam ettirilebilir (yarim kalmis) oturum yok.")
        if args.resume == "__latest__":
            session_id = sessions[0][0]
        else:
            matches = [s for s in sessions if s[0] == args.resume or s[0].startswith(args.resume)]
            if not matches:
                fail(f"Oturum bulunamadi: {args.resume}  (hasher --list-sessions ile mevcutlari gorun)")
            session_id = matches[0][0]
        hlog(f"{C.BOLD}{C.CYAN}=== Oturuma Devam Ediliyor: {session_id} ==={C.RESET}\n")
        status = LiveStatus() if not getattr(args, "verbose", False) else None
        plain, err = resume_session(session_id, status=status)
        if status:
            status.clear()
        if err:
            fail(err)
        if plain is not None:
            hlog(f"\n{C.GREEN}{C.BOLD}[+] HASH KIRILDI!{C.RESET}")
            hlog(f"    {C.BOLD}Sifre :{C.RESET} {C.GREEN}{C.BOLD}{format_plain_display(plain)}{C.RESET}\n")
        else:
            hlog(f"\n{C.YELLOW}[-] Oturum tamamlandi ancak sifre bulunamadi (wordlist/kurallar tukendi).{C.RESET}")
        sys.exit(0)

    if args.doctor:
        run_doctor()
        sys.exit(0)

    if args.bench:
        run_benchmark()
        sys.exit(0)

    if args.workload is None:
        hw_w = get_hardware_profile()
        args.workload = 4 if (args.deep and hw_w.get("has_gpu")) else 3

    if args.list_rules:
        list_available_rules()
        sys.exit(0)

    if args.set_wordlist:
        set_default_wordlist(args.set_wordlist)
        sys.exit(0)

    if args.history:
        show_history()
        sys.exit(0)

    pos_wordlist = None
    tasks = []

    if args.inputs and len(args.inputs) >= 2 and args.inputs[0] in ("id", "identify") and not os.path.isfile(args.inputs[0]):
        args.identify_only = True
        args.inputs = args.inputs[1:]

    if args.paste:
        raw_payload = read_interactive_paste()
        tasks = parse_smart_payload(raw_payload)
    elif not sys.stdin.isatty() and not args.inputs:
        raw_payload = sys.stdin.read()
        tasks = parse_smart_payload(raw_payload)
    elif args.inputs:
        if len(args.inputs) == 1 and os.path.isdir(args.inputs[0]):
            target_dir = os.path.abspath(args.inputs[0])
            dir_files = []
            for root, dirs, files in os.walk(target_dir):
                dirs[:] = [d for d in sorted(dirs) if not d.startswith(".")]
                for fn in sorted(files):
                    if fn.startswith("."):
                        continue
                    fp = os.path.join(root, fn)
                    try:
                        if os.path.getsize(fp) <= 25 * 1024 * 1024 or detect_artifact_kind(fp) is not None:
                            dir_files.append(fp)
                    except OSError:
                        pass
            hlog(f"{C.CYAN}[*]{C.RESET} Klasor Taraniyor: {C.BOLD}{target_dir}{C.RESET} ({len(dir_files)} dosya)")
            for fp in dir_files:
                tasks.extend(extract_tasks_from_file(fp))
        elif len(args.inputs) == 1 and (args.file or os.path.isfile(args.inputs[0])):
            target_file = args.inputs[0]
            if not os.path.isfile(target_file):
                fail(f"Dosya bulunamadi: {target_file}")
            tasks = extract_tasks_from_file(target_file)
        else:
            artifact_files = []
            other_inputs = []
            for i_tok, tok in enumerate(args.inputs):
                if os.path.isfile(tok) and (detect_artifact_kind(tok) is not None or (args.file and i_tok == 0)):
                    artifact_files.append(tok)
                else:
                    other_inputs.append(tok)
            if artifact_files:
                for af in artifact_files:
                    tasks.extend(extract_tasks_from_file(af))
                for ot in other_inputs:
                    if ot.endswith(".rule") and find_rule_file(ot):
                        args.rules = (args.rules or []) + [ot]
                        hlog(f"{C.CYAN}[*]{C.RESET} Sifir-Flag Otopilot: Kural dosyasi algilandi -> {C.BOLD}{ot}{C.RESET}")
                    elif not args.wordlist and not pos_wordlist and find_wordlist_on_disk(ot):
                        pos_wordlist = find_wordlist_on_disk(ot)
                        hlog(f"{C.CYAN}[*]{C.RESET} Sifir-Flag Otopilot: Wordlist algilandi -> {C.BOLD}{os.path.basename(pos_wordlist)}{C.RESET}")
                    elif not args.mask and MASK_ARG_RE.fullmatch(ot):
                        args.mask = ot
                    elif os.path.isfile(ot):
                        tasks.extend(extract_tasks_from_file(ot))
            else:
                raw_payload, pos_wordlist = _classify_positional_inputs(list(args.inputs), args)
                tasks = parse_smart_payload(raw_payload)
    elif sys.stdin.isatty():
        raw_payload = read_interactive_paste()
        if not raw_payload.strip():
            parser.print_help()
            sys.exit(0)
        tasks = parse_smart_payload(raw_payload)
    else:
        parser.print_help()
        sys.exit(1)

    check_hashcat()
    args.resolved_rules = resolve_rules(args.rules)

    default_wordlist = None
    if not args.identify_only and not args.mask:
        default_wordlist = pos_wordlist or resolve_wordlist(args.wordlist)

    if not tasks:
        fail("Girilen metin veya dosya icinde gecerli bir hash tespit edilemedi.")

    if len(tasks) > 1:
        hlog(f"{C.BOLD}[*] Akilli Toplu Mod: {len(tasks)} soru/hash blogu tespit edildi.{C.RESET}\n")

    results_log = []
    if len(tasks) > 1 and (not args.identify_only) and (not args.no_batch):
        cracked_count = run_batch_pipeline(tasks, default_wordlist, args, results_log)
    else:
        cracked_count = 0
        for idx, task in enumerate(tasks, 1):
            if len(tasks) > 1:
                hlog("=" * 60)
                hlog(f"{C.BOLD}[Gorev {idx}/{len(tasks)}]{C.RESET}")
            if process_single_task(task, default_wordlist, args, results_log):
                cracked_count += 1

    if len(tasks) > 1:
        hlog("=" * 60)
        hlog(f"{C.BOLD}Tamamlandi:{C.RESET} {cracked_count}/{len(tasks)} hash kirildi.")

    write_exports(args, results_log)
    sys.exit(0 if cracked_count > 0 else 1)
