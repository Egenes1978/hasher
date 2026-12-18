"""
hasher.constants - Sabitler: mod tablolari, regex'ler, varsayilan yol/paket tanimlari.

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





__version__ = "1.6.3"  # Tek gercek kaynak (SSOT): hasher/__init__.py buradan import eder.

# --- Dinamik Yapilandirma ---
WORDLIST_DIR = os.environ.get("HASHER_WORDLIST_DIR", os.path.expanduser("~/wordlists"))
DEFAULT_WORDLIST_NAME = os.environ.get("HASHER_DEFAULT_WORDLIST", "rockyou.txt")
CONFIG_DIR = os.environ.get("HASHER_CONFIG_DIR", os.path.expanduser("~/.hasher"))
RULES_DIR = os.path.join(CONFIG_DIR, "rules")
CACHE_DIR = os.path.join(CONFIG_DIR, "cache")
CONFIG_FILE = os.path.join(CONFIG_DIR, "config.json")
HW_CACHE_FILE = os.path.join(CACHE_DIR, "hw_profile.json")
POTFILE = os.path.join(CONFIG_DIR, "hasher.pot")

# NOT: hashcat/hashcat paketleri bir surum ETIKETINE (v6.2.6) sabitlenmis durumda; bu
# etiketler pratikte tasinmaz, ama yine de bir dal (branch) degildir. OneRuleToRuleThemAll
# ise bu depoda hic etiket/surum yayinlamadigindan 'master' dalina isaret ediyordu -- bu,
# depo sahibi sessizce icerik degistirirse indirilen kural dosyasinin habersizce
# degisebilecegi anlamina gelirdi. Asagida belirli bir commit'e sabitledik; SHA256 alani
# bos (None) birakilan her paket, ilk indirmede "Guvenilen Ilk Kullanim" (TOFU) olarak
# ariv edilir ve hash'i ~/.hasher/rules/rules_pins.json icine KAYDEDILIR + ekrana basilir.
# O andan sonraki her calistirmada indirilen icerik o kayitli hash ile KARSILASTIRILIR;
# uyusmazsa dosya kabul edilmez ve acik bir guvenlik uyarisi verilir. Bu degeri CI/CD veya
# paylasimli bir ortamda sabitlemek icin: `hasher --setup --pin-rules` calistirip ciktidaki
# sha256 degerlerini asagidaki tabloya (3. alan) elle isleyin.
DEFAULT_RULE_PACKS = [
    # (dosya adi, URL (commit/etikete sabit), beklenen SHA256 veya None=TOFU)
    ("best64.rule", "https://raw.githubusercontent.com/hashcat/hashcat/v6.2.6/rules/best64.rule", None),
    ("d3ad0ne.rule", "https://raw.githubusercontent.com/hashcat/hashcat/v6.2.6/rules/d3ad0ne.rule", None),
    ("rockyou-30000.rule", "https://raw.githubusercontent.com/hashcat/hashcat/v6.2.6/rules/rockyou-30000.rule", None),
    ("Incisive-leetspeak.rule", "https://raw.githubusercontent.com/hashcat/hashcat/v6.2.6/rules/Incisive-leetspeak.rule", None),
    # NotSoSecure hic surum/etiket yayinlamiyor, dolayisiyla 'master' dal referansi
    # KULLANILMAMALI. Internet erisimi olmadan bu oturumda depo API'sine sorgu atip
    # gercek commit SHA'sini guvenilir sekilde dogrulayamadik; bunu burada UYDURMAK
    # (yanlis bir SHA yazmak) sessizce yanlis bir commit'e sabitleyip, indirmenin daima
    # 404 ile basarisiz olmasina ya da daha kotusu yanlis bir surumde "dogrulandi" hissi
    # vermeye yol acardi -- bu yuzden bilerek boyle birakmadik. Calistirmadan once su iki
    # komuttan biriyle gercek commit SHA'sini alip asagidaki COMMIT_SHA_HERE yerine yazin:
    #   git ls-remote https://github.com/NotSoSecure/password_cracking_rules master
    #   curl -s https://api.github.com/repos/NotSoSecure/password_cracking_rules/commits/master | grep '"sha"'
    # Siz bunu yapana kadar hasher, sync_rule_packs() icinde bu paket icin 'master' dal
    # referansinin hala kullanildigini her calistirmada ACIKCA ekrana uyari olarak basar.
    ("OneRuleToRuleThemAll.rule", "https://raw.githubusercontent.com/NotSoSecure/password_cracking_rules/COMMIT_SHA_HERE/OneRuleToRuleThemAll.rule", None),
]
RULES_PINS_FILE = os.path.join(CONFIG_DIR, "rules_pins.json")
SESSIONS_DIR = os.path.join(CONFIG_DIR, "sessions")

EXTRA_WORDLIST_DIRS = [
    WORDLIST_DIR,
    "/usr/share/wordlists",
    "/usr/share/wordlists/seclists",
    "/usr/share/seclists",
    "/usr/share/seclists/Passwords",
    "/usr/share/seclists/Usernames",
    "/opt/wordlists",
    os.path.expanduser("~/.local/share/wordlists"),
]

SLOW_MODES = {
    400, 500, 1600, 1800, 3200, 5500, 5600, 7400, 7900,
    9400, 9500, 9600, 10000, 10400, 10500, 10600, 10700,
    11600, 12500, 13000, 13100, 13400, 13600, 17200, 18200, 22000,
}

JOHN_PREFERRED_MODES = {
    -100,  # SSH ($sshng$)
    -101,  # GPG ($gpg$)
    -102,  # Linux yescrypt ($y$ / $gy$)
    -103,  # Argon2 ($argon2)
    -104,  # PFX/P12 ($pfxng$)
}

JOHN_POTFILE = os.path.join(CONFIG_DIR, "john.pot")
JOHN_HELPER_DIRS = [
    "/usr/share/john",
    "/usr/local/share/john",
    "/usr/sbin",
    "/usr/bin",
    "/opt/john/run",
    "/home/linuxbrew/.linuxbrew/share/john",
    os.path.expanduser("~/.local/share/john"),
]

BUILTIN_FAST_CANDIDATES = [
    "123456", "password", "123456789", "12345678", "12345", "qwerty", "abc123",
    "111111", "1234567", "dragon", "123123", "baseball", "iloveyou", "trustno1",
    "1234567890", "sunshine", "master", "welcome", "shadow", "ashley", "football",
    "jesus", "michael", "ninja", "mustang", "password1", "Password1", "Password1!",
    "P@ssw0rd", "P@ssword1", "Passw0rd!", "Pass1234", "Admin123", "Admin123!",
    "Welcome1", "Welcome1!", "Changeme", "Changeme123", "Summer2024", "Summer2025",
    "Summer2026", "Winter2025", "Winter2026", "Spring2026", "Autumn2025",
    "admin", "administrator", "root", "toor", "guest", "user", "test", "demo",
    "pass", "passwd", "secret", "default", "changeme", "letmein", "monkey",
    "superman", "batman", "qwertyuiop", "qwerty123", "1qaz2wsx", "1q2w3e4r",
    "zxcvbnm", "asdfghjkl", "654321", "000000", "7777777", "88888888", "999999999",
    "starwars", "pokemon", "matrix", "hacker", "cyber", "security", "linux",
    "ubuntu", "debian", "fedora", "bazzite", "kali", "parrot", "windows",
    "password123", "Password123", "Password123!", "secret123", "supersecret",
    "tryhackme", "thm", "TryHackMe", "TryHackMe123", "TryHackMe!",
    "rockyou", "flag", "ctf", "pwned", "hackthebox", "htb",
    "james", "john", "bob", "alice", "charlie", "sarah", "mike", "alex", "david", "chris", "backup", "dev",
]

PRIORITY_MODES = [
    0, 1000, 100, 1400, 1700, 2600, 4500, 300, 101, 111,
    1300, 17300, 17700, 17400, 17800, 31000, 6900, 11700,
    33600, 10800, 17500, 17900,
    17600, 600, 18000, 6000, 6100, 11800, 900, 3000, 70,
    10, 20, 50, 60, 110, 120, 150, 160,
    1410, 1420, 1450, 1460, 1710, 1720, 1750, 1760,
    16500, 5600, 5500, 13100, 18200, 10000, 1600, 3200, 1800, 500, 7400, 400, 7900,
    2611, 2811, 13400, 13600, 17200, 12500, 13000, 10500, 9600, 11600, 22000,
]

MODULAR_PREFIXES = (
    "$1$", "$apr1$", "$2$", "$2a$", "$2b$", "$2x$", "$2y$",
    "$5$", "$6$", "$7$", "$8$", "$9$",
    "$argon2", "$P$", "$H$", "$S$", "$y$", "$gy$",
    "$md5$", "$sha1$", "pbkdf2_", "sha256$", "sha512$",
    "scrypt:", "{SSHA", "{SHA}", "{MD5}", "$BLAKE2$",
    "$krb5tgs$", "$krb5asrep$",
    "$sshng$", "$pkzip$", "$pkzip2$", "$zip2$", "$keepass$",
    "$pdf$", "$office$", "$RAR3$", "$rar5$", "$7z$", "$gpg$", "$pfxng$",
    "WPA*",
)

MODE_STRUCT_RULES = {
    0:     (32,  False, None),
    900:   (32,  False, None),
    1000:  (32,  False, None),
    2600:  (32,  False, None),
    3000:  (32,  False, None),
    70:    (32,  False, None),
    10:    (32,  True,  None),
    20:    (32,  True,  None),
    30:    (32,  True,  None),
    40:    (32,  True,  None),
    50:    (32,  True,  None),
    60:    (32,  True,  None),
    2611:  (32,  True,  None),
    2811:  (32,  True,  None),
    100:   (40,  False, None),
    4500:  (40,  False, None),
    6000:  (40,  False, None),
    110:   (40,  True,  None),
    120:   (40,  True,  None),
    130:   (40,  True,  None),
    140:   (40,  True,  None),
    150:   (40,  True,  None),
    160:   (40,  True,  None),
    1300:  (56,  False, None),
    17300: (56,  False, None),
    17700: (56,  False, None),
    1400:  (64,  False, None),
    17400: (64,  False, None),
    17800: (64,  False, None),
    31000: (64,  False, None),
    6900:  (64,  False, None),
    11700: (64,  False, None),
    1410:  (64,  True,  None),
    1420:  (64,  True,  None),
    1430:  (64,  True,  None),
    1440:  (64,  True,  None),
    1450:  (64,  True,  None),
    1460:  (64,  True,  None),
    33600: (80,  False, None),
    10800: (96,  False, None),
    17500: (96,  False, None),
    17900: (96,  False, None),
    1700:  (128, False, None),
    17600: (128, False, None),
    600:   (128, False, None),
    18000: (128, False, None),
    6100:  (128, False, None),
    11800: (128, False, None),
    1710:  (128, True,  None),
    1720:  (128, True,  None),
    1730:  (128, True,  None),
    1740:  (128, True,  None),
    1750:  (128, True,  None),
    1760:  (128, True,  None),
    101:   (None, None, ("ldap_sha",)),
    111:   (None, None, ("ldap_ssha",)),
    300:   (None, None, ("mysql5",)),
    1600:  (None, None, ("$apr1$",)),
    10000: (None, None, ("pbkdf2_sha256$",)),
    3200:  (None, None, ("$2$", "$2a$", "$2b$", "$2x$", "$2y$")),
    1800:  (None, None, ("$6$",)),
    7400:  (None, None, ("$5$",)),
    500:   (None, None, ("$1$",)),
    400:   (None, None, ("$P$", "$H$")),
    16500: (None, None, ("eyJ",)),
    13100: (None, None, ("$krb5tgs$",)),
    18200: (None, None, ("$krb5asrep$",)),
    5600:  (None, None, ("netntlmv2",)),
    5500:  (None, None, ("netntlmv1",)),
}
MODE_STRUCT_RULES.update({
    7900:  (None, None, ("$S$",)),
    13400: (None, None, ("$keepass$",)),
    13600: (None, None, ("$zip2$",)),
    17200: (None, None, ("$pkzip$", "$pkzip2$")),
    12500: (None, None, ("$RAR3$",)),
    13000: (None, None, ("$rar5$",)),
    10500: (None, None, ("$pdf$",)),
    9600:  (None, None, ("$office$",)),
    11600: (None, None, ("$7z$",)),
    22000: (None, None, ("WPA*",)),
    -100:  (None, None, ("$sshng$",)),
    -101:  (None, None, ("$gpg$",)),
    -102:  (None, None, ("$y$", "$gy$")),
    -103:  (None, None, ("$argon2",)),
    -104:  (None, None, ("$pfxng$",)),
})

ALGO_HINT_MAP = [
    (r"\bdouble[\s_-]?md5\b|md5\s*\(\s*md5", [(2600, "md5(md5($pass))", "Raw Hash")]),
    (r"\bdouble[\s_-]?sha[\s_-]?1\b|sha1\s*\(\s*sha1", [(4500, "sha1(sha1($pass))", "Raw Hash")]),
    (r"\bhmac[\s_-]?sha(?:2)?[\s_-]?512\b", [(1750, "HMAC-SHA512 (key = $pass)", "Raw Hash, Authenticated"), (1760, "HMAC-SHA512 (key = $salt)", "Raw Hash, Authenticated")]),
    (r"\bhmac[\s_-]?sha(?:2)?[\s_-]?256\b", [(1450, "HMAC-SHA256 (key = $pass)", "Raw Hash, Authenticated"), (1460, "HMAC-SHA256 (key = $salt)", "Raw Hash, Authenticated")]),
    (r"\bhmac[\s_-]?sha[\s_-]?1\b",        [(150,  "HMAC-SHA1 (key = $pass)",   "Raw Hash, Authenticated"), (160,  "HMAC-SHA1 (key = $salt)",   "Raw Hash, Authenticated")]),
    (r"\bhmac[\s_-]?md5\b",                 [(50,   "HMAC-MD5 (key = $pass)",    "Raw Hash, Authenticated"), (60,   "HMAC-MD5 (key = $salt)",    "Raw Hash, Authenticated")]),
    (r"\bkerberoast\b|\bkrb5tgs\b",         [(13100, "Kerberos 5, etype 23, TGS-REP", "Network Protocols")]),
    (r"\bas[\s_-]?rep\b|\bkrb5asrep\b",     [(18200, "Kerberos 5, etype 23, AS-REP", "Network Protocols")]),
    (r"\bnetntlmv2\b",                      [(5600, "NetNTLMv2", "Network Protocols")]),
    (r"\bnetntlmv1\b|\bnetntlm\b",          [(5500, "NetNTLMv1", "Network Protocols"), (5600, "NetNTLMv2", "Network Protocols")]),
    (r"\bmysql\s*(?:4\.1|5)?\b",            [(300,  "MySQL4.1/MySQL5", "Database Server")]),
    (r"\bdjango\b|\bpbkdf2[\s_-]?sha256\b", [(10000, "Django (PBKDF2-SHA256)", "Framework")]),
    (r"\bapr1\b|\bhtpasswd\b",              [(1600, "Apache $apr1$ MD5", "HTTP, SMTP, LDAP Server")]),
    (r"\bssha\b",                           [(111,  "nsldaps, SSHA-1(Base64)", "HTTP, SMTP, LDAP Server")]),
    (r"\bsha3[\s_-]?512\b",                 [(17600, "SHA3-512", "Raw Hash")]),
    (r"\bsha3[\s_-]?384\b",                 [(17500, "SHA3-384", "Raw Hash")]),
    (r"\bsha3[\s_-]?256\b",                 [(17400, "SHA3-256", "Raw Hash")]),
    (r"\bsha3[\s_-]?224\b",                 [(17300, "SHA3-224", "Raw Hash")]),
    (r"\bsha(?:2)?[\s_-]?384\b",            [(10800, "SHA2-384", "Raw Hash")]),
    (r"\bsha(?:2)?[\s_-]?224\b",            [(1300,  "SHA2-224", "Raw Hash")]),
    (r"\bblake2b(?:[\s_-]?512)?\b",         [(600,   "BLAKE2b-512", "Raw Hash")]),
    (r"\bblake2s(?:[\s_-]?256)?\b",         [(31000, "BLAKE2s-256", "Raw Hash")]),
    (r"\bripemd[\s_-]?320\b",               [(33600, "RIPEMD-320", "Raw Hash")]),
    (r"\bripemd[\s_-]?160\b",               [(6000,  "RIPEMD-160", "Raw Hash")]),
    (r"\bkeccak[\s_-]?512\b",               [(18000, "Keccak-512", "Raw Hash")]),
    (r"\bkeccak[\s_-]?384\b",               [(17900, "Keccak-384", "Raw Hash")]),
    (r"\bkeccak[\s_-]?256\b",               [(17800, "Keccak-256", "Raw Hash")]),
    (r"\bkeccak[\s_-]?224\b",               [(17700, "Keccak-224", "Raw Hash")]),
    (r"\bwhirlpool\b",                      [(6100,  "Whirlpool", "Raw Hash")]),
    (r"\bgost\b",                           [(6900,  "GOST R 34.11-94", "Raw Hash")]),
    (r"\bstreebog[\s_-]?512\b",             [(11800, "Streebog-512", "Raw Hash")]),
    (r"\bstreebog[\s_-]?256\b",             [(11700, "Streebog-256", "Raw Hash")]),
    (r"\bmd4\b",                            [(900,   "MD4", "Raw Hash")]),
    (r"\bntlm\b",                           [(1000,  "NTLM", "Operating System")]),
    (r"\blm\b",                             [(3000,  "LM", "Operating System")]),
    (r"\bmd5\b",                            [(0,     "MD5", "Raw Hash")]),
    (r"\bsha[\s_-]?1\b",                    [(100,   "SHA1", "Raw Hash")]),
    (r"\bsha(?:2)?[\s_-]?256\b",            [(1400,  "SHA2-256", "Raw Hash")]),
    (r"\bsha(?:2)?[\s_-]?512\b",            [(1700,  "SHA2-512", "Raw Hash")]),
    (r"\bjwt\b",                            [(16500, "JWT (JSON Web Token)", "Network Protocols")]),
    (r"\bbcrypt\b",                         [(3200,  "bcrypt", "Generic KDF")]),
    (r"\bsha512crypt\b",                    [(1800,  "sha512crypt", "Operating System")]),
    (r"\bmd5crypt\b",                       [(500,   "md5crypt", "Operating System")]),
    (r"\bphpass\b|\bwordpress\b",           [(400,   "phpass", "Forums, CMS, E-Commerce")]),
]
ALGO_HINT_MAP.extend([
    (r"\bdrupal\b",  [(7900,  "Drupal7", "Forums, CMS, E-Commerce")]),
    (r"\bkeepass\b", [(13400, "KeePass 1/2", "Password Manager")]),
])

MODE_NAME_BY_ID = {
    0: "MD5", 10: "md5($pass.$salt)", 20: "md5($salt.$pass)",
    50: "HMAC-MD5 (key = $pass)", 60: "HMAC-MD5 (key = $salt)",
    100: "SHA1", 101: "nsldap, SHA-1(Base64)", 110: "sha1($pass.$salt)",
    111: "nsldaps, SSHA-1(Base64)", 120: "sha1($salt.$pass)",
    150: "HMAC-SHA1 (key = $pass)", 160: "HMAC-SHA1 (key = $salt)",
    300: "MySQL4.1/MySQL5", 400: "phpass", 500: "md5crypt", 600: "BLAKE2b-512",
    900: "MD4", 1000: "NTLM", 1300: "SHA2-224", 1400: "SHA2-256",
    1410: "sha256($pass.$salt)", 1420: "sha256($salt.$pass)",
    1450: "HMAC-SHA256 (key = $pass)", 1460: "HMAC-SHA256 (key = $salt)",
    1600: "Apache $apr1$ MD5", 1700: "SHA2-512",
    1710: "sha512($pass.$salt)", 1720: "sha512($salt.$pass)",
    1750: "HMAC-SHA512 (key = $pass)", 1760: "HMAC-SHA512 (key = $salt)",
    1800: "sha512crypt", 2600: "md5(md5($pass))", 3000: "LM", 3200: "bcrypt",
    4500: "sha1(sha1($pass))", 5500: "NetNTLMv1", 5600: "NetNTLMv2",
    6000: "RIPEMD-160", 6100: "Whirlpool", 7400: "sha256crypt",
    10000: "Django (PBKDF2-SHA256)", 10800: "SHA2-384",
    13100: "Kerberos 5, etype 23, TGS-REP", 16500: "JWT (JSON Web Token)",
    6900: "GOST R 34.11-94", 11700: "Streebog-256", 11800: "Streebog-512",
    17300: "SHA3-224", 17400: "SHA3-256", 17500: "SHA3-384", 17600: "SHA3-512",
    17700: "Keccak-224", 17800: "Keccak-256", 17900: "Keccak-384", 18000: "Keccak-512",
    18200: "Kerberos 5, etype 23, AS-REP", 31000: "BLAKE2s-256", 33600: "RIPEMD-320",
}
MODE_NAME_BY_ID.update({
    -100: "SSH Private Key (ssh2john)", -101: "GPG / PGP Private Key",
    -102: "Linux yescrypt ($y$)", -103: "Argon2", -104: "PFX / PKCS#12",
    7900: "Drupal7", 9600: "MS Office", 10500: "PDF", 11600: "7-Zip",
    12500: "RAR3-hp", 13000: "RAR5", 13400: "KeePass 1/2",
    13600: "WinZip ($zip2$)", 17200: "PKZIP", 22000: "WPA-PBKDF2-PMKID+EAPOL",
})

MODE_JTR_MAP = {
    0: "raw-md5", 10: "dynamic_0", 20: "dynamic_1", 100: "raw-sha1",
    101: "nsldap", 111: "ssha", 300: "mysql-sha1", 400: "phpass",
    500: "md5crypt", 600: "raw-blake2", 900: "raw-md4", 1000: "nt",
    1300: "raw-sha224", 1400: "raw-sha256", 1600: "md5crypt-long",
    1700: "raw-sha512", 1800: "sha512crypt", 3000: "lm", 3200: "bcrypt",
    5500: "netntlm", 5600: "netntlmv2", 6000: "ripemd-160", 6100: "whirlpool",
    6900: "gost", 7400: "sha256crypt", 10000: "django", 10800: "raw-sha384",
    11700: "streebog256", 11800: "streebog512", 13100: "krb5tgs",
    16500: "HMAC-SHA256", 17400: "raw-sha3", 17800: "raw-keccak-256",
    18000: "raw-keccak", 18200: "krb5asrep", 33600: "-",
}
MODE_JTR_MAP.update({
    -100: "SSH", -101: "gpg", -102: "crypt", -103: "argon2", -104: "pfx",
    7900: "Drupal7", 9600: "Office", 10500: "PDF", 11600: "7z",
    12500: "RAR", 13000: "RAR5", 13400: "KeePass", 13600: "ZIP",
    17200: "PKZIP", 22000: "wpapsk",
})

MODE_STRUCT_RULES.update({
    9400:  (None, None, ("$office$",)),
    9500:  (None, None, ("$office$",)),
    10400: (None, None, ("$pdf$",)),
    10600: (None, None, ("$pdf$",)),
    10700: (None, None, ("$pdf$",)),
    17210: (None, None, ("$pkzip$", "$pkzip2$")),
    17220: (None, None, ("$pkzip$", "$pkzip2$")),
    17225: (None, None, ("$pkzip$", "$pkzip2$")),
    17230: (None, None, ("$pkzip$", "$pkzip2$")),
})
MODE_NAME_BY_ID.update({
    9400: "MS Office 2007", 9500: "MS Office 2010", 9600: "MS Office 2013",
    10400: "PDF 1.1-1.3", 10500: "PDF 1.4-1.6", 10600: "PDF 1.7 Level 3", 10700: "PDF 1.7 Level 8",
    17200: "PKZIP (Compressed)", 17210: "PKZIP (Uncompressed)",
    17220: "PKZIP (Compressed Multi-File)", 17225: "PKZIP (Mixed Multi-File)",
    17230: "PKZIP (Multi-File Checksum-Only)",
})
MODE_JTR_MAP.update({
    9400: "Office", 9500: "Office",
    10400: "PDF", 10600: "PDF", 10700: "PDF",
    17210: "PKZIP", 17220: "PKZIP", 17225: "PKZIP", 17230: "PKZIP",
})
SLOW_MODES.update({9400, 9500, 10400, 10600, 10700, 17210, 17220, 17225, 17230})

MODE_NOTE_MAP = {
    600: "Hashcat -m 600 icin $BLAKE2$ oneki gerekir",
    33600: "Hashcat v7.0.0+ gerekir; standart JtR'da yerlesik format yok",
}
MODE_NOTE_MAP.update({
    -100: "John the Ripper motoru ile otomatik kirilir",
    -101: "John the Ripper motoru ile otomatik kirilir",
    -102: "Modern Linux /etc/shadow (yescrypt) -> John the Ripper gerekir",
})

SLOW_MODES.update({131, 1731, 2100, 7100, 9200, 9300, 19600, 19700, 22100, 28600})
JOHN_PREFERRED_MODES.update({-105, -106})

MODULAR_PREFIXES = MODULAR_PREFIXES + (
    "$DCC2$", "$bitlocker$", "$ml$", "$ansible$", "$ANSIBLE_VAULT;",
    "SCRAM-SHA-256$", "pbkdf2:sha", "0x0100", "0x0200",
)

MODE_STRUCT_RULES.update({
    12:    (32, True, None),
    131:   (None, None, ("0x0100",)),
    1731:  (None, None, ("0x0200",)),
    2100:  (None, None, ("$DCC2$",)),
    7100:  (None, None, ("$ml$",)),
    9200:  (None, None, ("$8$",)),
    9300:  (None, None, ("$9$",)),
    19600: (None, None, ("$krb5tgs$17$",)),
    19700: (None, None, ("$krb5tgs$18$",)),
    22100: (None, None, ("$bitlocker$",)),
    28600: (None, None, ("SCRAM-SHA-256$",)),
    -105:  (None, None, ("$ansible$",)),
    -106:  (None, None, ("pbkdf2:sha", "scrypt:")),
})

MODE_NAME_BY_ID.update({
    12:    "PostgreSQL (md5($pass.$user))",
    131:   "MSSQL (2005)",
    1731:  "MSSQL (2012, 2014)",
    2100:  "Domain Cached Credentials 2 (DCC2/MSCash2)",
    7100:  "macOS v10.8+ (PBKDF2-SHA512)",
    9200:  "Cisco-IOS $8$ (PBKDF2-SHA256)",
    9300:  "Cisco-IOS $9$ (scrypt)",
    19600: "Kerberos 5, etype 17, TGS-REP (AES128)",
    19700: "Kerberos 5, etype 18, TGS-REP (AES256)",
    22100: "BitLocker",
    28600: "PostgreSQL SCRAM-SHA-256",
    -105:  "Ansible Vault",
    -106:  "Werkzeug / Flask (PBKDF2/scrypt)",
})

MODE_JTR_MAP.update({
    12: "postgres", 131: "mssql05", 1731: "mssql12", 2100: "mscash2",
    7100: "PBKDF2-HMAC-SHA512", 9200: "PBKDF2-HMAC-SHA256", 9300: "scrypt",
    19600: "krb5tgs", 19700: "krb5tgs", 22100: "bitlocker",
    28600: "PgSQL-SCRAM", -105: "ansible", -106: "-",
})

MODE_NOTE_MAP.update({
    2100:  "Paralel Python PBKDF2-SHA1 + Hashcat GPU destekli",
    -102:  "Native C libxcrypt (cok cekirdek) + John the Ripper destekli",
    -105:  "John the Ripper (ansible) motoru ile otomatik kirilir",
    -106:  "Native C Python paralel PBKDF2/scrypt motoru ile kirilir",
})

ALGO_HINT_MAP.extend([
    (r"\bmssql\b",           [(1731, "MSSQL (2012, 2014)", "Database Server"), (131, "MSSQL (2005)", "Database Server")]),
    (r"\bdcc2\b|\bmscash2\b", [(2100, "Domain Cached Credentials 2 (DCC2/MSCash2)", "Operating System")]),
    (r"\bpostgres(?:ql)?\b", [(12, "PostgreSQL (md5($pass.$user))", "Database Server"), (28600, "PostgreSQL SCRAM-SHA-256", "Database Server")]),
    (r"\bbitlocker\b",       [(22100, "BitLocker", "Full-Disk Encryption")]),
    (r"\bwerkzeug\b|\bflask\b", [(-106, "Werkzeug / Flask (PBKDF2/scrypt)", "Framework")]),
])

SMART_CORPORATE_MASKS = [
    ("Kurumsal 6-Hane PIN",           "?d?d?d?d?d?d"),
    ("Kurumsal 8-Hane Tarih/Kod",     "?d?d?d?d?d?d?d?d"),
    ("Kurumsal Buyuk+4kucuk+2rakam!", "?u?l?l?l?l?d?d!"),
    ("Kurumsal Buyuk+3kucuk+4rakam",  "?u?l?l?l?d?d?d?d"),
    ("Kurumsal 4kucuk+4rakam",        "?l?l?l?l?d?d?d?d"),
    ("Kurumsal Buyuk+4kucuk+4rakam",  "?u?l?l?l?l?d?d?d?d"),
]

KV_MODE_MAP = {
    "md5": (0, "MD5", "Raw Hash"),
    "md4": (900, "MD4", "Raw Hash"),
    "ntlm": (1000, "NTLM", "Operating System"),
    "lm": (3000, "LM", "Operating System"),
    "sha1": (100, "SHA1", "Raw Hash"),
    "sha256": (1400, "SHA2-256", "Raw Hash"),
    "sha512": (1700, "SHA2-512", "Raw Hash"),
    "sha3-256": (17400, "SHA3-256", "Raw Hash"),
    "sha3_256": (17400, "SHA3-256", "Raw Hash"),
    "sha3-512": (17600, "SHA3-512", "Raw Hash"),
    "sha3_512": (17600, "SHA3-512", "Raw Hash"),
    "sha224": (1300, "SHA2-224", "Raw Hash"),
    "sha384": (10800, "SHA2-384", "Raw Hash"),
    "sha3-224": (17300, "SHA3-224", "Raw Hash"),
    "sha3-384": (17500, "SHA3-384", "Raw Hash"),
    "keccak-224": (17700, "Keccak-224", "Raw Hash"),
    "keccak-256": (17800, "Keccak-256", "Raw Hash"),
    "keccak-384": (17900, "Keccak-384", "Raw Hash"),
    "keccak-512": (18000, "Keccak-512", "Raw Hash"),
    "ripemd-160": (6000, "RIPEMD-160", "Raw Hash"),
    "ripemd-320": (33600, "RIPEMD-320", "Raw Hash"),
    "ripemd320": (33600, "RIPEMD-320", "Raw Hash"),
    "whirlpool": (6100, "Whirlpool", "Raw Hash"),
    "gost": (6900, "GOST R 34.11-94", "Raw Hash"),
    "streebog256": (11700, "Streebog-256", "Raw Hash"),
    "streebog512": (11800, "Streebog-512", "Raw Hash"),
    "blake2b": (600, "BLAKE2b-512", "Raw Hash"),
    "blake2s": (31000, "BLAKE2s-256", "Raw Hash"),
    "jwt": (16500, "JWT (JSON Web Token)", "Network Protocols"),
    "mysql": (300, "MySQL4.1/MySQL5", "Database Server"),
    "mysql5": (300, "MySQL4.1/MySQL5", "Database Server"),
}

SALTED_FALLBACK_BY_LEN = {
    32: [
        (10,   "md5($pass.$salt)",          "Raw Hash, Salted"),
        (20,   "md5($salt.$pass)",          "Raw Hash, Salted"),
        (50,   "HMAC-MD5 (key = $pass)",    "Raw Hash, Authenticated"),
        (60,   "HMAC-MD5 (key = $salt)",    "Raw Hash, Authenticated"),
        (30,   "md5(utf16le($pass).$salt)", "Raw Hash, Salted"),
        (40,   "md5($salt.utf16le($pass))", "Raw Hash, Salted"),
        (2611, "vBulletin < v3.8.5",        "Forums, CMS, E-Commerce"),
        (2811, "MyBB 1.2+ / IPB2+",         "Forums, CMS, E-Commerce"),
    ],
    40: [
        (110,  "sha1($pass.$salt)",         "Raw Hash, Salted"),
        (120,  "sha1($salt.$pass)",         "Raw Hash, Salted"),
        (150,  "HMAC-SHA1 (key = $pass)",   "Raw Hash, Authenticated"),
        (160,  "HMAC-SHA1 (key = $salt)",   "Raw Hash, Authenticated"),
        (130,  "sha1(utf16le($pass).$salt)","Raw Hash, Salted"),
        (140,  "sha1($salt.utf16le($pass))","Raw Hash, Salted"),
    ],
    64: [
        (1410, "sha256($pass.$salt)",       "Raw Hash, Salted"),
        (1420, "sha256($salt.$pass)",       "Raw Hash, Salted"),
        (1450, "HMAC-SHA256 (key = $pass)", "Raw Hash, Authenticated"),
        (1460, "HMAC-SHA256 (key = $salt)", "Raw Hash, Authenticated"),
        (1430, "sha256(utf16le($pass).$salt)", "Raw Hash, Salted"),
        (1440, "sha256($salt.utf16le($pass))", "Raw Hash, Salted"),
    ],
    128: [
        (1710, "sha512($pass.$salt)",       "Raw Hash, Salted"),
        (1720, "sha512($salt.$pass)",       "Raw Hash, Salted"),
        (1750, "HMAC-SHA512 (key = $pass)", "Raw Hash, Authenticated"),
        (1760, "HMAC-SHA512 (key = $salt)", "Raw Hash, Authenticated"),
        (1730, "sha512(utf16le($pass).$salt)", "Raw Hash, Salted"),
        (1740, "sha512($salt.utf16le($pass))", "Raw Hash, Salted"),
    ],
}

RAW_FALLBACK_BY_LEN = {
    32: [
        (0,     "MD5",             "Raw Hash"),
        (1000,  "NTLM",            "Operating System"),
        (900,   "MD4",             "Raw Hash"),
        (2600,  "md5(md5($pass))", "Raw Hash"),
    ],
    40: [
        (100,   "SHA1",              "Raw Hash"),
        (6000,  "RIPEMD-160",        "Raw Hash"),
        (4500,  "sha1(sha1($pass))", "Raw Hash"),
    ],
    56: [
        (1300,  "SHA2-224",        "Raw Hash"),
        (17300, "SHA3-224",        "Raw Hash"),
        (17700, "Keccak-224",      "Raw Hash"),
    ],
    64: [
        (1400,  "SHA2-256",        "Raw Hash"),
        (17400, "SHA3-256",        "Raw Hash"),
        (17800, "Keccak-256",      "Raw Hash"),
        (31000, "BLAKE2s-256",     "Raw Hash"),
        (6900,  "GOST R 34.11-94", "Raw Hash"),
        (11700, "Streebog-256",    "Raw Hash"),
    ],
    80: [
        (33600, "RIPEMD-320",      "Raw Hash"),
    ],
    96: [
        (10800, "SHA2-384",        "Raw Hash"),
        (17500, "SHA3-384",        "Raw Hash"),
        (17900, "Keccak-384",      "Raw Hash"),
    ],
    128: [
        (1700,  "SHA2-512",        "Raw Hash"),
        (17600, "SHA3-512",        "Raw Hash"),
        (600,   "BLAKE2b-512",     "Raw Hash"),
        (18000, "Keccak-512",      "Raw Hash"),
        (6100,  "Whirlpool",       "Raw Hash"),
        (11800, "Streebog-512",    "Raw Hash"),
    ],
}

RAW_FALLBACK_MODES = [
    (0,     "MD5",         "Raw Hash"),
    (1000,  "NTLM",        "Operating System"),
    (100,   "SHA1",        "Raw Hash"),
    (1400,  "SHA2-256",    "Raw Hash"),
    (1700,  "SHA2-512",    "Raw Hash"),
    (17600, "SHA3-512",    "Raw Hash"),
    (600,   "BLAKE2b-512", "Raw Hash"),
    (500,   "md5crypt",    "Operating System"),
    (1800,  "sha512crypt", "Operating System"),
    (3200,  "bcrypt",      "Generic KDF"),
]


# --- John the Ripper & *2john Artefakt Motoru ---
ARTIFACT_HELPERS = {
    "ssh":     (["ssh2john.py", "ssh2john"], "SSH Private Key"),
    "zip":     (["zip2john"], "ZIP Arsivi"),
    "keepass": (["keepass2john"], "KeePass Veritabani"),
    "rar":     (["rar2john"], "RAR Arsivi"),
    "pdf":     (["pdf2john.pl", "pdf2john.py", "pdf2john"], "PDF Belgesi"),
    "office":  (["office2john.py", "office2john"], "MS Office Belgesi"),
    "7z":      (["7z2john.pl", "7z2john.py", "7z2john"], "7-Zip Arsivi"),
    "gpg":     (["gpg2john"], "GPG/PGP Anahtari"),
    "pfx":     (["pfx2john"], "PFX/PKCS#12 Sertifikasi"),
    "ansible": (["ansible2john.py", "ansible2john"], "Ansible Vault"),
}


# --- Akilli Blok, Kurumsal Format, JSON/Markdown/CSV/URL-Encoded & Coklu Hash Ayiklayici ---
HEX_HASH_RE = re.compile(
    r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{56}|[0-9a-fA-F]{64}|[0-9a-fA-F]{80}|[0-9a-fA-F]{96}|[0-9a-fA-F]{128})$"
)
HASH_SALT_RE = re.compile(
    r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}|[0-9a-fA-F]{128}):[^\s]+$"
)
MYSQL5_RE = re.compile(r"^\*[0-9a-fA-F]{40}$")
MSSQL_RE = re.compile(r"^0x(?:0100[0-9a-fA-F]{48}(?:[0-9a-fA-F]{40})?|0200[0-9a-fA-F]{136})$")
DCC2_RE = re.compile(r"^\$DCC2\$\d+#[^#\s]+#[0-9a-fA-F]{32}$")
WERKZEUG_RE = re.compile(r"^(?:pbkdf2:sha(?:1|256|512)(?::\d+)?\$[^$\s]+\$[0-9a-fA-F]{32,128}|scrypt:\d+:\d+:\d+\$[^$\s]+\$[0-9a-fA-F]{32,128})$")
SCRAM_PG_RE = re.compile(r"^SCRAM-SHA-256\$\d+:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$")
PG_MD5_RE = re.compile(r"^([^:\s]+):md5([0-9a-fA-F]{32})$")
LDAP_PREFIX_RE = re.compile(r"^\{(?:SSHA(?:256|512)?|SHA|MD5)\}")
LDAP_HASH_RE = re.compile(r"^\{(?:SSHA(?:256|512)?|SHA|MD5)\}[A-Za-z0-9+/=]{16,}$")
DJANGO_PBKDF2_RE = re.compile(r"^pbkdf2_sha(?:1|256|512)\$\d+\$[^$\s]+\$[A-Za-z0-9+/=]{16,}$")
MODULAR_HASH_RE = re.compile(
    r"^(?:\$(?:1|apr1|2[abxy]?|5|6|7|8|9|argon2[id]?|P|H|S|y|gy|md5|sha1|BLAKE2|krb5tgs|krb5asrep"
    r"|sshng|pkzip2?|zip2|keepass|pdf|office|RAR3|rar5|7z|gpg|pfxng|bitlocker|ml|ansible|DCC2)\$[^\s]{6,}"
    r"|pbkdf2_sha(?:1|256|512)\$\d+\$[^$\s]+\$[A-Za-z0-9+/=]{16,}"
    r"|(?:sha256\$|sha512\$|scrypt:|WPA\*)[^\s]{8,}"
    r"|\{(?:SSHA(?:256|512)?|SHA|MD5)\}[A-Za-z0-9+/=]{16,})$"
)
ARTIFACT_LINE_RE = re.compile(
    r"^(?:([^:\s]+):)?(\$(?:sshng|pkzip2?|zip2|keepass|pdf|office|RAR3|rar5|7z|gpg|pfxng)\$[^:\s]+)(?::.*)?$"
)
JWT_RE = re.compile(r"^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$")
NETNTLM_RE = re.compile(r"^[^:\s]+::[^:\s]*:[0-9a-fA-F]{16,48}:[0-9a-fA-F]{32,48}:[0-9a-fA-F]{16,}$")
B64_DIGEST_RE = re.compile(r"^(?:[A-Za-z0-9+/]{22}==|[A-Za-z0-9+/]{27}=|[A-Za-z0-9+/]{43}=|[A-Za-z0-9+/]{86}==)$")
KRB_LINE_RE = re.compile(r"^(?:([^:\s]+):)?(\$(?:krb5tgs|krb5asrep)\$\d+\$[^\s]+)$")
KV_HASH_RE = re.compile(r"^(hash|md5|md4|sha1|sha256|sha512|sha3[-_]?256|sha3[-_]?512|ntlm|lm|jwt|blake2[bs]?|mysql5?)[:=](.+)$", re.IGNORECASE)
MASK_ARG_RE = re.compile(r"^(?=.*\?[dlushHaAb])[ -~]+$")

BLOCK_HEADER_RE = re.compile(
    r"^(?:={3,}|-{3,}|#{1,4}\s+|(?:Question|Soru|Task|Gorev|Advice)\s*(?:n[°o]?\s*)?\d+\b)",
    re.IGNORECASE,
)
INSTRUCTION_VERB_RE = re.compile(
    r"\b(?:find|crack|recover|solve|decode|decrypt|calculate|discover|get|guess|break|bul|kir|coz|hesapla)\b",
    re.IGNORECASE,
)
SINGLE_LABEL_LINE_RE = re.compile(
    r"^(?:(?:Base64|0x|Hex|Raw|Salted|HMAC|MD5|MD4|SHA1|SHA256|SHA512|SHA3|NTLM|LM|NetNTLMv1|NetNTLMv2|Kerberoast|AS-REP|JWT|bcrypt|MySQL5?|Django|LDAP|APR1|Hash|Target|Sample|Case|User)\b[A-Za-z0-9_./()\s-]{0,28}:?|[A-Za-z0-9_.-]{2,20}:)$",
    re.IGNORECASE,
)
JSON_NOISE_SEEDS = {
    "user", "username", "login", "account", "hash", "hashes", "password",
    "pass", "pwd", "digest", "salt", "token", "id", "name", "email", "type", "alg", "algo",
}


_MASK_CHARSETS = {
    "d": b"0123456789",
    "l": b"abcdefghijklmnopqrstuvwxyz",
    "u": b"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "h": b"0123456789abcdef",
    "H": b"0123456789ABCDEF",
    "s": b" !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~",
}


_LEET_TABLE_1 = str.maketrans("aeiostAEIOST", "@310$7@310$7")
_LEET_TABLE_2 = str.maketrans("aeiostAEIOST", "431057431057")
