"""
hasher - Sifir-Flag Otopilot, Paralel PBKDF2 & Donanim-Farkindali GPU/CPU Hash Kirma Araci.

Bu paket, eski tek-dosya hasher.py surumunun modullere ayrilmis halidir.
__init__.py, eski "import hasher as H; H.fonksiyon(...)" API yuzeyini KORUMAK
için her alt modulun tum ust-duzey adlarini buraya yeniden disa aktarir;
gercek kaynak kodu artik hasher/<modul>.py dosyalarinda yasiyor.
"""

from .constants import (
    __version__,
    WORDLIST_DIR,
    DEFAULT_WORDLIST_NAME,
    CONFIG_DIR,
    RULES_DIR,
    CACHE_DIR,
    CONFIG_FILE,
    HW_CACHE_FILE,
    POTFILE,
    DEFAULT_RULE_PACKS,
    RULES_PINS_FILE,
    SESSIONS_DIR,
    EXTRA_WORDLIST_DIRS,
    SLOW_MODES,
    JOHN_PREFERRED_MODES,
    JOHN_POTFILE,
    JOHN_HELPER_DIRS,
    BUILTIN_FAST_CANDIDATES,
    PRIORITY_MODES,
    MODULAR_PREFIXES,
    MODE_STRUCT_RULES,
    ALGO_HINT_MAP,
    MODE_NAME_BY_ID,
    MODE_JTR_MAP,
    MODE_NOTE_MAP,
    MODULAR_PREFIXES,
    SMART_CORPORATE_MASKS,
    KV_MODE_MAP,
    SALTED_FALLBACK_BY_LEN,
    RAW_FALLBACK_BY_LEN,
    RAW_FALLBACK_MODES,
    ARTIFACT_HELPERS,
    HEX_HASH_RE,
    HASH_SALT_RE,
    MYSQL5_RE,
    MSSQL_RE,
    DCC2_RE,
    WERKZEUG_RE,
    SCRAM_PG_RE,
    PG_MD5_RE,
    LDAP_PREFIX_RE,
    LDAP_HASH_RE,
    DJANGO_PBKDF2_RE,
    MODULAR_HASH_RE,
    ARTIFACT_LINE_RE,
    JWT_RE,
    NETNTLM_RE,
    B64_DIGEST_RE,
    KRB_LINE_RE,
    KV_HASH_RE,
    MASK_ARG_RE,
    BLOCK_HEADER_RE,
    INSTRUCTION_VERB_RE,
    SINGLE_LABEL_LINE_RE,
    JSON_NOISE_SEEDS,
    _MASK_CHARSETS,
    _LEET_TABLE_1,
    _LEET_TABLE_2,
)

from .ui import (
    C,
    _QUIET_MODE,
    _LOG_FILE_HANDLE,
    _ANSI_RE,
    _strip_ansi,
    init_logging,
    hlog,
    _quiet_result,
    fail,
    has_hashcat,
    has_john,
    check_hashcat,
    LiveStatus,
    print_crack_card,
    format_plain_display,
)

from .crypto import (
    _UNPACK_16I,
    _PACK_4I,
    _PACK_Q,
    _CRYPT64,
    _CRYPT64_IDX,
    _md4_bytes,
    _rc4_crypt,
    _decode_md5crypt_digest,
    _ntlm_hex,
    _encode_crypt64,
    _LibXCryptEngine,
    _LIBXCRYPT,
    _LAST_PY_EXHAUSTED,
    _verify_phpass_python,
    _verify_drupal7_python,
    _verify_dcc2_python,
    _verify_mssql_python,
    _verify_werkzeug_python,
    run_benchmark,
    _verify_jwt_python,
    _verify_netntlmv2_python,
    _verify_krb5tgs23_python,
    _verify_krb5asrep23_python,
    _verify_mysql5_python,
    _verify_ldap_sha_python,
    _verify_ldap_ssha_python,
    _verify_django_pbkdf2_python,
    _verify_md5crypt_python,
)

from .hardware import (
    _WL_MEM_CACHE,
    _HW_PROFILE_MEM,
    _get_boot_id,
    get_hardware_profile,
    detect_physical_gpus,
)

from .potfile import (
    _POT_INDEX_CACHE,
    _get_pot_index,
    append_potfile,
    lookup_potfile_fast,
    check_potfile,
)

from .wordlists import (
    find_wordlist_on_disk,
    resolve_wordlist,
    build_top_slice_wordlist,
    load_wordlist_prefix_cached,
    build_seed_wordlist,
    _TextExtractor,
    scrape_url_wordlist,
)

from .rules import (
    get_rule_search_dirs,
    discover_all_system_rules,
    find_best_base_rule,
    _load_rule_pins,
    _save_rule_pins,
    sync_rule_packs,
    find_rule_file,
    resolve_rules,
    list_available_rules,
    _build_all_leet_combos,
    generate_mutation_rules,
)

from .setup import (
    run_setup,
    load_config,
    save_config,
    set_default_wordlist,
    run_doctor,
)

from .john_engine import (
    find_john_helper,
    run_john_helper,
    _parse_john_show_output,
    _john_show,
    try_crack_john,
)

from .hash_parsing import (
    detect_artifact_kind,
    extract_tasks_from_file,
    is_standard_hex_hash,
    try_decode_b64_digest,
    is_single_hash_token,
    format_hash_for_mode,
    normalize_potfile_hash,
    _normalize_single_token,
    _clean_token_wrapper,
    _make_item,
    extract_hashes_from_line,
    _is_per_hash_label,
    parse_smart_payload,
    analyze_context_cues,
    analyze_hash_structure,
    is_mode_compatible,
    filter_compatible_modes,
    sort_by_priority,
    identify_hash,
)

from .precheck import (
    _parse_mask_tokens,
    python_fast_mask_precheck,
    _build_username_candidates,
    _iter_fast_mutations,
    _match_candidates_for_mode,
    python_fast_precheck,
)

from .hashcat_engine import (
    run_hashcat_interactive,
    _session_signature,
    _session_paths,
    _write_session_meta,
    list_resumable_sessions,
    resume_session,
    try_crack,
    try_crack_batch,
)

from .planner import (
    build_smart_plan_for_task,
    try_alt_salted_fallback,
    _try_john_pipeline,
    process_single_task,
)

from .batch import (
    _extract_loopback_roots,
    _build_loopback_candidates,
    _batch_load_words,
    _batch_fast_muts,
    _batch_o1_sweep,
    _print_task_result_classic,
    run_batch_pipeline,
)

from .cli import (
    show_history,
    read_interactive_paste,
    write_exports,
    _classify_positional_inputs,
    main,
)
