# -*- coding: utf-8 -*-
"""
test_hasher.py - hasher icin "altin-ornek" (golden-sample) regresyon paketi.

Amac: Elle yakalayip duzelttigimiz hatalarin (MySQL5 bicimlendirme/normalize
tutarliligi, Potfile'da coklu ':' iceren satirlarin (NetNTLMv2 vb.) yanlis
bolunmesi, HMAC/JWT dogrulamasinin tam-uzunlukta digest yerine kirpilmis bir
onekle yanlislikla eslesmesi) ve bu surumde eklenen yeni davranislarin
(Faz 5 Cift Tarama Fixi, kural paketi SHA256/TOFU dogrulamasi, --session/
--restore oturum kimligi, --quiet akilli loglama) otomatik olarak, saniyeler
icinde tekrar dogrulanmasi.

Calistirmak icin:
    pip install pytest
    pytest test_hasher.py -v

Not: Bu testler hashcat/john calistirmaz; sadece hasher.py icindeki SAF
(yan etkisiz veya izole edilebilir) mantigi dogrular. HASHER_CONFIG_DIR ortam
degiskeni ile her test oturumu, gercek ~/.hasher dizinine HICBIR SEY yazmadan,
gecici bir dizin uzerinde calisir.
"""
import argparse
import hashlib
import hmac
import importlib
import io
import os
import sys
import tempfile

import pytest

# --- hasher.py'yi izole bir CONFIG_DIR ile import et -----------------------
# CONFIG_DIR/POTFILE/RULES_DIR/SESSIONS_DIR hepsi import ANINDA hesaplaniyor,
# bu yuzden HASHER_CONFIG_DIR ortam degiskenini import'tan ONCE ayarlamaliyiz.
_TEST_CFG_DIR = tempfile.mkdtemp(prefix="hasher_pytest_")
os.environ["HASHER_CONFIG_DIR"] = _TEST_CFG_DIR
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import hasher as H  # noqa: E402  (bilerek dosyanin ortasinda import ediliyor)


@pytest.fixture(autouse=True)
def _isolated_config_dir(tmp_path, monkeypatch):
    """
    Her testi KENDI gecici CONFIG_DIR/POTFILE/RULES_DIR'ina yonlendirir.

    NOT (paket bolunmesi sonrasi): hasher artik bir pakettir; CONFIG_DIR,
    POTFILE, RULES_DIR vb. yol sabitleri hasher/constants.py'de TEK bir
    yerde tanimlanip her tuketici modulde 'constants.POTFILE' seklinde
    NITELENMIS (qualified) olarak okunuyor - yani tek gercek kaynak
    H.constants modulu. Bu yuzden izolasyon icin H.constants uzerindeki
    degerler yamanmali; H.POTFILE gibi duz (eski tek-dosya API'siyle uyumlu
    olmasi icin __init__.py'de yeniden disa aktarilan) isimleri yamalamak,
    gercek fonksiyonlarin okudugu degeri DEGISTIRMEZ.
    """
    cfg = tmp_path / "hasher_cfg"
    cfg.mkdir()
    monkeypatch.setattr(H.constants, "CONFIG_DIR", str(cfg))
    monkeypatch.setattr(H.constants, "POTFILE", str(cfg / "hasher.pot"))
    monkeypatch.setattr(H.constants, "RULES_DIR", str(cfg / "rules"))
    monkeypatch.setattr(H.constants, "RULES_PINS_FILE", str(cfg / "rules_pins.json"))
    monkeypatch.setattr(H.constants, "SESSIONS_DIR", str(cfg / "sessions"))
    monkeypatch.setattr(H.constants, "CACHE_DIR", str(cfg / "cache"))
    H._POT_INDEX_CACHE.clear()
    H.init_logging(quiet=False, log_file_path=None)
    yield
    H.init_logging(quiet=False, log_file_path=None)


def _default_args(**overrides):
    """build_smart_plan_for_task'in kullandigi TUM args.* alanlari icin guvenli varsayilanlar."""
    base = dict(
        deep=False, mask=None, combine=None, hybrid=None, hybrid_pre=None,
        mutate=None, resolved_rules=None, fast=False, force=False, no_opt=False,
        no_py_fast=False, cpu=False, min_len=None, increment=False, inc_min=None,
        inc_max=None, sep=None, seed=None, scrape=False, wordlist=None,
        auto_seed=None, engine="auto", workload=3, verbose=False,
        quiet=False, log_file=None,
    )
    base.update(overrides)
    return argparse.Namespace(**base)


# ============================================================================
# 1) GOLDEN-SAMPLE: Potfile'da COKLU ':' iceren satirlarin dogru bolunmesi
#    (orn. NetNTLMv2: user:uid:DOMAIN:server_chal:proof:blob -> parola SONDAKI
#    ':'den sonraki alan olmali, ilk ':'den sonraki DEGIL)
# ============================================================================
class TestPotfileMultiColon:
    def test_simple_single_colon_entry(self, tmp_path):
        pot = tmp_path / "t1.pot"
        pot.write_text("5f4dcc3b5aa765d61d8327deb882cf99:password\n", encoding="utf-8")
        idx = H._get_pot_index(str(pot))
        assert idx["5f4dcc3b5aa765d61d8327deb882cf99"] == "password"

    def test_netntlmv2_style_multi_colon_entry_splits_on_last_colon(self, tmp_path):
        pot = tmp_path / "t2.pot"
        multi_colon_hash = "user:uid:DOMAIN:1122334455667788:aabbccddeeff00112233445566778899:0101000000000000"
        pot.write_text(f"{multi_colon_hash}:SuperSecret1!\n", encoding="utf-8")
        idx = H._get_pot_index(str(pot))
        # BUG oncesi davranis: ilk ':'de bolerdi -> anahtar sadece "user" olurdu ve
        # parola "uid:DOMAIN:...:SuperSecret1!" gibi saçma bir degere eslenirdi.
        assert idx[multi_colon_hash] == "SuperSecret1!"
        assert "user" not in idx

    def test_lookup_potfile_fast_finds_multi_colon_entry(self, tmp_path):
        pot = tmp_path / "t3.pot"
        multi_colon_hash = "u:1:DOM:aaaa:bbbb:cccc"
        pot.write_text(f"{multi_colon_hash}:hunter2\n", encoding="utf-8")
        assert H.lookup_potfile_fast(multi_colon_hash, str(pot)) == "hunter2"

    def test_append_then_lookup_roundtrip_with_colon_in_password(self, tmp_path):
        # Parolanin KENDISI bile ':' icerebilir (orn. "http://x:80"); dogru davranis
        # SONDAKI ':'yi ayirici kabul etmek (hashcat'in kendi kurali budur).
        pot = tmp_path / "t4.pot"
        H.constants.POTFILE = str(pot)
        H._POT_INDEX_CACHE.clear()
        H.append_potfile("deadbeefdeadbeefdeadbeefdeadbeef", "http://x:80")
        assert H.lookup_potfile_fast("deadbeefdeadbeefdeadbeefdeadbeef", str(pot)) == "http://x:80"


# ============================================================================
# 2) GOLDEN-SAMPLE: MySQL5 (-m 300) bicimlendirme/normalize tutarliligi
# ============================================================================
class TestMySQL5Handling:
    MYSQL5_SAMPLE = "*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19"

    def test_format_hash_for_mode_strips_star_and_lowercases(self):
        formatted = H.format_hash_for_mode(self.MYSQL5_SAMPLE, 300)
        assert formatted == "2470c0c06dee42fd1618bb99005adca2ec9d1e19"
        assert not formatted.startswith("*")

    def test_normalize_potfile_hash_is_idempotent_for_formatted_mysql5(self):
        # format_hash_for_mode(...) cagrisinin ciktisi normalize_potfile_hash'e
        # verildiginde DEGISMEMELI (idempotent olmali); aksi halde append/lookup
        # ayri anahtarlar uretip potfile onbellegini sessizce kirar.
        formatted = H.format_hash_for_mode(self.MYSQL5_SAMPLE, 300)
        normalized = H.normalize_potfile_hash(formatted)
        assert normalized == formatted

    def test_mysql5_regex_matches_raw_star_form(self):
        assert H.MYSQL5_RE.fullmatch(self.MYSQL5_SAMPLE)
        assert not H.MYSQL5_RE.fullmatch(self.MYSQL5_SAMPLE[1:])  # yildizsiz artik eslesmez

    def test_mysql5_append_and_lookup_roundtrip_uses_same_key_both_times(self, tmp_path):
        # Regresyon kilidi: append_potfile VE lookup_potfile_fast AYNI formatted_hash
        # girdisiyle cagrildiginda (try_crack'teki gibi), ikisi de AYNI anahtari
        # uretmeli, format_hash_for_mode(...) 'u atlayip ham '*...' formu verilmis
        # olsa bile.
        pot = tmp_path / "mysql5.pot"
        H.constants.POTFILE = str(pot)
        H._POT_INDEX_CACHE.clear()
        formatted = H.format_hash_for_mode(self.MYSQL5_SAMPLE, 300)
        H.append_potfile(formatted, "letmein")
        assert H.lookup_potfile_fast(formatted, str(pot)) == "letmein"


# ============================================================================
# 3) GOLDEN-SAMPLE: HMAC/JWT dogrulamasi TAM digest karsilastirir, kirpilmis
#    bir onekle (orn. ilk birkac hex karakteri tesaduefen eslesen YANLIS bir
#    aday) asla "dogru" sayilmaz.
# ============================================================================
class TestHmacFullDigestVerification:
    def _make_token(self, secret, alg="HS256"):
        import base64
        import json as _json

        digest_fn = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}[alg]
        header = base64.urlsafe_b64encode(_json.dumps({"alg": alg, "typ": "JWT"}).encode()).rstrip(b"=").decode()
        payload = base64.urlsafe_b64encode(_json.dumps({"sub": "1234567890"}).encode()).rstrip(b"=").decode()
        signing_input = f"{header}.{payload}".encode("ascii")
        sig = hmac.new(secret.encode(), signing_input, digest_fn).digest()
        sig_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=").decode()
        return f"{header}.{payload}.{sig_b64}"

    def test_correct_secret_is_found_among_candidates(self):
        token = self._make_token("s3cr3t")
        result = H._verify_jwt_python(token, ["wrong1", "wrong2", "s3cr3t"])
        assert result == "s3cr3t"

    def test_wrong_candidates_never_match(self):
        token = self._make_token("s3cr3t")
        result = H._verify_jwt_python(token, ["wrong1", "wrong2", "another-wrong"])
        assert result is None

    def test_hs384_and_hs512_also_use_full_digest(self):
        for alg in ("HS384", "HS512"):
            token = self._make_token("another-secret", alg=alg)
            assert H._verify_jwt_python(token, ["nope", "another-secret"]) == "another-secret"
            assert H._verify_jwt_python(token, ["nope", "close-but-wrong"]) is None

    def test_candidate_sharing_only_a_short_prefix_of_the_real_digest_is_rejected(self):
        """
        Regresyon kilidi: eger birisi ileride hmac.compare_digest(...) yerine
        yanlislikla imzanin sadece bir onekini (ornegin [:2] veya [:4]) karsilastiran
        bir "optimizasyon" eklerse, bu test onu YAKALAR. Burada gercek imzayla AYNI
        ilk birkac byte'i paylasan ama GERISI FARKLI olan bir sahte imza uretip,
        hmac dogrulamasinin bunu kabul ETMEMESI gerektigini kontrol ediyoruz.
        """
        import base64
        import json as _json

        header = base64.urlsafe_b64encode(_json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).rstrip(b"=").decode()
        payload = base64.urlsafe_b64encode(_json.dumps({"sub": "x"}).encode()).rstrip(b"=").decode()
        signing_input = f"{header}.{payload}".encode("ascii")
        real_sig = hmac.new(b"correct-horse", signing_input, hashlib.sha256).digest()

        # Ilk 2 byte'i AYNI, geri kalani rastgele/farkli olan sahte bir imza uret.
        forged_sig = real_sig[:2] + bytes((b ^ 0xFF) for b in real_sig[2:])
        forged_token = f"{header}.{payload}." + base64.urlsafe_b64encode(forged_sig).rstrip(b"=").decode()

        # Dogru parola "correct-horse" olsa bile, SAHTE token uzerinde calistirildiginda
        # (farkli imza oldugu icin) eslesme OLMAMALI.
        assert H._verify_jwt_python(forged_token, ["correct-horse"]) is None


# ============================================================================
# 4) YENI: Faz 5 Cift Tarama Fixi -- Batch GPU'nun zaten denedigi jenerik
#    asamalar (Duz Wordlist, Hot-100K Blitz, sistem kural paketi) skip_batch_
#    stages=True oldugunda build_smart_plan_for_task cikisindan DUSMELI; buna
#    karsin Hybrid/Combinator/mutasyon asamalari HER IKI durumda da kalmali.
# ============================================================================
class TestPhase5DoubleScanFix:
    @pytest.fixture
    def wordlist_file(self, tmp_path):
        wl = tmp_path / "wl.txt"
        wl.write_text("\n".join(f"password{i}" for i in range(2000)), encoding="utf-8")
        return str(wl)

    def _plan(self, wordlist_file, skip_batch_stages):
        args = _default_args(wordlist=wordlist_file)
        cues = H.analyze_context_cues(None)
        return H.build_smart_plan_for_task(
            args, wordlist_file, cues, primary_mode_id=0, temp_files=[],
            has_secondary_modes=False, skip_batch_stages=skip_batch_stages,
        )

    def test_without_skip_includes_generic_batch_stages(self, wordlist_file):
        _, _, stages = self._plan(wordlist_file, skip_batch_stages=False)
        names = [s["name"] for s in stages]
        assert any(n.startswith("Duz Wordlist") for n in names)
        assert any("Blitz" in n and "Mutasyonlari" in n for n in names)

    def test_with_skip_omits_generic_batch_stages(self, wordlist_file):
        _, _, stages = self._plan(wordlist_file, skip_batch_stages=True)
        names = [s["name"] for s in stages]
        assert not any(n.startswith("Duz Wordlist") for n in names)
        assert not any("Blitz" in n and "Mutasyonlari" in n for n in names)

    def test_with_skip_still_keeps_hybrid_and_combinator_stages(self, wordlist_file):
        _, _, stages = self._plan(wordlist_file, skip_batch_stages=True)
        names = [s["name"] for s in stages]
        assert any("Hybrid" in n for n in names)
        assert any("Combinator" in n for n in names)

    def test_skip_produces_strictly_fewer_stages_than_no_skip(self, wordlist_file):
        _, _, stages_full = self._plan(wordlist_file, skip_batch_stages=False)
        _, _, stages_skip = self._plan(wordlist_file, skip_batch_stages=True)
        assert len(stages_skip) < len(stages_full)

    def test_skip_has_no_effect_when_secondary_modes_present(self, wordlist_file):
        # has_secondary_modes=True oldugunda skip_generic_batch_dupe otomatik False
        # olmali (bu gorev Batch'in TEK-mod varsayilan yolundan gecmedi), yani
        # jenerik asamalar yine de eklenmeli.
        args = _default_args(wordlist=wordlist_file)
        cues = H.analyze_context_cues(None)
        _, _, stages = H.build_smart_plan_for_task(
            args, wordlist_file, cues, primary_mode_id=0, temp_files=[],
            has_secondary_modes=True, skip_batch_stages=True,
        )
        names = [s["name"] for s in stages]
        assert any(n.startswith("Duz Wordlist") for n in names)


# ============================================================================
# 5) YENI: Kural paketi SHA256 / TOFU butunluk dogrulamasi
# ============================================================================
class TestRulePackIntegrity:
    def test_pins_roundtrip(self, tmp_path):
        pins_file = tmp_path / "pins.json"
        H.constants.RULES_PINS_FILE = str(pins_file)
        pins = {"best64.rule": "a" * 64}
        H._save_rule_pins(pins)
        assert H._load_rule_pins() == pins

    def test_load_pins_missing_file_returns_empty_dict(self, tmp_path):
        H.constants.RULES_PINS_FILE = str(tmp_path / "does_not_exist.json")
        assert H._load_rule_pins() == {}

    def test_sync_rule_packs_rejects_mismatched_sha256(self, tmp_path, monkeypatch):
        """
        TOFU sonrasi: dosya bir kez indirilip hash'i kaydedildikten sonra, upstream
        (veya bir ortadaki-adam) icerigi DEGISTIRIRSE, yeniden indirmede SHA256
        uyusmazligi tespit edilip dosyanin diske YAZILMAMASI gerekir.
        """
        rules_dir = tmp_path / "rules"
        pins_file = tmp_path / "pins.json"
        monkeypatch.setattr(H.constants, "RULES_DIR", str(rules_dir))
        monkeypatch.setattr(H.constants, "RULES_PINS_FILE", str(pins_file))

        good_content = b"$0\n$1\n" * 50  # 64 bayttan uzun, gecerli bir kural dosyasi gibi
        bad_content = b"$9\n$9\n" * 50   # FARKLI icerik (ele gecirilmis/degistirilmis upstream simulasyonu)

        call_state = {"n": 0}

        class _FakeResp:
            def __init__(self, data):
                self._data = data
            def read(self):
                return self._data
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False

        def fake_urlopen(req, timeout=20, context=None):
            call_state["n"] += 1
            return _FakeResp(good_content if call_state["n"] == 1 else bad_content)

        import urllib.request as _urllib_request  # stdlib modulu: hasher.rules'un da
        # kullandigi AYNI paylasimli sys.modules nesnesi (hangi dosyanin import
        # ettigi onemli degil), bu yuzden burada yamalamak rules.py'yi de etkiler.
        monkeypatch.setattr(_urllib_request, "urlopen", fake_urlopen)
        fake_packs = [("fake.rule", "https://example.invalid/fake.rule", None)]
        monkeypatch.setattr(H.constants, "DEFAULT_RULE_PACKS", fake_packs)

        # 1. indirme: TOFU, kaydedilir ve dosya yazilir.
        inst, skip, err = H.sync_rule_packs(quiet=True, force_resync=True)
        assert inst == 1 and err == 0
        pinned_hash = H._load_rule_pins()["fake.rule"]
        assert pinned_hash == hashlib.sha256(good_content).hexdigest()

        # 2. indirme (force_resync, icerik bu kez FARKLI): uyusmazlik -> yazilmamali,
        # pin degismemeli ve hata sayaci artmali.
        inst2, skip2, err2 = H.sync_rule_packs(quiet=True, force_resync=True)
        assert err2 == 1
        assert H._load_rule_pins()["fake.rule"] == pinned_hash  # pin SESSIZCE degismedi
        with open(os.path.join(str(rules_dir), "fake.rule"), "rb") as f:
            on_disk = f.read()
        assert on_disk == good_content  # kotu icerik DISKE YAZILMADI

    def test_unpinned_branch_url_is_flagged(self):
        unpinned = [fname for fname, url, _ in H.DEFAULT_RULE_PACKS
                    if "COMMIT_SHA_HERE" in url or "/master/" in url or "/main/" in url]
        # Bilinen durum: NotSoSecure paketi henuz bir commit'e sabitlenmedi (bkz. kod
        # yorumu); bu test o paketin ACIKCA isaretli kaldigini, sessizce "master"a
        # donup unutulmadigini garanti eder.
        assert "OneRuleToRuleThemAll.rule" in unpinned


# ============================================================================
# 6) YENI: --session/--restore oturum kimligi determinizmi
# ============================================================================
class TestSessionSignature:
    def test_same_inputs_produce_same_session_id(self):
        spec = {"type": "straight", "wordlist": "/tmp/wl.txt", "rules": ["/tmp/r.rule"]}
        sid1 = H._session_signature("deadbeef", 0, dict(spec))
        sid2 = H._session_signature("deadbeef", 0, dict(spec))
        assert sid1 == sid2
        assert sid1.startswith("hasher_")

    def test_different_mode_produces_different_session_id(self):
        spec = {"type": "straight", "wordlist": "/tmp/wl.txt", "rules": []}
        sid_mode0 = H._session_signature("deadbeef", 0, spec)
        sid_mode1000 = H._session_signature("deadbeef", 1000, spec)
        assert sid_mode0 != sid_mode1000

    def test_different_attack_spec_produces_different_session_id(self):
        sid_a = H._session_signature("deadbeef", 0, {"type": "straight", "wordlist": "a.txt", "rules": []})
        sid_b = H._session_signature("deadbeef", 0, {"type": "mask", "mask": "?d?d?d?d"})
        assert sid_a != sid_b

    def test_list_resumable_sessions_finds_only_restore_files(self, tmp_path, monkeypatch):
        sessions_dir = tmp_path / "sessions"
        sessions_dir.mkdir()
        monkeypatch.setattr(H.constants, "SESSIONS_DIR", str(sessions_dir))
        (sessions_dir / "hasher_aaa.restore").write_bytes(b"fake-restore-data")
        (sessions_dir / "hasher_aaa.hash").write_text("deadbeef\n", encoding="utf-8")
        (sessions_dir / "hasher_bbb.hash").write_text("cafebabe\n", encoding="utf-8")  # restore yok -> listelenmemeli
        sessions = H.list_resumable_sessions()
        ids = [s[0] for s in sessions]
        assert "hasher_aaa" in ids
        assert "hasher_bbb" not in ids

    def test_resume_session_reports_missing_session_clearly(self, tmp_path, monkeypatch):
        monkeypatch.setattr(H.constants, "SESSIONS_DIR", str(tmp_path / "empty_sessions"))
        plain, err = H.resume_session("hasher_does_not_exist")
        assert plain is None
        assert err is not None and "bulunamadi" in err.lower()


# ============================================================================
# 7) YENI: --quiet / --log-file akilli loglama
# ============================================================================
class TestQuietAndLogFile:
    def test_hlog_suppressed_under_quiet(self):
        H.init_logging(quiet=True, log_file_path=None)
        buf = io.StringIO()
        H.hlog("bu stdout'a yazilmamali", file=buf)
        assert buf.getvalue() == ""

    def test_hlog_stderr_always_shown_even_under_quiet(self, capsys):
        H.init_logging(quiet=True, log_file_path=None)
        H.hlog("hata/uyari her zaman gorunur", file=sys.stderr)
        captured = capsys.readouterr()
        assert "hata/uyari her zaman gorunur" in captured.err

    def test_quiet_result_is_never_suppressed(self, capsys):
        H.init_logging(quiet=True, log_file_path=None)
        H._quiet_result("5f4dcc3b5aa765d61d8327deb882cf99:password")
        captured = capsys.readouterr()
        assert "5f4dcc3b5aa765d61d8327deb882cf99:password" in captured.out

    def test_log_file_receives_ansi_stripped_copy(self, tmp_path):
        log_path = tmp_path / "hasher.log"
        H.init_logging(quiet=False, log_file_path=str(log_path))
        H.hlog(f"{H.C.GREEN}{H.C.BOLD}[+] HASH KIRILDI!{H.C.RESET}")
        # NOT: H._LOG_FILE_HANDLE (hasher/__init__.py'deki duz yeniden-disa-aktarim)
        # init_logging() icinde 'global' ile YENIDEN ATANAN bir degerin IMPORT
        # ANINDAKI donmus kopyasidir; canli/guncel deger sadece H.ui._LOG_FILE_HANDLE
        # uzerinden gorulur (hlog()/_quiet_result() de zaten bunu okur).
        H.ui._LOG_FILE_HANDLE.flush()
        content = log_path.read_text(encoding="utf-8")
        assert "[+] HASH KIRILDI!" in content
        assert "\x1b[" not in content  # ANSI kodlari arindirilmis olmali

    def test_print_crack_card_always_emits_quiet_pipe_line(self, capsys):
        H.init_logging(quiet=True, log_file_path=None)
        H.print_crack_card("5f4dcc3b5aa765d61d8327deb882cf99", "password", "0 - MD5", "Duz Wordlist", 0.5)
        captured = capsys.readouterr()
        assert "5f4dcc3b5aa765d61d8327deb882cf99:password" in captured.out
        # --quiet altinda renkli/detayli kart BASILMAMALI
        assert "HASH KIRILDI" not in captured.out


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
