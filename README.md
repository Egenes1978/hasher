<div align="center">

# hasher

**Modüler Python hash analiz ve kırma CLI aracı**

[![Tests](https://img.shields.io/github/actions/workflow/status/Egenes1978/hasher/tests.yml?branch=main&label=Tests&logo=github)](https://github.com/Egenes1978/hasher/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![License](https://img.shields.io/github/license/Egenes1978/hasher?label=License&color=007EC6)
![Platform](https://img.shields.io/badge/Platform-Linux-FCC624?logo=linux&logoColor=white)

</div>

### Çalışma Hattı

```mermaid
flowchart LR
    A["Hash Girişi"] --> B["Ayrıştırma & Potfile"]
    B --> C["Python / libxcrypt"]
    C --> D["Toplu GPU Oturumu"]
    D --> E["Red Team Geri Besleme"]
    E --> F["Sonuç & Kayıt"]
```

### Tek Satır Kurulum

```bash
pip install git+https://github.com/Egenes1978/hasher.git
```

---

# hasher

Sifir-flag otopilot, paralel PBKDF2 ve donanim-farkindali GPU/CPU hash kirma
araci. `hashcat` ve `john` (John the Ripper) uzerine kurulu bir sarmalayici:
hash'i otomatik tanir, en uygun saldiri stratejisini (duz sozluk -> akilli
mutasyon -> hibrit -> maske) kendisi planlar ve coklu hedeflerde O(1) toplu
GPU taramasi yapar.

> Bu repo, onceki tek-dosya `hasher.py` script'inin (v1.6.3) bir **paket**
> olarak yeniden duzenlenmis halidir. Davranis birebir aynidir; sadece kaynak
> kodu `hasher/` altinda mantiksal modullere bolunmustur (GitHub'da daha
> kolay okunup guncellenebilsin diye).

## Kurulum

```bash
git clone https://github.com/Egenes1978/hasher.git
cd hasher
pip install -e .
```

Bu, `hasher` komutunu PATH'inize ekler (bkz. `pyproject.toml`'daki
`[project.scripts]`). Alternatif olarak kurulum yapmadan da calistirabilirsiniz:

```bash
python -m hasher <hash> [secenekler]
```

## Hizli baslangic

```bash
hasher --setup                       # standart kural paketlerini indir + sistemi denetle
hasher --doctor                      # hashcat/john/GPU/kural/sozluk durumunu goster
hasher 5f4dcc3b5aa765d61d8327deb882cf99        # tek hash, otomatik mod tespiti
hasher hashes.txt --deep             # dosyadan coklu hedef, derin tarama
hasher --resume                      # Ctrl+C ile yarim kalmis son taramaya devam et
hasher --list-sessions               # devam ettirilebilir oturumlari listele
```

## Paket yapisi

```
hasher/
  __init__.py       eski tek-dosya API yuzeyini (import hasher as H; H.x(...)) korur
  __main__.py        `python -m hasher` giris noktasi
  constants.py        mod tablolari, regex'ler, varsayilan yol/paket tanimlari
  ui.py               renkler, --quiet/--log-file akilli loglama, canli GPU durumu
  crypto.py           native/python kripto cekirdekleri + aninda-dogrulama (JWT/krb5/...)
  hardware.py         donanim/GPU profili tespiti
  potfile.py          hasher.pot onbellegi (indeksleme/arama)
  wordlists.py        sozluk dilimleme/onbellekleme/dinamik tohum-kazima
  rules.py            kural paketi kesfi + SHA256/TOFU butunluk dogrulamasi
  setup.py            --setup / --doctor, yapilandirma dosyasi
  john_engine.py      John the Ripper / *2john entegrasyonu
  hash_parsing.py     serbest metinden hash cikarma, mod tanimlama
  precheck.py         hashcat'e gitmeden once python-ici hizli on-tarama
  hashcat_engine.py   hashcat alt-surec yonetimi + --session/--restore
  planner.py          tek-gorev saldiri planlayicisi
  batch.py            coklu-hedef Batch GPU motoru (Faz 1-5 pipeline)
  cli.py              argparse + main()
```

Modul sinirlari ve capraz importlar, kaynagin `hasher.py` v1.6.3 surumunden
AST tabanli bir script ile (bkz. gelistirme notlari) otomatik cikarilmistir;
hicbir fonksiyon govdesi elle yeniden yazilmamistir.

## Testler

```bash
pip install -e ".[dev]"
pytest test_hasher.py -v
```

`test_hasher.py`, elle yakalanip duzeltilmis birkac regresyonu (MySQL5
normalize tutarliligi, potfile'da coklu `:` iceren satirlarin dogru
bolunmesi, HMAC/JWT'nin kirpilmis degil TAM digest karsilastirmasi) ve bu
surumde eklenen ozellikleri (Faz 5 cift-tarama fixi, kural paketi SHA256/TOFU
dogrulamasi, `--session`/`--restore` oturum kalibi, `--quiet`/`--log-file`)
kilitleyen "altin-ornek" (golden-sample) testler icerir. Hashcat/john
calistirmaz; yalnizca saf/izole edilebilir mantigi dogrular.

## Ozellikler

- **Otomatik hash tanima**: serbest metin/dosyadan hash cikarma, hashcat mod
  tahmini, coklu-aday siralama.
- **Akilli saldiri planlayici**: duz sozluk -> mutasyon -> hibrit -> maske
  sirasiyla, her asamada onceki asamanin ciktisini tekrar taramaz (Faz 5
  cift-tarama fixi).
- **Batch GPU motoru**: coklu hedefte O(1) toplu tarama + loopback geri
  besleme (bir hedeften cikan parolayi digerlerine otomatik dener).
- **Kural paketi butunlugu**: standart kural paketleri SHA256 ile
  dogrulanir (ilk indirmede TOFU, sonra her calistirmada karsilastirilir);
  bkz. `hasher --pin-rules`.
- **--session/--restore**: `--deep` veya agir maske/kural taramalarinda
  Ctrl+C sonrasi `hasher --resume` ile kaldigi yerden devam.
- **Akilli loglama**: `--quiet` (yalnizca kirilan `hash:sifre`, pipe-dostu)
  ve `--log-file` (ANSI arindirilmis log kopyasi); canli `\r` GPU durum
  satiri bundan etkilenmez.
- **John the Ripper entegrasyonu**: hashcat'in desteklemedigi formatlar icin
  otomatik *2john + john fallback.

## Lisans

MIT (bkz. `LICENSE`).

---

> **Yasal Uyarı:** Bu araç yalnızca yetkili güvenlik testleri, sızma testi çalışmaları ve eğitim amaçlıdır. İzinsiz sistemlerde veya yetkisiz veriler üzerinde kullanımı tamamen kullanıcının sorumluluğundadır.
