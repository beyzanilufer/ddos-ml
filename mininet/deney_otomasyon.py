#!/usr/bin/env python3
"""Kişi 2 - Ortak deney otomasyonu.

Ortak deney planını RASTGELE sırayla çalıştırır. Kendisi ağ kurmaz, saldırı
yapmaz; her deneyi ilgili HAZIR dosyayı (syn_deney.py / http_deney.py /
trafik.py) bir alt süreç olarak çağırarak koşturur. Her deney kendi ağını kurar,
ölçer, kapatır ve sonucunu kayitlar/deneyler.csv'ye ekler.

PLAN (toplam 70 - ekip kararı):
  - Saldırılar (birer kez, tohum 1): 2 saldırı (SYN, HTTP) × DoS/DDoS × 5 hız × 2 karar = 40
  - Normal referans: trafik.py normal --karar yok, tohum 1-10            = 10
  - Ani yoğunluk:   trafik.py yogunluk --karar yok  (tohum 1-10)  +
                    trafik.py yogunluk --karar model (tohum 1-10)        = 20
  (--karar yazılmazsa model hiç çalışmaz; referanslarda bilerek yazıyoruz.)

NOT: Canlı UDP deneyleri kapsamdan çıkarıldı (UDP tespiti CIC-DDoS2019 veri
seti üzerinden ayrı değerlendiriliyor). UDP'yi tekrar canlı plana eklemek
gerekirse SALDIRILAR'a "udp" satırını ve HIZLAR'a udp hızlarını ekleyip
udp_deney.py'yi hazırlamak yeterli.

Toplam hız DoS ve DDoS'ta eşittir (deney dosyaları --hiz'i saldırganlara böler).

DEVAM ETME: her biten deney kayitlar/otomasyon_ilerleme.csv'ye yazılır. Tekrar
çalıştırınca biten deneyler atlanır, kalınan yerden devam edilir (--bastan ile
hepsini yeniden koşar).

  sudo ~/ddos-venv/bin/python deney_otomasyon.py --kuru          sadece listele
  sudo ~/ddos-venv/bin/python deney_otomasyon.py                 hepsini koş (kaldığı yerden)
  sudo ~/ddos-venv/bin/python deney_otomasyon.py --sadece syn    yalnızca SYN deneyleri
  sudo ~/ddos-venv/bin/python deney_otomasyon.py --bastan        ilerlemeyi yok say, baştan
"""
import argparse
import csv
import os
import random
import subprocess
import sys
import time

BURADA = os.path.dirname(os.path.abspath(__file__))
KAYITLAR = os.path.join(BURADA, "kayitlar")
ILERLEME = os.path.join(KAYITLAR, "otomasyon_ilerleme.csv")

# Her saldırının hız basamakları (saldırı başına TOPLAM). Ekip onayladı.
HIZLAR = {
    "http": [100, 200, 300, 400, 800],
    "syn":  [2000, 4000, 6000, 8000, 12000],
}
# Her saldırının deney dosyası ve savunma ("karar") seçenekleri
# (UDP kapsamdan çıkarıldı - veri setiyle ayrı değerlendiriliyor)
SALDIRILAR = {
    "syn":  {"dosya": "syn_deney.py",  "kararlar": ["yok", "cookies"]},
    "http": {"dosya": "http_deney.py", "kararlar": ["yok", "model"]},
}
REFERANS_TOHUM = range(1, 11)   # tohum 1-10


def python_yolu():
    venv = os.path.expanduser("~/ddos-venv/bin/python")
    return venv if os.path.exists(venv) else sys.executable


def plan_olustur(saldiri_turleri, referans):
    """(ad, komut) çiftlerinden oluşan deney planını üretir (70 deney)."""
    py = python_yolu()
    trafik_py = os.path.join(BURADA, "trafik.py")
    plan = []

    if referans:
        # Normal: --karar yok, tohum 1-10
        for t in REFERANS_TOHUM:
            plan.append(("normal_yok_t%d" % t,
                         [py, trafik_py, "normal", "--karar", "yok", "--rol", "test", "--tohum", str(t)]))
        # Ani yoğunluk: --karar yok ve --karar model, tohum 1-10
        for karar in ("yok", "model"):
            for t in REFERANS_TOHUM:
                plan.append(("yogunluk_%s_t%d" % (karar, t),
                             [py, trafik_py, "yogunluk", "--karar", karar, "--rol", "test", "--tohum", str(t)]))

    # Saldırılar: birer kez (tohum 1)
    for tur in saldiri_turleri:
        bilgi = SALDIRILAR[tur]
        dosya = os.path.join(BURADA, bilgi["dosya"])
        for saldirgan in (1, 4):
            etiket_tur = "DDoS" if saldirgan == 4 else "DoS"
            for hiz in HIZLAR[tur]:
                for karar in bilgi["kararlar"]:
                    ad = "%s_%s_h%d_%s" % (tur, etiket_tur, hiz, karar)
                    plan.append((ad, [py, dosya, "--saldirgan", str(saldirgan),
                                      "--hiz", str(hiz), "--karar", karar,
                                      "--rol", "test", "--tohum", "1"]))
    return plan


def bitmis_deneyler():
    """Daha önce 'tamam' biten deneylerin adlarını döndürür."""
    bitenler = set()
    if os.path.exists(ILERLEME):
        with open(ILERLEME, newline="") as f:
            for satir in csv.reader(f):
                if len(satir) >= 2 and satir[1] == "tamam":
                    bitenler.add(satir[0])
    return bitenler


def ilerleme_yaz(ad, durum):
    os.makedirs(KAYITLAR, exist_ok=True)
    with open(ILERLEME, "a", newline="") as f:
        csv.writer(f).writerow([ad, durum, time.strftime("%Y-%m-%d %H:%M:%S")])


def main():
    p = argparse.ArgumentParser(description="Ortak deney otomasyonu")
    p.add_argument("--sadece", nargs="+", choices=list(SALDIRILAR),
                   help="yalnızca bu saldırı türleri (varsayılan: hepsi)")
    p.add_argument("--referanssiz", action="store_true",
                   help="saldırısız referansları (normal, yogunluk) atla")
    p.add_argument("--sirayla", dest="karisik", action="store_false",
                   help="rastgele karıştırma, plandaki sırayla çalıştır")
    p.add_argument("--bastan", action="store_true",
                   help="ilerlemeyi yok say, biten deneyleri de yeniden koş")
    p.add_argument("--kuru", action="store_true", help="sadece listele, çalıştırma")
    p.add_argument("--karistirma-tohumu", type=int, default=1,
                   help="rastgele sıralamanın tohumu (tekrarlanabilir olsun diye)")
    p.set_defaults(karisik=True)
    a = p.parse_args()

    turler = a.sadece or list(SALDIRILAR)
    plan = plan_olustur(turler, not a.referanssiz)
    if a.karisik:
        random.Random(a.karistirma_tohumu).shuffle(plan)

    print("Toplam %d deney (plan). Biten: %d, kalan: %d. Sıra: %s."
          % (len(plan), len(bitmis_deneyler()) if not a.bastan else 0,
             len(plan) - (len(bitmis_deneyler()) if not a.bastan else 0),
             "rastgele" if a.karisik else "plandaki gibi"))
    bitenler = set() if a.bastan else bitmis_deneyler()
    for i, (ad, _) in enumerate(plan, 1):
        isaret = "[bitti]" if ad in bitenler else "       "
        print("  %3d. %s %s" % (i, isaret, ad))

    eksik = sorted({k[1][1] for k in plan if not os.path.exists(k[1][1])})
    if eksik:
        print("\nNOT: şu deney dosyaları henüz yok, o deneyler atlanacak:")
        for yol in eksik:
            print("  -", os.path.basename(yol))

    if a.kuru:
        print("\n--kuru: hiçbir deney çalıştırılmadı.")
        return
    if os.geteuid():
        sys.exit("sudo ile çalıştır: sudo ~/ddos-venv/bin/python deney_otomasyon.py")

    baslangic = time.time()
    sonuc = []
    for i, (ad, komut) in enumerate(plan, 1):
        if ad in bitenler:
            continue
        if not os.path.exists(komut[1]):
            sonuc.append((ad, "atlandı (dosya yok)"))
            continue
        print("\n===== [%d/%d] %s =====" % (i, len(plan), ad), flush=True)
        t = time.time()
        try:
            kod = subprocess.call(komut, cwd=BURADA)
            durum = "tamam" if kod == 0 else "HATA (çıkış %d)" % kod
        except Exception as e:  # noqa: BLE001
            durum = "HATA (%s)" % e
        if durum == "tamam":
            ilerleme_yaz(ad, "tamam")
        sonuc.append((ad, "%s  %.0f sn" % (durum, time.time() - t)))
        print("----- %s: %s -----" % (ad, sonuc[-1][1]), flush=True)

    print("\n==== Özet (%.0f dk) ====" % ((time.time() - baslangic) / 60))
    for ad, durum in sonuc:
        print("  %-30s %s" % (ad, durum))
    print("\nBütün sonuçlar: kayitlar/deneyler.csv  |  İlerleme: kayitlar/otomasyon_ilerleme.csv")


if __name__ == "__main__":
    main()
