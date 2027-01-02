#!/usr/bin/env python3
"""Kişi 2 - Ortak deney otomasyonu.

Üç saldırının (SYN / UDP / HTTP) HAZIR deney dosyalarını, ortak deney planına göre
sırayla ve RASTGELE sırayla çalıştırır. Kendisi ağ kurmaz, saldırı yapmaz; her
deneyi ilgili dosyayı (syn_deney.py / udp_deney.py / http_deney.py / trafik.py) bir
alt süreç olarak çağırarak koşturur. Her deney kendi ağını kurar, ölçer, kapatır ve
sonucunu kayitlar/deneyler.csv'ye ekler.

Plan: her saldırı için DoS(1) ve DDoS(4), 5 hız, savunmasız + savunmalı; ayrıca
saldırısız referanslar (normal, ani yoğunluk). Toplam hız DoS ve DDoS'ta eşittir
(deney dosyaları --hiz'i saldırganlara böler).

  sudo ~/ddos-venv/bin/python deney_otomasyon.py --kuru          sadece listele
  sudo ~/ddos-venv/bin/python deney_otomasyon.py --sadece syn    yalnızca SYN deneyleri
  sudo ~/ddos-venv/bin/python deney_otomasyon.py --tohum 1 2 3   her deneyi bu tohumlarla tekrarla
  sudo ~/ddos-venv/bin/python deney_otomasyon.py --sirayla       rastgele karıştırma
"""
import argparse
import os
import random
import subprocess
import sys
import time

BURADA = os.path.dirname(os.path.abspath(__file__))

# Her saldırının hız basamakları (saldırı başına TOPLAM). Ekip değiştirebilir.
HIZLAR = {
    "http": [100, 200, 300, 400, 800],
    "udp":  [100, 200, 300, 400, 800],
    "syn":  [2000, 4000, 6000, 8000, 12000],
}
# Her saldırının deney dosyası ve savunma ("karar") seçenekleri
SALDIRILAR = {
    "syn":  {"dosya": "syn_deney.py",  "kararlar": ["yok", "cookies"]},
    "udp":  {"dosya": "udp_deney.py",  "kararlar": ["yok", "limit"]},
    "http": {"dosya": "http_deney.py", "kararlar": ["yok", "model"]},
}
REFERANSLAR = ["normal", "yogunluk"]   # saldırısız kayıtlar (trafik.py)


def python_yolu():
    venv = os.path.expanduser("~/ddos-venv/bin/python")
    return venv if os.path.exists(venv) else sys.executable


def plan_olustur(saldiri_turleri, tohumlar, referans):
    """(ad, komut) çiftlerinden oluşan deney planını üretir."""
    py = python_yolu()
    plan = []
    for tohum in tohumlar:
        if referans:
            for senaryo in REFERANSLAR:
                ad = "trafik_%s_t%d" % (senaryo, tohum)
                plan.append((ad, [py, os.path.join(BURADA, "trafik.py"), senaryo,
                                  "--rol", "test", "--tohum", str(tohum)]))
        for tur in saldiri_turleri:
            bilgi = SALDIRILAR[tur]
            dosya = os.path.join(BURADA, bilgi["dosya"])
            for saldirgan in (1, 4):
                etiket_tur = "DDoS" if saldirgan == 4 else "DoS"
                for hiz in HIZLAR[tur]:
                    for karar in bilgi["kararlar"]:
                        ad = "%s_%s_h%d_%s_t%d" % (tur, etiket_tur, hiz, karar, tohum)
                        plan.append((ad, [py, dosya, "--saldirgan", str(saldirgan),
                                          "--hiz", str(hiz), "--karar", karar,
                                          "--rol", "test", "--tohum", str(tohum)]))
    return plan


def main():
    p = argparse.ArgumentParser(description="Ortak deney otomasyonu")
    p.add_argument("--sadece", nargs="+", choices=list(SALDIRILAR),
                   help="yalnızca bu saldırı türleri (varsayılan: hepsi)")
    p.add_argument("--tohum", type=int, nargs="+", default=[1],
                   help="deneyleri bu tohumlarla tekrarla")
    p.add_argument("--referanssiz", action="store_true",
                   help="saldırısız referans kayıtlarını (normal, yogunluk) atla")
    p.add_argument("--sirayla", dest="karisik", action="store_false",
                   help="rastgele karıştırma, plandaki sırayla çalıştır")
    p.add_argument("--kuru", action="store_true", help="sadece listele, çalıştırma")
    p.add_argument("--karistirma-tohumu", type=int, default=1,
                   help="rastgele sıralamanın tohumu (tekrarlanabilir olsun diye)")
    p.set_defaults(karisik=True)
    a = p.parse_args()

    turler = a.sadece or list(SALDIRILAR)
    plan = plan_olustur(turler, a.tohum, not a.referanssiz)
    if a.karisik:
        random.Random(a.karistirma_tohumu).shuffle(plan)

    print("Toplam %d deney. Sıra: %s." % (len(plan), "rastgele" if a.karisik else "plandaki gibi"))
    for i, (ad, _) in enumerate(plan, 1):
        print("  %3d. %s" % (i, ad))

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
        sonuc.append((ad, "%s  %.0f sn" % (durum, time.time() - t)))
        print("----- %s: %s -----" % (ad, sonuc[-1][1]), flush=True)

    print("\n==== Özet (%.0f dk) ====" % ((time.time() - baslangic) / 60))
    for ad, durum in sonuc:
        print("  %-34s %s" % (ad, durum))
    print("\nBütün sonuçlar: kayitlar/deneyler.csv")


if __name__ == "__main__":
    main()
