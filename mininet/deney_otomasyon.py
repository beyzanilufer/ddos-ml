#!/usr/bin/env python3
"""Kisi 2 - Ortak deney otomasyonu.

Uc saldiri turunu (SYN / UDP / HTTP) ayni agda, ayni olcum duzeniyle otomatik
calistirir ve her deneyin sonucunu tek bir CSV'ye yazar. Ekibin butun
deneylerini ayni cercevede kosturmak icindir.

Her deneyde olculen: gecikme, paket kaybi, aktarim hizi, dusurulen baglanti
istegi ve kullanici basari orani.

Deney matrisi asagidaki DENEYLER listesinde; satir ekleyip cikararak
genisletilebilir (hiz, saldirgan sayisi, savunma vb.).

Cikti: deney_sonuclari.csv
Kullanim: sudo python3 deney_otomasyon.py
"""
import csv
import os
import sys
import time

from mininet.clean import cleanup

from ag import agi_kur, agi_kapat, SUNUCULAR
from syn_deney import savunma, saldiri_baslat, saldiri_durdur
from syn_deney import olcum as kullanici_basari
from olcum import gecikme_kayip, aktarim_hizi, dusen_istek

WEB = SUNUCULAR["web"]
BURADA = os.path.dirname(os.path.abspath(__file__))
HTTP_YUKU = os.path.join(BURADA, "http_yuku.py")
SYN_PPS = 8000
SALDIRGANLAR = ["a1", "a2", "a3", "a4"]

# (ad, saldiri_turu, saldirgan_sayisi, syn_cookies)
#   saldiri_turu: "yok" | "syn" | "udp" | "http"
DENEYLER = [
    ("Saldiri yok",          "yok",  0, False),
    ("SYN DoS savunmasiz",   "syn",  1, False),
    ("SYN DoS cookies",      "syn",  1, True),
    ("SYN DDoS savunmasiz",  "syn",  4, False),
    ("SYN DDoS cookies",     "syn",  4, True),
    ("UDP DoS",              "udp",  1, False),
    ("UDP DDoS",             "udp",  4, False),
    ("HTTP DoS",             "http", 1, False),
    ("HTTP DDoS",            "http", 4, False),
]


def saldiri_baslat_genel(net, tur, sayi):
    """Saldiri turune gore baslatir; durdurmak icin (tur, saldirganlar, procs) doner."""
    saldirganlar = SALDIRGANLAR[:sayi]
    if tur == "syn":
        interval = int(1_000_000 / (SYN_PPS / sayi))
        return ("syn", saldirganlar, saldiri_baslat(net, saldirganlar, interval))
    if tur == "udp":
        procs = [net[a].popen(
            "/usr/sbin/hping3 --udp -p 80 -i u500 --data 1400 %s" % WEB, shell=True)
            for a in saldirganlar]
        return ("udp", saldirganlar, procs)
    if tur == "http":
        procs = [net[a].popen(
            [sys.executable, HTTP_YUKU, WEB, "--sure", "30", "--baglanti", "50"])
            for a in saldirganlar]
        return ("http", saldirganlar, procs)
    return (None, [], [])


def saldiri_durdur_genel(net, durdurucu):
    tur, saldirganlar, procs = durdurucu
    if tur == "syn":
        saldiri_durdur(net, saldirganlar, procs)
        return
    for a in saldirganlar:
        net[a].cmd("pkill -9 -f hping3 2>/dev/null")
        net[a].cmd("pkill -9 -f http_yuku 2>/dev/null")
    for p in procs:
        try:
            p.kill()
        except Exception:
            pass
    time.sleep(1)


def bir_deney(net, ad, tur, sayi, cookies):
    savunma(net, cookies)
    durdurucu = (None, [], [])
    if tur != "yok":
        durdurucu = saldiri_baslat_genel(net, tur, sayi)
        time.sleep(2)
    dusen = dusen_istek(net) if tur != "yok" else 0
    rtt, kayip = gecikme_kayip(net)
    basari, toplam, _ = kullanici_basari(net)
    hiz = aktarim_hizi(net)
    if tur != "yok":
        saldiri_durdur_genel(net, durdurucu)
    time.sleep(1)
    return {
        "Deney": ad, "Saldiri": tur, "Saldirgan": sayi,
        "SYN cookies": "acik" if cookies else "kapali",
        "Gecikme (ms)": rtt, "Paket kaybi (%)": kayip,
        "Aktarim (Mbit/s)": hiz, "Dusen istek": dusen,
        "Basari": "%d/%d" % (basari, toplam),
    }


def main():
    if os.geteuid():
        sys.exit("Basina sudo yaz: sudo python3 deney_otomasyon.py")
    cleanup()
    print("Ag kuruluyor (10-20 sn)...", flush=True)
    net = agi_kur(kullanici=10, gecikme=True)
    for ad in SALDIRGANLAR + ["k1"]:
        net[ad].cmd("ping -c1 -W2 %s >/dev/null 2>&1" % WEB)

    satirlar = []
    try:
        print("\n%d deney calistirilacak (her biri ~12 sn).\n" % len(DENEYLER), flush=True)
        for ad, tur, sayi, cookies in DENEYLER:
            try:
                r = bir_deney(net, ad, tur, sayi, cookies)
            except Exception as e:  # noqa: BLE001
                print("  [HATA] %s: %s" % (ad, e), flush=True)
                # saldiriyi temizlemeyi dene
                for a in SALDIRGANLAR:
                    net[a].cmd("pkill -9 -f hping3 2>/dev/null")
                    net[a].cmd("pkill -9 -f http_yuku 2>/dev/null")
                continue
            satirlar.append(r)
            print("%-22s gecikme:%7s ms kayip:%4s%% hiz:%6s dusen:%7d basari:%s"
                  % (ad, r["Gecikme (ms)"], r["Paket kaybi (%)"],
                     r["Aktarim (Mbit/s)"], r["Dusen istek"], r["Basari"]), flush=True)
    finally:
        agi_kapat(net)

    kolonlar = ["Deney", "Saldiri", "Saldirgan", "SYN cookies", "Gecikme (ms)",
                "Paket kaybi (%)", "Aktarim (Mbit/s)", "Dusen istek", "Basari"]
    yol = os.path.join(BURADA, "deney_sonuclari.csv")
    with open(yol, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=kolonlar)
        w.writeheader()
        w.writerows(satirlar)
    print("\nKaydedildi:", yol)


if __name__ == "__main__":
    main()
