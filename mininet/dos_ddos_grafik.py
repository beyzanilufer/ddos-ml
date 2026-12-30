#!/usr/bin/env python3
"""Kisi 2 - DoS/DDoS karsilastirmasi ve grafik (arastirma sorusu AS1).

Dort durumu olcer:
  DoS  (1 saldirgan)  -> savunma yok / SYN cookies acik
  DDoS (4 saldirgan)  -> savunma yok / SYN cookies acik

Her durumda sunucunun 3 saniyede kac baglanti istegini DUSURDUGUNU sayar ve
bir cubuk grafige doker: dusen_istek_grafik.png

Kullanim: sudo python3 dos_ddos_grafik.py
"""
import os
import sys
import time

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

from mininet.clean import cleanup

from ag import agi_kur, agi_kapat, SUNUCULAR
from syn_deney import savunma, saldiri_baslat, saldiri_durdur, _say

WEB = SUNUCULAR["web"]
BURADA = os.path.dirname(os.path.abspath(__file__))
TOPLAM_PPS = 8000


def olc(net, saldirganlar, defans_acik):
    """Saldiri sirasinda 3 saniyede dusurulen baglanti istegi sayisi."""
    interval_us = int(1_000_000 / (TOPLAM_PPS / len(saldirganlar)))
    savunma(net, defans_acik)
    procs = saldiri_baslat(net, saldirganlar, interval_us)
    time.sleep(2)
    net["web"].cmd("nstat >/dev/null 2>&1")
    time.sleep(3)
    dump = net["web"].cmd("nstat 2>/dev/null")
    dusen = _say(dump, "TcpExtTCPReqQFullDrop") + _say(dump, "TcpExtListenDrops")
    saldiri_durdur(net, saldirganlar, procs)
    time.sleep(1)
    return dusen


def main():
    if os.geteuid():
        sys.exit("Basina sudo yaz: sudo python3 dos_ddos_grafik.py")
    cleanup()
    print("Ag kuruluyor (10-20 sn)...", flush=True)
    net = agi_kur(kullanici=10, gecikme=False)
    for ad in ["a1", "a2", "a3", "a4", "k1"]:
        net[ad].cmd("ping -c1 -W2 %s >/dev/null 2>&1" % WEB)
    try:
        gruplar = [("DoS\n(1 saldirgan)", ["a1"]),
                   ("DDoS\n(4 saldirgan)", ["a1", "a2", "a3", "a4"])]
        savunmasiz, cookieli = [], []
        print("\nOlculuyor (her durum ~6 sn)...\n", flush=True)
        for ad, saldirganlar in gruplar:
            d_off = olc(net, saldirganlar, False)
            d_on = olc(net, saldirganlar, True)
            savunmasiz.append(d_off)
            cookieli.append(d_on)
            print("%-18s | savunmasiz dusen: %6d | SYN cookies dusen: %6d"
                  % (ad.replace("\n", " "), d_off, d_on), flush=True)

        etiketler = [g[0] for g in gruplar]
        x = np.arange(len(etiketler))
        w = 0.35
        fig, ax = plt.subplots(figsize=(7, 5))
        b1 = ax.bar(x - w / 2, savunmasiz, w, label="Savunma yok", color="#d9534f")
        b2 = ax.bar(x + w / 2, cookieli, w, label="SYN cookies acik", color="#5cb85c")
        ax.set_ylabel("3 saniyede dusurulen baglanti istegi")
        ax.set_title("SYN flood: Savunmasiz vs SYN cookies")
        ax.set_xticks(x)
        ax.set_xticklabels(etiketler)
        ax.legend()
        ax.bar_label(b1, fmt="%d")
        ax.bar_label(b2, fmt="%d")
        fig.tight_layout()
        yol = os.path.join(BURADA, "dusen_istek_grafik.png")
        fig.savefig(yol, dpi=150)
        print("\nGrafik kaydedildi:", yol, flush=True)
    finally:
        agi_kapat(net)


if __name__ == "__main__":
    main()
