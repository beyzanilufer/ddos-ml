#!/usr/bin/env python3
"""Kisi 2 - SYN flood olcumleri (ekibe teslim edilecek veriler).

Her durumda su olcumleri alir:
  - Gecikme (ping RTT, ms)
  - Paket kaybi (%)
  - Aktarim hizi (iperf3, Mbit/s)
  - Dusurulen baglanti istegi (sunucu kuyrugu)
  - Kullanici basari orani (curl)

Durumlar: saldiri yok / DoS(1) savunmasiz / DoS SYN cookies /
          DDoS(4) savunmasiz / DDoS SYN cookies

Cikti: olcum_sonuclari.csv  ve  olcum_sonuclari.txt

Kullanim: sudo python3 olcum.py
"""
import csv
import os
import re
import sys
import time

from mininet.clean import cleanup

from ag import agi_kur, agi_kapat, SUNUCULAR
from syn_deney import savunma, saldiri_baslat, saldiri_durdur, _say
from syn_deney import olcum as curl_basari

WEB = SUNUCULAR["web"]
BURADA = os.path.dirname(os.path.abspath(__file__))
TOPLAM_PPS = 8000


def gecikme_kayip(net):
    out = net["k1"].cmd("ping -c 10 -i 0.2 -W 2 %s" % WEB)
    k = re.search(r"(\d+)% packet loss", out)
    r = re.search(r"= [\d.]+/([\d.]+)/", out)
    return (round(float(r.group(1)), 2) if r else -1,
            int(k.group(1)) if k else -1)


def aktarim_hizi(net):
    net["web"].cmd("pkill iperf3 2>/dev/null")
    time.sleep(0.3)
    net["web"].cmd("iperf3 -s -1 -D")
    time.sleep(1)
    out = net["k1"].cmd("iperf3 -c %s -t 3 -f m 2>/dev/null" % WEB)
    m = re.search(r"([\d.]+) Mbits/sec\s+receiver", out)
    return round(float(m.group(1)), 1) if m else -1


def dusen_istek(net, sure=3):
    net["web"].cmd("nstat >/dev/null 2>&1")
    time.sleep(sure)
    dump = net["web"].cmd("nstat 2>/dev/null")
    return _say(dump, "TcpExtTCPReqQFullDrop") + _say(dump, "TcpExtListenDrops")


def durum_olc(net, ad, saldirganlar, defans):
    savunma(net, defans)
    procs = []
    if saldirganlar:
        interval = int(1_000_000 / (TOPLAM_PPS / len(saldirganlar)))
        procs = saldiri_baslat(net, saldirganlar, interval)
        time.sleep(2)
    dusen = dusen_istek(net) if saldirganlar else 0
    rtt, kayip = gecikme_kayip(net)
    basari, toplam, _ = curl_basari(net)
    hiz = aktarim_hizi(net)
    if saldirganlar:
        saldiri_durdur(net, saldirganlar, procs)
    time.sleep(1)
    return {
        "Durum": ad,
        "Gecikme (ms)": rtt,
        "Paket kaybi (%)": kayip,
        "Aktarim (Mbit/s)": hiz,
        "Dusen istek": dusen,
        "Basari": "%d/%d" % (basari, toplam),
    }


def main():
    if os.geteuid():
        sys.exit("Basina sudo yaz: sudo python3 olcum.py")
    cleanup()
    print("Ag kuruluyor (10-20 sn)...", flush=True)
    net = agi_kur(kullanici=10, gecikme=True)   # gecikme olcumu icin netem acik
    for ad in ["a1", "a2", "a3", "a4", "k1"]:
        net[ad].cmd("ping -c1 -W2 %s >/dev/null 2>&1" % WEB)

    durumlar = [
        ("1-Saldiri yok", [], False),
        ("2-DoS savunmasiz", ["a1"], False),
        ("3-DoS SYN cookies", ["a1"], True),
        ("4-DDoS savunmasiz", ["a1", "a2", "a3", "a4"], False),
        ("5-DDoS SYN cookies", ["a1", "a2", "a3", "a4"], True),
    ]
    satirlar = []
    try:
        print("\nOlculuyor (her durum ~12 sn)...\n", flush=True)
        for ad, sald, defans in durumlar:
            r = durum_olc(net, ad, sald, defans)
            satirlar.append(r)
            print("%-20s gecikme:%6s ms  kayip:%3s%%  hiz:%6s Mbit  "
                  "dusen:%6d  basari:%s"
                  % (r["Durum"], r["Gecikme (ms)"], r["Paket kaybi (%)"],
                     r["Aktarim (Mbit/s)"], r["Dusen istek"], r["Basari"]),
                  flush=True)
    finally:
        agi_kapat(net)

    kolonlar = ["Durum", "Gecikme (ms)", "Paket kaybi (%)",
                "Aktarim (Mbit/s)", "Dusen istek", "Basari"]
    csv_yol = os.path.join(BURADA, "olcum_sonuclari.csv")
    with open(csv_yol, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=kolonlar)
        w.writeheader()
        w.writerows(satirlar)

    txt_yol = os.path.join(BURADA, "olcum_sonuclari.txt")
    with open(txt_yol, "w") as f:
        f.write("SYN FLOOD OLCUM SONUCLARI (Kisi 2)\n")
        f.write("=" * 60 + "\n\n")
        for r in satirlar:
            f.write("%s\n" % r["Durum"])
            for k in kolonlar[1:]:
                f.write("    %-18s: %s\n" % (k, r[k]))
            f.write("\n")

    print("\nKaydedildi:\n  %s\n  %s" % (csv_yol, txt_yol))


if __name__ == "__main__":
    main()
