#!/usr/bin/env python3
"""Kisi 2 - Suricata ile SYN flood tespiti (kayitli trafik uzerinde).

Elimizdeki syn_saldiri.pcap kaydini Suricata'ya verir, bir SYN flood kuraliyla
tarar ve Suricata'nin saldiriyi yakalayip yakalamadigini, kac alarm urettigini
ve alarm zamanlarini raporlar. Modelle karsilastirma icin "hazir tespit sistemi"
tarafini olusturur.

Cikti: suricata_kural.rules  (yazdigimiz kural)
       suricata_sonuc.txt    (tespit sonucu, ekibe teslim edilecek)

Kullanim: python3 suricata_deney.py     (sudo GEREKMEZ)
Onkosul : sudo apt install -y suricata   (bir kere)
"""
import os
import re
import shutil
import subprocess
import sys

BURADA = os.path.dirname(os.path.abspath(__file__))
PCAP = os.path.join(BURADA, "syn_saldiri.pcap")
KURAL_YOL = os.path.join(BURADA, "suricata_kural.rules")
SONUC_YOL = os.path.join(BURADA, "suricata_sonuc.txt")
LOG = "/tmp/suri_kisi2"

# SYN flood kurali: bir hedefe saniyede 100'den fazla SYN paketi gelirse alarm.
# flags:S  -> sadece SYN bayragi acik olan paketler (saldirinin imzasi)
KURAL = ('alert tcp any any -> any 80 (msg:"SYN flood tespit edildi"; '
         'flags:S; threshold: type threshold, track by_dst, count 100, '
         'seconds 1; sid:1000001; rev:1;)\n')


def zaman(satir):
    m = re.match(r"(\d\d/\d\d/\d\d\d\d-\d\d:\d\d:\d\d\.\d+)", satir)
    return m.group(1) if m else "?"


def main():
    if not shutil.which("suricata"):
        sys.exit("Once Suricata kur:  sudo apt install -y suricata")
    if not os.path.exists(PCAP):
        sys.exit("syn_saldiri.pcap bulunamadi. Once wireshark_yakala.py calistir.")

    open(KURAL_YOL, "w").write(KURAL)
    os.makedirs(LOG, exist_ok=True)
    for f in os.listdir(LOG):
        try:
            os.remove(os.path.join(LOG, f))
        except OSError:
            pass

    print("Suricata, syn_saldiri.pcap kaydini tariyor...", flush=True)
    subprocess.run(["suricata", "-r", PCAP, "-S", KURAL_YOL, "-l", LOG, "-k", "none"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    fastlog = os.path.join(LOG, "fast.log")
    satirlar = []
    if os.path.exists(fastlog):
        satirlar = [s for s in open(fastlog) if "SYN flood" in s]
    alarm = len(satirlar)
    ilk = zaman(satirlar[0]) if satirlar else "-"
    son = zaman(satirlar[-1]) if satirlar else "-"

    m = []
    m.append("=== SURICATA SYN FLOOD TESPIT SONUCU (Kisi 2) ===")
    m.append("")
    m.append("Kullanilan kural: Bir hedefe saniyede 100'den fazla SYN paketi")
    m.append("                  gelirse 'SYN flood' alarmi uret.")
    m.append("Taranan kayit   : syn_saldiri.pcap")
    m.append("")
    m.append("Uretilen alarm sayisi : %d" % alarm)
    m.append("Ilk alarm zamani      : %s" % ilk)
    m.append("Son alarm zamani      : %s" % son)
    m.append("")
    if alarm > 0:
        m.append("SONUC: Suricata saldiriyi TESPIT ETTI.")
        m.append("Yani hazir bir kural tabanli sistem de SYN flood'u yakaliyor;")
        m.append("modelimizle karsilastirma icin referans olarak kullanilabilir.")
    else:
        m.append("SONUC: Alarm uretilmedi (kural ya da kayit kontrol edilmeli).")
    metin = "\n".join(m) + "\n"

    open(SONUC_YOL, "w").write(metin)
    print()
    print(metin)
    print("Kaydedildi:", SONUC_YOL)
    print("Kural dosyasi:", KURAL_YOL)


if __name__ == "__main__":
    main()
