#!/usr/bin/env python3
"""DoS/DDoS projesi - HTTP flood ile ani yoğunluğun paket düzeyinde farkı (Kişi 1)

Ani yoğunluk (flash crowd) ve HTTP flood yüzeyde benzer: ikisinde de çok istek
gelir. Ama paket düzeyinde ayrışırlar. Bu script bir trafik.pcap'i okur ve
Wireshark'ta "Statistics > Conversations" ile elle bakacağın sayıları otomatik
çıkarır: hangi kaynak ne kadar bağlantı açmış, kaç istek atmış.

  python3 inceleme.py kayitlar/http_DDoS_.../trafik.pcap
  python3 inceleme.py kayitlar/yogunluk_.../trafik.pcap --bas 30 --son 90

--bas/--son yoğun aşamayı seçer (varsayılan 30-90 sn). İki kaydı aynı pencerede
karşılaştırırsan fark nettir: floodda birkaç kaynak çok sayıda bağlantıyı
sürekli açar; ani yoğunlukta çok kullanıcı ölçülü sayıda bağlantı kurar.
Wireshark kullanmayı gerektirmez, tek araç tshark'tır.
"""
import argparse
import collections
import os
import subprocess
import sys

KULLANICI_AG = "10.0.1."           # normal kullanıcılar
SALDIRGAN_AG = ("10.0.2.", "10.0.3.")


def oku(pcap, bas, son):
    """tshark ile pencere içindeki her paketin kaynağını ve SYN bayrağını alır."""
    filtre = f"frame.time_relative >= {bas} && frame.time_relative < {son} && tcp.dstport == 80"
    cikti = subprocess.run(
        ["tshark", "-r", pcap, "-Y", filtre, "-T", "fields",
         "-e", "ip.src", "-e", "tcp.flags.syn", "-e", "tcp.stream"],
        capture_output=True, text=True, check=True).stdout
    return [s.split("\t") for s in cikti.splitlines() if s]


def ozetle(satirlar, bas, son):
    paket = collections.Counter()
    syn = collections.Counter()
    akislar = collections.defaultdict(set)
    for parcalar in satirlar:
        if len(parcalar) < 3 or not parcalar[0]:
            continue
        kaynak, bayrak, akis = parcalar[0], parcalar[1], parcalar[2]
        paket[kaynak] += 1
        if bayrak == "1":
            syn[kaynak] += 1
        if akis:
            akislar[kaynak].add(akis)
    sure = son - bas
    print(f"\nPencere: {bas}-{son} sn ({sure} sn), web'e (tcp/80) giden paketler\n")
    print(f"{'Kaynak':<14}{'Rol':<12}{'Paket/sn':>10}{'Bağlantı':>10}{'Bağlantı/sn':>13}")
    birlesik = []
    for kaynak in sorted(paket, key=lambda k: -paket[k]):
        rol = ("kullanıcı" if kaynak.startswith(KULLANICI_AG)
               else "saldırgan" if kaynak.startswith(SALDIRGAN_AG) else "-")
        bag = len(akislar[kaynak])
        print(f"{kaynak:<14}{rol:<12}{paket[kaynak] / sure:>10.1f}"
              f"{bag:>10}{bag / sure:>13.2f}")
        birlesik.append((rol, paket[kaynak], bag))

    def grup(hedef_rol):
        g = [b for b in birlesik if b[0] == hedef_rol]
        return len(g), sum(b[1] for b in g), sum(b[2] for b in g)

    kn, kp, kb = grup("kullanıcı")
    sn, sp, sb = grup("saldırgan")
    print("\nÖzet:")
    if kn:
        print(f"  {kn} kullanıcı: toplam {kb} bağlantı, "
              f"kaynak başına ort. {kb / kn:.1f} bağlantı, {kp / kn / sure:.1f} paket/sn")
    if sn:
        print(f"  {sn} saldırgan: toplam {sb} bağlantı, "
              f"kaynak başına ort. {sb / sn:.1f} bağlantı, {sp / sn / sure:.1f} paket/sn")
    if kn and sn:
        print(f"  Saldırgan başına bağlantı hızı, kullanıcının "
              f"~{(sb / sn) / max(1, kb / kn):.0f} katı")


def main():
    p = argparse.ArgumentParser(description="HTTP flood ile ani yoğunluğun farkı")
    p.add_argument("pcap", help="bir trafik.pcap yolu")
    p.add_argument("--bas", type=float, default=30, help="pencere başı (sn)")
    p.add_argument("--son", type=float, default=90, help="pencere sonu (sn)")
    a = p.parse_args()
    if not os.path.exists(a.pcap):
        sys.exit(f"Dosya yok: {a.pcap}")
    import shutil
    if not shutil.which("tshark"):
        sys.exit("tshark yok. Kur: sudo apt install -y tshark")
    ozetle(oku(a.pcap, a.bas, a.son), a.bas, a.son)


if __name__ == "__main__":
    main()
