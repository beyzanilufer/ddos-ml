#!/usr/bin/env python3
"""DoS/DDoS projesi - HTTP flood deneyi ve IP engelleme (Kişi 1)

Bir kayıt boyunca: 30 sn normal, 60 sn HTTP flood, 30 sn toparlanma. Bu sırada
10 normal kullanıcı siteyi gezer; onların gecikmesi, başarısı ve hızı ölçülür.
Böylece "saldırı normal kullanıcıyı ne kadar bozdu, müdahale ne kadar rahatlattı"
sorusu tek kayıtta görülür.

  sudo python3 http_deney.py                      DoS (1 saldırgan), müdahale yok
  sudo python3 http_deney.py --saldirgan 4        DDoS (4 saldırgan)
  sudo python3 http_deney.py --saldirgan 4 --mudahale   tespit sonrası IP engelleme
  sudo python3 http_deney.py --hiz 600            toplam saniyede 600 istek

DoS ve DDoS karşılaştırılırken toplam hız sabittir: --hiz saldırganlara eşit
bölünür (4 saldırgan, --hiz 600 → her biri 150). Engelleme yalnızca saldırgan
IP'lerini keser; normal kullanıcılar listede olmadığı için etkilenmemeli.

Kayıt kayitlar/ altına: trafik.pcap (r4'te), istekler.csv (normal kullanıcılar).
"""
import argparse
import os
import sys
import time

# Saldırgan cihazların adı ve IP'si (ag.py ile aynı)
SALDIRGAN_IP = {"a1": "10.0.2.11", "a2": "10.0.2.12", "a3": "10.0.3.11", "a4": "10.0.3.12"}
SIRA = ["a1", "a2", "a3", "a4"]            # DoS: yalnızca a1; DDoS: dördü
NORMAL_SURE = 30
SALDIRI_SURE = 60
TOPARLANMA = 30
TESPIT_GECIKME = 5                          # müdahale, saldırı başından bu kadar sonra
VARSAYILAN_BAGLANTI = 120                   # toplam eşzamanlı bağlantı


def saldiri_baslat(net, saldirganlar, hedef_ip, saniye, toplam_baglanti):
    """Her saldırganda http_yuku.py'yi başlatır; toplam bağlantıyı eşit böler."""
    kisi = max(1, toplam_baglanti // len(saldirganlar))
    yol = os.path.join(os.path.dirname(os.path.abspath(__file__)), "http_yuku.py")
    procs = []
    for ad in saldirganlar:
        procs.append(net[ad].popen(
            [sys.executable, yol, hedef_ip, "--sure", str(saniye), "--baglanti", str(kisi)]))
    return procs


def ip_engelle(net, saldirganlar):
    """Saldırgan IP'lerini r4'te keser (Kişi 1 müdahalesi)."""
    for ad in saldirganlar:
        net["r4"].cmd(f"iptables -I FORWARD -s {SALDIRGAN_IP[ad]} -j DROP")


def ip_engeli_kaldir(net, saldirganlar):
    for ad in saldirganlar:
        net["r4"].cmd(f"iptables -D FORWARD -s {SALDIRGAN_IP[ad]} -j DROP")


def main():
    p = argparse.ArgumentParser(description="HTTP flood deneyi ve IP engelleme")
    p.add_argument("--saldirgan", type=int, choices=(1, 4), default=1,
                   help="1 = DoS, 4 = DDoS")
    p.add_argument("--baglanti", type=int, default=VARSAYILAN_BAGLANTI,
                   help="toplam eşzamanlı bağlantı (saldırganlara bölünür)")
    p.add_argument("--mudahale", action="store_true", help="tespit sonrası IP engelleme uygula")
    p.add_argument("--tohum", type=int, default=1)
    p.add_argument("--gecikmesiz", action="store_true", help="netem olmadan (yalnızca deneme)")
    a = p.parse_args()
    if os.geteuid():
        sys.exit("Başına sudo yazarak çalıştır: sudo python3 http_deney.py")

    from mininet.clean import cleanup
    from mininet.log import setLogLevel
    import ag
    import trafik

    saldirganlar = SIRA[:a.saldirgan]
    hedef = ag.SUNUCULAR["web"]
    sure = NORMAL_SURE + SALDIRI_SURE + TOPARLANMA
    tur = "DDoS" if a.saldirgan == 4 else "DoS"
    etiket = f"http_{tur}{'_mudahale' if a.mudahale else ''}"

    ana = os.path.join(os.path.dirname(os.path.abspath(__file__)), "kayitlar")
    klasor = os.path.join(ana, f"{etiket}_{time.strftime('%Y%m%d_%H%M%S')}")
    os.makedirs(klasor)

    setLogLevel("output")
    cleanup()
    print(f"Ağ kuruluyor... ({tur}, toplam {a.baglanti} baglanti, "
          f"müdahale {'var' if a.mudahale else 'yok'})", flush=True)
    net = ag.agi_kur(trafik.KULLANICI["normal"], not a.gecikmesiz)
    try:
        dinleyen = trafik.yakala(net, klasor)
        basla = time.time() + 3
        kullanicilar = trafik.trafik_baslat(net, "normal", klasor, basla, sure, a.tohum)
        print(f"Kayıt başladı: {sure} sn. Bekle...", flush=True)

        time.sleep(max(0, basla + NORMAL_SURE - time.time()))
        print(f"  {NORMAL_SURE}. sn: {tur} saldırısı başladı", flush=True)
        saldiri = saldiri_baslat(net, saldirganlar, hedef, SALDIRI_SURE, a.baglanti)

        if a.mudahale:
            time.sleep(TESPIT_GECIKME)
            ip_engelle(net, saldirganlar)
            print(f"  {NORMAL_SURE + TESPIT_GECIKME}. sn: saldırgan IP'leri engellendi", flush=True)

        for s in saldiri:
            try:
                s.wait(timeout=SALDIRI_SURE + 10)
            except Exception:
                s.kill()
        print(f"  {NORMAL_SURE + SALDIRI_SURE}. sn: saldırı bitti", flush=True)

        time.sleep(max(0, basla + sure - time.time()))
        istekler = trafik.trafik_bitir(kullanicilar, klasor)
        kayip = trafik.yakalamayi_bitir(dinleyen, klasor)
    finally:
        if a.mudahale:
            ip_engeli_kaldir(net, saldirganlar)
        ag.agi_kapat(net)
        trafik.sahibini_duzelt(ana)

    asamalar = [("normal", 0, NORMAL_SURE),
                ("saldırı", NORMAL_SURE, NORMAL_SURE + SALDIRI_SURE),
                ("toparlanma", NORMAL_SURE + SALDIRI_SURE, sure)]
    import statistics
    print(f"\n{'Aşama':<12}{'İstek':>7}{'Başarısız':>11}{'Sayfa süresi':>14}{'Hız':>14}")
    for ad, bas, son in asamalar:
        grup = [i for i in istekler if bas <= float(i["saniye"]) < son]
        if not grup:
            print(f"{ad:<12}{'0':>7}{'-':>11}{'-':>14}{'-':>14}")
            continue
        kotu = sum(i["durum"] != "tamam" for i in grup) / len(grup) * 100
        sayfa = [float(i["sure_sn"]) for i in grup if i["islem"] == "sayfa"]
        ortanca = f"{statistics.median(sayfa):.2f} sn" if sayfa else "-"
        hiz = sum(int(i["bayt"]) for i in grup) * 8 / 1e6 / (son - bas)
        print(f"{ad:<12}{len(grup):>7}{'%' + format(kotu, '.1f'):>11}{ortanca:>14}{hiz:>7.1f} Mbit/s")

    boy = os.path.getsize(f"{klasor}/trafik.pcap") / 1e6
    print(f"\nKayıt: {klasor}  ({boy:.0f} MB, kaçan paket: {kayip})")


if __name__ == "__main__":
    main()
