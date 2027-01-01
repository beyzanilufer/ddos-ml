#!/usr/bin/env python3
"""DoS/DDoS projesi - HTTP flood deneyi ve IP engelleme (Kişi 1)

Bir kayıt boyunca: 30 sn normal, 60 sn HTTP flood, 30 sn toparlanma. Bu sırada
10 normal kullanıcı siteyi gezer; onların gecikmesi, başarısı ve hızı ölçülür.
Böylece "saldırı normal kullanıcıyı ne kadar bozdu, müdahale ne kadar rahatlattı"
sorusu tek kayıtta görülür.

--hiz N: bütün saldırganların TOPLAM saniyede en çok N isteği. Saldırganlara eşit
bölünür (4 saldırgan, --hiz 400: her biri 100), böylece DoS ile DDoS'ta yük aynı kalır.
Toplam bağlantı sayısı (--baglanti) hızdan bağımsızdır ve sabit tutulur. Hat dolunca
istenen hıza ulaşılamayabilir; gerçekte gönderilen saldiri.json'a yazılır.

Model kütüphaneleri ~/ddos-venv içinde olduğu için o Python ile çalıştırılır:
  sudo ~/ddos-venv/bin/python http_deney.py                 DoS (1 saldırgan), müdahale yok
  sudo ~/ddos-venv/bin/python http_deney.py --saldirgan 4   DDoS (4 saldırgan)
  sudo ~/ddos-venv/bin/python http_deney.py --saldirgan 4 --karar model   model kararıyla IP engelleme

--karar yok (varsayılan): model r4'te çalışır, karar yazar ama engellemez.
Her kayıt kayitlar/deneyler.csv'ye bir satır ekler; --rol pilotta "inceleme" kalır.
Kimin engelleneceği engelleme.py'de, trafikten seçilir. SALDIRGAN_IP yalnızca
sonuçta doğru ve yanlış engellenenleri saymak için kullanılır.

Kayıt kayitlar/ altına: trafik.pcap (r4'te), istekler.csv (normal kullanıcılar),
model.csv (modelin ham çıktısı), kararlar.csv, engellenen.csv, mudahale.json,
gecikme.csv, kuyruk.csv, asama_ozet.csv (ag_olcum.py).
"""
import argparse
import json
import os
import random
import sys
import time

# Saldırgan cihazların adı ve IP'si (ag.py ile aynı)
SALDIRGAN_IP = {"a1": "10.0.2.11", "a2": "10.0.2.12", "a3": "10.0.3.11", "a4": "10.0.3.12"}
SIRA = ["a1", "a2", "a3", "a4"]            # DoS: yalnızca a1; DDoS: dördü
NORMAL_SURE = 30
SALDIRI_SURE = 60
TOPARLANMA = 30
VARSAYILAN_BAGLANTI = 120                   # toplam eşzamanlı bağlantı


def saldiri_baslat(net, saldirganlar, hedef_ip, saniye, toplam_baglanti, toplam_hiz=None):
    """Her saldırganda http_yuku.py'yi başlatır; toplam bağlantıyı ve hızı eşit böler."""
    kisi = max(1, toplam_baglanti // len(saldirganlar))
    yol = os.path.join(os.path.dirname(os.path.abspath(__file__)), "http_yuku.py")
    hiz = ["--hiz", str(toplam_hiz / len(saldirganlar))] if toplam_hiz else []
    procs = []
    for ad in saldirganlar:
        procs.append(net[ad].popen(
            [sys.executable, yol, hedef_ip, "--sure", str(saniye), "--baglanti", str(kisi), *hiz]))
    return procs


def ip_engelle(net, saldirganlar):
    """Bilinen saldırganları r4'te keser. Deneyde kullanılmaz; demo.py için duruyor."""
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
    p.add_argument("--hiz", type=int,
                   help="toplam istek/sn (saldırganlara bölünür; verilmezse sınırsız)")
    p.add_argument("--karar", choices=("yok", "model", "suricata"), default="yok",
                   help="engellemeyi başlatan kaynak (yok: engelleme yapılmaz)")
    p.add_argument("--rol", choices=("inceleme", "test"), default="inceleme",
                   help="pilotlar inceleme, asıl deneyler test")
    p.add_argument("--tohum", type=int, default=1)
    p.add_argument("--gecikmesiz", action="store_true", help="netem olmadan (yalnızca deneme)")
    a = p.parse_args()
    if a.hiz is not None and a.hiz <= 0:
        p.error("--hiz pozitif olmalı")
    if os.geteuid():
        sys.exit("sudo ile çalıştır: sudo ~/ddos-venv/bin/python http_deney.py")

    from mininet.clean import cleanup
    from mininet.log import setLogLevel
    import ag
    import ag_olcum
    import trafik
    try:
        import engelleme
    except ModuleNotFoundError as e:
        sys.exit(f"{e.name} yok. Şununla çalıştır: sudo ~/ddos-venv/bin/python http_deney.py")
    engelleme.kaynak_kontrol(a.karar)
    esik = engelleme.esik_oku()

    saldirganlar = SIRA[:a.saldirgan]
    hedef = ag.SUNUCULAR["web"]
    sure = NORMAL_SURE + SALDIRI_SURE + TOPARLANMA
    tur = "DDoS" if a.saldirgan == 4 else "DoS"
    etiket = f"http_{tur}{f'_h{a.hiz}' if a.hiz else ''}{'' if a.karar == 'yok' else '_' + a.karar}"

    ana = os.path.join(os.path.dirname(os.path.abspath(__file__)), "kayitlar")
    klasor = os.path.join(ana, f"{etiket}_{time.strftime('%Y%m%d_%H%M%S')}")
    os.makedirs(klasor)

    setLogLevel("output")
    cleanup()
    print(f"Ağ kuruluyor... ({tur}, toplam {a.baglanti} baglanti, hız {a.hiz or 'sınırsız'}, "
          f"karar: {a.karar})", flush=True)
    net = ag.agi_kur(trafik.KULLANICI["normal"], not a.gecikmesiz)
    savunma = olcum = None
    try:
        dinleyen = trafik.yakala(net, klasor)
        savunma = engelleme.Savunma(net, klasor, sure + 30, esik, a.karar)
        savunma.hazir_bekle()
        olcum = ag_olcum.AgOlcum(net, klasor)
        # 0-5 sn rastgele pay: arka arkaya koşan deneylerde saldırı hep modelin 5 sn'lik
        # penceresinin aynı yerinde başlamasın, yoksa tespit süresi hep aynı çıkar
        basla = time.time() + 3 + random.uniform(0, 5)
        kullanicilar = trafik.trafik_baslat(net, "normal", klasor, basla, sure, a.tohum)
        print(f"Kayıt başladı: {sure} sn. Bekle...", flush=True)

        time.sleep(max(0, basla + NORMAL_SURE - time.time()))
        print(f"  {NORMAL_SURE}. sn: {tur} saldırısı başladı", flush=True)
        saldiri_ani = time.time()
        saldiri = saldiri_baslat(net, saldirganlar, hedef, SALDIRI_SURE, a.baglanti, a.hiz)

        for s in saldiri:
            try:
                s.wait(timeout=SALDIRI_SURE + 10)
            except Exception:
                s.kill()
        saldiri_sonu = time.time()
        print(f"  {NORMAL_SURE + SALDIRI_SURE}. sn: saldırı bitti", flush=True)

        time.sleep(max(0, basla + sure + 1 - time.time()))   # son pencerenin kararı da gelsin
        savunma.bitir()
        olcum.bitir()
        istekler = trafik.trafik_bitir(kullanicilar, klasor)
        kayip = trafik.yakalamayi_bitir(dinleyen, klasor)
        trafik.deneyi_listele(klasor, a.rol, "http", basla, sure, a.karar,
                              saldiri_ani - basla, saldiri_sonu - basla)
    finally:
        if savunma:
            savunma.kapat()
        if olcum:
            olcum.kapat()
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

    gonderilen = [int(s.stdout.read().split()[0] or 0) for s in saldiri]
    with open(f"{klasor}/saldiri.json", "w") as f:
        json.dump({"saldirgan": a.saldirgan, "baglanti": a.baglanti, "istenen_hiz": a.hiz, "tohum": a.tohum,
                   "gonderilen": dict(zip(saldirganlar, gonderilen)),
                   "gercek_hiz": round(sum(gonderilen) / SALDIRI_SURE, 1)}, f, indent=2)
    print(f"\nSaldırı hızı: istenen {a.hiz or 'sınırsız'}, "
          f"gerçekte {sum(gonderilen) / SALDIRI_SURE:.0f} istek/sn"
          + (" (engellenen saldırgan istek gönderemez)" if a.karar != "yok" else ""))
    sonuc = savunma.kaydet(basla, saldiri_ani, {SALDIRGAN_IP[ad] for ad in saldirganlar})
    if sonuc["hepsi_engellendi_sn"] is not None:        # saldırı aşamasını engelle ikiye böl
        engel = saldiri_ani - basla + sonuc["hepsi_engellendi_sn"]
        asamalar[2:2] = [("  engelden önce", NORMAL_SURE, engel),
                         ("  engelden sonra", engel, NORMAL_SURE + SALDIRI_SURE)]
    olcum.ozetle(basla, asamalar)

    trafik.sahibini_duzelt(ana)

    boy = os.path.getsize(f"{klasor}/trafik.pcap") / 1e6
    print(f"\nKayıt: {klasor}  ({boy:.0f} MB, kaçan paket: {kayip})")


if __name__ == "__main__":
    main()
