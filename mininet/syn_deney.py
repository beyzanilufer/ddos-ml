#!/usr/bin/env python3
"""DoS/DDoS projesi - SYN flood deneyi ve SYN cookies savunması (Kişi 2)

Bir kayıt boyunca: 30 sn normal, 60 sn SYN flood, 30 sn toparlanma. Bu sırada
10 normal kullanıcı siteyi gezer; onların gecikmesi, başarısı ve hızı ölçülür.
Böylece "SYN flood normal kullanıcıyı ne kadar bozdu, SYN cookies ne kadar
rahatlattı" sorusu tek kayıtta görülür.

http_deney.py ile AYNI düzen ve AYNI çıktı dosyaları kullanılır; tek farkı
saldırının TCP SYN seli olması ve savunmanın IP engelleme değil SYN cookies olması.

--hiz N: bütün saldırganların TOPLAM saniyede en çok N SYN paketi. Saldırganlara
eşit bölünür (4 saldırgan, --hiz 8000: her biri 2000), böylece DoS ile DDoS'ta
yük aynı kalır. Gerçekte gönderilen SYN hızı saldiri.json'a yazılır.

--karar yok (varsayılan): SYN cookies KAPALI, kuyruk küçük; saldırı kuyruğu doldurur.
--karar cookies: SYN cookies AÇIK; çekirdek yarım bağlantıyı kuyruğa koymadan karşılar.

Kullanımı:
  sudo python3 syn_deney.py                    DoS (1 saldırgan), savunma yok
  sudo python3 syn_deney.py --saldirgan 4      DDoS (4 saldırgan)
  sudo python3 syn_deney.py --karar cookies    SYN cookies açık

Kayıt kayitlar/ altına: trafik.pcap, istekler.csv (normal kullanıcılar),
gecikme.csv, kuyruk.csv, asama_ozet.csv (ag_olcum.py), saldiri.json,
syn_sayac.csv (sunucudaki SYN kuyruğu sayaçları) ve kayitlar/deneyler.csv'ye bir satır.

NOT (sayaçlar): ReqQFullDrop ve ListenDrops AYRI yazılır, toplanmaz; ikisi zaman
zaman aynı düşüşü sayabilir. ReqQFullDrop = SYN (istek) kuyruğu taşması;
ListenDrops = dinleyen sokete düşen istek (SYN kuyruğu VEYA accept kuyruğu dolu).
"""
import argparse
import csv
import json
import os
import random
import statistics
import sys
import time

# Saldırgan cihazların adı ve IP'si (ag.py ile aynı)
SALDIRGAN_IP = {"a1": "10.0.2.11", "a2": "10.0.2.12", "a3": "10.0.3.11", "a4": "10.0.3.12"}
SIRA = ["a1", "a2", "a3", "a4"]            # DoS: yalnızca a1; DDoS: dördü
NORMAL_SURE = 30
SALDIRI_SURE = 60
TOPARLANMA = 30
HPING = "/usr/sbin/hping3"
# Savunmasızken kuyruğun küçük olması saldırının kuyruğu doldurmasını sağlar.
KUCUK_BACKLOG = 16
SOMAXCONN = 128
# Gönderilen SYN istenenin bu oranının altındaysa kayıt geçersizdir
EN_AZ_ORAN = 0.5
# İzlenen SYN kuyruğu sayaçları (nstat adları) - AYRI tutulur, toplanmaz
SAYAC_ADLARI = ("TcpExtTCPReqQFullDrop", "TcpExtListenDrops", "TcpExtSyncookiesSent")


def savunma_ayarla(net, cookies):
    """web sunucusunda SYN cookies ve kuyruk ayarlarını yapar."""
    net["web"].cmd("sysctl -w net.ipv4.tcp_syncookies=%d" % (1 if cookies else 0))
    net["web"].cmd("sysctl -w net.ipv4.tcp_max_syn_backlog=%d" % KUCUK_BACKLOG)
    net["web"].cmd("sysctl -w net.core.somaxconn=%d" % SOMAXCONN)
    # Sunucu eski kullanıcıları hatırlamasın: cookies kapalıyken Linux kuyruğun son
    # bölümünü daha önce bağlanmış IP'lere ayırır, saldırı onlara hiç dokunmaz.
    # Cookies açık ve kapalı deneylerde aynıdır.
    net["web"].cmd("sysctl -w net.ipv4.tcp_no_metrics_save=1")


def syn_sayaclari(net):
    """web sunucusundan TCP sayaçlarını okur (anlık, mutlak değer)."""
    cikti = net["web"].cmd("nstat -az 2>/dev/null")
    sayac = {}
    for satir in cikti.splitlines():
        parca = satir.split()
        if len(parca) >= 2:
            try:
                sayac[parca[0]] = int(parca[1])
            except ValueError:
                pass
    return sayac


def tx_paket(net, saldirganlar):
    """Saldırganların arayüzünden giden TOPLAM paket sayısı (gönderilen SYN ölçümü).
    Saldırı penceresinde saldırgan neredeyse yalnızca SYN gönderdiği için bu fark
    gerçekte gönderilen SYN'e çok yakındır."""
    toplam = 0
    for ad in saldirganlar:
        intf = net[ad].defaultIntf()
        out = net[ad].cmd("cat /sys/class/net/%s/statistics/tx_packets 2>/dev/null" % intf)
        try:
            toplam += int(out.strip().split()[-1])
        except (ValueError, IndexError):
            pass
    return toplam


def saldiri_baslat(net, saldirganlar, hedef_ip, toplam_hiz):
    """Her saldırganda hping3 SYN seli başlatır; toplam hızı eşit böler.

    Saldırgan, sunucunun gönderdiği SYN-ACK'e kendi çekirdeği RST atıp yarım
    bağlantıyı kapatmasın diye çıkan RST'leri düşürür (gerçek IP ile yapılan
    saldırıda kuyruğun dolabilmesi için şart)."""
    kisi_pps = max(1, toplam_hiz // len(saldirganlar))
    aralik_us = max(1, 1_000_000 // kisi_pps)
    procs = []
    for ad in saldirganlar:
        net[ad].cmd("iptables -A OUTPUT -p tcp --tcp-flags RST RST -j DROP")
        procs.append(net[ad].popen(
            "%s -S -p 80 -i u%d %s" % (HPING, aralik_us, hedef_ip), shell=True))
    return procs


def saldiri_durdur(net, saldirganlar, procs):
    for ad in saldirganlar:
        net[ad].cmd("pkill -9 -f hping3 2>/dev/null")
        net[ad].cmd("iptables -D OUTPUT -p tcp --tcp-flags RST RST -j DROP 2>/dev/null")
    for p in procs:
        try:
            p.kill()
        except Exception:
            pass


def asama_ozeti(istekler, asamalar):
    """Normal kullanıcıların aşama aşama durumunu ekrana basar (http_deney.py gibi)."""
    print("\n%-12s%7s%11s%14s%14s" % ("Aşama", "İstek", "Başarısız", "Sayfa süresi", "Hız"))
    for ad, bas, son in asamalar:
        grup = [i for i in istekler if bas <= float(i["saniye"]) < son]
        if not grup:
            print("%-12s%7s%11s%14s%14s" % (ad, "0", "-", "-", "-"))
            continue
        kotu = sum(i["durum"] != "tamam" for i in grup) / len(grup) * 100
        sayfa = [float(i["sure_sn"]) for i in grup if i["islem"] == "sayfa"]
        ortanca = "%.2f sn" % statistics.median(sayfa) if sayfa else "-"
        hiz = sum(int(i["bayt"]) for i in grup) * 8 / 1e6 / (son - bas)
        print("%-12s%7d%11s%14s%7.1f Mbit/s"
              % (ad, len(grup), "%" + format(kotu, ".1f"), ortanca, hiz))


def main():
    p = argparse.ArgumentParser(description="SYN flood deneyi ve SYN cookies savunması")
    p.add_argument("--saldirgan", type=int, choices=(1, 4), default=1, help="1=DoS, 4=DDoS")
    p.add_argument("--hiz", type=int, default=8000,
                   help="toplam SYN paketi/sn (saldırganlara bölünür)")
    p.add_argument("--karar", choices=("yok", "cookies"), default="yok",
                   help="yok: SYN cookies kapalı; cookies: SYN cookies açık")
    p.add_argument("--rol", choices=("inceleme", "test"), default="inceleme",
                   help="pilotlar inceleme, asıl deneyler test")
    p.add_argument("--tohum", type=int, default=1)
    p.add_argument("--gecikmesiz", action="store_true", help="netem olmadan (yalnızca deneme)")
    a = p.parse_args()
    if a.hiz <= 0:
        p.error("--hiz pozitif olmalı")
    if os.geteuid():
        sys.exit("sudo ile çalıştır: sudo python3 syn_deney.py")
    if not os.path.exists(HPING):
        sys.exit("hping3 yok. Kur: sudo apt install hping3")

    from mininet.clean import cleanup
    from mininet.log import setLogLevel
    import ag
    import ag_olcum
    import trafik

    saldirganlar = SIRA[:a.saldirgan]
    hedef = ag.SUNUCULAR["web"]
    sure = NORMAL_SURE + SALDIRI_SURE + TOPARLANMA
    tur = "DDoS" if a.saldirgan == 4 else "DoS"
    etiket = "syn_%s_h%d%s" % (tur, a.hiz, "" if a.karar == "yok" else "_" + a.karar)

    ana = os.path.join(os.path.dirname(os.path.abspath(__file__)), "kayitlar")
    klasor = os.path.join(ana, "%s_%s" % (etiket, time.strftime("%Y%m%d_%H%M%S")))
    os.makedirs(klasor)

    setLogLevel("output")
    cleanup()
    print("Ağ kuruluyor... (%s, hız %d, karar: %s)" % (tur, a.hiz, a.karar), flush=True)
    net = ag.agi_kur(trafik.KULLANICI["normal"], not a.gecikmesiz)
    olcum = None
    sayac_basi = sayac_sonu = {}
    tx_basi = tx_sonu = 0
    try:
        # ARP/yol ısınması: ilk paketler kaybolmasın
        for ad in saldirganlar + ["k1"]:
            net[ad].cmd("ping -c1 -W2 %s >/dev/null 2>&1" % hedef)
        savunma_ayarla(net, a.karar == "cookies")

        dinleyen = trafik.yakala(net, klasor)
        olcum = ag_olcum.AgOlcum(net, klasor)
        basla = time.time() + 3 + random.uniform(0, 5)
        kullanicilar = trafik.trafik_baslat(net, "normal", klasor, basla, sure, a.tohum)
        print("Kayıt başladı: %d sn. Bekle..." % sure, flush=True)

        time.sleep(max(0, basla + NORMAL_SURE - time.time()))
        print("  %d. sn: %s SYN saldırısı başladı" % (NORMAL_SURE, tur), flush=True)
        sayac_basi = syn_sayaclari(net)
        tx_basi = tx_paket(net, saldirganlar)
        saldiri_ani = time.time()
        saldiri = saldiri_baslat(net, saldirganlar, hedef, a.hiz)

        time.sleep(max(0, saldiri_ani + SALDIRI_SURE - time.time()))
        tx_sonu = tx_paket(net, saldirganlar)
        saldiri_durdur(net, saldirganlar, saldiri)
        if tx_sonu - tx_basi < EN_AZ_ORAN * a.hiz * SALDIRI_SURE:   # deneyler.csv'ye yazılmadan dur
            raise RuntimeError("Saldırı çalışmadı: %d SYN gitti, istenen %d"
                               % (tx_sonu - tx_basi, a.hiz * SALDIRI_SURE))
        sayac_sonu = syn_sayaclari(net)
        saldiri_sonu = time.time()
        print("  %d. sn: saldırı bitti" % (NORMAL_SURE + SALDIRI_SURE), flush=True)

        time.sleep(max(0, basla + sure + 1 - time.time()))
        olcum.bitir()
        istekler = trafik.trafik_bitir(kullanicilar, klasor)
        kayip = trafik.yakalamayi_bitir(dinleyen, klasor)
        trafik.deneyi_listele(klasor, a.rol, "syn", basla, sure, a.karar,
                              saldiri_ani - basla, saldiri_sonu - basla)
    finally:
        if olcum:
            olcum.kapat()
        ag.agi_kapat(net)
        trafik.sahibini_duzelt(ana)

    # SYN kuyruğu sayaçları (AYRI yazılır, toplanmaz)
    fark = {k: sayac_sonu.get(k, 0) - sayac_basi.get(k, 0) for k in SAYAC_ADLARI}
    reqq = fark["TcpExtTCPReqQFullDrop"]
    listen = fark["TcpExtListenDrops"]
    cookie = fark["TcpExtSyncookiesSent"]
    gonderilen = max(0, tx_sonu - tx_basi)
    gercek_hiz = round(gonderilen / SALDIRI_SURE, 1)

    with open("%s/syn_sayac.csv" % klasor, "w", newline="") as f:
        yaz = csv.writer(f)
        yaz.writerow(["sayac", "deger"])
        yaz.writerow(["reqq_full_drop", reqq])      # SYN istek kuyrugu tasmasi
        yaz.writerow(["listen_drops", listen])      # dinleyen sokete dusen istek
        yaz.writerow(["cookie_gonderilen", cookie])
        yaz.writerow(["gonderilen_syn", gonderilen])
        yaz.writerow(["gercek_hiz_pps", gercek_hiz])
    with open("%s/saldiri.json" % klasor, "w") as f:
        json.dump({"saldiri": "syn", "saldirgan": a.saldirgan, "karar": a.karar,
                   "tohum": a.tohum, "istenen_hiz": a.hiz, "gercek_hiz_pps": gercek_hiz,
                   "gonderilen_syn": gonderilen,
                   "reqq_full_drop": reqq, "listen_drops": listen,
                   "cookie_gonderilen": cookie}, f, indent=2)

    asamalar = [("normal", 0, NORMAL_SURE),
                ("saldırı", NORMAL_SURE, NORMAL_SURE + SALDIRI_SURE),
                ("toparlanma", NORMAL_SURE + SALDIRI_SURE, sure)]
    asama_ozeti(istekler, asamalar)
    print("\nSYN kuyruğu (saldırı): ReqQFullDrop=%d  ListenDrops=%d  cookie=%d" % (reqq, listen, cookie))
    print("Gönderilen SYN: %d  (gerçek hız ~%.0f pps, istenen %d)" % (gonderilen, gercek_hiz, a.hiz))
    olcum.ozetle(basla, asamalar)
    trafik.sahibini_duzelt(ana)
    boy = os.path.getsize("%s/trafik.pcap" % klasor) / 1e6
    print("\nKayıt: %s  (%.0f MB, kaçan paket: %s)" % (klasor, boy, kayip))


if __name__ == "__main__":
    main()
