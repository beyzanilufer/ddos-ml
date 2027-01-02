#!/usr/bin/env python3
"""Canlı izleme demosu (Kişi 1).

Ağı kurar, normal trafik -> HTTP flood -> model tespiti -> IP engelleme adımlarını
işletir. Saniyede bir ağdan ölçüm alıp durum.json'a yazar, izleme.html'i sunar.

Model kütüphaneleri ~/ddos-venv içinde olduğu için o Python ile çalıştırılır:
  sudo ~/ddos-venv/bin/python demo.py             tarayıcıda http://127.0.0.1:8899/izleme.html
  sudo ~/ddos-venv/bin/python demo.py --sure 150  toplam süreyi saniye olarak değiştirir
  sudo ~/ddos-venv/bin/python demo.py --hemen     tespit edilir edilmez engeller

Normal trafik, saldırı, model ve IP seçme kuralı deneylerdekiyle aynıdır (trafik.py,
http_deney.py, engelleme.py). Tek fark: saldırının etkisi ekranda görülebilsin diye
engelleme, toplam sürenin yaklaşık yarısına kadar BİLEREK bekletilir. --hemen verilirse
bekletilmez; asıl deneyler de böyle çalışır. Model hiç alarm vermezse kimse engellenmez.

Gösteri içindir, ölçüm deneyi değildir; asıl deneyler sırasında kapalı olmalıdır.
"""
import argparse
import http.server
import json
import os
import re
import shutil
import socketserver
import sys
import threading
import time

import ag
import http_deney
import trafik
try:
    import engelleme
except ModuleNotFoundError as e:
    sys.exit(f"{e.name} yok. Şununla çalıştır: sudo ~/ddos-venv/bin/python demo.py")

CIKTI = "/tmp/ddos_izleme"
KAYIT = "/tmp/ddos_demo"        # modelin çıktısı; her demoda baştan açılır
JSON = f"{CIKTI}/durum.json"
PORT = 8899
WEB = ag.SUNUCULAR["web"]
# Artık karar vermez; izleme.html bu alanı okuyor olabilir diye gönderilir.
ESIK_PPS = 1200


def tc_say(dugum, arayuz):
    """Dar bağlantının gönderdiği bayt, düşen paket ve kuyruk doluluğu."""
    cikti = dugum.pexec(f"tc -s qdisc show dev {arayuz}")[0]
    gonderilen = re.search(r"Sent (\d+) bytes (\d+) pkt", cikti)
    dusen = re.search(r"dropped (\d+)", cikti)
    kuyruk = re.search(r"backlog \S+ (\d+)p", cikti)
    return (int(gonderilen.group(1)) if gonderilen else 0,
            int(gonderilen.group(2)) if gonderilen else 0,
            int(dusen.group(1)) if dusen else 0,
            int(kuyruk.group(1)) if kuyruk else 0)


def ping_olc(k1, son, dur):
    """k1'den web'e aralıksız hafif ping; son ölçümü `son` sözlüğüne yazar.

    Ayrı iş parçacığında çalışır: kayıp varken ping 1 saniyeden uzun sürer ve
    ekranın saatini geciktirirdi.
    """
    while not dur.is_set():
        bas = time.time()
        p, _, _ = k1.pexec(f"env LC_ALL=C ping -n -c3 -i0.3 -W1 {WEB}")
        g = re.search(r"= [\d.]+/([\d.]+)/", p)
        kayip = re.search(r"([\d.]+)% packet loss", p)
        son.update(gecikme=float(g.group(1)) if g else -1,
                   kayip=round(float(kayip.group(1))) if kayip else 0)
        dur.wait(max(0, 1 - (time.time() - bas)))


def yaz(veri):
    gecici = JSON + ".tmp"
    with open(gecici, "w") as f:
        json.dump(veri, f)
    os.replace(gecici, JSON)


def sunucu_baslat():
    os.chdir(CIKTI)
    h = http.server.SimpleHTTPRequestHandler
    h.log_message = lambda *a, **k: None
    socketserver.TCPServer.allow_reuse_address = True
    srv = socketserver.TCPServer(("127.0.0.1", PORT), h)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def demo(net, toplam, savunma, hemen):
    r4, r5 = net["r4"], net["r5"]
    saldirganlar = http_deney.SIRA                 # yalnızca ekranda göstermek için

    # Zaman çizelgesi (saniye). Tespit anı burada yok: onu model belirler.
    t_saldiri = int(toplam * 0.20)
    t_mudahale = 0 if hemen else int(toplam * 0.45) + 4   # bundan önce engellenmez

    basla = time.time()
    surecler = trafik.trafik_baslat(net, "normal", KAYIT, basla, toplam)
    son_ping, dur = {"gecikme": 0, "kayip": 0}, threading.Event()
    threading.Thread(target=ping_olc, args=(net["k1"], son_ping, dur), daemon=True).start()

    onceki, onceki_t = (0, 0, 0), None
    saldiri_ani = None
    okunan = 0                                     # savunma.kararlar'ın kaçı işlendi
    model = "normal"
    adaylar, engelli = [], []                      # kuralın seçtiği ve engellenen IP'ler
    uyarildi = False
    sn = 0
    try:
        while sn <= toplam:
            if saldiri_ani is None and sn >= t_saldiri:
                saldiri_ani = time.time()
                surecler += http_deney.saldiri_baslat(net, saldirganlar, WEB, toplam - sn + 2,
                                                      http_deney.VARSAYILAN_BAGLANTI)
                print(f"{sn:>4}. sn  Saldırı başladı", flush=True)

            # Modelin yeni kararları (5 saniyede bir gelir)
            yeni = savunma.kararlar[okunan:]
            okunan += len(yeni)
            for k in yeni:
                model = "saldiri" if k["karar"] == "SALDIRI" else "normal"
                gecen = (f", saldırıdan {k['an'] - saldiri_ani:.1f} sn sonra"
                         if saldiri_ani and model == "saldiri" else "")
                print(f"{k['an'] - basla:>4.0f}. sn  Model: {k['karar']} (skor {k['skor'][:5]}"
                      f"{gecen})  eşiği aşan: {' '.join(k['asan']) or '-'}", flush=True)
                if model == "saldiri":
                    adaylar += [ip for ip in k["asan"] if ip not in adaylar]
            if not uyarildi and (savunma.hata or savunma.tespit.poll() is not None):
                uyarildi = True
                print(f"UYARI: model durdu, ekrandaki karar artık güncel değil. {savunma.hata or ''}"
                      f" Ayrıntı: {savunma.gunluk}", flush=True)

            # Müdahale: modelin alarm verdiği pencerede eşiği aşan IP'ler
            if sn >= t_mudahale:
                for ip in [ip for ip in adaylar if ip not in engelli]:
                    ag.calistir(r4, f"iptables -I FORWARD -s {ip} -j DROP")
                    engelli.append(ip)
                    print(f"{sn:>4}. sn  Engellendi: {ip}", flush=True)

            # Dar bağlantı sayaçları -> hız ve paket/sn
            yukari = tc_say(r4, "r4-dar")              # istekler: r4 -> r5
            asagi = tc_say(r5, "r5-dar")               # yanıtlar: r5 -> r4
            simdi = time.time()
            toplamlar = tuple(yukari[i] + asagi[i] for i in range(3))
            dt = max(simdi - onceki_t, 0.1) if onceki_t else None
            bayt, paket, dusen = ((a - b) / dt if dt else 0 for a, b in zip(toplamlar, onceki))
            onceki, onceki_t = toplamlar, simdi
            yaz({
                "t": sn, "toplam": toplam,
                "asama": "mudahale" if engelli else "saldiri" if saldiri_ani else "normal",
                "model": model,
                "gecikme": round(son_ping["gecikme"], 1), "kayip": son_ping["kayip"],
                "hiz": round(bayt * 8 / 1e6, 2), "kapasite": ag.DAR_MBIT,
                "kuyruk": max(yukari[3], asagi[3]), "kuyruk_max": ag.KUYRUK_PAKET,
                "dusen": round(dusen, 1), "pps": round(paket),
                "esik": ESIK_PPS,
                "saldirganlar": saldirganlar, "engelli": engelli,
                "kullanici": trafik.KULLANICI["normal"],
            })
            # Gerçek saate göre ilerle: ekrandaki saniye ile tespit süresi tutsun
            time.sleep(max(0, basla + sn + 1 - time.time()))
            sn = max(sn + 1, int(time.time() - basla))
    finally:
        dur.set()
        for s in surecler:                         # Ctrl-C'de saldırı arkada sürmesin
            if s.poll() is None:
                s.kill()
    if not engelli:
        print("\nKimse engellenmedi: model, eşiği aşan IP bulunan bir pencerede alarm vermedi.")


def main():
    p = argparse.ArgumentParser(description="Canlı izleme demosu")
    p.add_argument("--sure", type=int, default=120)
    p.add_argument("--hemen", action="store_true",
                   help="tespit edilir edilmez engelle (verilmezse etki görünsün diye bekletilir)")
    p.add_argument("--gecikmesiz", action="store_true")
    a = p.parse_args()
    if a.sure < 60:
        p.error("--sure en az 60 olmalı")
    if os.geteuid():
        sys.exit("sudo ~/ddos-venv/bin/python demo.py diye çalıştır")
    esik = engelleme.esik_oku()
    os.makedirs(CIKTI, exist_ok=True)
    shutil.rmtree(KAYIT, ignore_errors=True)
    os.makedirs(KAYIT)
    # izleme.html'i çıktı klasörüne koy
    kaynak = os.path.join(os.path.dirname(os.path.abspath(__file__)), "izleme.html")
    shutil.copy(kaynak, f"{CIKTI}/izleme.html")
    yaz({"t": 0, "toplam": a.sure, "asama": "normal", "model": "normal",
         "gecikme": 0, "kayip": 0, "hiz": 0, "kapasite": ag.DAR_MBIT,
         "kuyruk": 0, "kuyruk_max": ag.KUYRUK_PAKET, "dusen": 0, "pps": 0,
         "esik": ESIK_PPS, "saldirganlar": http_deney.SIRA, "engelli": [],
         "kullanici": trafik.KULLANICI["normal"]})
    ag.setLogLevel("output")
    ag.cleanup()
    print("Ağ kuruluyor...", flush=True)
    net = ag.agi_kur(trafik.KULLANICI["normal"], not a.gecikmesiz)
    savunma = srv = None
    try:
        # karar="yok": model ve bağlantı sayacı çalışır, engellemeyi demo() yapar.
        # Böylece engelleme bekletilebilir; alarm ve IP seçme kuralı aynı kalır.
        print("Model yükleniyor...", flush=True)
        savunma = engelleme.Savunma(net, KAYIT, a.sure + 30, esik, "yok")
        savunma.hazir_bekle()
        srv = sunucu_baslat()
        print(f"\n>>> Tarayıcıda aç:  http://127.0.0.1:{PORT}/izleme.html\n"
              f">>> Demo {a.sure} sn sürecek. Durdurmak için Ctrl-C.\n", flush=True)
        demo(net, a.sure, savunma, a.hemen)
        savunma.kapat()
        print("\nDemo bitti. Ekran son durumu gösteriyor. Çıkmak için Ctrl-C.", flush=True)
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        if srv:
            srv.shutdown()
        if savunma:
            savunma.kapat()
        ag.agi_kapat(net)


if __name__ == "__main__":
    main()
