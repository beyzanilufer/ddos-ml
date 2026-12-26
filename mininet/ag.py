#!/usr/bin/env python3
"""DoS/DDoS projesi - Mininet test ağı (Kişi 1)

 k1..k10  -- s1 -- r1 --\
 a1, a2   -- s2 -- r2 ---- r4 ==[ 10 Mbit dar bağlantı ]== r5 -- s5 -- web, dns, dosya
 a3, a4   -- s3 -- r3 --/

Kullanım:
  sudo python3 ag.py                 ağı kurar, mininet> komut satırını açar
  sudo python3 ag.py --kontrol       ağı kurar, sınar, kapatır
  sudo python3 ag.py --kullanici 20  ani yoğunluk için 20 kullanıcı
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
import time

from mininet.clean import cleanup
from mininet.cli import CLI
from mininet.log import setLogLevel
from mininet.net import Mininet
from mininet.node import Node
from mininet.nodelib import LinuxBridge

# ---- Ayarlar: ağı değiştirmek için yalnızca burası ----
DAR_MBIT = 10          # r4-r5 arası dar bağlantı
KUYRUK_PAKET = 100     # dar bağlantının kuyruğu
GENIS_MBIT = 100       # yönlendiriciler arası diğer bağlantılar
GECIKME_MS = {"r1": 5, "r2": 10, "r3": 20}   # r4'e tek yön gecikme
SALDIRGANLAR = {"r2": ["a1", "a2"], "r3": ["a3", "a4"]}
SUNUCULAR = {"web": "10.0.10.10", "dns": "10.0.10.20", "dosya": "10.0.10.30"}
ALAN = "proje.test"
CALISMA = "/tmp/ddos_ag"
# --------------------------------------------------------


class Yonlendirici(Node):
    """Paketleri ağlar arasında ileten Linux düğümü."""

    def config(self, **params):
        super().config(**params)
        self.cmd("sysctl -w net.ipv4.ip_forward=1")
        for ad in ("all", "default"):
            self.cmd(f"sysctl -w net.ipv4.conf.{ad}.rp_filter=0")


def calistir(dugum, komut):
    """Komut hata verirse durur; ağ yarım ayarla çalışmasın."""
    cikti, hata, kod = dugum.pexec(komut)
    if kod:
        raise RuntimeError(f"{dugum.name}: '{komut}' başarısız: {(hata or cikti).strip()}")
    return cikti


def bant(dugum, arayuz, mbit, gecikme=0, kuyruk=None):
    """Arayüzün hızını, gecikmesini ve kuyruğunu ayarlar."""
    calistir(dugum, f"tc qdisc add dev {arayuz} root handle 1: htb default 1")
    calistir(dugum, f"tc class add dev {arayuz} parent 1: classid 1:1 htb "
                    f"rate {mbit}mbit ceil {mbit}mbit burst 15k")
    if gecikme:
        calistir(dugum, f"tc qdisc add dev {arayuz} parent 1:1 handle 10: "
                        f"netem delay {gecikme}ms limit 1000")
    elif kuyruk:
        calistir(dugum, f"tc qdisc add dev {arayuz} parent 1:1 handle 10: pfifo limit {kuyruk}")


def agi_kur(kullanici=10, gecikme=True):
    """Ağı kurar, başlatır ve sunucuları açar. Diğer script'ler de bunu çağırabilir."""
    if not 1 <= kullanici <= 200:
        raise ValueError("kullanıcı sayısı 1 ile 200 arasında olmalı")
    # Docker kuruluysa köprü trafiği onun güvenlik duvarına takılmasın
    for ad in ("iptables", "ip6tables", "arptables"):
        yol = f"/proc/sys/net/bridge/bridge-nf-call-{ad}"
        if os.path.exists(yol):
            with open(yol, "w") as f:
                f.write("0")
    net = Mininet(controller=None, switch=LinuxBridge)
    try:
        _kur(net, kullanici, gecikme)
    except BaseException:
        agi_kapat(net)
        raise
    return net


def _kur(net, kullanici, gecikme):
    r = {f"r{i}": net.addHost(f"r{i}", cls=Yonlendirici, ip=None) for i in range(1, 6)}
    s = {i: net.addSwitch(f"s{i}") for i in (1, 2, 3, 5)}

    # Uç ağlar: her birinin çıkış kapısı kendi yönlendiricisi
    for yon, no, alt_ag in (("r1", 1, 1), ("r2", 2, 2), ("r3", 3, 3), ("r5", 5, 10)):
        net.addLink(r[yon], s[no], intfName1=f"{yon}-ic",
                    params1={"ip": f"10.0.{alt_ag}.1/24"})

    def uc(ad, ip, no):
        h = net.addHost(ad, ip=f"{ip}/24", defaultRoute=f"via {ip.rsplit('.', 1)[0]}.1")
        net.addLink(h, s[no])

    for i in range(1, kullanici + 1):
        uc(f"k{i}", f"10.0.1.{10 + i}", 1)
    for yon, adlar in SALDIRGANLAR.items():
        for i, ad in enumerate(adlar):
            uc(ad, f"10.0.{yon[1]}.{11 + i}", int(yon[1]))
    for ad, ip in SUNUCULAR.items():
        uc(ad, ip, 5)

    # Yönlendiriciler arası bağlantılar
    for i in (1, 2, 3):
        net.addLink(r[f"r{i}"], r["r4"], intfName1=f"r{i}-dis", intfName2=f"r4-r{i}",
                    params1={"ip": f"10.1.{i}.1/30"}, params2={"ip": f"10.1.{i}.2/30"})
    net.addLink(r["r4"], r["r5"], intfName1="r4-dar", intfName2="r5-dar",
                params1={"ip": "10.1.4.1/30"}, params2={"ip": "10.1.4.2/30"})

    net.start()

    # Rotalar
    for i in (1, 2, 3):
        calistir(r[f"r{i}"], f"ip route add default via 10.1.{i}.2")
        calistir(r["r4"], f"ip route add 10.0.{i}.0/24 via 10.1.{i}.1")
    calistir(r["r4"], "ip route add 10.0.10.0/24 via 10.1.4.2")
    calistir(r["r5"], "ip route add default via 10.1.4.1")

    # Offload kapalı olmalı, yoksa kayıtlardaki paket boyları bozulur
    for h in net.hosts:
        for arayuz in h.intfNames():
            calistir(h, f"ethtool -K {arayuz} tso off gso off gro off")

    # Hız, gecikme, kuyruk
    for i in (1, 2, 3):
        ms = GECIKME_MS[f"r{i}"] if gecikme else 0
        bant(r[f"r{i}"], f"r{i}-dis", GENIS_MBIT, ms)
        bant(r["r4"], f"r4-r{i}", GENIS_MBIT, ms)
    bant(r["r4"], "r4-dar", DAR_MBIT, kuyruk=KUYRUK_PAKET)
    bant(r["r5"], "r5-dar", DAR_MBIT, kuyruk=KUYRUK_PAKET)

    sunuculari_ac(net)


def nginx_ac(net, ad):
    kok = f"{CALISMA}/{ad}"
    os.makedirs(f"{kok}/www", exist_ok=True)
    if ad == "web":
        govde = "<p>DoS/DDoS projesi test sayfasi.</p>\n" * 50
        with open(f"{kok}/www/index.html", "w") as f:
            f.write(f"<html><body><h1>Test sitesi</h1>\n{govde}</body></html>\n")
        dosyalar = {"resim.bin": 100_000}
    else:
        dosyalar = {"kucuk.bin": 1_000_000, "buyuk.bin": 10_000_000}
    for isim, boy in dosyalar.items():
        with open(f"{kok}/www/{isim}", "wb") as f:
            f.write(os.urandom(boy))
    with open(f"{kok}/nginx.conf", "w") as f:
        f.write(f"""user www-data;
worker_processes 1;
pid {kok}/nginx.pid;
error_log {kok}/hata.log;
events {{ worker_connections 1024; }}
http {{
  access_log {kok}/erisim.log;
  server {{ listen 80; server_name {ad}.{ALAN}; root {kok}/www; }}
}}
""")
    calistir(net[ad], f"nginx -c {kok}/nginx.conf -e {kok}/hata.log")


def sunuculari_ac(net):
    shutil.rmtree(CALISMA, ignore_errors=True)
    os.makedirs(CALISMA)
    nginx_ac(net, "web")
    nginx_ac(net, "dosya")
    adresler = " ".join(f"--address=/{ad}.{ALAN}/{ip}" for ad, ip in SUNUCULAR.items())
    calistir(net["dns"], f"dnsmasq --no-resolv --no-hosts --conf-file=/dev/null "
                         f"--pid-file={CALISMA}/dns.pid {adresler}")
    # Kullanıcı ve saldırganlar site adını bizim DNS sunucumuza sorar
    with open(f"{CALISMA}/resolv.conf", "w") as f:
        f.write(f"nameserver {SUNUCULAR['dns']}\n")
    for h in net.hosts:
        if h.name[0] in "ka":
            calistir(h, f"mount --bind {CALISMA}/resolv.conf /etc/resolv.conf")


def agi_kapat(net):
    for yol in ("web/nginx.pid", "dosya/nginx.pid", "dns.pid"):
        try:
            with open(f"{CALISMA}/{yol}") as f:
                os.kill(int(f.read()), 15)
        except (OSError, ValueError):
            pass
    net.stop()


def kontrol(net, gecikme=True):
    """Ağın plana uyduğunu sınar. Hepsi geçerse True döner."""
    sonuc = []

    def yaz(ad, tamam, ayrinti=""):
        sonuc.append(tamam)
        print(f"[{'TAMAM' if tamam else ' HATA'}] {ad}  {ayrinti}", flush=True)

    web = SUNUCULAR["web"]
    uclar = [h for h in net.hosts if h.name[0] in "ka"]
    kopuk = [h.name for h in uclar if "1 received" not in h.cmd(f"ping -c1 -W3 {web}")]
    yaz(f"{len(uclar)} cihazın hepsi web sunucusuna ulaşıyor", not kopuk, " ".join(kopuk))

    for ad, yon in (("k1", "r1"), ("a1", "r2"), ("a3", "r3")):
        bekle = 2 * GECIKME_MS[yon] if gecikme else 0
        m = re.search(r"= [\d.]+/([\d.]+)/", net[ad].cmd(f"ping -c10 -i0.2 {web}"))
        ort = float(m.group(1)) if m else -1
        yaz(f"{ad} gecikmesi", bekle <= ort <= bekle + 8, f"{ort:.1f} ms (beklenen ~{bekle} ms)")

    kod = net["k1"].cmd(f"curl -s -m10 -o /dev/null -w '%{{http_code}}' http://web.{ALAN}/").strip()
    yaz("DNS ile ad çözme ve web sayfası", kod == "200", f"HTTP {kod}")
    boy = net["k1"].cmd(f"curl -s -m20 -o /dev/null -w '%{{size_download}}' "
                        f"http://dosya.{ALAN}/kucuk.bin").strip()
    yaz("Dosya sunucusundan indirme", boy == "1000000", f"{boy} bayt")

    net["web"].cmd("iperf3 -s -1 -D")
    time.sleep(1)
    m = re.search(r"([\d.]+) Mbits/sec\s+receiver", net["k1"].cmd(f"iperf3 -c {web} -t 8 -f m"))
    hiz = float(m.group(1)) if m else 0
    yaz("Dar bağlantı hızı", 0.85 * DAR_MBIT <= hiz <= 1.02 * DAR_MBIT,
        f"{hiz:.1f} Mbit/s (sınır {DAR_MBIT})")

    # Kural eklenince yalnızca o IP kesilmeli, sonra eski hâline dönmeli
    ip = net["a1"].IP()
    calistir(net["r4"], f"iptables -I FORWARD -s {ip} -j DROP")
    a1 = "1 received" in net["a1"].cmd(f"ping -c1 -W2 {web}")
    k1 = "1 received" in net["k1"].cmd(f"ping -c1 -W2 {web}")
    calistir(net["r4"], f"iptables -D FORWARD -s {ip} -j DROP")
    yaz("r4'te IP engelleme çalışıyor", k1 and not a1)

    dis = "1 received" in net["a1"].cmd("ping -c1 -W2 8.8.8.8")
    yaz("Test ağından internete çıkış yok", not dis)

    print(f"\nSonuç: {sum(sonuc)}/{len(sonuc)} kontrol geçti")
    return all(sonuc)


def main():
    p = argparse.ArgumentParser(description="DoS/DDoS projesi test ağı")
    p.add_argument("--kullanici", type=int, default=10, help="normal kullanıcı sayısı")
    p.add_argument("--kontrol", action="store_true", help="ağı sına ve kapat")
    p.add_argument("--gecikmesiz", action="store_true", help="netem olmadan kur (yalnızca deneme)")
    a = p.parse_args()
    if os.geteuid():
        sys.exit("Başına sudo yazarak çalıştır: sudo python3 ag.py")
    eksik = [k for k in ("nginx", "dnsmasq", "iperf3", "ethtool", "tc", "curl", "iptables", "brctl")
             if not shutil.which(k)]
    if eksik:
        sys.exit(f"Eksik program: {', '.join(eksik)}. Önce kurulum.sh çalıştır.")

    setLogLevel("output")
    cleanup()   # yarım kalmış eski ağ varsa temizler
    print("Ağ kuruluyor...", flush=True)
    try:
        net = agi_kur(a.kullanici, not a.gecikmesiz)
    except RuntimeError as e:
        ipucu = "\nGecikme modülü eksik. Önce kurulum.sh çalıştır." if "netem" in str(e) else ""
        sys.exit(f"Ağ kurulamadı: {e}{ipucu}")
    try:
        if a.kontrol:
            return 0 if kontrol(net, not a.gecikmesiz) else 1
        print(f"Ağ hazır: 5 yönlendirici, {a.kullanici} kullanıcı, 4 saldırgan, 3 sunucu.\n"
              f"Örnek: k1 ping -c3 web   |   k1 curl http://web.{ALAN}/   |   çıkış: exit")
        CLI(net)
        return 0
    finally:
        agi_kapat(net)


if __name__ == "__main__":
    sys.exit(main())
