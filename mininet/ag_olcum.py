#!/usr/bin/env python3
"""DoS/DDoS projesi - deney boyunca ağ ölçümü (üç saldırı için ortak)

Saniyede bir ölçer ve deney klasörüne yazar:
  gecikme.csv   k1'den web'e ping: gidiş-dönüş süresi; yanıt gelmediyse boş (kayıp)
  kuyruk.csv    r4-dar (sunucuya giden) ve r5-dar (kullanıcıya dönen) kuyruğunda
                bekleyen, geçen ve düşen paket, bağlantının hızı; işlemci kullanımı
  asama_ozet.csv  her aşamanın özeti

Kullanımı (http_deney.py ve trafik.py'de örneği var):
  olcum = ag_olcum.AgOlcum(net, klasor)      # trafik başlamadan hemen önce
  ...deney...
  olcum.bitir()                              # ağ kapanmadan önce
  olcum.ozetle(basla, [("normal", 0, 30), ("saldırı", 30, 90)])

Ping kaybı ile kuyruğun düşürdüğü paket yüzdesi aynı şey değildir: kuyruk sürekli
doluyken ping'in kaybı daha yüksek çıkabilir. Kayıp r5-dar'da, dönüş yolunda olur.
Gecikme yalnızca yanıtı gelen ping'lerden hesaplanır; kayıpla birlikte okunmalıdır.

Ping bilerek saniyede bir tanedir: daha sık ping, modelin saydığı trafiği değiştirir.
"""
import csv
import json
import os
import re
import signal
import statistics
import subprocess
import threading
import time

WEB = "10.0.10.10"
OLCEN = "k1"                                   # gecikmesi ölçülen normal kullanıcı
KUYRUKLAR = {"r4": "r4-dar", "r5": "r5-dar"}   # dar bağlantının iki ucu


def islemci():
    """Toplam ve çekirdek başına (meşgul, toplam) sayaçları."""
    sonuc = []
    with open("/proc/stat") as f:
        for satir in f:
            if not satir.startswith("cpu"):
                break
            s = [int(x) for x in satir.split()[1:9]]
            sonuc.append((sum(s) - s[3] - s[4], sum(s)))     # boşta ve disk beklerken hariç
    return sonuc


def yuzde(once, sonra):
    fark = sonra[1] - once[1]
    return 100 * (sonra[0] - once[0]) / fark if fark else 0.0


def kuyruk(dugum, arayuz):
    """Dar bağlantının pfifo kuyruğundaki sayaçlar."""
    cikti, hata, kod = dugum.pexec(f"tc -s -j qdisc show dev {arayuz}")
    if kod:
        raise RuntimeError(f"{arayuz} kuyruğu okunamadı: {hata.strip()}")
    return next(q for q in json.loads(cikti) if q["kind"] == "pfifo")


class AgOlcum:
    def __init__(self, net, klasor):
        self.net, self.klasor = net, klasor
        self.satirlar = []                     # kuyruk ve işlemci, saniyede bir
        self.pingler = []                      # (gönderme anı, ms ya da None)
        self.hata = None
        self.dur = threading.Event()
        self.ping_yolu = f"{klasor}/ping.log"
        with open(self.ping_yolu, "w") as f:
            self.ping_basi = time.time()
            # LC_ALL=C: sayılar her bilgisayarda noktalı yazılsın
            self.ping = net[OLCEN].popen(["env", "LC_ALL=C", "ping", "-n", "-D", "-i", "1", WEB],
                                         stdout=f, stderr=subprocess.STDOUT)
        self.is_parcasi = threading.Thread(target=self._ornekle, daemon=True)
        self.is_parcasi.start()

    def _oku(self):
        return time.time(), islemci(), {u: kuyruk(self.net[u], a) for u, a in KUYRUKLAR.items()}

    def _ornekle(self):
        try:
            once = self._oku()
            sira = once[0]
            while True:
                sira += 1
                if self.dur.wait(max(0, sira - time.time())):
                    return
                simdi = self._oku()
                sure = simdi[0] - once[0]
                satir = {"an": simdi[0], "islemci": yuzde(once[1][0], simdi[1][0]),
                         "en_yogun_cekirdek": max(yuzde(a, b) for a, b in
                                                  zip(once[1][1:], simdi[1][1:]))}
                for u in KUYRUKLAR:
                    a, b = once[2][u], simdi[2][u]
                    satir[f"{u}_bekleyen"] = b["qlen"]
                    satir[f"{u}_gecen"] = b["packets"] - a["packets"]
                    satir[f"{u}_dusen"] = b["drops"] - a["drops"]
                    satir[f"{u}_mbit"] = (b["bytes"] - a["bytes"]) * 8 / 1e6 / sure
                self.satirlar.append(satir)
                once = simdi
        except Exception as e:
            self.hata = e

    def _ping_oku(self):
        """ping çıktısından her paketin gönderme anını ve süresini çıkarır."""
        with open(self.ping_yolu) as f:
            metin = f.read()
        yanit = {}
        for an, no, ms in re.findall(r"\[([\d.]+)\] .*icmp_seq=(\d+) .*time=([\d.]+) ms", metin):
            yanit.setdefault(int(no), (float(an) - float(ms) / 1000, float(ms)))
        giden = re.search(r"(\d+) packets transmitted", metin)
        if not giden:
            raise RuntimeError("ping çıktısı eksik: " + metin[-300:])
        son = int(giden.group(1))
        if son not in yanit:
            son -= 1                           # durdurulduğu anda yoldaydı, kayıp sayılmaz
        an, sonuc = self.ping_basi - 1, []
        for no in range(1, son + 1):
            an, ms = yanit.get(no, (an + 1, None))   # kayıp paketin anı: öncekinden 1 sn sonra
            sonuc.append((an, ms))
        return sonuc

    def bitir(self):
        """Ölçümü durdurur. Ölçüm deney sırasında kesildiyse hata verir."""
        erken = self.ping.poll() is not None
        self.kapat()
        if self.hata or erken:
            raise RuntimeError(f"Ağ ölçümü yarıda kaldı: {self.hata or 'ping durdu'}")
        self.pingler = self._ping_oku()

    def kapat(self):
        self.dur.set()
        self.is_parcasi.join(timeout=5)
        if self.ping.poll() is None:
            self.ping.send_signal(signal.SIGINT)
            try:
                self.ping.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.ping.kill()

    def ozetle(self, basla, asamalar):
        """CSV'leri yazar, aşama özetini ekrana basar. Saatler deneyin sıfır anına göre."""
        with open(f"{self.klasor}/gecikme.csv", "w", newline="") as f:
            yaz = csv.writer(f)
            yaz.writerow(["saniye", "gecikme_ms"])
            yaz.writerows([f"{an - basla:.2f}", "" if ms is None else ms] for an, ms in self.pingler)
        with open(f"{self.klasor}/kuyruk.csv", "w", newline="") as f:
            alanlar = [a for a in self.satirlar[0] if a != "an"]
            yaz = csv.writer(f)
            yaz.writerow(["saniye", *alanlar])
            for s in self.satirlar:
                yaz.writerow([f"{s['an'] - basla:.2f}",
                              *(round(s[a], 2) for a in alanlar)])
        os.remove(self.ping_yolu)

        ozet = []
        for ad, bas, son in asamalar:
            satir = self._asama(ad, basla + bas, basla + son)
            satir.update(bas_sn=round(bas, 2), son_sn=round(son, 2))
            ozet.append(satir)
        with open(f"{self.klasor}/asama_ozet.csv", "w", newline="", encoding="utf-8") as f:
            yaz = csv.DictWriter(f, fieldnames=list(ozet[0]))
            yaz.writeheader()
            yaz.writerows(ozet)

        def goster(deger, birim=""):
            return "-" if deger == "" else f"{deger:.1f}{birim}"
        print(f"\n{'Aşama':<15}{'Gecikme':>11}{'p95':>11}{'Kayıp':>8}{'Kuyruk r4/r5':>15}"
              f"{'Düşen r4/r5':>17}{'İşlemci':>9}")
        for o in ozet:
            print(f"{o['asama']:<15}{goster(o['gecikme_ortanca_ms'], ' ms'):>11}"
                  f"{goster(o['gecikme_p95_ms'], ' ms'):>11}{'%' + goster(o['kayip_yuzde']):>8}"
                  f"{goster(o['r4_bekleyen_ort']) + '/' + goster(o['r5_bekleyen_ort']):>15}"
                  f"{'%' + goster(o['r4_dusen_yuzde']) + '/%' + goster(o['r5_dusen_yuzde']):>17}"
                  f"{'%' + goster(o['islemci_ort']):>9}")
        return ozet

    def _asama(self, ad, bas, son):
        ping = [ms for an, ms in self.pingler if bas <= an < son]
        gelen = sorted(ms for ms in ping if ms is not None)
        olcu = [s for s in self.satirlar if bas < s["an"] <= son]
        o = {"asama": ad, "bas_sn": "", "son_sn": "", "ping_sayisi": len(ping)}
        o["gecikme_ortanca_ms"] = round(statistics.median(gelen), 2) if gelen else ""
        o["gecikme_p95_ms"] = gelen[max(0, -(-95 * len(gelen) // 100) - 1)] if gelen else ""
        o["kayip_yuzde"] = round(100 * (1 - len(gelen) / len(ping)), 2) if ping else ""
        for u in KUYRUKLAR:
            gecen = sum(s[f"{u}_gecen"] for s in olcu)
            dusen = sum(s[f"{u}_dusen"] for s in olcu)
            bekleyen = [s[f"{u}_bekleyen"] for s in olcu]
            hiz = [s[f"{u}_mbit"] for s in olcu]
            o[f"{u}_bekleyen_ort"] = round(statistics.mean(bekleyen), 2) if olcu else ""
            o[f"{u}_bekleyen_enyuksek"] = max(bekleyen) if olcu else ""
            o[f"{u}_dusen_yuzde"] = round(100 * dusen / (gecen + dusen), 2) if gecen + dusen else ""
            o[f"{u}_mbit_ort"] = round(statistics.mean(hiz), 2) if olcu else ""
        o["islemci_ort"] = round(statistics.mean(s["islemci"] for s in olcu), 1) if olcu else ""
        o["en_yogun_cekirdek_enyuksek"] = (round(max(s["en_yogun_cekirdek"] for s in olcu), 1)
                                           if olcu else "")
        return o
