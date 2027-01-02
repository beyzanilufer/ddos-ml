#!/usr/bin/env python3
"""DoS/DDoS projesi - model kararına bağlı IP engelleme (Kişi 1)

Ne zaman engelleneceğine karar kaynağı (model), kimin engelleneceğine r4'teki trafik karar verir:
  1. tespit/mininet_canli.py r4'te çalışır, her 5 saniyede bir karar yazar.
  2. Bu dosya aynı pencerelerde, kaynak IP başına sunuculara paket gönderen farklı
     TCP bağlantılarını (kaynak IP + kaynak port) sayar.
  3. Karar SALDIRI ise o pencerede eşiği aşan IP'ler r4'te engellenir.
     Aşan yoksa kimse engellenmez. Engel, kayıt sonuna kadar kalır.

Eşik = normal trafikte bir IP'nin bir pencerede ulaştığı en yüksek değer x PAY.
Yalnızca deneyler.csv'de rolü "kalibrasyon", senaryosu "normal" olan kayıtlardan
hesaplanır ve testten önce bir kez dondurulur:
  python3 engelleme.py --esik-hesapla       engelleme_esik.json yazar

Karar kaynağı değiştirilebilir (--karar yok / model / suricata). Yeni bir kaynak
eklemek için r4'te çalışan, mininet_canli.py ile aynı biçimde davranan bir program
yazılıp KAYNAKLAR'a eklenir: --canli --sure SN --cikti YOL alır, dinlemeye başlayınca
"Üç hat hazır" yazar, her 5 sn'lik pencere için CSV'ye window_start, score ve
karar (SALDIRI / NORMAL / VERI_YOK) sütunlarını yazar.

Sınırı: bağlantı sayar, bu yüzden UDP flood'u ve sahte IP'li saldırıyı kapsamaz.
Saldırganlara bölünmüş, IP başına az bağlantılı bir saldırı eşiğin altında kalabilir.
"""
import argparse
import csv
from datetime import datetime
import json
import os
import signal
import subprocess
import sys
import threading
import time

import dpkt

PENCERE = 5                           # sn, modelin penceresiyle aynı
PAY = 3                               # testten önce sabitlendi, sonuçlara göre değiştirilmez
SUNUCU_AG = bytes([10, 0, 10])        # 10.0.10.0/24
HATLAR = ("r4-r1", "r4-r2", "r4-r3")  # dar bağlantıdan önce, modelin dinlediği hatlar
BURASI = os.path.dirname(os.path.abspath(__file__))
ESIK_DOSYASI = os.path.join(BURASI, "engelleme_esik.json")
KAYNAKLAR = {
    "model": os.path.join(BURASI, "..", "tespit", "mininet_canli.py"),
    "suricata": None,                 # Kişi 2'nin canlı Suricata kodu buraya bağlanacak
}
KARARLAR = ("yok", *KAYNAKLAR)        # yok: model izler ama engellemez


def baglanti(ham):
    """Sunucuya giden TCP paketinin (kaynak IP, kaynak port) ikilisi; değilse None."""
    try:
        ip = dpkt.ethernet.Ethernet(ham).data
        if isinstance(ip, dpkt.ip.IP) and isinstance(ip.data, dpkt.tcp.TCP) \
                and ip.dst[:3] == SUNUCU_AG:
            return ".".join(map(str, ip.src)), ip.data.sport
    except (dpkt.Error, ValueError, IndexError):
        pass
    return None


def say(baglantilar):
    """{(ip, port), ...} kümesinden {ip: farklı bağlantı sayısı}."""
    sayi = {}
    for ip, _ in baglantilar:
        sayi[ip] = sayi.get(ip, 0) + 1
    return sayi


# ===== Eşik: yalnızca normal kalibrasyon kayıtlarından =====

def en_yuksek(pcap):
    """Kayıtta bir IP'nin bir pencerede ulaştığı en yüksek bağlantı sayısı."""
    pencereler = {}
    with open(pcap, "rb") as f:
        for zaman, ham in dpkt.pcap.Reader(f):
            b = baglanti(ham)
            if b:
                pencereler.setdefault(int(zaman) // PENCERE, set()).add(b)
    return max((max(say(p).values()) for p in pencereler.values()), default=0)


def esik_hesapla(kayitlar):
    if os.path.exists(ESIK_DOSYASI):
        sys.exit(f"Eşik zaten dondurulmuş: {ESIK_DOSYASI}\nTest başladıysa değiştirme.")
    with open(os.path.join(kayitlar, "deneyler.csv"), encoding="utf-8-sig", newline="") as f:
        secilen = [s["dosya"] for s in csv.DictReader(f)
                   if s["rol"] == "kalibrasyon" and s["senaryo"] == "normal"]
    if not secilen:
        sys.exit("deneyler.csv içinde normal kalibrasyon kaydı yok.")
    degerler = {d: en_yuksek(os.path.join(kayitlar, d)) for d in secilen}
    for dosya, deger in degerler.items():
        print(f"{dosya}: en yüksek {deger} bağlantı")
    if not min(degerler.values()):
        sys.exit("Kayıtlardan birinde TCP trafiği yok; eşik hesaplanmadı.")
    tepe = max(degerler.values())
    with open(ESIK_DOSYASI, "w", encoding="utf-8") as f:
        json.dump({"esik": tepe * PAY, "en_yuksek_normal": tepe, "pay": PAY,
                   "pencere_sn": PENCERE, "kayitlar": degerler}, f, indent=2)
    print(f"Eşik = {tepe} x {PAY} = {tepe * PAY}. Bundan FAZLA bağlantısı olan IP engellenir.")


def esik_oku():
    try:
        with open(ESIK_DOSYASI, encoding="utf-8") as f:
            return json.load(f)["esik"]
    except FileNotFoundError:
        sys.exit("Eşik yok. Önce: python3 engelleme.py --esik-hesapla")


# ===== Canlı: r4'te sayım, model kararı, engelleme =====

class BaglantiSayaci:
    """r4'ün üç hattını dinler, pencere başına bağlantıları biriktirir."""

    def __init__(self, r4):
        self.kilit = threading.Lock()
        self.pencereler = {}
        # immediate-mode: paketler bekletilmeden gelsin, karar anında sayım tam olsun
        self.surecler = [r4.popen(
            ["tcpdump", "-i", hat, "-n", "-s", "96", "-B", "8192", "-U", "--immediate-mode",
             "-w", "-", "tcp and dst net 10.0.10.0/24"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) for hat in HATLAR]
        for s in self.surecler:
            threading.Thread(target=self._oku, args=(s.stdout,), daemon=True).start()

    def _oku(self, akis):
        try:
            for zaman, ham in dpkt.pcap.Reader(akis):
                b = baglanti(ham)
                if b:
                    with self.kilit:
                        self.pencereler.setdefault(
                            int(zaman) // PENCERE * PENCERE, set()).add(b)
        except (dpkt.Error, ValueError, OSError):
            pass                      # süreç kapandı; çalışıyor mu diye calisiyor() bakar

    def al(self, pencere):
        """Pencerenin {ip: bağlantı} sayımını verir, eskileri siler."""
        with self.kilit:
            sayim = say(self.pencereler.get(pencere, ()))
            self.pencereler = {p: b for p, b in self.pencereler.items() if p > pencere}
        return sayim

    def calisiyor(self):
        return all(s.poll() is None for s in self.surecler)

    def kapat(self):
        for s in self.surecler:
            s.terminate()


def kaynak_kontrol(karar):
    """Ağ kurulmadan önce çağrılır; bağlanmamış kaynak seçildiyse durur."""
    if karar != "yok" and not KAYNAKLAR[karar]:
        sys.exit(f"Canlı {karar} henüz bağlanmadı (engelleme.py, KAYNAKLAR).")


class Savunma:
    """Karar kaynağını r4'te çalıştırır, SALDIRI kararında IP engeller.

    karar="yok" iken model yine çalışır ama engellemez: işlemci yükü müdahaleli
    deneyle aynı olur ve tespit süresi her deneyde ölçülür.
    """

    def __init__(self, net, klasor, sure, esik, karar):
        self.r4, self.esik, self.engelle = net["r4"], esik, karar != "yok"
        kaynak = "model" if karar == "yok" else karar
        self.klasor = klasor
        self.kararlar = []            # pencere başına bir satır
        self.engellenen = {}          # ip -> engelleme anı ve nedeni
        self.hata = None
        self.dur = threading.Event()
        self.cikti = os.path.join(klasor, f"{kaynak}.csv")
        self.gunluk = os.path.join(klasor, f"{kaynak}.log")
        self.sayac = BaglantiSayaci(self.r4)
        with open(self.gunluk, "w") as f:
            self.tespit = self.r4.popen(
                [sys.executable, "-u", KAYNAKLAR[kaynak], "--canli", "--sure", str(int(sure)),
                 "--cikti", self.cikti], stdout=f, stderr=subprocess.STDOUT)
        self.izleyen = threading.Thread(target=self._izle, daemon=True)

    def hazir_bekle(self, saniye=60):
        """Karar kaynağı yüklenip hatları dinlemeye başlayana kadar bekler."""
        son = time.time() + saniye
        while time.time() < son and self.tespit.poll() is None:
            with open(self.gunluk, encoding="utf-8", errors="replace") as f:
                if "Üç hat hazır" in f.read():
                    if not self.sayac.calisiyor():
                        raise RuntimeError("Bağlantı sayacının tcpdump'ı açılmadı.")
                    self.izleyen.start()
                    return
            time.sleep(0.1)
        with open(self.gunluk, encoding="utf-8", errors="replace") as f:
            raise RuntimeError("Karar kaynağı r4'te başlamadı:\n" + f.read()[-1500:])

    def _izle(self):
        """Karar kaynağının yazdığı her yeni satırı okur ve kararı uygular."""
        try:
            with open(self.cikti, encoding="utf-8", newline="") as f:
                alanlar, yarim = None, ""
                while not self.dur.is_set():
                    yarim += f.readline()
                    if not yarim.endswith("\n"):
                        time.sleep(0.05)
                        continue
                    satir, yarim = next(csv.reader([yarim])), ""
                    if alanlar is None:
                        alanlar = satir
                    else:
                        self._uygula(dict(zip(alanlar, satir)))
        except Exception as e:
            self.hata = e

    def _uygula(self, satir):
        pencere = int(datetime.fromisoformat(satir["window_start"]).timestamp())
        sayim = self.sayac.al(pencere)
        asan = sorted(ip for ip, n in sayim.items() if n > self.esik)
        karar_ani = time.time()
        if satir["karar"] == "SALDIRI" and self.engelle:
            for ip in asan:
                if ip not in self.engellenen:
                    self._kes(ip)
                    self.engellenen[ip] = {"an": time.time(), "pencere": pencere,
                                           "baglanti": sayim[ip]}
        self.kararlar.append({
            "pencere": pencere, "an": karar_ani, "karar": satir["karar"],
            "skor": satir["score"], "en_yuksek": max(sayim.values(), default=0), "asan": asan})

    def _kes(self, ip):
        _, hata, kod = self.r4.pexec(f"iptables -I FORWARD -s {ip} -j DROP")
        if kod:
            raise RuntimeError(f"{ip} engellenemedi: {hata.strip()}")

    def bitir(self):
        """Süreçleri kapatır. Deney sırasında biri durduysa kayıt geçersizdir."""
        if self.tespit.poll() is not None or not self.sayac.calisiyor():
            self.hata = self.hata or RuntimeError("karar kaynağı ya da bağlantı sayacı erken durdu")
        self.kapat()
        if self.hata:
            raise RuntimeError(f"Kayıt geçersiz: {self.hata} (ayrıntı: {self.gunluk})")

    def kapat(self):
        self.dur.set()
        if self.izleyen.is_alive():
            self.izleyen.join(timeout=5)
        if self.tespit.poll() is None:
            self.tespit.send_signal(signal.SIGINT)    # kendi tcpdump'larını da kapatır
            try:
                self.tespit.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.tespit.kill()
        self.sayac.kapat()

    def kaydet(self, basla, saldiri_ani=None, saldirgan_ipleri=()):
        """kararlar.csv, engellenen.csv ve mudahale.json yazar, özeti ekrana basar.

        Saldırısız kayıtta saldiri_ani verilmez; o zaman her alarm yanlış alarmdır.
        saldirgan_ipleri yalnızca burada, sonucu değerlendirmek için kullanılır.
        """
        with open(f"{self.klasor}/kararlar.csv", "w", newline="") as f:
            yaz = csv.writer(f)
            yaz.writerow(["pencere_sn", "karar_sn", "karar", "skor", "en_yuksek_baglanti",
                          "esik", "esigi_asan"])
            for k in self.kararlar:
                yaz.writerow([f"{k['pencere'] - basla:.2f}", f"{k['an'] - basla:.2f}", k["karar"],
                              k["skor"], k["en_yuksek"], self.esik, " ".join(k["asan"])])
        with open(f"{self.klasor}/engellenen.csv", "w", newline="") as f:
            yaz = csv.writer(f)
            yaz.writerow(["ip", "engel_sn", "pencere_sn", "baglanti", "saldirgan_mi"])
            for ip, e in self.engellenen.items():
                yaz.writerow([ip, f"{e['an'] - basla:.2f}", f"{e['pencere'] - basla:.2f}",
                              e["baglanti"], "evet" if ip in saldirgan_ipleri else "hayir"])
        # Saldırıdan önce biten pencere yanlış alarmdır; tespit sayılmaz
        bas = float("inf") if saldiri_ani is None else saldiri_ani
        alarm = [k for k in self.kararlar if k["karar"] == "SALDIRI"]
        ilk = [k["an"] for k in alarm if k["pencere"] + PENCERE > bas]
        dogru = [e["an"] for ip, e in self.engellenen.items() if ip in saldirgan_ipleri]
        hepsi = dogru and len(dogru) == len(saldirgan_ipleri)
        sonuc = {
            "tespit_sn": round(min(ilk) - bas, 2) if ilk else None,
            "hepsi_engellendi_sn": round(max(dogru) - bas, 2) if hepsi else None,
            "yanlis_alarm_pencere": sum(k["pencere"] + PENCERE <= bas for k in alarm),
            "saldirgan": len(saldirgan_ipleri), "dogru_engellenen": len(dogru),
            "yanlis_engellenen": len(self.engellenen) - len(dogru), "esik": self.esik}
        with open(f"{self.klasor}/mudahale.json", "w") as f:
            json.dump(sonuc, f, indent=2)

        def sn(x):
            return "yok" if x is None else f"{x:.1f} sn"
        print(f"\nYanlış alarm: {sonuc['yanlis_alarm_pencere']} pencere", end="")
        if saldiri_ani is not None:
            print(f" (saldırıdan önce)   Tespit süresi: {sn(sonuc['tespit_sn'])}", end="")
        print()
        if self.engelle:
            if saldiri_ani is not None:
                print(f"Doğru engellenen: {len(dogru)}/{len(saldirgan_ipleri)}   Hepsinin "
                      f"engellenmesi: {sn(sonuc['hepsi_engellendi_sn'])}")
            print(f"Yanlış engellenen kullanıcı: {sonuc['yanlis_engellenen']}")
        return sonuc


def main():
    p = argparse.ArgumentParser(description="IP engelleme eşiğini hesaplar")
    p.add_argument("--esik-hesapla", action="store_true", required=True)
    p.add_argument("--kayitlar", default=os.path.join(BURASI, "kayitlar"))
    esik_hesapla(p.parse_args().kayitlar)


if __name__ == "__main__":
    main()
