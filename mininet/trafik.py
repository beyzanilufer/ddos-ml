#!/usr/bin/env python3
"""DoS/DDoS projesi - saldırısız trafik senaryoları (Kişi 1)

  sudo python3 trafik.py normal      10 kullanıcı siteyi olağan hızda gezer
  sudo python3 trafik.py yogunluk    30 sn normal, 60 sn ani yoğunluk (20 kullanıcı), 30 sn normal

Ani yoğunlukta (veya normalde) HTTP deneyindekiyle aynı savunmayı çalıştırmak için:
  sudo ~/ddos-venv/bin/python trafik.py yogunluk --karar yok     model izler, engellemez
  sudo ~/ddos-venv/bin/python trafik.py yogunluk --karar model   model kararıyla IP engelleme
--karar verilmezse model hiç çalışmaz, yalnızca trafik kaydedilir.

Her çalıştırma kayitlar/ altında yeni bir klasör açar:
  trafik.pcap    r4'te, dar bağlantıdan önce yakalanan paketler
  istekler.csv   her isteğin zamanı, süresi ve sonucu
  gecikme.csv, kuyruk.csv, asama_ozet.csv   ağ ölçümü (ag_olcum.py)
ve kayitlar/deneyler.csv'ye bir satır ekler (--rol pilotta "inceleme" kalır).

Diğer script'ler (HTTP flood, deney otomasyonu) trafik_baslat() ve
yakala() fonksiyonlarını buradan çağırabilir.
"""
import argparse
import csv
import http.client
import os
import random
import shutil
import signal
import statistics
import subprocess
import sys
import time

# ---- Ayarlar: trafiği değiştirmek için yalnızca burası ----
SURE = 120                 # bir kaydın süresi (sn)
YOGUN = (30, 90)           # ani yoğunluğun başı ve sonu (sn)
KULLANICI = {"normal": 10, "yogunluk": 20}
SUREKLI = 10               # k1..k10 hep var; fazlası yalnızca yoğunlukta gelir
GELIS = 10                 # yoğunlukta yeni kullanıcıların geldiği süre (sn)
BEKLEME = (2, 8)           # normalde iki sayfa arası bekleme (sn)
BEKLEME_YOGUN = (0.5, 2)   # yoğunlukta iki sayfa arası bekleme (sn)
DOSYA_ORANI = 0.08         # normalde ziyaretlerin kaçı dosya indirme
ISTEK_SINIRI = 10          # bu sürede bitmeyen istek "zaman_asimi" sayılır (sn)
ALAN = "proje.test"
# ------------------------------------------------------------

ALANLAR = ["saniye", "kullanici", "islem", "sure_sn", "durum", "bayt"]
# deneyler.csv sütunları (tespit/mininet_degerlendir.py bu sırayı bekler)
DENEY_ALANLARI = ["dosya", "rol", "senaryo", "baslangic", "sure_sn",
                  "saldiri_bas_sn", "saldiri_son_sn", "mudahale"]


# ===== Tek bir kullanıcı (kendi Mininet cihazının içinde çalışır) =====

def indir(baglanti, yol, bitis):
    """Dosyayı sonuna kadar indirir, okunan baytı döndürür."""
    baglanti.request("GET", yol)
    yanit = baglanti.getresponse()
    toplam = 0
    while True:
        if time.time() > bitis:
            raise TimeoutError
        parca = yanit.read1(65536)
        if not parca:
            break
        toplam += len(parca)
    if yanit.status != 200:
        raise OSError(f"HTTP {yanit.status}")
    return toplam


def ziyaret(sunucu, yollar):
    """Bağlantı açar, dosyaları sırayla indirir. (durum, bayt) döndürür."""
    bitis = time.time() + ISTEK_SINIRI
    baglanti = http.client.HTTPConnection(f"{sunucu}.{ALAN}", timeout=ISTEK_SINIRI)
    bayt = 0
    try:
        for yol in yollar:
            bayt += indir(baglanti, yol, bitis)
        return "tamam", bayt
    except TimeoutError:
        return "zaman_asimi", bayt
    except (OSError, http.client.HTTPException):
        return "hata", bayt
    finally:
        baglanti.close()


def kullanici_calis(ad, senaryo, basla, sure, tohum, dosya):
    no = int(ad[1:])
    rast = random.Random(f"{tohum}-{ad}")
    bas, son = 0, sure
    if no > SUREKLI:                      # yalnızca yoğunlukta gelen kullanıcı
        bas = YOGUN[0] + rast.uniform(0, GELIS)
        son = min(YOGUN[1], sure)
    else:
        bas = rast.uniform(0, BEKLEME[1] / 2)   # herkes aynı anda başlamasın

    with open(dosya, "w", newline="") as f:
        yaz = csv.writer(f)
        time.sleep(max(0, basla + bas - time.time()))
        while (gecen := time.time() - basla) < son:
            yogun = senaryo == "yogunluk" and YOGUN[0] <= gecen < YOGUN[1]
            if not yogun and rast.random() < DOSYA_ORANI:
                islem, sunucu, yollar = "dosya", "dosya", ["/kucuk.bin"]
            else:
                islem, sunucu, yollar = "sayfa", "web", ["/", "/resim.bin"]
            t = time.time()
            durum, bayt = ziyaret(sunucu, yollar)
            yaz.writerow([f"{gecen:.3f}", ad, islem, f"{time.time() - t:.3f}", durum, bayt])
            f.flush()
            bekle = rast.uniform(*(BEKLEME_YOGUN if yogun else BEKLEME))
            simdi = time.time() - basla
            # Yoğunluk başlayınca uzun beklemede olan kullanıcı da hızlansın
            if senaryo == "yogunluk" and simdi < YOGUN[0] < simdi + bekle:
                bekle = YOGUN[0] - simdi + rast.uniform(*BEKLEME_YOGUN)
            time.sleep(max(0, min(bekle, son - simdi)))


# ===== Diğer script'lerin de kullanacağı parçalar =====

def trafik_baslat(net, senaryo, klasor, basla, sure=SURE, tohum=1):
    """Bütün kullanıcıları başlatır. Süreç listesini trafik_bitir'e ver."""
    surecler = []
    for i in range(1, KULLANICI[senaryo] + 1):
        ad = f"k{i}"
        surecler.append(net[ad].popen(
            [sys.executable, os.path.abspath(__file__), "--kisi", ad, senaryo, str(basla),
             str(sure), str(tohum), f"{klasor}/.{ad}.csv"],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE))
    return surecler


def trafik_bitir(surecler, klasor):
    """Kullanıcıların bitmesini bekler, istekleri tek dosyada toplar."""
    hatalar = []
    for s in surecler:
        try:
            _, hata = s.communicate(timeout=ISTEK_SINIRI * 2 + 5)
        except subprocess.TimeoutExpired:
            s.kill()
            _, hata = s.communicate()
            hata = hata or b"zamaninda bitmedi"
        if s.returncode:
            hatalar.append(hata.decode(errors="replace").strip()[-300:])
    satirlar = []
    for i in range(1, len(surecler) + 1):
        yol = f"{klasor}/.k{i}.csv"
        if os.path.exists(yol):
            with open(yol) as f:
                satirlar += list(csv.reader(f))
            os.remove(yol)
    satirlar.sort(key=lambda s: float(s[0]))
    with open(f"{klasor}/istekler.csv", "w", newline="") as f:
        yaz = csv.writer(f)
        yaz.writerow(ALANLAR)
        yaz.writerows(satirlar)
    if hatalar:
        raise RuntimeError(f"{len(hatalar)} kullanıcı hata verdi: {hatalar[0]}")
    return [dict(zip(ALANLAR, s)) for s in satirlar]


def yakala(net, klasor):
    """r4'e giren üç hattı dinler (dar bağlantıdan önce)."""
    surecler = []
    for i in (1, 2, 3):
        surecler.append(net["r4"].popen(
            ["tcpdump", "-i", f"r4-r{i}", "-n", "-s", "0", "-B", "8192", "-Z", "root",
             "-w", f"{klasor}/r{i}.pcap"],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE))
    time.sleep(1.5)
    for s in surecler:
        if s.poll() is not None:
            raise RuntimeError(f"tcpdump açılmadı: {s.stderr.read().decode().strip()}")
    return surecler


def yakalamayi_bitir(surecler, klasor):
    """Kaydı durdurur, üç hattı trafik.pcap içinde zaman sırasıyla birleştirir."""
    time.sleep(1)
    kayip = 0
    for s in surecler:
        s.send_signal(signal.SIGINT)
        _, cikti = s.communicate(timeout=20)
        for satir in cikti.decode(errors="replace").splitlines():
            if "dropped by kernel" in satir:
                kayip += int(satir.split()[0])
    parcalar = [f"{klasor}/r{i}.pcap" for i in (1, 2, 3)]
    subprocess.run(["mergecap", "-F", "pcap", "-w", f"{klasor}/trafik.pcap", *parcalar], check=True)
    for p in parcalar:
        os.remove(p)
    return kayip


def deneyi_listele(klasor, rol, senaryo, basla, sure, mudahale="yok",
                   saldiri_bas=None, saldiri_son=None):
    """Biten kaydı kayitlar/deneyler.csv'ye ekler. Saatler deneyin sıfır anına göre."""
    yol = os.path.join(os.path.dirname(klasor), "deneyler.csv")
    yeni = not os.path.exists(yol)
    with open(yol, "a", encoding="utf-8", newline="") as f:
        yaz = csv.writer(f)
        if yeni:
            yaz.writerow(DENEY_ALANLARI)
        yaz.writerow([f"{os.path.basename(klasor)}/trafik.pcap", rol, senaryo, f"{basla:.3f}", sure,
                      *("" if s is None else f"{s:.2f}" for s in (saldiri_bas, saldiri_son)),
                      mudahale])


def sahibini_duzelt(yol):
    """sudo ile yazılan dosyalar normal kullanıcıya ait olsun."""
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if uid and gid:
        subprocess.run(["chown", "-R", f"{uid}:{gid}", yol], check=False)


def asamalari(senaryo, sure):
    if senaryo == "yogunluk":
        return [("önce", 0, YOGUN[0]), ("yoğunluk", *YOGUN), ("sonra", YOGUN[1], sure)]
    return [("normal", 0, sure)]


def ozet(istekler, senaryo, sure):
    """Aşama aşama istek sayısı, başarısız yüzdesi, süre ve hız."""
    asamalar = asamalari(senaryo, sure)
    print(f"\n{'Aşama':<10}{'İstek':>7}{'Başarısız':>11}{'Sayfa süresi':>14}{'Hız':>14}")
    for ad, bas, son in asamalar:
        grup = [i for i in istekler if bas <= float(i["saniye"]) < son]
        if not grup or son <= bas:
            continue
        kotu = sum(i["durum"] != "tamam" for i in grup) / len(grup) * 100
        sayfa = [float(i["sure_sn"]) for i in grup if i["islem"] == "sayfa"]
        ortanca = f"{statistics.median(sayfa):.2f} sn" if sayfa else "-"
        hiz = sum(int(i["bayt"]) for i in grup) * 8 / 1e6 / (son - bas)
        print(f"{ad:<10}{len(grup):>7}{'%' + format(kotu, '.1f'):>11}{ortanca:>14}{hiz:>7.1f} Mbit/s")


def main():
    p = argparse.ArgumentParser(description="Saldırısız trafik senaryoları")
    p.add_argument("senaryo", choices=list(KULLANICI))
    p.add_argument("--sure", type=int, default=SURE, help="saniye")
    p.add_argument("--tohum", type=int, default=1, help="aynı sayı, aynı kullanıcı davranışı")
    p.add_argument("--gecikmesiz", action="store_true", help="netem olmadan kur (yalnızca deneme)")
    p.add_argument("--karar", choices=("yok", "model", "suricata"),
                   help="savunmayı çalıştır (yok: model izler, engellemez)")
    p.add_argument("--rol", choices=("inceleme", "kalibrasyon", "test"), default="inceleme",
                   help="pilotlar inceleme, asıl deneyler test")
    a = p.parse_args()
    if a.rol == "kalibrasyon" and a.senaryo != "normal":
        sys.exit("Kalibrasyonda yalnızca normal kayıt kullanılır.")
    if os.geteuid():
        sys.exit(f"Başına sudo yazarak çalıştır: sudo python3 trafik.py {a.senaryo}")
    if a.senaryo == "yogunluk" and a.sure <= YOGUN[1]:
        sys.exit(f"Ani yoğunluk {YOGUN[1]}. saniyede biter; --sure bundan uzun olmalı.")
    eksik = [k for k in ("tcpdump", "mergecap") if not shutil.which(k)]
    if eksik:
        sys.exit(f"Eksik program: {', '.join(eksik)}. Kur: sudo apt install -y tcpdump wireshark-common")

    from mininet.clean import cleanup
    from mininet.log import setLogLevel
    import ag
    import ag_olcum
    if a.karar:
        try:
            import engelleme
        except ModuleNotFoundError as e:
            sys.exit(f"{e.name} yok. Şununla çalıştır: sudo ~/ddos-venv/bin/python trafik.py")
        engelleme.kaynak_kontrol(a.karar)
        esik = engelleme.esik_oku()

    ana = os.path.join(os.path.dirname(os.path.abspath(__file__)), "kayitlar")
    klasor = os.path.join(ana, f"{a.senaryo}{'_' + a.karar if a.karar in ('model', 'suricata') else ''}_{time.strftime('%Y%m%d_%H%M%S')}")
    os.makedirs(klasor)

    setLogLevel("output")
    cleanup()
    print("Ağ kuruluyor...", flush=True)
    net = ag.agi_kur(KULLANICI[a.senaryo], not a.gecikmesiz)
    savunma = olcum = None
    try:
        dinleyen = yakala(net, klasor)
        if a.karar:
            savunma = engelleme.Savunma(net, klasor, a.sure + 30, esik, a.karar)
            savunma.hazir_bekle()
        olcum = ag_olcum.AgOlcum(net, klasor)
        # 3 sn: bütün kullanıcılar açılsın. 0-5 sn rastgele: deney hep modelin 5 sn'lik
        # penceresinin aynı yerinde başlamasın
        basla = time.time() + 3 + random.SystemRandom().uniform(0, 5)
        surecler = trafik_baslat(net, a.senaryo, klasor, basla, a.sure, a.tohum)
        print(f"Kayıt başladı: {a.senaryo}, {a.sure} saniye. Bekle...", flush=True)
        time.sleep(max(0, basla + a.sure - time.time()))
        if savunma:
            time.sleep(1)                 # son pencerenin kararı da gelsin
            savunma.bitir()
        olcum.bitir()
        istekler = trafik_bitir(surecler, klasor)
        kayip = yakalamayi_bitir(dinleyen, klasor)
        deneyi_listele(klasor, a.rol, {"yogunluk": "ani_yogunluk"}.get(a.senaryo, a.senaryo),
                       basla, a.sure, a.karar or "yok")
    finally:
        if savunma:
            savunma.kapat()
        if olcum:
            olcum.kapat()
        ag.agi_kapat(net)
        sahibini_duzelt(ana)

    ozet(istekler, a.senaryo, a.sure)
    if savunma:
        savunma.kaydet(basla)
    olcum.ozetle(basla, asamalari(a.senaryo, a.sure))
    sahibini_duzelt(ana)
    boy = os.path.getsize(f"{klasor}/trafik.pcap") / 1e6
    print(f"\nKayıt: {klasor}  ({boy:.0f} MB, kaçan paket: {kayip})")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--kisi":
        ad_, senaryo_, basla_, sure_, tohum_, dosya_ = sys.argv[2:]
        kullanici_calis(ad_, senaryo_, float(basla_), int(sure_), tohum_, dosya_)
    else:
        main()
