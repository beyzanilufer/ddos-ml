# mininet/: test ağı, saldırılar ve deneyler

10 kullanıcı, 4 saldırgan, 5 yönlendirici ve 3 sunucudan oluşan sanal ağ. Yönlendiriciler arasında 10 Mbit'lik dar bağlantı vardır; saldırının etkisi orada görülür. Kurulum ve adresler: [KURULUM.md](KURULUM.md)

Komutlar bu klasörde çalıştırılır. Saldırı trafiği yalnızca Mininet içinde kalır.

## Hızlı başlangıç

```bash
sudo python3 ag.py --kontrol                 # ağı sınar: 9/9 kontrol geçti
sudo ~/ddos-venv/bin/python demo.py          # canlı ekran: http://127.0.0.1:8899/izleme.html
```

## Canlı ekran

`demo.py` normal trafik → HTTP flood → model tespiti → IP engelleme adımlarını işletir, `izleme.html` gösterir.

| Seçenek | Etkisi |
|---|---|
| (yok) | 120 sn. Saldırının etkisi görünsün diye engelleme **bilerek** yaklaşık 58. saniyeye kadar bekletilir |
| `--hemen` | Tespit edilir edilmez engeller; asıl deneyler böyle çalışır |
| `--sure 150` | Toplam süre (en az 60) |

Gösteri içindir, ölçüm değildir. Deneyler sırasında kapalı olmalıdır.

Engellemeden sonra model SALDIRI demeyi sürdürebilir; bu hata değildir. Engellenen saldırgan yeniden bağlanmayı dener ve model bu paketleri r4 onları atmadan önce görür; paketler sunucuya ulaşmaz.

## Deneyler

Saldırı deneyi 30 sn normal, 60 sn saldırı, 30 sn toparlanmadır.

```bash
# HTTP flood
sudo ~/ddos-venv/bin/python http_deney.py                                          # DoS, model izler ama engellemez
sudo ~/ddos-venv/bin/python http_deney.py --saldirgan 4 --hiz 400 --karar model    # DDoS, model kararıyla engelleme

# Saldırısız trafik
sudo python3 trafik.py normal
sudo ~/ddos-venv/bin/python trafik.py yogunluk --karar model                       # ani yoğunluk: yanlış engelleme oluyor mu?

# SYN flood ve SYN cookies
sudo python3 syn_deney.py            # DDoS; tek saldırgan için --dos
sudo python3 olcum.py                # gecikme, kayıp, hız, düşen istek
sudo ~/ddos-venv/bin/python dos_ddos_grafik.py    # DoS ve DDoS'ta düşen istek grafiği
python3 suricata_deney.py            # kayıtlı SYN trafiğinde Suricata (önce: sudo apt install -y suricata)

# Kaydı paket düzeyinde inceleme: hangi IP kaç bağlantı açmış?
python3 inceleme.py kayitlar/KLASOR/trafik.pcap
```

SYN ve Suricata komutları sonuçlarını bu klasördeki dosyalara yazar ve eskisinin üzerine yazar (`olcum_sonuclari.*`, `dusen_istek_grafik.png`, `suricata_sonuc.txt`).

`http_deney.py` ve `trafik.py` seçenekleri (ilk üçü yalnızca `http_deney.py`):

| Seçenek | Anlamı |
|---|---|
| `--saldirgan 1` / `4` | DoS / DDoS |
| `--hiz N` | Bütün saldırganların toplam istek/sn'si; eşit bölünür. Verilmezse sınırsız |
| `--baglanti N` | Bütün saldırganların toplam eşzamanlı bağlantısı; eşit bölünür (varsayılan 120) |
| `--karar yok` / `model` | Engellemeyi kim başlatır. Canlı Suricata henüz bağlı değil |
| `--tohum N` | Aynı sayı, aynı kullanıcı davranışı. Karşılaştırılan iki deneyde aynı olmalı |
| `--rol test` | Asıl deney. Yazılmazsa kayıt pilot (`inceleme`) sayılır |

## IP engelleme nasıl karar verir?

1. Model her 5 saniyede bir bütün trafiğe bakar: NORMAL ya da SALDIRI. Hangi IP'nin saldırdığını söylemez.
2. `engelleme.py` aynı 5 saniyede her IP'nin sunuculara açık TCP bağlantılarını sayar.
3. Karar SALDIRI ise 9'dan fazla bağlantısı olan IP'ler r4'te engellenir.

Eşik yalnızca normal trafikten hesaplandı ve donduruldu (`engelleme_esik.json`): en yüksek normal değer 3 × pay 3 = 9.

**Sınırları:** UDP flood'u ve sahte kaynak IP kullanan saldırıyı kapsamaz. Çok sayıda kaynağa yayılmış, IP başına az bağlantılı saldırı eşiğin altında kalabilir.

## Çıktılar

Her kayıt `kayitlar/` altında kendi klasörünü açar, `kayitlar/deneyler.csv`'ye bir satır ekler.

| Dosya | İçeriği |
|---|---|
| `trafik.pcap` | r4'te, dar bağlantıdan önce yakalanan paketler |
| `istekler.csv` | Normal kullanıcıların her isteği: süre ve sonuç |
| `gecikme.csv`, `kuyruk.csv`, `asama_ozet.csv` | Saniyelik ağ ölçümü ve aşama özeti |
| `model.csv`, `kararlar.csv` | Modelin skoru ve her penceredeki karar |
| `engellenen.csv`, `mudahale.json` | Kim, ne zaman engellendi; tespit süresi, doğru ve yanlış engelleme |
| `saldiri.json` | Saldırgan sayısı, istenen ve gerçekleşen hız |

Model çıktıları `--karar` verilmeyen `trafik.py` kayıtlarında, `saldiri.json` saldırısız kayıtlarda bulunmaz.

Deneylerden sonra, proje ana klasöründe:

```bash
~/ddos-venv/bin/python tespit/mininet_degerlendir.py    # modelin Mininet'teki puanı
~/ddos-venv/bin/python analiz/as3_analiz.py             # müdahale ne kadar rahatlattı? (--rol test kayıtları)
```

## Dosyalar

Kişi 1: Sümeyye Elgin, Kişi 2: Beyza Nilüfer Oskay.

| Dosya | Görevi | Sorumlu |
|---|---|---|
| `ag.py`, `kurulum.sh` | Ağ ve kurulum | Kişi 1 |
| `trafik.py` | Normal trafik, ani yoğunluk | Kişi 1 |
| `http_yuku.py`, `http_deney.py` | HTTP flood ve deneyi | Kişi 1 |
| `engelleme.py`, `engelleme_esik.json` | Model kararıyla IP engelleme | Kişi 1 |
| `ag_olcum.py` | Saniyelik gecikme, kayıp, kuyruk, işlemci ölçümü | Kişi 1 |
| `inceleme.py` | HTTP flood ile ani yoğunluğun paket düzeyinde farkı | Kişi 1 |
| `demo.py`, `izleme.html` | Canlı ekran | Kişi 1 |
| `syn_deney.py`, `olcum.py`, `dos_ddos_grafik.py` | SYN flood, SYN cookies, ölçüm ve grafik | Kişi 2 |
| `suricata_deney.py`, `suricata_kural.rules` | Kayıtlı trafikte Suricata | Kişi 2 |
| `wireshark_yakala.py`, `tani.py` | SYN kaydı ve sorun giderme | Kişi 2 |
