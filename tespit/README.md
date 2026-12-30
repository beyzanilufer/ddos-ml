# Makine Öğrenmesi Tabanlı Saldırı Tespiti

**Sorumlu:** Yeşim Arslan  
**Görev:** Kişi 3 – Model ve UDP Trafik Analizi

## 1. Amaç

Bu modül, ağ trafiğini 5 saniyelik zaman pencerelerinde
analiz ederek normal trafik ile DoS/DDoS saldırılarını
makine öğrenmesi yöntemleriyle ayırt etmeyi amaçlamaktadır.

Ana sınıflandırma modeli olarak LightGBM, referans modeli
olarak Decision Tree kullanılmaktadır.

## 2. Dosya Yapısı

| Dosya | Açıklama |
|---|---|
| nfstream_test.py | NFStream ile ağ akışı okuma ve inceleme |
| veri_isleme.py | PCAP işleme, özellik çıkarımı ve etiketleme |
| model_egitim.py | Model eğitimi ve performans değerlendirmesi |
| requirements.txt | Python kütüphaneleri ve sürümleri |
| modeller/deney_1/ | İlk deneyin sonuçları |

## 3. Kurulum

Geliştirme ortamında Python 3.12 kullanılmıştır.

Proje ana dizininde:

```bash
python -m pip install -r tespit/requirements.txt
```

## 4. Veri Hazırlama

CIC-IDS2017 veri setinin ham PCAP kayıtları ve
etiketler.csv dosyası kullanılmaktadır.

Beklenen yerel veri dizini:

```text
~/Desktop/ddos-veri/CIC-IDS2017/
```

İşlenmiş verilerin kaydedildiği dizin:

```text
~/Desktop/ddos-veri/islenmis/
```

Ham veri setleri GitHub deposuna dahil edilmemektedir.

### Veri işleme adımları

- PCAP dosyalarının okunması
- Paket zamanlarının kontrol edilmesi
- 5 saniyelik sabit zaman pencerelerinin oluşturulması
- Paket ve protokol özelliklerinin çıkarılması
- IP adresi ve zaman aralığına dayalı etiketleme
- Belirsiz kayıtların filtrelenmesi
- Eğitim verilerinin CSV formatında kaydedilmesi

NFStream, akış düzeyindeki verilerin incelenmesinde
kullanılmıştır. Sabit zaman pencerelerindeki paket
istatistikleri dpkt ile hesaplanmaktadır.

## 5. Model Özellikleri

| Özellik | Açıklama |
|---|---|
| packet_count | Toplam paket sayısı |
| byte_count | Toplam kaydedilen byte miktarı |
| avg_packet_size | Ortalama paket boyutu |
| tcp_count | TCP paket sayısı |
| udp_count | UDP paket sayısı |
| syn_count | SYN bayraklı paket sayısı |
| ack_count | ACK bayraklı paket sayısı |
| tcp_ratio | TCP paket oranı |
| udp_ratio | UDP paket oranı |
| syn_ratio | SYN paket oranı |
| ack_ratio | ACK paket oranı |

IP adresleri, dosya isimleri, zaman bilgileri ve
etiketleme amacıyla kullanılan yardımcı sayaçlar
model girdilerine dahil edilmemektedir.

## 6. Etiketleme

- 0 – Normal trafik
- 1 – Saldırı trafiği

En az bir geçerli saldırı paketi içeren 5 saniyelik
pencereler saldırı olarak etiketlenmektedir.

## 7. Çalıştırma

Proje ana dizininden:

### Veri işleme

```bash
python tespit/veri_isleme.py
```

### Model eğitimi

```bash
python tespit/model_egitim.py
```

## 8. Deney 1 – Günler Arası Doğrulama

Eğitim ve doğrulama kümeleri kayıt dosyalarına göre
ayrılmıştır.

### Eğitim verileri

- normal_carsamba.pcap
- slowloris.pcap
- slowhttptest.pcap
- goldeneye.pcap

### Doğrulama verileri

- cuma_ddos.pcap

| Veri | Gözlem Sayısı |
|---|---:|
| Eğitim | 1428 |
| Doğrulama | 384 |
| Toplam | 1812 |

### Performans sonuçları

| Model | Accuracy | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|
| Decision Tree | 0.9453 | 0.9219 | 0.9958 | 0.9574 | 0.1361 |
| LightGBM | 0.9609 | 0.9405 | 1.0000 | 0.9693 | 0.1020 |

Bu sonuçlar CIC-IDS2017 üzerinde gerçekleştirilen
ilk günler arası doğrulama deneyine aittir.

Mininet ortamındaki nihai performans henüz
değerlendirilmemiştir.

## 9. Model Dosyaları

Eğitilmiş modeller .joblib formatında yerel olarak
kaydedilmektedir.

- decision_tree.joblib
- lightgbm.joblib

Model dosyaları ortak .gitignore kuralları nedeniyle
GitHub deposuna dahil edilmemektedir.

## 10. Devam Eden Çalışmalar

- Kalan CIC-IDS2017 kayıtlarının işlenmesi
- CIC-DDoS2019 verilerinin entegrasyonu
- Canlı trafik sınıflandırması
- Karar eşiğinin değerlendirilmesi
- Mininet ortamında dış test
- Tespit gecikmesi ve yanlış alarm analizi