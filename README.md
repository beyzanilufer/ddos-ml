# Ağ Ortamında Makine Öğrenmesi ile DoS/DDoS Saldırılarının Tespiti ve Engellenmesi

DoS/DDoS saldırısı bir ağı ne kadar bozuyor, makine öğrenmesiyle başlatılan müdahale normal kullanıcıyı ne kadar rahatlatıyor? Bu soruyu sanal bir ağda (Mininet) deneyerek yanıtlayan yüksek lisans ağ dersi projesi.

**Ekip:**

| | Saldırı | Müdahale | Ortak parça |
|---|---|---|---|
| Kişi 1: Sümeyye Elgin | HTTP flood | IP engelleme | Test ağı, normal trafik, ani yoğunluk |
| Kişi 2: Beyza Nilüfer Oskay | SYN flood | SYN cookies | Ölçüm, grafik, Suricata, otomasyon |
| Kişi 3: Yeşim Arslan | UDP flood | Hız sınırı | Özellikler, model, canlı tespit |

```
 k1..k10 (kullanıcılar) -- r1 --\
 a1, a2  (saldırganlar) -- r2 ---- r4 ==[ 10 Mbit dar bağlantı ]== r5 -- web, dns, dosya
 a3, a4  (saldırganlar) -- r3 --/  │
                                   └─ model 5 saniyede bir karar verir; SALDIRI ise
                                      çok bağlantı açan IP'ler burada engellenir
```

---

## Hızlı başlangıç

Ubuntu 24.04 gerekir (sanal makine olabilir). Ayrıntılı anlatım ve sorun giderme: [mininet/KURULUM.md](mininet/KURULUM.md)

```bash
git clone https://github.com/beyzanilufer/ddos-ml
cd ddos-ml/mininet
bash kurulum.sh                                       # 1. Mininet ve ağ programları
python3 -m venv --system-site-packages ~/ddos-venv    # 2. Python ortamı
~/ddos-venv/bin/pip install -r ../requirements.txt    # 3. kütüphaneler
sudo python3 ag.py --kontrol                          # 4. "9/9 kontrol geçti" yazmalı
sudo ~/ddos-venv/bin/python demo.py                   # 5. canlı ekran
```

Son komuttan sonra tarayıcıda http://127.0.0.1:8899/izleme.html açılır. Eğitilmiş model depoda hazırdır, yeniden eğitmek gerekmez.

Ekranda engelleme **bilerek** yaklaşık 58. saniyeye kadar bekletilir ki saldırının etkisi görülebilsin. Tespit edilir edilmez engellemesi için komutun sonuna `--hemen` eklenir; asıl deneyler böyle çalışır.

Saldırı programları yalnızca bu sanal ağın içinde kullanılmak içindir.

Deney komutları ve çıktı dosyaları: [mininet/README.md](mininet/README.md)

---

## Proje durumu

| Parça | Durum |
|---|---|
| Mininet test ağı, normal trafik, ani yoğunluk | ✅ Hazır |
| Tespit modeli (LightGBM, 5 sn'lik pencere) ve r4'te canlı karar | ✅ Hazır |
| HTTP flood ve model kararıyla IP engelleme | ✅ Hazır |
| SYN flood ve SYN cookies | ✅ Çalışıyor; model kararına bağlanması 🔄 |
| Gecikme, kayıp, kuyruk ve işlemci ölçümü | ✅ HTTP ve saldırısız deneylerde |
| Canlı izleme ekranı | ✅ Hazır |
| Suricata ile karşılaştırma | Çevrimdışı AS2 kodu hazır. Ortak PCAP sonuçları bekleniyor. |
| UDP doğrulaması ve hız sınırı | Hazır veride analiz tamamlandı. Canlı müdahale etkisi doğrulanmadı. |
| Ortak deneyler ve istatistiksel analiz | Pilot kayıtları incelendi. Nihai sayı deney çizelgesiyle doğrulanacak. |

---

## Tespit modeli

[Kurulum, ham veri bağlantıları ve AS2 karşılaştırması](tespit/README.md) için tespit kılavuzunu izleyin. Model kontrolü ve kayıtlı trafik analizi için Mininet kurulumu gerekmez.

Model r4'ten geçen trafiği 5 saniyelik pencerelere böler ve 11 toplam değere bakar (paket, bayt, TCP/UDP/SYN/ACK sayıları ve oranları). CIC-IDS2017 ve CIC-DDoS2019 ile eğitildi; Mininet kayıtları eğitimde kullanılmadı.

Hazır veri doğrulaması (`tespit/modeller/deney_5/`, karar eşiği 0,8):

| Precision | Recall | F1 | Yanlış alarm oranı |
|---|---|---|---|
| 0,922 | 0,937 | 0,929 | %7,8 |

Eşik de bu veriye bakılarak seçildiği için sonuç iyimser olabilir. Mininet'teki asıl sonuçlar deneyler bitince eklenecek.

**Pilot bulgusu.** Model, müdahalesiz iki HTTP kaydında saldırının başladığı geçiş penceresinde alarm verdi. Tam saldırı pencerelerinin 2/22’sini yakaladı. Sabit zamanda IP engellemesi uygulanan kayıtlar ayrı değerlendirildi.

---

## Önceki çalışma: 66 özellikli ilk model

> Bu bölümdeki model (`src/`) canlı sistemde **kullanılmıyor**; karşılaştırma için duruyor.

CIC-IDS2017'nin Çarşamba (DoS) ve Cuma öğleden sonra (DDoS) kayıtları kullanıldı.

**Veri temizliği**

| Adım | Etkilenen |
|---|---|
| Ham kayıt | 918.448 |
| DoS/DDoS dışı saldırı (Heartbleed) atıldı | 11 |
| Eksik/sonsuz değerli kayıt atıldı | 1.331 |
| Birebir tekrar eden kayıt atıldı | 115.611 (~%13) |
| Her satırda sabit olan sütun atıldı | 10 |
| Kimlik alanları atıldı (IP, port, zaman) | sızıntıyı önlemek için |
| **Temiz veri** | **801.495 kayıt, 66 özellik** (479.736 normal / 321.759 saldırı) |

**Test sonuçları** (eğitimde kullanılmayan %30'luk ayrım, 240.449 kayıt)

| Model | Accuracy | Precision | Recall | F1 | Yanlış alarm | Kaçırılan saldırı |
|---|---|---|---|---|---|---|
| Decision Tree (referans) | 0,9992 | 0,9988 | 0,9993 | 0,9990 | 119 | 72 |
| **LightGBM** | **0,9996** | **0,9994** | **0,9997** | **0,9995** | **57** | **30** |

<p>
  <img src="outputs/confusion_matrix_lightgbm.png" width="320">
  <img src="outputs/feature_importance.png" width="460">
</p>

> **Not:** Bu sonuçlar, eğitim ve testin aynı laboratuvar kayıtlarından rastgele ayrılmasıyla elde edildi, bu nedenle iyimserdir. Model test kümesindeki saldırı türlerini eğitimde de görmüş olur. Bu yüzden canlı sistemde `tespit/` altındaki model kullanılıyor ve kendi test ağımızda sınanıyor.

---

### İlk modeli yeniden eğitme

Aşağıdaki adımlara proje kökünden başlayın.

```bash
pip install -r requirements.txt
```

**Veri:** CIC-IDS2017'nin kullanılan iki günü, sıkıştırılmış olarak `data/` klasöründe hazırdır. Ayrıca indirmeye gerek yoktur:
- `Wednesday-workingHours.pcap_ISCX.csv.gz` (DoS: Hulk, GoldenEye, Slowloris, Slowhttptest)
- `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv.gz` (DDoS)

Kod `.csv.gz` dosyalarını doğrudan okur. Veri setinin tamamı https://www.unb.ca/cic/datasets/ids-2017.html adresindedir. Veri seti, Canadian Institute for Cybersecurity'nin yeniden dağıtıma izin veren koşullarıyla, kaynak gösterilerek paylaşılmıştır (Sharafaldin vd., ICISSP 2018).

**Model eğitimi:**
```bash
cd src
python train.py --data ../data --out ../outputs
```

**Oynatma demosu** (kayıtlı trafiği canlıymış gibi oynatır; önce eğitim çalıştırılmalı):
```bash
python live_detect.py --model ../outputs/lgbm_model.joblib --replay ../data/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv.gz
```

Windows'ta kısayol olarak `1_EGITIM.bat` ve `2_CANLI_DEMO.bat` dosyalarına çift tıklanabilir.

---

## Klasör yapısı

| Klasör | İçeriği |
|---|---|
| [`mininet/`](mininet/README.md) | Test ağı, trafik, saldırılar, IP engelleme, ölçüm, canlı ekran |
| [`tespit/`](tespit/README.md) | Veri hazırlama, model eğitimi, canlı karar, Mininet kayıtlarını puanlama. Kullanılan model: `modeller/final/` |
| `analiz/` | Müdahale analizi (`as3_analiz.py`), son modelin özellik önemi (`ozellik_onemi.py`), eğitime Mininet kaydı karışmadığının denetimi (`egitim_denetimi.py`) |
| `src/`, `outputs/` | 66 özellikli ilk model ve sonuçları |
| `data/` | CIC-IDS2017 Çarşamba ve Cuma (DDoS) akış kayıtları, `.csv.gz` |

---

## Kaynaklar

- I. Sharafaldin, A. H. Lashkari, A. A. Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization," ICISSP, 2018.
- I. Sharafaldin, A. H. Lashkari, S. Hakak, A. A. Ghorbani, "Developing Realistic Distributed Denial of Service (DDoS) Attack Dataset and Taxonomy," IEEE ICCST, 2019. (CIC-DDoS2019)
- G. Engelen, V. Rimmer, W. Joosen, "Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case Study," IEEE SPW, 2021.
- G. Ke et al., "LightGBM: A Highly Efficient Gradient Boosting Decision Tree," NeurIPS, 2017.
