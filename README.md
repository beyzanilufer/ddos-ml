# Ağ Ortamında Makine Öğrenmesi ile DoS/DDoS Saldırılarının Tespiti ve Engellenmesi

Ağ trafiğindeki DoS/DDoS saldırılarını akış (flow) özelliklerinden LightGBM ile tespit eden ve bu modeli sanal bir ağ ortamında saldırıya karşı müdahale için kullanan dönem projesi.

**Ekip:** Sümeyye Elgin · Yeşim Arslan · Beyza Nilüfer Oskay

---

## Proje durumu

| Aşama | Durum |
|---|---|
| 1. Veri seti seçimi ve temizliği (CIC-IDS2017) | ✅ Tamamlandı |
| 2. Model eğitimi ve çevrim dışı değerlendirme (LightGBM + Decision Tree) | ✅ Tamamlandı |
| 3. Kayıtlı trafikle canlı tespit demosu | ✅ Çalışıyor |
| 4. Günler arası genelleme testi (Çarşamba ile eğit → Cuma'da test et) ve eşik ayarı | 🔄 Devam ediyor |
| 5. Canlı akış özelliği çıkarımı (CICFlowMeter uyumluluğu) | 🔄 Devam ediyor |
| 6. Mininet ile sanal test ağı (kullanıcılar, saldırganlar, yönlendirici, web sunucusu, dar bağlantı) | ⏳ Planlandı |
| 7. Saldırı senaryoları ve ağ ölçümleri (gecikme, paket kaybı, aktarım hızı, kuyruk) | ⏳ Planlandı |
| 8. Müdahale karşılaştırması: müdahalesiz / basit kural / model | ⏳ Planlandı |

---

## İlk sonuçlar (Aşama 1–2)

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

> **Not:** Bu sonuçlar, eğitim ve testin aynı laboratuvar kayıtlarından rastgele ayrılmasıyla elde edildi, bu nedenle iyimserdir. Model test kümesindeki saldırı türlerini eğitimde de görmüş olur. Daha gerçekçi değerlendirme için günler arası test (Aşama 4) ve kendi test ağımızdaki deneyler (Aşama 6–8) yapılmaktadır.

---

## Kurulum ve çalıştırma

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

**Canlı tespit demosu** (kayıtlı trafiği canlıymış gibi oynatır):
```bash
python live_detect.py --model ../outputs/lgbm_model.joblib --replay ../data/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv.gz
```

Windows'ta kısayol olarak `1_EGITIM.bat` ve `2_CANLI_DEMO.bat` dosyalarına çift tıklanabilir.

---

## Klasör yapısı

```
src/
  features.py      Sütun adı eşleme (CIC-IDS2017 ↔ CICFlowMeter), etiket dönüşümü
  train.py         Veri temizliği, eğitim/test ayrımı, modeller, grafikler
  live_detect.py   Canlı/oynatma modunda tespit, alarm, isteğe bağlı iptables engelleme
outputs/           Sonuç grafikleri, metrikler (results.json), sınıflandırma raporu
data/              CIC-IDS2017 Çarşamba ve Cuma (DDoS) kayıtları, .csv.gz
```

---

## Kaynaklar

- I. Sharafaldin, A. H. Lashkari, A. A. Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization," ICISSP, 2018.
- G. Engelen, V. Rimmer, W. Joosen, "Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case Study," IEEE SPW, 2021.
- G. Ke et al., "LightGBM: A Highly Efficient Gradient Boosting Decision Tree," NeurIPS, 2017.
