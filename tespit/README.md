# DoS ve DDoS trafik tespiti

**Yeşim Arslan · Model geliştirme ve AS2 değerlendirmesi**

Bu modül, beş saniyelik ağ trafiğini 11 özellik kullanarak sınıflandırır. LightGBM C skoru **0,80 ve üzerindeyse** karar `SALDIRI` olur. Model saldırı türü veya kaynak IP tahmini yapmaz. Hazır modeli çalıştırmak için eğitim verisi gerekmez.

| Amaç | Başlangıç noktası |
|---|---|
| Kurulumu ve modeli sınamak | [1. Kurulum](#1-kurulum) |
| Kayıtlı trafiği puanlamak | [2. Paket kayıtları](#2-paket-kayıtları) |
| LightGBM ve Suricata sonuçlarını karşılaştırmak | [3. AS2 analizi](#3-as2-analizi) |
| Deneyleri yeniden incelemek | [4. Eğitim verileri](#4-eğitim-verileri) |
| Sonuçları yorumlamak | [5. Bulgular](#5-bulgular) |

## 1. Kurulum

[GitHub deposunu](https://github.com/beyzanilufer/ddos-ml) klonlayın veya teslim arşivindeki `Kod` klasörünü açın. Komutları `tespit/` ve `mininet/` dizinlerinin bulunduğu proje kökünden çalıştırın. Geliştirmede Python 3.12 kullanıldı.

Yeni bir macOS veya Linux ortamında aşağıdaki adımları izleyin. Hazır bir proje ortamınız varsa doğrudan kontrol komutlarına geçin.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r tespit/requirements.txt
python -m pip check
```

- [Modül bağımlılıkları](requirements.txt) eğitim ortamındaki sürümleri ve NFStream'i içerir. [Ana bağımlılık listesi](../requirements.txt) ortak proje ortamı içindir. Mevcut ortamı ikinci bir listeyle güncellemek gerekmez.
- NFStream yalnızca akış ön incelemesinde kullanıldı. Paket pencerelerini `dpkt` hesaplar. LightGBM, NumPy, pandas, scikit-learn ve joblib model işlemlerinde, Matplotlib grafiklerde kullanılır.
- macOS'ta LightGBM yüklenirken `libomp.dylib` hatası alınırsa Homebrew ile `brew install libomp` çalıştırıp tekrar deneyin.
- Ubuntu'da canlı ağ ve sistem araçları için [Mininet kurulum kılavuzunu](../mininet/KURULUM.md) izleyin. Suricata yalnızca çevrimdışı tarama adımında gereklidir.

### Veri indirmeden kontrol

```bash
python tespit/mininet_degerlendir.py --kontrol
python tespit/as2_analiz.py --kontrol
```

İlk komut [final modeli](modeller/final/lightgbm_final.joblib) yükler ve özellik uyumunu sınar. İkincisi örnek zaman, alarm ve metrik hesaplarını doğrular. İki kontrol de gerçek deney performansı ölçmez. Yalnızca güvenilir kaynaklardan alınan joblib dosyalarını yükleyin. Model ayarları [model_config.json](modeller/final/model_config.json) içindedir.

## 2. Paket kayıtları

Tek bir Ethernet PCAP kaydının skorlarını görmek için ilk satırdaki yolu kendi dosyanızla değiştirin.

```bash
PCAP="$HOME/Desktop/ddos-veri/mininet/normal_20261226_185728/trafik.pcap"
python tespit/canli_tespit.py --pcap "$PCAP"
```

Her satırda UTC pencere başlangıcı, skor, karar, tahmin süresi, ayrıştırma hataları ve özellikler bulunur. İlk ve son kısmi pencereler çıkarılır. Boş zaman aralıkları için karar üretilmez. Çıktı varsayılan olarak `~/ddos-test-sonuclari/` altındadır.

### İsteğe bağlı ZIP karşılaştırması

[PCAP-03-11.zip](https://huggingface.co/datasets/bencorn/CICDDoS2019/resolve/main/pcaps/03-11/PCAP-03-11.zip?download=true) dosyasını açmadan `~/Downloads/` içinde tutun. Bu üç komut aynı iki kayıt parçasını kullanır.

```bash
python tespit/zip_model_test.py
python tespit/canli_tespit.py --kontrol
python tespit/mininet_canli.py --kontrol
```

0130 ve 0138 parçalarında sırasıyla 134.476 ve 191.396 paketlik örnek pencereler için yaklaşık 0,997644 ve 0,999938 skorları elde edildi. Üç hat sayacında 11/11 özellik eşleşmesi beklenir. Bu bir tutarlılık kontrolüdür.

### Canlı izleme

Kurulu ve çalışır durumdaki izole Mininet ortamında, proje kökünden açılan Mininet konsolunda aşağıdaki komut r4 üzerindeki üç hattı pasif olarak izler. Gerekirse `python3` yerine proje ortamındaki Python'un tam yolunu yazın.

```text
r4 python3 tespit/mininet_canli.py --canli --sure 120
```

`tcpdump` ve r4-r1, r4-r2, r4-r3 arayüzleri gerekir. Geç gelen paket, ayrıştırma hatası ve yakalama kaybı sayaçlarını kontrol edin. Bu izleyici tek başına IP engellemez. [Ortak ağ kılavuzu](../mininet/README.md) canlı uygulamayı açıklar.

## 3. AS2 analizi

**Araştırma sorusu:** Model yeni bir ağda hangi pencereleri yakalıyor ve aynı kayıtlar üzerinde Suricata ile nasıl karşılaştırılıyor?

Deney klasörünün kökünde `deneyler.csv`, her deneyin kendi klasöründe `trafik.pcap` bulunmalıdır. `dosya` alanı köke göre göreli yoldur. İki bilgisayarda da klasör adlarını ve PCAP dosyalarını koruyun. Ölçüm analizi için `istekler.csv` ve `asama_ozet.csv` dosyalarını da saklayın.

```csv
dosya,rol,senaryo,baslangic,sure_sn,saldiri_bas_sn,saldiri_son_sn,mudahale
normal_20261226_185728/trafik.pcap,test,normal,1798300660.801,120,,,yok
http_DoS_20261226_200650/trafik.pcap,test,http,1798304821.906,120,30.05,90.45,yok
```

- `rol` alanında yalnız `test` değerlendirilir. `kalibrasyon` ve `inceleme` hariç tutulur.
- Senaryo değerleri `normal`, `ani_yogunluk`, `http`, `syn` ve `udp` olabilir. Ani yoğunluk normal trafik kabul edilir.
- Başlangıç Unix saniyesi veya saat dilimi belirtilmiş ISO 8601 zamanıdır. Saldırı sınırları deney başlangıcına göre saniye cinsindendir. Normal kayıtlarda iki sınır boş kalır. Müdahalesiz kayıtların `mudahale` değeri `yok` olmalıdır.
- Deney ve saldırı sınırını kesen veya ayrıştırma hatası içeren pencereler metriklere katılmaz. Pencere düzeyindeki alarm, kullanıcı isteği başarısından ayrı değerlendirilir.

### A • Yalnız model

```bash
KAYIT="$HOME/Desktop/ddos-veri/mininet"
python tespit/as2_analiz.py --klasor "$KAYIT"
```

Ortak deneylerde `KAYIT` değerini yeni `deneyler.csv` dosyasını içeren dizinle değiştirin. Çıktıdaki deney sayısını beklenen test kayıtlarıyla karşılaştırın. Kod belirli bir deney sayısı dayatmaz.

### B • Suricata kurulu cihazda tarama

Aşağıdaki örnekte kayıtlar proje kökündeki `kayitlar/` dizinindedir. Yolu gerektiği gibi değiştirin. Suricata yapılandırmasında EVE JSON alarm ve istatistik çıktılarının etkin olduğunu doğrulayın. Betik `eve.json` içindeki `stats.decoder.pkts` değerini bekler.

```bash
python3 tespit/as2_analiz.py --klasor "$PWD/kayitlar" --tara
```

Tarama her PCAP için ayrı çalışır. [Proje kuralı](../mininet/suricata_kural.rules) TCP 80 hedefli SYN paketlerini izler (SID 1000001). Son komut başarıyla tamamlandıktan sonra terminalde yazan `alarmlar.json` dosyasını analiz bilgisayarına aktarın. Yarım kalan taramayı kullanmayın. Eski `suricata_sonuc.txt` tek kayıt özetidir ve bu adım için yeterli değildir.

### C • Aynı kayıtlar üzerinde karşılaştırma

JSON dosyasını `~/Downloads/alarmlar.json` olarak kaydedin. Aşağıdaki ilk satırdaki yolu B adımında taranan kayıtların yerel kopyasına göre düzenleyin.

```bash
KAYIT="$HOME/Desktop/ddos-veri/mininet"
python tespit/as2_analiz.py --klasor "$KAYIT" --alarmlar "$HOME/Downloads/alarmlar.json"
```

Betik kayıt listesi, kural özeti, PCAP dosya özeti ve paket sayısı uyuşmazsa durur. Aynı 5 saniyedeki birden fazla alarm tek pozitif karar sayılır. SYN, doğrudan karşılaştırmanın ana senaryosudur. HTTP üzerinde bu tek kuralın sonucunu Suricata'nın genel HTTP tespit başarısı olarak yorumlamayın.

| `~/ddos-test-sonuclari/as2_…/` | İçerik |
|---|---|
| `pencereler.csv` | UTC başlangıcı, yöntem, etiket, karar, hata, model skoru veya alarm sayısı |
| `deneyler_ozet.csv` | Deney ve yöntem başına hata matrisi sayıları, metrikler ve ilk tespit |
| `gruplar.csv` | Senaryo, müdahale ve yönteme göre birleştirilmiş pencere metrikleri |
| `gruplar.png` | Recall, yanlış alarm oranı ve F1 karşılaştırması |

`ilk_tespit_sn`, ilk doğru pozitif tam pencerenin bitişi ile saldırı başlangıcı arasındaki tahmini süredir. Canlı işlem gecikmesini ölçmez. Tespit yoksa alan boş kalır. Saldırı içermeyen kayıtlar için recall ve F1 tanımsızdır. Müdahale trafiği değiştirebildiği için ana tespit karşılaştırmasında müdahalesiz kayıtları ayrı değerlendirin.

## 4. Eğitim verileri

| Kaynak | Yerleşim |
|---|---|
| [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) · [Ekip tarafından kesilmiş kayıtlar](https://drive.google.com/drive/folders/1n1TA33WoCU_ZsDySzoAcWRPVU3udBfHJ?usp=sharing) | `~/Desktop/ddos-veri/CIC-IDS2017/` altında 7 PCAP ve `etiketler.csv` |
| [CIC-DDoS2019](https://www.unb.ca/cic/datasets/ddos-2019.html) · [Kullanılan arşivler](https://huggingface.co/datasets/bencorn/CICDDoS2019/tree/main) | `~/Downloads/PCAP-03-11.zip` ve `CSV-03-11.zip` içinden `~/Downloads/03-11/Syn.csv`, `UDP.csv` |
| [Mininet pilot kayıtları](https://drive.google.com/drive/folders/1NXvjQMMmHrEpZN_WNuOzuKRc4sKOeIuq?usp=sharing) | `~/Desktop/ddos-veri/mininet/` altında 9 deney klasörü ve `deneyler.csv`. Yalnız değerlendirme ve kalibrasyon için. |

Ham paket kayıtları büyük olduğu için depo dışında tutulur. Ana projedeki `data/*.csv.gz` dosyaları eski 66 özellikli model içindir. Veri setlerini kullanırken [ana kaynakçadaki](../README.md#kaynaklar) ilgili çalışmalara atıf verin.

### Özellikler ve etiketler

| Özellikler | Hesaplama |
|---|---|
| `packet_count`, `byte_count`, `avg_packet_size` | Paket sayısı, yakalanan toplam bayt, paket başına ortalama bayt |
| `tcp_count`, `udp_count` | TCP ve UDP paket sayıları |
| `syn_count`, `ack_count` | SYN veya ACK bayrağı taşıyan TCP paketlerinin ayrı sayıları |
| `tcp_ratio`, `udp_ratio`, `syn_ratio`, `ack_ratio` | İlgili sayının penceredeki tüm paketlere oranı |

IP adresi, zaman, dosya adı ve yardımcı etiket sayaçları model girdisi değildir. CIC-IDS2017'de saldırı aralığı ve IP çifti birlikte kontrol edilir. Belirsiz aralıklar dışlanır. CIC-DDoS2019'da zaman eşlemesi ve akışların pencere sınırlarını aşması dikkate alınır. Etiketler 0 (normal) ve 1 (saldırı) olarak kodlanır.

### Veri hazırlama ve eğitim sırası

Bu bölüm isteğe bağlıdır. Yeniden çalıştırma önceki deney çıktılarını güncelleyebilir. Tekrarlanabilirlik için temiz bir çalışma kopyası kullanın. İşlenmiş veriler `~/Desktop/ddos-veri/islenmis/` altında oluşturulur.

```bash
python tespit/veri_isleme.py
python tespit/cic2019_etiketleme.py
python tespit/cic2019_veri_isleme.py
python tespit/veri_birlestirme.py
python tespit/model_egitim_v2.py
python tespit/model_karsilastirma.py
python tespit/zamanli_karsilastirma.py
python tespit/esik_analizi.py
```

Birleşik tabloda 5.238 pencere bulunur. Zaman ayrımında 3.582 eğitim ve 1.624 doğrulama penceresi kullanılır. Sınırdaki 32 pencere ayrılmıştır. Deney 4'teki C modeli sınıf ağırlıklı LightGBM'dir. Eşik analizi mevcut tahminleri değerlendirir. Bu komutlar final paketi kendiliğinden güncellemez. Depoda dağıtılan paket C modelini ve 0,80 eşiğini içerir.

## 5. Bulgular

| Deney | Değerlendirme | Sonuç |
|---|---|---|
| [1](modeller/deney_1/model_sonuclari.csv) | İlk beş kayıt, cuma DDoS doğrulaması | Decision Tree F1 0,9574 · LightGBM F1 0,9693 |
| [2](modeller/deney_2/model_sonuclari.csv) | Birleşik eğitim, cuma doğrulaması | Decision Tree F1 0,6289 · LightGBM F1 0,6771 |
| [3](modeller/deney_3/karsilastirma.csv) | Dört eğitim yaklaşımı, cuma doğrulaması | Yalnız 2017 ile F1 0,8571 |
| [4](modeller/deney_4/sonuclar.csv) | Zaman ayrımlı karma doğrulama | C modeli, eşik 0,50 ile F1 0,8978 |
| [5](modeller/deney_5/esik_sonuclari.csv) | Aynı doğrulama üzerinde eşik seçimi | C modeli, eşik 0,80 ile F1 0,9292 ve FPR %7,82 |

**UDP doğrulaması.** `python tespit/udp_dogrulama.py` kayıtlı C skorlarını kullanır. 21 UDP penceresinin 21'i tespit edildi. Aynı veri setindeki 12 normal pencerenin 6'sı yanlış alarm üretti. Bu alt küme eşik seçiminde kullanıldı. Canlı UDP müdahalesinin etkisi burada ölçülmedi.

**Mininet pilotu.** Altı test kaydı ve üç normal kalibrasyon kaydı ayrıldı. Müdahalesiz iki HTTP kaydındaki 22 tam saldırı penceresinin 2'si 0,80 eşiğinde tespit edildi. Normal trafik ve ani yoğunluk kayıtlarında toplam 46 tam pencerede yanlış alarm gözlenmedi. Bu iki normal kayıt geniş bir kullanıcı grubunu temsil etmez.

Pilotun ayrıntılı incelemesi için önce aşağıdaki komutu çalıştırın. Betik listelenmeyen PCAP kayıtlarını `inceleme` rolüyle deney çizelgesine ekleyebildiği için pilot klasörünün çalışma kopyasını kullanın.

```bash
python tespit/mininet_degerlendir.py --klasor "$HOME/Desktop/ddos-veri/mininet"
```

Yazdırılan `ozet.csv` dosyasının bulunduğu klasörü aşağıdaki iki komuta verin. Kalibrasyon betiği üç normal kayıt bekler. HTTP analizi her türden bir müdahalesiz pilot kaydı bekler.

```bash
OZET_KLASORU="/tam/yol/mininet/degerlendirme/zaman_damgasi"
python tespit/mininet_kalibrasyon.py --klasor "$OZET_KLASORU"
python tespit/mininet_http_analiz.py --klasor "$OZET_KLASORU"
```

Üç normal kayıttaki 69 tam pencereden türetilen 0,55 eşiği yalnızca keşifsel karşılaştırmadır. Müdahalesiz HTTP DoS tespiti 0/11'den 10/11'e çıktı. DDoS tespiti 2/11'de kaldı. Dağıtılan modelin eşiği 0,80'dir.
