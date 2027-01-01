# Test ağı kurulumu (Kişi 1)

Bu klasördeki test ağını kendi bilgisayarına kurmak için.

## 0. Ubuntu var mı?

Windows Başlat menüsünde **VirtualBox** ve **VMware** ara.

- Biri varsa aç. Listede Ubuntu görünüyorsa 2. adıma geç.
- İkisi de yoksa ya da listede Ubuntu yoksa 1. adımı yap.
- Başlat menüsünde yalnızca "Ubuntu" uygulaması varsa o WSL'dir. WSL'de gecikme modülü eksik olabilir, yine 1. adımı yap.

## 1. Ubuntu sanal makinesi

VMware kuruluysa VirtualBox indirme. VMware'de **I will install the operating system later** seç, ISO dosyasını CD/DVD ayarından göster; aşağıdaki 1, 3 ve 4. maddeleri atla.

1. VirtualBox'ı indirip kur: https://www.virtualbox.org/wiki/Downloads (Windows hosts)
2. **Ubuntu 24.04 LTS Desktop** ISO dosyasını indir: https://releases.ubuntu.com/24.04/ (dosya birkaç GB)
3. VirtualBox'ta **New / Yeni** seç, ISO dosyasını göster.
4. **Skip Unattended Installation** kutusunu işaretle. İşaretlemezsen `sudo` çalışmayabilir.
5. Ayarlar: 4 çekirdek, 6–8 GB RAM (bilgisayarında 16 GB varsa), en az 45 GB disk.
6. Makineyi başlat, Ubuntu'yu varsayılan seçeneklerle kur. Belirlediğin parolayı unutma.

## 2. Repoyu Ubuntu'ya al

Ubuntu'da terminali aç (**Ctrl + Alt + T**):

```
sudo apt install -y git
git clone https://github.com/beyzanilufer/ddos-ml
cd ddos-ml/mininet
```

Sonraki komutların hepsi bu `mininet` klasöründe çalıştırılır.

## 3. Programları kur

```
bash kurulum.sh
```

Parola sorarsa yaz; yazarken ekranda görünmez, bu normaldir. Sonunda "Kurulum tamam" yazmalı.

## 4. Ağı sına

```
sudo python3 ag.py --kontrol
```

Sonunda **9/9 kontrol geçti** yazmalı. Yazmazsa bütün çıktıyı kopyalayıp gruba gönder.

## 5. Ağı aç ve dene

```
sudo python3 ag.py
```

`mininet>` satırı açılınca:

```
k1 ping -c3 web
k1 curl http://web.proje.test/
exit
```

## 6. Python ortamını kur (model için)

Model kararıyla çalışan her şey (HTTP deneyi, canlı ekran) bu ortamı kullanır. Bir kez kurulur, `mininet` klasöründeyken:

```
python3 -m venv --system-site-packages ~/ddos-venv
~/ddos-venv/bin/pip install -r ../requirements.txt
```

- **Neden ayrı ortam?** Ubuntu 24.04, `pip` ile sistem Python'una kütüphane kurmaya izin vermez.
- **Neden `--system-site-packages`?** Mininet `apt` ile sistem Python'una kurulur; bu seçenek olmadan yeni ortam onu göremez.

Bundan sonra model gerektiren komutlar `sudo python3` ile değil, `sudo ~/ddos-venv/bin/python` ile başlatılır.

## 7. Canlı ekranla dene

```
sudo ~/ddos-venv/bin/python demo.py
```

Terminalde adres çıkınca Firefox'ta http://127.0.0.1:8899/izleme.html sayfasını aç. 120 saniye içinde normal trafik, saldırı, tespit ve engelleme sırayla görünür. Çıkmak için Ctrl-C.

Bütün deney komutları: [README.md](README.md)

## Sık görülen sorunlar

| Belirti | Çözüm |
|---|---|
| `dpkt yok` veya `lightgbm yok` | `sudo python3` yerine `sudo ~/ddos-venv/bin/python` kullan |
| `No module named 'mininet'` | Ortam `--system-site-packages` olmadan kurulmuş. `rm -r ~/ddos-venv` ile silip 6. adımı tekrarla |
| `Address already in use` | Eski demo hâlâ açık; onun terminalinde Ctrl-C yap |
| Ağ yarım kaldı, arayüz "zaten var" diyor | `sudo mn -c` |

## Ağın yapısı

```
 k1..k10  -- r1 --\
 a1, a2   -- r2 ---- r4 ==[ 10 Mbit ]== r5 -- web, dns, dosya
 a3, a4   -- r3 --/
```

| Parça | Görevi | Adres |
|---|---|---|
| k1–k10 | Normal kullanıcılar (ani yoğunlukta `--kullanici 20`) | 10.0.1.11 ve sonrası |
| a1, a2 | Birinci saldırgan ağı | 10.0.2.11, 10.0.2.12 |
| a3, a4 | İkinci saldırgan ağı | 10.0.3.11, 10.0.3.12 |
| web | Saldırının hedefi | 10.0.10.10 |
| dns | Site adını IP'ye çevirir | 10.0.10.20 |
| dosya | Saldırılmayan karşılaştırma hizmeti | 10.0.10.30 |
| r4 | Bütün trafiğin geçtiği yer | - |

- **DoS:** yalnızca a1. **DDoS:** a1–a4, iki farklı ağdan.
- Gidiş-dönüş gecikmesi: kullanıcılar 10 ms, a1–a2 20 ms, a3–a4 40 ms.
- Dar bağlantının kuyruğu 100 paket.

**Kişi 2 için:** dar bağlantının iki yönü ayrı kuyruklardır. İstekler (kullanıcı/saldırgan → sunucu) `r4`'ün `r4-dar` arayüzünde, yanıtlar (sunucu → kullanıcı) `r5`'in `r5-dar` arayüzünde birikir. İndirme ağırlıklı saldırılarda dolan kuyruk `r5-dar`'dır. Bakmak için: `r4 tc -s qdisc show dev r4-dar` ve `r5 tc -s qdisc show dev r5-dar`.
**Kişi 3 için:** trafik `r4`'te dinlenir. Dar bağlantıdan önceki saldırıyı görmek için `r4-r1`, `r4-r2`, `r4-r3`; sonrasını görmek için `r4-dar`. Hız sınırı eklerken `r4-dar`'daki mevcut `tc` ayarı silinmemeli.
**IP engelleme:** `r4 iptables -I FORWARD -s 10.0.2.11 -j DROP`

## Neler denendi?

Geliştirme ortamında (Ubuntu 24.04), gecikme kapalıyken 10 ve 20 kullanıcıyla 9/9 kontrol geçti; dar bağlantı 9,6 Mbit/s ölçüldü. Dört saldırgan toplam 20 Mbit/s UDP gönderince k1'in ping'i 0,1 ms'den 119 ms'ye çıktı ve 25 paketin 11'i kayboldu. Bunlar kurulum denemesidir, rapora sonuç olarak yazılmaz.

25 Aralık 2026'da Sümeyye'nin bilgisayarında (VMware Workstation 17, Ubuntu 24.04, 6 GB RAM, 4 çekirdek) yapay gecikme açıkken de 9/9 kontrol geçti.
