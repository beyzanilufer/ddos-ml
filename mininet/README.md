# mininet/ — test ağı (Kişi 1)

DoS/DDoS projesinin Mininet test ağı. 5 yönlendirici, 10 kullanıcı, 4 saldırgan,
web + DNS + dosya sunucusu; yönlendiriciler arasında 10 Mbit'lik dar bağlantı.

| Dosya | Ne işe yarar? |
|---|---|
| [KURULUM.md](KURULUM.md) | Ubuntu sanal makinesi ve ağ kurulumu, ağın yapısı ve adresleri |
| `kurulum.sh` | Gerekli programları kurar (bir kez) |
| `ag.py` | Ağı kurar; `--kontrol` ile 9 testten geçirir |

Hızlı başlangıç (Ubuntu 24.04):

```
bash kurulum.sh
sudo python3 ag.py --kontrol     # 9/9 kontrol geçti
sudo python3 ag.py               # mininet> komut satırı
```

Durum: ağ hazır ve sınandı. Saldırı senaryoları ve canlı izleme ekranı sonraki adımda eklenecek.
