#!/usr/bin/env python3
"""DoS/DDoS projesi - eğitime Mininet kaydı karışmadığının denetimi (Kişi 1)

Mininet kayıtları yalnızca sınavdır; model onları eğitimde görmüş olsaydı sonuçlar
iyimser çıkardı. Üç şeye bakar:
  1. deney_4/ayrim.csv: eğitimde kullanılan her 5 sn'lik pencerenin kaynak dosyası ve
     tarihi yalnızca CIC-IDS2017 (Temmuz 2017) ve CIC-DDoS2019 (Kasım 2018) mi?
  2. Son modelin içinde saklanan eğitim satırı sayısı bu listeyle aynı mı?
     Fazladan kayıt eklenseydi sayı büyük çıkardı.
  3. Eğitim kodunda "mininet" ya da "kayitlar" klasörünü okuyan satır var mı?

  ~/ddos-venv/bin/python analiz/egitim_denetimi.py
"""
from pathlib import Path
import re
import sys

import joblib
import pandas as pd

TESPIT = Path(__file__).resolve().parent.parent / "tespit"
IZINLI = {"CIC-IDS2017": (2017, 7), "CIC-DDoS2019": (2018, 11)}     # kaydın yılı ve ayı
# Son modele giden zincir: veri çıkarma -> birleştirme -> eğitim -> eşik
EGITIM_KODU = ["veri_isleme.py", "cic2019_etiketleme.py", "cic2019_veri_isleme.py",
               "veri_birlestirme.py", "zamanli_karsilastirma.py", "esik_analizi.py"]


def main():
    sonuc = []

    def yaz(ad, tamam, ayrinti=""):
        sonuc.append(tamam)
        print(f"[{'TAMAM' if tamam else ' HATA'}] {ad}  {ayrinti}")

    ayrim = pd.read_csv(TESPIT / "modeller/deney_4/ayrim.csv")
    an = pd.to_datetime(ayrim.window_start, utc=True)
    yabanci = [i for i, (d, t) in enumerate(zip(ayrim.dataset, an))
               if IZINLI.get(d) != (t.year, t.month)]
    yaz("Bütün pencereler hazır veri setlerinden", not yabanci,
        f"{len(ayrim)} pencere, yabancı: {len(yabanci)}")
    egitim = ayrim[ayrim.grup == "Eğitim"]
    print(egitim.groupby(["dataset", "file"]).label.agg(pencere="size", saldiri="sum").to_string())

    agaclar = joblib.load(TESPIT / "modeller/final/lightgbm_final.joblib")["model"] \
        .booster_.dump_model()["tree_info"]
    satir = {a["tree_structure"].get("internal_count") for a in agaclar}
    yaz("Son modelin gördüğü satır sayısı listeyle aynı", satir == {len(egitim)},
        f"model: {sorted(satir)}, liste: {len(egitim)}")

    bulunan = [f"{d}:{i}" for d in EGITIM_KODU
               for i, s in enumerate((TESPIT / d).read_text(encoding="utf-8").splitlines(), 1)
               if re.search(r"mininet|kayitlar", s, re.I)]
    yaz("Eğitim kodu Mininet klasörünü okumuyor", not bulunan, " ".join(bulunan))

    print(f"\nSonuç: {sum(sonuc)}/{len(sonuc)} kontrol geçti")
    return 0 if all(sonuc) else 1


if __name__ == "__main__":
    sys.exit(main())
