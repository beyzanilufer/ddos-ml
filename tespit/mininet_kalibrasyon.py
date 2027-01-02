"""Mininet pilotu. Girdi: mininet_degerlendir.py çıktı klasörü.
Kullanım: python tespit/mininet_kalibrasyon.py --klasor /yol/degerlendirme/deney
Yalnız kayıtlı skorları okur. Eşik seçimi keşifseldir, modeli değiştirmez.
"""
import argparse
import csv
from datetime import datetime
from decimal import Decimal
from pathlib import Path


def oku(path):
    with path.open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def yaz(path, rows):
    with path.open("x", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def oran(a, b):
    return round(a / b, 5) if b else ""


def sonuc(ad, esik, skorlar):
    tp = sum(s >= esik and y == 1 for s, y in skorlar)
    fp = sum(s >= esik and y == 0 for s, y in skorlar)
    fn = sum(y == 1 for s, y in skorlar) - tp
    tn = len(skorlar) - tp - fp - fn
    return dict(grup=ad, esik=esik, TP=tp, FN=fn, FP=fp, TN=tn,
                accuracy=oran(tp+tn, len(skorlar)), precision=oran(tp, tp+fp),
                recall=oran(tp, tp+fn), FPR=oran(fp, fp+tn),
                F1=oran(2*tp, 2*tp+fp+fn) if tp+fn else "")


def main(root):
    meta = oku(root / "ozet.csv")
    kayitlar = {}
    kal = []
    for r in meta:
        if r["rol"] not in ("test", "kalibrasyon"):
            continue
        ad = r["dosya"]
        if ad in kayitlar or r.get("uyari") or Decimal(r["esik"]) != Decimal("0.80"):
            raise ValueError(f"Tekrar, uyarı veya farklı başlangıç eşiği: {ad}")
        rows = oku(root / r["detay"])
        if len(rows) != int(r["pencere"]):
            raise ValueError(f"Eksik pencere: {ad}")
        puanlar = []
        for p in rows:
            if int(p["hata"]) or p["etiket"].strip().lower() in ("", "nan"):
                continue
            s, y = Decimal(p["skor"]), Decimal(p["etiket"])
            if not s.is_finite() or not 0 <= s <= 1 or y not in (0, 1):
                raise ValueError(f"Geçersiz skor veya etiket: {ad}")
            puanlar.append((s, int(y)))
        if not puanlar:
            raise ValueError(f"Geçerli pencere yok: {ad}")
        kontrol = sonuc(ad, Decimal("0.80"), puanlar)
        if any(kontrol[k] != int(r[k]) for k in ("TP", "FN", "FP", "TN")):
            raise ValueError(f"0.80 sonuçları özetle uyuşmuyor: {ad}")
        if r["rol"] == "kalibrasyon":
            if r["senaryo"] != "normal" or any(y for s, y in puanlar):
                raise ValueError("Kalibrasyonda yalnız normal kayıt kullanılabilir.")
            kal.append(dict(dosya=ad, pencere=len(puanlar), maksimum=max(s for s,y in puanlar)))
        kayitlar[ad] = (r, puanlar)
    if len(kal) != 3:
        raise ValueError("Üç normal kalibrasyon kaydı bekleniyor.")
    # Karar skor >= eşik. Maksimumu kesin aşan ilk yüzde birlik adım.
    maksimum = max(k["maksimum"] for k in kal)
    aday = (maksimum * 100 // 1 + 1) / Decimal(100)
    if aday > 1:
        raise ValueError("Kalibrasyon maksimumu 1. Uygun aday yok.")
    print("Kalibrasyon:", sum(k["pencere"] for k in kal), "pencere")
    print("En yüksek normal skor:", maksimum, "| Aday eşik:", aday)
    detay, toplu = [], []
    for esik in (Decimal("0.80"), aday):
        print("\nEşik", esik)
        gruplar = {"Müdahalesiz test": [], "Müdahaleli test": []}
        for ad, (r, puanlar) in kayitlar.items():
            if r["rol"] != "test":
                continue
            grup = "Müdahalesiz test" if r["mudahale"] == "yok" else "Müdahaleli test"
            gruplar[grup].extend(puanlar)
            m = sonuc(ad, esik, puanlar)
            detay.append(m)
            print(ad.split("/")[0], "TP", m["TP"], "FN", m["FN"], "FP", m["FP"], "TN", m["TN"])
        for grup, puanlar in gruplar.items():
            if puanlar:
                m = sonuc(grup, esik, puanlar)
                toplu.append(m)
                print(grup, "| Recall", m["recall"], "| F1", m["F1"], "| FPR", m["FPR"])
    if not toplu:
        raise ValueError("Test kaydı bulunamadı.")
    out = root / ("kalibrasyon_" + datetime.now().strftime("%Y%m%d_%H%M%S_%f"))
    out.mkdir()
    yaz(out / "kalibrasyon.csv", kal)
    yaz(out / "kayitlar.csv", detay)
    yaz(out / "karsilastirma.csv", toplu)
    print("\nKeşifsel pilot karşılaştırması. Model değiştirilmedi.\n", out)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--klasor", type=Path, required=True, help="ozet.csv bulunan klasör")
    main(parser.parse_args().klasor.expanduser())
