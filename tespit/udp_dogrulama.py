"""Deney 4 kayıtlı C skorlarıyla çevrimdışı UDP doğrulaması. Ağ veya PCAP gerekmez.
İsteğe bağlı --suricata: aynı kayıttan window_start (saat dilimli),alarm (0/1)
sütunları içeren CSV. Alarmsız pencereler de açıkça bulunmalıdır.
"""
import argparse
from pathlib import Path
from datetime import datetime
import numpy as np
import pandas as pd

def zaman(df):
    if not df.window_start.astype(str).str.contains(r'(?:Z|[+-]\d{2}:?\d{2})$').all():
        raise ValueError("Pencere zamanları UTC farkı içermeli.")
    df["window_start"] = pd.to_datetime(df.window_start, utc=True)
    if df.window_start.isna().any() or not df.window_start.eq(df.window_start.dt.floor("5s")).all():
        raise ValueError("Geçersiz 5 saniyelik pencere.")
    return df

def metrik(y, p, ad):
    tp, fn, fp, tn = [int(((y == a) & (p == b)).sum()) for a,b in [(1,1),(1,0),(0,1),(0,0)]]
    return dict(yontem=ad, TP=tp, FN=fn, FP=fp, TN=tn, recall=tp/(tp+fn),
                FPR=fp/(fp+tn), precision=tp/(tp+fp) if tp+fp else np.nan,
                F1=2*tp/(2*tp+fp+fn), accuracy=(tp+tn)/len(y))

def run(folder, out, suricata=None):
    split = zaman(pd.read_csv(folder/"ayrim.csv"))
    pred = zaman(pd.read_csv(folder/"tahminler.csv"))
    keys = ["dataset","file","window_start","traffic_type","label"]
    for df in (split,pred):
        if df.duplicated(["dataset","window_start"]).any():
            raise ValueError("Yinelenen zaman penceresi.")
    val = split.loc[split.grup.eq("Doğrulama"),keys]
    check = val.merge(pred[keys+["C_score"]],how="outer",on=keys,indicator=True,validate="1:1")
    if not check["_merge"].eq("both").all() or not check.C_score.between(0,1).all():
        raise ValueError("Doğrulama ayrımı ve skorlar uyuşmuyor.")
    d = check.loc[check.dataset.eq("CIC-DDoS2019") &
                  check.traffic_type.isin(["UDP","BENIGN"]),keys+["C_score"]].sort_values("window_start").copy()
    if not d.label.eq(d.traffic_type.eq("UDP").astype(int)).all() or set(d.label)!={0,1}:
        raise ValueError("Her iki sınıf için de doğru etiketler gerekli.")
    d["model_alarm"] = (d.C_score >= 0.80).astype(int)
    rows = [metrik(d.label,d.model_alarm,"LightGBM C (0.80)")]
    if suricata:
        other = zaman(pd.read_csv(suricata))[["window_start","alarm"]]
        if other.window_start.duplicated().any() or not other.alarm.isin([0,1]).all():
            raise ValueError("Suricata satırları benzersiz ve kararlar 0 veya 1 olmalı.")
        d = d.merge(other.rename(columns={"alarm":"suricata_alarm"}), how="left",on="window_start",validate="1:1")
        if d.suricata_alarm.isna().any():
            raise ValueError("Suricata kapsamı eksik. Eksik satırlar normal sayılamaz.")
        rows.append(metrik(d.label,d.suricata_alarm,"Suricata"))
    report = pd.DataFrame(rows)
    summary = d.groupby("traffic_type").C_score.agg(["count","min","median","max"])
    dest = out / datetime.now().strftime("udp_dogrulama_%Y%m%d_%H%M%S_%f")
    dest.mkdir(parents=True)
    d.to_csv(dest/"pencereler.csv",index=False)
    report.to_csv(dest/"metrikler.csv",index=False)
    summary.to_csv(dest/"skor_ozeti.csv")
    m = rows[0]
    note = (f"CIC-DDoS2019 doğrulama alt kümesinde LightGBM C, 0,80 eşikte "
            f"{m['TP']+m['FN']} UDP etiketli pencerenin {m['TP']} tanesinde alarm verdi. "
            f"{m['FP']+m['TN']} normal pencerenin {m['FP']} tanesinde yanlış alarm gözlendi. "
            "Normal pencereler aynı veri setinden seçildi ve yalnız UDP trafiğiyle sınırlanmadı. "
            "Pencereler beş saniyeliktir. Ardışık pencereler bağımsız deneyler değildir. "
            "Bu veriler eşik seçiminde kullanıldı. Sonuçlar canlı Mininet performansını, "
            "müdahale etkisini veya bağımsız test başarısını ölçmez.")
    (dest/"rapor.txt").write_text(note,encoding="utf-8")
    print(note)
    print(summary.round(5).to_string())
    print(report.round(5).to_string(index=False))
    if not suricata:
        print("Suricata karşılaştırması yapılmadı.")
    print("Sonuçlar",dest)
    return report

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--klasor",type=Path,default=Path(__file__).resolve().parent/"modeller/deney_4")
    p.add_argument("--cikti",type=Path,default=Path.home()/"ddos-test-sonuclari")
    p.add_argument("--suricata",type=Path)
    args=p.parse_args()
    run(args.klasor,args.cikti,args.suricata)
