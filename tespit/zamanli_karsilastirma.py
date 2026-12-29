"""Deney 3'ü yeniden kurar ve Deney 4 için ayrı modeller eğitir."""
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier
from sklearn.metrics import confusion_matrix, f1_score

DATA = Path.home() / "Desktop/ddos-veri/islenmis/birlesik_detayli_veri.csv"
ROOT = Path(__file__).resolve().parent / "modeller"
F = ["packet_count", "byte_count", "avg_packet_size", "tcp_count", "udp_count",
     "syn_count", "ack_count", "tcp_ratio", "udp_ratio", "syn_ratio", "ack_ratio"]
NAMES = {"A":"2017", "B":"Birleşik", "C":"Sınıf dengeli", "D":"Tür dengeli"}

def train_model(key, train):
    if key == "A":
        train = train.loc[train.dataset == "CIC-IDS2017"]
    w = None
    if key == "D":
        y = train.label.to_numpy()
        types = train.traffic_type.to_numpy()
        attacks = sorted(set(types[y == 1]))
        w = np.ones(len(train))
        w[y == 0] = len(train)/(2*(y == 0).sum())
        for kind in attacks:
            m = (types == kind) & (y == 1)
            w[m] = len(train)/(2*len(attacks)*m.sum())
    model = LGBMClassifier(random_state=42, n_jobs=2, verbosity=-1,
                           class_weight="balanced" if key=="C" else None)
    model.fit(train[F], train.label, sample_weight=w)
    return model

def run(train, val, folder, name):
    folder.mkdir(parents=True, exist_ok=True)
    print("\n", name, " | B/C/D eğitim:", len(train), "| Doğrulama:", len(val))
    pred = val[["dataset","file","window_start","traffic_type","label"]].copy()
    rows = []
    for key, desc in NAMES.items():
        model = train_model(key, train)
        path = folder / f"model_{key.lower()}.joblib"
        bundle = dict(model=model, features=F, threshold=0.5, window_size=5,
                      experiment=name, variant=key)
        joblib.dump(bundle, path)
        score = model.predict_proba(val[F])[:,1]
        loaded = joblib.load(path)
        np.testing.assert_allclose(score, loaded["model"].predict_proba(val[F])[:,1])
        p = (score >= 0.5).astype(int)
        pred[key+"_score"] = score
        pred[key+"_prediction"] = p
        y = val.label.to_numpy()
        tn, fp, fn, tp = confusion_matrix(y, p, labels=[0,1]).ravel()
        row = dict(Model=key, Yöntem=desc, F1=round(f1_score(y,p),4),
                   TN=tn, FP=fp, FN=fn, TP=tp)
        for year, dataset in [("17","CIC-IDS2017"),("19","CIC-DDoS2019")]:
            m = (val.dataset.to_numpy()==dataset) & (y==0)
            if m.any():
                row["FP"+year] = f"{p[m].sum()}/{m.sum()}"
                row["FPR"+year] = round(p[m].mean(),4)
        for kind in ["DDoS","SYN","UDP"]:
            m = (val.traffic_type.to_numpy()==kind) & (y==1)
            if m.any():
                row[kind] = f"{p[m].sum()}/{m.sum()}"
        rows.append(row)
    table = pd.DataFrame(rows)
    print(table.to_string(index=False))
    table.to_csv(folder/"sonuclar.csv",index=False)
    pred.to_csv(folder/"tahminler.csv",index=False)
    print("Kaydedildi", folder)
    return table

def main():
    df = pd.read_csv(DATA)
    t = pd.to_datetime(df.window_start, utc=True, errors="raise")
    old = df.dataset.eq("CIC-IDS2017")
    new = df.dataset.eq("CIC-DDoS2019")
    fri = old & df.file.isin(["normal_cuma.pcap","cuma_ddos.pcap"])
    if (not (old|new).all() or t.isna().any() or t.duplicated().any()
        or not np.isfinite(df[F]).all().all() or not df.label.isin([0,1]).all()
        or df.traffic_type.isna().any() or (df.traffic_type.eq("BENIGN") != df.label.eq(0)).any()):
        raise ValueError("Veri, etiket veya zaman kontrolü başarısız.")
    if (len(df), int(fri.sum()), int(new.sum())) != (5238,1043,2467):
        raise ValueError("Veri değişmiş. Deney 3 için önce dosyayı kontrol et.")
    # İki ayrı zaman bloğu. Sınırdan önceki 120 saniye iki gruptan da çıkar.
    u = pd.Timestamp("2018-11-03 14:00:00", tz="UTC")
    s = pd.Timestamp("2018-11-03 19:00:00", tz="UTC")
    gap = pd.Timedelta(seconds=120)
    mid = pd.Timestamp("2018-11-03 14:15:00", tz="UTC")
    hold = new & (((t >= u) & (t < mid)) | (t >= s))
    skip = new & (((t >= u-gap) & (t < u)) | ((t >= s-gap) & (t < s)))
    val = fri | hold
    train = ~(val | skip)
    print("2019 pencereleri (A yalnızca 2017 ile eğitilir)")
    group = np.where(val,"Doğrulama",np.where(skip,"Ara","Eğitim"))
    print(pd.crosstab(df.loc[new,"traffic_type"],group[new.to_numpy()]))
    for kind in ("UDP","SYN"):
        m = new & df.traffic_type.eq(kind)
        if not (m & hold).any() or not (m & train).any():
            raise ValueError(kind+" zaman ayrımı başarısız.")
    common = pd.MultiIndex.from_frame(df.loc[val,F]).isin(pd.MultiIndex.from_frame(df.loc[train,F]))
    print("Eğitimle birebir aynı özellikte doğrulama satırı",common.sum())
    previous = run(df[~fri],df[fri],ROOT/"deney_3"/"yeniden_egitim","Deney 3")
    if previous.FP.tolist()!=[79,226,129,137] or previous.FN.sum()!=0:
        print("UYARI: Tekrar eğitiminde önceki hata sayıları değişti.")
    folder = ROOT/"deney_4"
    run(df[train],df[val],folder,"Deney 4")
    df[["dataset","file","window_start","traffic_type","label"]].assign(grup=group).to_csv(
        folder/"ayrim.csv",index=False)
    print("FP17 ve FP19 yanlış alarm / normal pencere. DDoS, SYN, UDP yakalanan / toplam.")
    print("Tüm modeller yeniden yüklenerek kontrol edildi.")

if __name__ == "__main__":
    main()
