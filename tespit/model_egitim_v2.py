"""Deney 2. Cuma kayıtları doğrulama için ayrılır. Mininet verisi kullanılmaz."""
from pathlib import Path
import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.metrics import confusion_matrix, ConfusionMatrixDisplay, precision_recall_fscore_support

DATA = Path.home() / "Desktop/ddos-veri/islenmis/birlesik_detayli_veri.csv"
OUT = Path(__file__).resolve().parent / "modeller/deney_2"
FEATURES = ["packet_count", "byte_count", "avg_packet_size", "tcp_count",
            "udp_count", "syn_count", "ack_count", "tcp_ratio", "udp_ratio",
            "syn_ratio", "ack_ratio"]
THRESHOLD = 0.5

def evaluate(name, subset, truth, scores, ax):
    pred = (scores >= THRESHOLD).astype(int)
    cm = confusion_matrix(truth, pred, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()
    precision, recall, f1, _ = precision_recall_fscore_support(
        truth, pred, average="binary", zero_division=0)
    ConfusionMatrixDisplay(cm, display_labels=["Normal", "Saldırı"]).plot(
        ax=ax, cmap="Blues", colorbar=False, values_format="d")
    ax.set(title=name, xlabel="Tahmin", ylabel="Gerçek etiket")
    return dict(Model=name, Grup=subset, Accuracy=(tn+tp)/len(truth),
                Precision=precision, Recall=recall, F1=f1,
                FPR=fp/(fp+tn) if fp+tn else np.nan, TN=tn, FP=fp, FN=fn, TP=tp)

def main():
    df = pd.read_csv(DATA)
    df["window_start"] = pd.to_datetime(df.window_start, utc=True)
    if df.duplicated(["dataset", "window_start"]).any():
        raise ValueError("Aynı kaynaktan yinelenen zaman penceresi var.")
    if not df.label.isin([0, 1]).all() or not np.isfinite(df[FEATURES]).all().all():
        raise ValueError("Etiket veya özellik değerlerini kontrol et.")
    friday = {"normal_cuma.pcap", "cuma_ddos.pcap"}
    wednesday = {"normal_carsamba.pcap", "slowloris.pcap", "slowhttptest.pcap",
                 "goldeneye.pcap", "hulk.pcap"}
    old = df.dataset.eq("CIC-IDS2017")
    new = df.dataset.eq("CIC-DDoS2019")
    if set(df.loc[old, "file"]) != friday | wednesday or not new.any() or not (old | new).all():
        raise ValueError("Beklenmeyen dosya veya veri seti. Kontrol et: " + str(df.groupby(["dataset","file"]).size()))
    train = df[new | (old & df.file.isin(wednesday))]
    val = df[old & df.file.isin(friday)].reset_index(drop=True)
    for title, part in [("Eğitim", train), ("Doğrulama", val)]:
        print(title, len(part), "Normal", (part.label==0).sum(), "Saldırı", (part.label==1).sum())
    shared = pd.MultiIndex.from_frame(val[FEATURES]).isin(pd.MultiIndex.from_frame(train[FEATURES]))
    print("Eğitimde aynı özellikleri bulunan doğrulama satırı:", shared.sum())
    OUT.mkdir(parents=True, exist_ok=True)
    results = []
    predictions = val[["file", "window_start", "label"]].copy()
    predictions["same_features_in_train"] = shared
    models = [("Decision Tree", "decision_tree", DecisionTreeClassifier(random_state=42)),
              ("LightGBM", "lightgbm", LGBMClassifier(random_state=42, verbosity=-1, n_jobs=2))]
    importance = pd.DataFrame(index=FEATURES)
    fig, axes = plt.subplots(2, 2, figsize=(10, 9), layout="constrained")
    for i, (name, key, model) in enumerate(models):
        model.fit(train[FEATURES], train.label)
        scores = model.predict_proba(val[FEATURES])[:, 1]
        path = OUT / (key + ".joblib")
        joblib.dump(dict(model=model, features=FEATURES, window_size=5, threshold=THRESHOLD), path)
        check = joblib.load(path)
        np.testing.assert_allclose(scores, check["model"].predict_proba(val[FEATURES])[:, 1])
        predictions[key + "_score"] = scores
        predictions[key + "_prediction"] = (scores >= THRESHOLD).astype(int)
        for j, (title, mask) in enumerate([("Cuma toplam", np.ones(len(val), dtype=bool)),
                                          ("cuma_ddos", val.file.eq("cuma_ddos.pcap").to_numpy())]):
            results.append(evaluate(name, title, val.label[mask], scores[mask], axes[j,i]))
            axes[j,i].set_title(name + " • " + title)
        imp = (model.booster_.feature_importance(importance_type="gain")
               if key=="lightgbm" else model.feature_importances_)
        importance[name] = 100*imp/imp.sum() if imp.sum() else imp
    fig.savefig(OUT/"hata_matrisleri.png", dpi=170)
    plt.close(fig)
    importance.index.name = "feature"
    importance.to_csv(OUT/"ozellik_onemi.csv")
    fig, axes = plt.subplots(1, 2, figsize=(11,5), sharey=True, layout="constrained")
    for ax, name in zip(axes, importance.columns):
        ax.barh(importance.index, importance[name], color="#147878")
        ax.set(title=name, xlabel="Model içindeki önem payı (%)")
    fig.savefig(OUT/"ozellik_onemi.png", dpi=170)
    plt.close(fig)
    results = pd.DataFrame(results)
    results.to_csv(OUT/"model_sonuclari.csv", index=False)
    predictions.to_csv(OUT/"dogrulama_tahminleri.csv", index=False)
    print(results.round(4).to_string(index=False))
    print("İki model de kaydedildi ve tekrar yüklenerek doğrulandı.")
    print("Klasör", OUT)

if __name__ == "__main__":
    main()
