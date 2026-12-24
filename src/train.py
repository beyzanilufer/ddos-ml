"""Kademe 1: CIC-IDS2017 CSV'lerini temizle, LightGBM + Decision Tree eğit, sonuçları kaydet.

Kullanım:
    python src/train.py --data data --out outputs
"""
import argparse
import glob
import json
import os
import sys
import time
import warnings
warnings.filterwarnings("ignore", category=FutureWarning)
warnings.filterwarnings("ignore", message=".*eval_set.*")

import joblib

try:  # Windows konsolunda Türkçe karakter/emoji hatasını önle
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass
import lightgbm as lgb
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import (accuracy_score, classification_report, confusion_matrix,
                             f1_score, precision_score, recall_score, roc_auc_score)
from sklearn.model_selection import train_test_split
from sklearn.tree import DecisionTreeClassifier

from features import ID_COLS, canonicalize_columns, map_label


def load(data_dir: str) -> pd.DataFrame:
    plain = glob.glob(os.path.join(data_dir, "*.csv"))
    # Sıkıştırılmış (.csv.gz) dosyaları da oku; aynı dosyanın açılmış hali varsa iki kez okuma
    gz = [g for g in glob.glob(os.path.join(data_dir, "*.csv.gz")) if g[:-3] not in plain]
    files = sorted(plain + gz)
    if not files:
        raise SystemExit(f"'{data_dir}' klasöründe CSV bulunamadı.")
    parts = []
    for f in files:
        df = pd.read_csv(f, low_memory=False, encoding="latin-1")
        df = canonicalize_columns(df)
        df["source_file"] = os.path.basename(f)
        print(f"  {os.path.basename(f)}: {len(df):,} satır")
        parts.append(df)
    return pd.concat(parts, ignore_index=True)


def clean(df: pd.DataFrame, log: dict) -> tuple[pd.DataFrame, pd.Series, pd.Series]:
    log["ham_satir"] = len(df)
    log["ham_etiketler"] = df["label"].astype(str).str.strip().value_counts().to_dict()

    y = df["label"].map(map_label)
    keep = y.notna()
    df, y = df[keep], y[keep].astype(int)
    log["dos_ddos_benign_disi_atilan"] = int((~keep).sum())

    raw_label = df["label"].astype(str).str.strip()
    drop = [c for c in df.columns if c in ID_COLS or c == "source_file"]
    X = df.drop(columns=drop).apply(pd.to_numeric, errors="coerce")
    X = X.replace([np.inf, -np.inf], np.nan)

    bad = X.isna().any(axis=1)
    log["nan_inf_atilan"] = int(bad.sum())
    X, y, raw_label = X[~bad], y[~bad], raw_label[~bad]

    dup = pd.concat([X, y.rename("_y")], axis=1).duplicated()
    log["yinelenen_atilan"] = int(dup.sum())
    X, y, raw_label = X[~dup], y[~dup], raw_label[~dup]

    const = [c for c in X.columns if X[c].nunique() <= 1]
    X = X.drop(columns=const)
    log["sabit_sutun_atilan"] = const

    log["temiz_satir"] = len(X)
    log["ozellik_sayisi"] = X.shape[1]
    log["sinif_dagilimi"] = {"benign(0)": int((y == 0).sum()), "dos_ddos(1)": int((y == 1).sum())}
    return X.astype("float32"), y, raw_label


def metrics(y_true, y_pred, y_prob=None) -> dict:
    m = {
        "accuracy": accuracy_score(y_true, y_pred),
        "precision": precision_score(y_true, y_pred, zero_division=0),
        "recall": recall_score(y_true, y_pred, zero_division=0),
        "f1": f1_score(y_true, y_pred, zero_division=0),
    }
    if y_prob is not None:
        m["roc_auc"] = roc_auc_score(y_true, y_prob)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    m.update(tn=int(tn), fp=int(fp), fn=int(fn), tp=int(tp),
             false_alarm_rate=fp / max(fp + tn, 1))
    return {k: (round(v, 6) if isinstance(v, float) else v) for k, v in m.items()}


def plot_cm(cm, title, path):
    fig, ax = plt.subplots(figsize=(4.2, 3.8))
    ax.imshow(cm, cmap="Blues")
    for (i, j), v in np.ndenumerate(cm):
        ax.text(j, i, f"{v:,}", ha="center", va="center",
                color="white" if v > cm.max() / 2 else "black", fontsize=11)
    ax.set_xticks([0, 1], ["Normal", "DoS/DDoS"])
    ax.set_yticks([0, 1], ["Normal", "DoS/DDoS"])
    ax.set_xlabel("Tahmin")
    ax.set_ylabel("Gerçek")
    ax.set_title(title)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data")
    ap.add_argument("--out", default="outputs")
    ap.add_argument("--test-size", type=float, default=0.3)
    ap.add_argument("--sample", type=int, default=0, help="Bellek yetmezse: en fazla bu kadar satır kullan")
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    log = {}

    print("1) Veri yükleniyor...")
    df = load(a.data)
    if a.sample and len(df) > a.sample:
        df = df.sample(a.sample, random_state=a.seed)
        log["orneklem"] = a.sample

    print("2) Temizleniyor...")
    X, y, raw = clean(df, log)
    del df
    print(f"   {log['temiz_satir']:,} satır, {log['ozellik_sayisi']} özellik | sınıflar: {log['sinif_dagilimi']}")

    print("3) Eğitim/test ayrımı...")
    X_tr, X_te, y_tr, y_te, raw_tr, raw_te = train_test_split(
        X, y, raw, test_size=a.test_size, stratify=y, random_state=a.seed)
    X_tr2, X_val, y_tr2, y_val = train_test_split(
        X_tr, y_tr, test_size=0.15, stratify=y_tr, random_state=a.seed)

    results = {}

    print("4) Referans model: Decision Tree...")
    t = time.time()
    dt = DecisionTreeClassifier(max_depth=12, class_weight="balanced", random_state=a.seed)
    dt.fit(X_tr, y_tr)
    dt_pred = dt.predict(X_te)
    results["decision_tree"] = metrics(y_te, dt_pred, dt.predict_proba(X_te)[:, 1])
    results["decision_tree"]["egitim_sn"] = round(time.time() - t, 2)

    print("5) LightGBM...")
    t = time.time()
    model = lgb.LGBMClassifier(
        n_estimators=1000, learning_rate=0.05, num_leaves=63,
        subsample=0.8, subsample_freq=1, colsample_bytree=0.8,
        class_weight="balanced", random_state=a.seed, n_jobs=-1, verbose=-1)
    model.fit(X_tr2, y_tr2, eval_set=[(X_val, y_val)],
              callbacks=[lgb.early_stopping(50, verbose=False)])
    t_pred = time.time()
    prob = model.predict_proba(X_te)[:, 1]
    pred_time = time.time() - t_pred
    pred = (prob >= 0.5).astype(int)
    results["lightgbm"] = metrics(y_te, pred, prob)
    results["lightgbm"]["egitim_sn"] = round(t_pred - t, 2)
    results["lightgbm"]["en_iyi_agac_sayisi"] = int(model.best_iteration_ or model.n_estimators)
    results["lightgbm"]["akis_basina_tahmin_mikrosn"] = round(pred_time / len(X_te) * 1e6, 3)

    # Saldırı türü bazında yakalama oranı (recall)
    per_type = {}
    for lbl in sorted(raw_te.unique()):
        mask = (raw_te == lbl).values
        if lbl.lower() == "benign":
            per_type[lbl] = {"n": int(mask.sum()), "dogru_normal_orani": round(float((pred[mask] == 0).mean()), 6)}
        else:
            per_type[lbl] = {"n": int(mask.sum()), "yakalama_orani": round(float((pred[mask] == 1).mean()), 6)}
    results["lightgbm_saldiri_turu_bazinda"] = per_type

    print("6) Çıktılar kaydediliyor...")
    plot_cm(confusion_matrix(y_te, pred), "LightGBM", os.path.join(a.out, "confusion_matrix_lightgbm.png"))
    plot_cm(confusion_matrix(y_te, dt_pred), "Decision Tree", os.path.join(a.out, "confusion_matrix_dtree.png"))

    imp = pd.Series(model.booster_.feature_importance("gain"), index=X.columns).sort_values(ascending=False)
    imp.to_csv(os.path.join(a.out, "feature_importance.csv"), header=["gain"])
    top = imp.head(15)[::-1]
    fig, ax = plt.subplots(figsize=(7, 5))
    ax.barh(top.index, top.values / top.values.sum() * 100, color="#2f6db5")
    ax.set_xlabel("Önem payı (%) – ilk 15 özellik içinde")
    ax.set_title("LightGBM özellik önemleri (gain)")
    fig.tight_layout()
    fig.savefig(os.path.join(a.out, "feature_importance.png"), dpi=150)
    plt.close(fig)

    counts = pd.Series(log["ham_etiketler"]).sort_values()
    fig, ax = plt.subplots(figsize=(7, 4))
    ax.barh(counts.index, counts.values, color="#7a7a7a")
    ax.set_xscale("log")
    ax.set_xlabel("Kayıt sayısı (log ölçek)")
    ax.set_title("Ham veri: etiket dağılımı")
    fig.tight_layout()
    fig.savefig(os.path.join(a.out, "label_distribution.png"), dpi=150)
    plt.close(fig)

    joblib.dump({"model": model, "features": list(X.columns), "threshold": 0.5},
                os.path.join(a.out, "lgbm_model.joblib"))
    with open(os.path.join(a.out, "results.json"), "w", encoding="utf-8") as f:
        json.dump({"veri": log, "sonuclar": results}, f, ensure_ascii=False, indent=2)
    with open(os.path.join(a.out, "classification_report.txt"), "w", encoding="utf-8") as f:
        f.write(classification_report(y_te, pred, target_names=["Normal", "DoS/DDoS"], digits=4))

    print("\n=== SONUÇ (test kümesi) ===")
    for name in ("decision_tree", "lightgbm"):
        r = results[name]
        print(f"{name:14s} acc={r['accuracy']:.4f} prec={r['precision']:.4f} "
              f"rec={r['recall']:.4f} f1={r['f1']:.4f} yanlis_alarm={r['false_alarm_rate']:.4%}")
    print("\nSaldırı türü bazında (LightGBM):")
    for k, v in per_type.items():
        print(f"  {k:22s} {v}")
    print(f"\nTüm çıktılar: {os.path.abspath(a.out)}")


if __name__ == "__main__":
    main()
