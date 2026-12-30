from pathlib import Path

import numpy as np
import pandas as pd

from lightgbm import LGBMClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

DATA_PATH = (
    Path.home()
    / "Desktop"
    / "ddos-veri"
    / "islenmis"
    / "birlesik_detayli_veri.csv"
)

OUTPUT_PATH = (
    Path(__file__).resolve().parent
    / "modeller"
    / "deney_3"
)

OUTPUT_PATH.mkdir(parents=True, exist_ok=True)

FEATURE_COLUMNS = [
    "packet_count",
    "byte_count",
    "avg_packet_size",
    "tcp_count",
    "udp_count",
    "syn_count",
    "ack_count",
    "tcp_ratio",
    "udp_ratio",
    "syn_ratio",
    "ack_ratio"
]

df = pd.read_csv(DATA_PATH)

validation_files = [
    "normal_cuma.pcap",
    "cuma_ddos.pcap"
]

validation_mask = (
    (df["dataset"] == "CIC-IDS2017")
    & df["file"].isin(validation_files)
)

train = df[~validation_mask].copy()
validation = df[validation_mask].copy()

train_2017 = train[
    train["dataset"] == "CIC-IDS2017"
].copy()

X_val = validation[FEATURE_COLUMNS]
y_val = validation["label"]

print("=" * 65)
print("DENEY 3 - MODEL KARSILASTIRMASI")
print("=" * 65)

print("2017 egitim:", len(train_2017))
print("Birlesik egitim:", len(train))
print("Dogrulama:", len(validation))

print("\nEgitim trafik dagilimi:")
print(train["traffic_type"].value_counts())

results = []


def run_experiment(
    name,
    training_data,
    class_weight=None,
    sample_weight=None
):
    print("\n" + "=" * 65)
    print(name)
    print("=" * 65)

    X_train = training_data[FEATURE_COLUMNS]
    y_train = training_data["label"]

    model = LGBMClassifier(
        random_state=42,
        verbosity=-1,
        n_jobs=2,
        class_weight=class_weight
    )

    model.fit(
        X_train,
        y_train,
        sample_weight=sample_weight
    )

    probabilities = model.predict_proba(X_val)[:, 1]

    predictions = (probabilities >= 0.5).astype(int)

    tn, fp, fn, tp = confusion_matrix(
        y_val,
        predictions,
        labels=[0, 1]
    ).ravel()

    accuracy = accuracy_score(y_val, predictions)

    precision = precision_score(
        y_val,
        predictions,
        zero_division=0
    )

    recall = recall_score(
        y_val,
        predictions,
        zero_division=0
    )

    f1 = f1_score(
        y_val,
        predictions,
        zero_division=0
    )

    fpr = fp / (fp + tn)

    print(f"Accuracy  : {accuracy:.4f}")
    print(f"Precision : {precision:.4f}")
    print(f"Recall    : {recall:.4f}")
    print(f"F1 Score  : {f1:.4f}")
    print(f"FPR       : {fpr:.4f}")

    print(f"TN: {tn} | FP: {fp} | FN: {fn} | TP: {tp}")

    results.append({
        "Deney": name,
        "Accuracy": accuracy,
        "Precision": precision,
        "Recall": recall,
        "F1": f1,
        "FPR": fpr,
        "TN": tn,
        "FP": fp,
        "FN": fn,
        "TP": tp
    })


# A - Yalnizca 2017 verisi

run_experiment(
    "A - Sadece 2017",
    train_2017
)


# B - Mevcut birlesik model

run_experiment(
    "B - Birlesik",
    train
)


# C - Normal ve saldiri siniflarini dengele

run_experiment(
    "C - Sinif dengeli",
    train,
    class_weight="balanced"
)


# D - Normal trafik toplam agirligin yarisini,
# saldiri turleri kalan yarisini esit paylasir.

traffic_counts = train["traffic_type"].value_counts()

attack_types = train.loc[
    train["label"] == 1,
    "traffic_type"
].unique()

normal_count = (train["label"] == 0).sum()

weights = np.ones(len(train))

weights[train["label"].to_numpy() == 0] = (
    len(train) / (2 * normal_count)
)

for attack_type in attack_types:

    count = traffic_counts[attack_type]

    weight = len(train) / (
        2 * len(attack_types) * count
    )

    mask = (
        train["traffic_type"].to_numpy()
        == attack_type
    )

    weights[mask] = weight

run_experiment(
    "D - Tur dengeli",
    train,
    sample_weight=weights
)


# Sonuclari kaydet

results_df = pd.DataFrame(results)

print("\n" + "=" * 90)
print("GENEL KARSILASTIRMA")
print("=" * 90)

print(
    results_df.round(4).to_string(index=False)
)

results_df.to_csv(
    OUTPUT_PATH / "karsilastirma.csv",
    index=False
)

print("\nSonuclar kaydedildi.")
print(OUTPUT_PATH)