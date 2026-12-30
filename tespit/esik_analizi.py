from pathlib import Path

import pandas as pd
import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

BASE_DIR = Path(__file__).resolve().parent

INPUT_PATH = (
    BASE_DIR
    / "modeller"
    / "deney_4"
    / "tahminler.csv"
)

OUTPUT_DIR = (
    BASE_DIR
    / "modeller"
    / "deney_5"
)

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

df = pd.read_csv(INPUT_PATH)

models = ["A", "B", "C", "D"]

thresholds = [
    0.30, 0.40, 0.50, 0.55,
    0.60, 0.65, 0.70, 0.75,
    0.80, 0.85, 0.90, 0.95,
    0.97, 0.99
]

if not df["label"].isin([0, 1]).all():
    raise ValueError("Gecersiz etiket bulundu.")

for model in models:
    scores = df[f"{model}_score"]

    if not scores.between(0, 1).all():
        raise ValueError(f"{model} skorlarinda hata var.")

results = []

print("=" * 65)
print("DENEY 5 - KARAR ESIGI ANALIZI")
print("=" * 65)

print("Toplam pencere:", len(df))
print("Normal:", (df["label"] == 0).sum())
print("Saldiri:", (df["label"] == 1).sum())

for model in models:

    y_true = df["label"]
    scores = df[f"{model}_score"]

    for threshold in thresholds:

        predictions = (
            scores >= threshold
        ).astype(int)

        tn, fp, fn, tp = confusion_matrix(
            y_true,
            predictions,
            labels=[0, 1]
        ).ravel()

        row = {
            "Model": model,
            "Threshold": threshold,
            "Accuracy": accuracy_score(
                y_true, predictions
            ),
            "Precision": precision_score(
                y_true, predictions,
                zero_division=0
            ),
            "Recall": recall_score(
                y_true, predictions,
                zero_division=0
            ),
            "F1": f1_score(
                y_true, predictions,
                zero_division=0
            ),
            "FPR": fp / (fp + tn),
            "FP": fp,
            "FN": fn
        }

        for traffic in ["DDoS", "SYN", "UDP"]:

            mask = (
                (df["traffic_type"] == traffic)
                & (df["label"] == 1)
            )

            row[f"{traffic}_Recall"] = (
                predictions[mask].mean()
            )

        results.append(row)

results_df = pd.DataFrame(results)

results_df.to_csv(
    OUTPUT_DIR / "esik_sonuclari.csv",
    index=False
)

print("\n--- C MODELI ESİK ANALIZI ---")

c_results = results_df[
    results_df["Model"] == "C"
]

print(
    c_results.round(4).to_string(index=False)
)

print("\n--- HER MODEL ICIN EN YUKSEK F1 ---")

best_results = results_df.loc[
    results_df.groupby("Model")["F1"].idxmax()
]

print(
    best_results.round(4).to_string(index=False)
)

best_results.to_csv(
    OUTPUT_DIR / "en_yuksek_f1.csv",
    index=False
)

print("\n--- RECALL EN AZ %95 OLAN SECENEKLER ---")

filtered = results_df[
    results_df["Recall"] >= 0.95
]

if not filtered.empty:

    candidates = filtered.loc[
        filtered.groupby("Model")["FPR"].idxmin()
    ]

    print(
        candidates.round(4).to_string(index=False)
    )

    candidates.to_csv(
        OUTPUT_DIR / "esik_adaylari.csv",
        index=False
    )

# Grafikler

fig, axes = plt.subplots(
    2, 2,
    figsize=(14, 9)
)

for ax, model in zip(axes.flat, models):

    data = results_df[
        results_df["Model"] == model
    ]

    for metric, color in [
        ("Precision", "#2563EB"),
        ("Recall", "#16A34A"),
        ("F1", "#7C3AED"),
        ("FPR", "#DC2626")
    ]:

        ax.plot(
            data["Threshold"],
            data[metric],
            marker="o",
            markersize=4,
            label=metric,
            color=color
        )

    ax.axvline(
        0.50,
        linestyle="--",
        color="gray",
        alpha=0.7
    )

    ax.set_title(f"Model {model}")
    ax.set_xlabel("Karar eşiği")
    ax.set_ylabel("Metrik değeri")
    ax.set_ylim(-0.03, 1.05)
    ax.grid(alpha=0.25)
    ax.legend()

fig.suptitle(
    "Karar Eşiğinin Model Performansına Etkisi",
    fontsize=16
)

plt.tight_layout()

plt.savefig(
    OUTPUT_DIR / "esik_analizi.png",
    dpi=200,
    bbox_inches="tight"
)

plt.close()

print("\nAnaliz tamamlandi.")
print("Kayit konumu:", OUTPUT_DIR)