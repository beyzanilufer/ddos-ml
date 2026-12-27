import pandas as pd
from pathlib import Path

from sklearn.tree import DecisionTreeClassifier
from lightgbm import LGBMClassifier

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)

import joblib


# Veri setinin konumu
DATA_DIR = Path.home() / "Desktop" / "ddos-veri" / "islenmis"
# Ilk deneyin model ve sonuc klasoru
MODEL_DIR = Path(__file__).resolve().parent / "modeller" / "deney_1"

MODEL_DIR.mkdir(parents=True, exist_ok=True)

# Detayli veri setini oku
df = pd.read_csv(DATA_DIR / "detayli_veri.csv")


# Model ozellikleri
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


# Egitim ve dogrulama dosyalari
train_files = [
    "normal_carsamba.pcap",
    "slowloris.pcap",
    "slowhttptest.pcap",
    "goldeneye.pcap"
]

validation_files = [
    "cuma_ddos.pcap"
]


# Veri setlerini ayir
train_df = df[df["file"].isin(train_files)].copy()

val_df = df[df["file"].isin(validation_files)].copy()


# Bagimsiz degiskenler
X_train = train_df[FEATURE_COLUMNS]
X_val = val_df[FEATURE_COLUMNS]

# Hedef degisken
y_train = train_df["label"]
y_val = val_df["label"]


# Veri kontrolu
print("\n--- EGITIM VERISI ---")

print("Boyut:", X_train.shape)
print("Normal:", (y_train == 0).sum())
print("Saldiri:", (y_train == 1).sum())

print("\n--- DOGRULAMA VERISI ---")

print("Boyut:", X_val.shape)
print("Normal:", (y_val == 0).sum())
print("Saldiri:", (y_val == 1).sum())


# Veri sizintisi kontrolu
common_files = set(train_df["file"]) & set(val_df["file"])

print("\nOrtak dosya sayisi:", len(common_files))

print("\nModel ozellikleri:")
print(X_train.columns.tolist())

# Modellerin tanimlanmasi
models = {

    "Decision Tree": DecisionTreeClassifier(
        random_state=42
    ),

    "LightGBM": LGBMClassifier(
        random_state=42,
        verbosity=-1
    )
}

# Model sonuclarini sakla
results = []

# Her modeli sirayla egit
for model_name, model in models.items():

    print("\n" + "=" * 50)
    print("MODEL:", model_name)
    print("=" * 50)

    # Model egitimi
    model.fit(X_train, y_train)
    # Model dosyasinin adini belirle
    model_filename = model_name.lower().replace(" ", "_")

    # Egitilmis modeli ve ozellik listesini kaydet
    model_path = MODEL_DIR / f"{model_filename}.joblib"

    joblib.dump({
        "model": model,
        "features": FEATURE_COLUMNS,
        "window_size": 5,
        "threshold": 0.5
    }, model_path)

    print(f"Model kaydedildi: {model_path}")

    # Dogrulama verisi uzerinde tahmin
    y_pred = model.predict(X_val)

    # Performans metrikleri
    accuracy = accuracy_score(y_val, y_pred)

    precision = precision_score(
        y_val, y_pred, zero_division=0
    )

    recall = recall_score(
        y_val, y_pred, zero_division=0
    )

    f1 = f1_score(
        y_val, y_pred, zero_division=0
    )

    # Confusion matrix
    cm = confusion_matrix(y_val, y_pred, labels=[0, 1])

    tn, fp, fn, tp = cm.ravel()

    # False Positive Rate
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0

    # Sonuclari yazdir
    print(f"\nAccuracy  : {accuracy:.4f}")
    print(f"Precision : {precision:.4f}")
    print(f"Recall    : {recall:.4f}")
    print(f"F1 Score  : {f1:.4f}")
    print(f"FPR       : {fpr:.4f}")

    print("\nConfusion Matrix:")
    print(cm)

    print("\nTrue Negative :", tn)
    print("False Positive:", fp)
    print("False Negative:", fn)
    print("True Positive :", tp)

    print("\nClassification Report:")

    print(
        classification_report(
            y_val,
            y_pred,
            labels=[0, 1],
            target_names=["Normal", "Attack"],
            zero_division=0
        )
    )

    # Sonuclari listeye ekle
    results.append({
        "Model": model_name,
        "Accuracy": accuracy,
        "Precision": precision,
        "Recall": recall,
        "F1": f1,
        "FPR": fpr
    })


# Modelleri karsilastir
results_df = pd.DataFrame(results)

print("\n--- MODEL KARSILASTIRMASI ---")
print(results_df.round(4).to_string(index=False))

# Model karsilastirma sonuclarini kaydet
results_df.to_csv(
    MODEL_DIR / "model_sonuclari.csv",
    index=False
)

print("\nModel sonuclari kaydedildi.")


# Kaydedilen LightGBM modelini tekrar yukle
saved_model = joblib.load(
    MODEL_DIR / "lightgbm.joblib"
)

loaded_model = saved_model["model"]

# Kaydedilen model ile tekrar tahmin yap
loaded_predictions = loaded_model.predict(
    X_val[saved_model["features"]]
)

# Tahminlerin ayni oldugunu kontrol et
original_predictions = models["LightGBM"].predict(X_val)

print(
    "Model kayit dogrulamasi:",
    (loaded_predictions == original_predictions).all()
)