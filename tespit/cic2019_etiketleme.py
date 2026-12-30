import pandas as pd
from pathlib import Path
import numpy as np


CSV_DIR = Path.home() / "Downloads" / "03-11"

OUTPUT_DIR = Path.home() / "Desktop" / "ddos-veri" / "islenmis"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

FILES = ["Syn.csv", "UDP.csv"]

CHUNK_SIZE = 100000

WINDOW_SIZE = "5s"


def create_labels(file_path):

    print(f"\nIslenen dosya: {file_path.name}")

    summaries = []

    for chunk in pd.read_csv(
        file_path,
        usecols=lambda x: x.strip() in [
            "Timestamp",
            "Label"
        ],
        chunksize=CHUNK_SIZE,
        low_memory=False
    ):

        chunk.columns = chunk.columns.str.strip()

        chunk["Label"] = chunk["Label"].str.strip()

        chunk["Timestamp"] = pd.to_datetime(
            chunk["Timestamp"],
            format="mixed",
            errors="coerce"
        )

        chunk = chunk.dropna(
            subset=["Timestamp", "Label"]
        )

        # CSV zamanini UTC'ye donustur
        chunk["timestamp_utc"] = (
            chunk["Timestamp"] + pd.Timedelta(hours=3)
        ).dt.tz_localize("UTC")

        # 5 saniyelik zaman pencereleri
        chunk["window_start"] = (
            chunk["timestamp_utc"].dt.floor(WINDOW_SIZE)
        )

        # Her penceredeki etiketli akis sayilari
        grouped = chunk.groupby(
            ["window_start", "Label"]
        ).size()

        summaries.append(grouped)

    result = pd.concat(summaries)

    result = result.groupby(level=[0, 1]).sum()

    result = result.unstack(fill_value=0)

    return result

def find_overlaps(file_path, window_times, target_labels):

    changes = np.zeros(len(window_times) + 1, dtype=np.int64)

    for chunk in pd.read_csv(
        file_path,
        usecols=lambda x: x.strip() in [
            "Timestamp",
            "Flow Duration",
            "Label"
        ],
        chunksize=CHUNK_SIZE,
        low_memory=False
    ):

        chunk.columns = chunk.columns.str.strip()

        chunk["Label"] = chunk["Label"].str.strip()

        chunk = chunk[
            chunk["Label"].isin(target_labels)
        ]

        if chunk.empty:
            continue

        start = pd.to_datetime(
            chunk["Timestamp"],
            format="mixed",
            errors="coerce"
        )

        duration = pd.to_numeric(
            chunk["Flow Duration"],
            errors="coerce"
        )

        valid = start.notna() & duration.notna() & (duration >= 0)

        start = start[valid]
        duration = duration[valid]

        # UTC zaman donusumu
        start = (
            start + pd.Timedelta(hours=3)
        ).dt.tz_localize("UTC")

        # Akis bitis zamani
        end = start + pd.to_timedelta(
            duration,
            unit="us"
        )

        # Baslangic ve bitis pencereleri
        first_window = start.dt.floor("5s")
        last_window = end.dt.floor("5s")

        left = window_times.searchsorted(
            first_window,
            side="left"
        )

        right = window_times.searchsorted(
            last_window,
            side="right"
        )

        np.add.at(changes, left, 1)
        np.add.at(changes, right, -1)

    return np.cumsum(changes[:-1]) > 0
all_results = []

for filename in FILES:

    result = create_labels(CSV_DIR / filename)

    all_results.append(result)


# Iki dosyanin zaman pencerelerini birlestir
combined = pd.concat(all_results)

combined = combined.groupby(level=0).sum()

combined = combined.fillna(0).astype(int)

combined = combined.reset_index()


# Beklenen sutunlari kontrol et
for column in ["BENIGN", "Syn", "UDP", "MSSQL"]:

    if column not in combined.columns:
        combined[column] = 0


# Egitimde kullanilacak aday pencereler
combined["label"] = 0

combined.loc[
    (combined["Syn"] > 0) |
    (combined["UDP"] > 0),
    "label"
] = 1


# MSSQL bulunan pencereleri ayri tut
combined.loc[
    combined["MSSQL"] > 0,
    "label"
] = -1


# Zaman pencerelerini sirala
combined = combined.sort_values(
    "window_start"
).reset_index(drop=True)

window_times = pd.DatetimeIndex(
    combined["window_start"]
)

# SYN akislarinin kapsadigi pencereler
syn_overlap = find_overlaps(
    CSV_DIR / "Syn.csv",
    window_times,
    ["Syn"]
)

# UDP akislarinin kapsadigi pencereler
udp_overlap = find_overlaps(
    CSV_DIR / "UDP.csv",
    window_times,
    ["UDP"]
)

# MSSQL akislarinin kapsadigi pencereler
mssql_overlap = find_overlaps(
    CSV_DIR / "UDP.csv",
    window_times,
    ["MSSQL"]
)

# Normal gorunen ancak saldiri akisiyla ortusenler
uncertain = (
    (combined["label"] == 0)
    & (syn_overlap | udp_overlap)
)

print("\n--- ZAMAN ORTUSME KONTROLU ---")

print("Belirsiz normal pencere:", uncertain.sum())

print("MSSQL ile ortusen pencere:", mssql_overlap.sum())

# Belirsiz pencereleri egitim disinda tut
combined.loc[uncertain, "label"] = -1

combined.loc[mssql_overlap, "label"] = -1

# Sonuclari goster
print("\n--- ETIKET OZETI ---")

print("Toplam pencere:", len(combined))

print(
    "Normal aday pencere:",
    (combined["label"] == 0).sum()
)

print(
    "Saldiri aday pencere:",
    (combined["label"] == 1).sum()
)

print(
    "Haric tutulacak pencere:",
    (combined["label"] == -1).sum()
)

print(
    "SYN iceren pencere:",
    (combined["Syn"] > 0).sum()
)

print(
    "UDP iceren pencere:",
    (combined["UDP"] > 0).sum()
)


print("\n--- TOPLAM AKIS SAYILARI ---")

print(
    combined[["BENIGN", "Syn", "UDP", "MSSQL"]].sum()
)


print("\nIlk 5 pencere:")
print(combined.head().to_string(index=False))

print("\nSon 5 pencere:")
print(combined.tail().to_string(index=False))


# CSV olarak kaydet
output_file = OUTPUT_DIR / "cic2019_etiketler.csv"

combined.to_csv(output_file, index=False)

print("\nKaydedildi:", output_file)