import pandas as pd
from pathlib import Path

CSV_DIR = Path.home() / "Downloads" / "03-11"

FILES = ["Syn.csv", "UDP.csv"]

CHUNK_SIZE = 100000


def analyze_duration(file_path):

    print(f"\n--- {file_path.name} ---")

    results = []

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

        # Akis baslangic zamani
        start = pd.to_datetime(
            chunk["Timestamp"],
            format="mixed",
            errors="coerce"
        )

        # Mikrosaniyeden saniyeye donusum
        duration = pd.to_numeric(
            chunk["Flow Duration"],
            errors="coerce"
        ) / 1_000_000

        valid = start.notna() & duration.notna() & (duration >= 0)

        chunk = chunk.loc[valid].copy()

        start = start[valid]
        duration = duration[valid]

        # Akis bitis zamani
        end = start + pd.to_timedelta(duration, unit="s")

        chunk["duration_sec"] = duration

        # 5 saniyeden uzun akislar
        chunk["over_5s"] = duration > 5

        # Farkli zaman penceresine tasan akislar
        chunk["cross_window"] = (
            start.dt.floor("5s") != end.dt.floor("5s")
        )

        summary = chunk.groupby("Label").agg(
            total=("duration_sec", "size"),
            duration_sum=("duration_sec", "sum"),
            max_duration=("duration_sec", "max"),
            over_5s=("over_5s", "sum"),
            cross_window=("cross_window", "sum")
        )

        results.append(summary)

    result = pd.concat(results).groupby(level=0).agg({
        "total": "sum",
        "duration_sum": "sum",
        "max_duration": "max",
        "over_5s": "sum",
        "cross_window": "sum"
    })

    result["avg_duration"] = (
        result["duration_sum"] / result["total"]
    )

    result["cross_pct"] = (
        result["cross_window"] / result["total"] * 100
    )

    result = result.drop(columns=["duration_sum"])

    print(result.round(4).to_string())


for filename in FILES:
    analyze_duration(CSV_DIR / filename)
