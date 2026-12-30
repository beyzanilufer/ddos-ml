import pandas as pd
from pathlib import Path

DATA_DIR = Path.home() / "Downloads" / "03-11"

FILES = ["Syn.csv", "UDP.csv"]

CHUNK_SIZE = 100000


def analyze_csv(file_path):

    print("\n" + "=" * 60)
    print("Dosya:", file_path.name)
    print("=" * 60)

    summaries = []
    total_rows = 0

    for chunk in pd.read_csv(
        file_path,
        usecols=lambda x: x.strip() in ["Timestamp", "Label"],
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

        total_rows += len(chunk)

        summary = chunk.groupby("Label", dropna=False).agg(
            count=("Timestamp", "size"),
            start_time=("Timestamp", "min"),
            end_time=("Timestamp", "max"),
            valid_times=("Timestamp", "count")
        )

        summaries.append(summary)

    result = pd.concat(summaries)

    result = result.groupby(level=0, dropna=False).agg({
        "count": "sum",
        "start_time": "min",
        "end_time": "max",
        "valid_times": "sum"
    })

    result["percentage"] = (
        result["count"] / total_rows * 100
    ).round(3)

    print("\nToplam kayit:", total_rows)

    print("\nEtiket dagilimi ve zaman araliklari:")
    print(result.to_string())

    print(
        "\nGecersiz zaman sayisi:",
        total_rows - result["valid_times"].sum()
    )


for filename in FILES:

    analyze_csv(DATA_DIR / filename)