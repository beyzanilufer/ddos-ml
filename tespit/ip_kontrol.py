import pandas as pd

from pathlib import Path
from collections import Counter


DATA_DIR = Path.home() / "Downloads" / "03-11"

FILES = ["Syn.csv", "UDP.csv"]

CHUNK_SIZE = 100000


def analyze_ips(file_path):

    print("\n" + "=" * 60)
    print("Dosya:", file_path.name)
    print("=" * 60)

    ip_counts = {}

    for chunk in pd.read_csv(
        file_path,
        usecols=lambda x: x.strip() in [
            "Source IP",
            "Destination IP",
            "Protocol",
            "Label"
        ],
        chunksize=CHUNK_SIZE,
        low_memory=False
    ):

        chunk.columns = chunk.columns.str.strip()

        chunk["Label"] = chunk["Label"].str.strip()

        grouped = chunk.groupby([
            "Label",
            "Source IP",
            "Destination IP",
            "Protocol"
        ]).size()

        for key, count in grouped.items():

            label, src_ip, dst_ip, protocol = key

            if label not in ip_counts:
                ip_counts[label] = Counter()

            ip_counts[label][
                (src_ip, dst_ip, protocol)
            ] += count

    for label, counts in ip_counts.items():

        print(f"\nEtiket: {label}")

        print("Farkli IP cifti ve protokol sayisi:", len(counts))

        print("En sik gorulen 5 kombinasyon:")

        total = sum(counts.values())

        for pair, count in counts.most_common(5):

            src, dst, protocol = pair

            percentage = count / total * 100

            print(
                f"{src} -> {dst} | "
                f"Protokol: {protocol} | "
                f"Kayit: {count} | "
                f"Oran: %{percentage:.2f}"
            )


for filename in FILES:
    analyze_ips(DATA_DIR / filename)
    