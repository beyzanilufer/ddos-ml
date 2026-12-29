import zipfile
import dpkt
import socket
import pandas as pd

from pathlib import Path
from datetime import datetime, timezone
from itertools import islice


ZIP_PATH = Path.home() / "Downloads" / "PCAP-03-11.zip"

CSV_DIR = Path.home() / "Downloads" / "03-11"

# Kontrol edilecek ornek kayitlar
CHECK_FILES = {
    "UDP.csv": [107, 120, 135],
    "Syn.csv": [138, 140, 143]
}


def get_pcap_samples(file_numbers):

    samples = []

    with zipfile.ZipFile(ZIP_PATH, "r") as archive:

        files = {
            int(name.split("_")[-1]): name
            for name in archive.namelist()
            if not name.endswith("/")
        }

        for number in file_numbers:

            with archive.open(files[number]) as f:

                magic = f.read(4)
                f.seek(0)

                if magic == b"\x0a\x0d\x0d\x0a":
                    pcap = dpkt.pcapng.Reader(f)
                else:
                    pcap = dpkt.pcap.Reader(f)

                for timestamp, packet in islice(pcap, 2000):

                    try:
                        ethernet = dpkt.ethernet.Ethernet(packet)
                        ip = ethernet.data

                        if not isinstance(ip, dpkt.ip.IP):
                            continue

                        transport = ip.data

                        if not isinstance(
                            transport, (dpkt.tcp.TCP, dpkt.udp.UDP)
                        ):
                            continue

                        samples.append({
                            "file_no": number,
                            "src": socket.inet_ntoa(ip.src),
                            "dst": socket.inet_ntoa(ip.dst),
                            "sport": transport.sport,
                            "dport": transport.dport,
                            "protocol": ip.p,
                            "pcap_us": round(float(timestamp) * 1000000)
                        })

                    except (dpkt.UnpackError, ValueError, IndexError):
                        continue

    return pd.DataFrame(samples)


def verify_csv(csv_name, file_numbers):

    print(f"\nKontrol edilen dosya: {csv_name}")

    samples = get_pcap_samples(file_numbers)

    if samples.empty:
        print("Ornek paket bulunamadi.")
        return

    samples["sample_id"] = samples.index

    matched_ids = set()
    matched_labels = set()

    columns = [
        "Source IP",
        "Destination IP",
        "Source Port",
        "Destination Port",
        "Protocol",
        "Timestamp",
        "Label"
    ]

    keys = ["src", "dst", "sport", "dport", "protocol"]

    for chunk in pd.read_csv(
        CSV_DIR / csv_name,
        usecols=lambda x: x.strip() in columns,
        chunksize=100000,
        low_memory=False
    ):

        chunk.columns = chunk.columns.str.strip()

        chunk = chunk.rename(columns={
            "Source IP": "src",
            "Destination IP": "dst",
            "Source Port": "sport",
            "Destination Port": "dport",
            "Protocol": "protocol"
        })

        merged = samples.merge(chunk, on=keys, how="inner")

        if merged.empty:
            continue

        csv_time = pd.to_datetime(
            merged["Timestamp"],
            format="mixed",
            errors="coerce"
        )

        # CSV saatine 3 saat ekleyerek UTC hipotezini test et
        csv_utc = (
            csv_time + pd.Timedelta(hours=3)
        ).dt.tz_localize("UTC")

        pcap_utc = pd.to_datetime(
            merged["pcap_us"],
            unit="us",
            utc=True
        )

        difference = (pcap_utc - csv_utc).abs()

        # En fazla 1 milisaniyelik fark
        matches = merged[
            difference <= pd.Timedelta(milliseconds=1)
        ]

        matched_ids.update(matches["sample_id"].tolist())

        matched_labels.update(
            matches["Label"].dropna().str.strip().tolist()
        )

    print("Incelenen paket:", len(samples))
    print("Eslesen paket:", len(matched_ids))
    print("Eslesen etiketler:", sorted(matched_labels))

    print("\nParca bazinda eslesmeler:")

    for number in file_numbers:

        part = samples[samples["file_no"] == number]

        count = part["sample_id"].isin(matched_ids).sum()

        print(f"Dosya {number}: {count} / {len(part)}")


for csv_name, numbers in CHECK_FILES.items():
    verify_csv(csv_name, numbers)