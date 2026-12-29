import zipfile
import dpkt
import pandas as pd

from pathlib import Path
from collections import Counter, defaultdict


ZIP_PATH = Path.home() / "Downloads" / "PCAP-03-11.zip"

OUTPUT_DIR = Path.home() / "Desktop" / "ddos-veri" / "islenmis"

LABEL_PATH = OUTPUT_DIR / "cic2019_etiketler.csv"

WINDOW_SIZE = 5


# Etiket tablosunu oku
labels = pd.read_csv(LABEL_PATH)

labels["window_start"] = pd.to_datetime(
    labels["window_start"],
    utc=True
)

# Belirsiz zaman pencerelerini cikar
labels = labels[labels["label"] != -1].copy()

# Zamanlari Unix timestamp formatina cevir
labels["window_id"] = labels["window_start"].apply(
    lambda x: int(x.timestamp())
)

# Kullanilacak zaman pencereleri
valid_windows = set(labels["window_id"])

print("Kullanilabilir pencere:", len(valid_windows))


# Paket istatistiklerini sakla
windows = defaultdict(Counter)

parse_errors = 0
processed_packets = 0


with zipfile.ZipFile(ZIP_PATH, "r") as archive:

    files = sorted(
        [
            name for name in archive.namelist()
            if not name.endswith("/")
        ],
        key=lambda name: int(name.split("_")[-1])
    )

    # Inceledigimiz kayit zamanlarina gore
    # ilgili bolumleri oku
    selected_files = [
        name for name in files
        if int(name.split("_")[-1]) >= 106
    ]

    print("Islenecek dosya sayisi:", len(selected_files))

    for index, name in enumerate(selected_files, start=1):

        print(
            f"[{index}/{len(selected_files)}] "
            f"Isleniyor: {name}",
            flush=True
        )

        with archive.open(name) as f:

            magic = f.read(4)
            f.seek(0)

            if magic == b"\x0a\x0d\x0d\x0a":
                pcap = dpkt.pcapng.Reader(f)
            else:
                pcap = dpkt.pcap.Reader(f)

            if pcap.datalink() != 1:
                raise ValueError(
                    f"Desteklenmeyen format: {name}"
                )

            for timestamp, packet in pcap:

                window_id = (
                    int(timestamp) // WINDOW_SIZE
                ) * WINDOW_SIZE

                # Etiketi olmayan pencereleri atla
                if window_id not in valid_windows:
                    continue

                stats = windows[window_id]

                stats["packet_count"] += 1
                stats["byte_count"] += len(packet)

                processed_packets += 1

                try:

                    ethernet = dpkt.ethernet.Ethernet(packet)

                    ip = ethernet.data

                    if not isinstance(
                        ip, (dpkt.ip.IP, dpkt.ip6.IP6)
                    ):
                        continue

                    transport = ip.data

                    if isinstance(transport, dpkt.tcp.TCP):

                        stats["tcp_count"] += 1

                        if transport.flags & dpkt.tcp.TH_SYN:
                            stats["syn_count"] += 1

                        if transport.flags & dpkt.tcp.TH_ACK:
                            stats["ack_count"] += 1

                    elif isinstance(
                        transport, dpkt.udp.UDP
                    ):

                        stats["udp_count"] += 1

                except (
                    dpkt.UnpackError,
                    ValueError,
                    IndexError
                ):

                    parse_errors += 1
                    continue


print("\nPaket okuma tamamlandi.")

print("Islenen paket:", processed_packets)
print("Ayristirma hatasi:", parse_errors)


# Ozellik tablosunu olustur
rows = []

for window_id, stats in sorted(windows.items()):

    total = stats["packet_count"]

    if total == 0:
        continue

    rows.append({

        "window_id": window_id,

        "packet_count": total,

        "byte_count": stats["byte_count"],

        "avg_packet_size":
            stats["byte_count"] / total,

        "tcp_count": stats["tcp_count"],

        "udp_count": stats["udp_count"],

        "syn_count": stats["syn_count"],

        "ack_count": stats["ack_count"],

        "tcp_ratio":
            stats["tcp_count"] / total,

        "udp_ratio":
            stats["udp_count"] / total,

        "syn_ratio":
            stats["syn_count"] / total,

        "ack_ratio":
            stats["ack_count"] / total
    })


features_df = pd.DataFrame(rows)

if features_df.empty:
    raise ValueError("Eslesen paket bulunamadi.")


# Etiketlerle ozellikleri birlestir
combined = features_df.merge(
    labels[
        ["window_id", "window_start", "label", "Syn", "UDP"]
    ],
    on="window_id",
    how="inner",
    validate="one_to_one"
)


# Kontrol amacli trafik turu
combined["traffic_type"] = "BENIGN"

combined.loc[
    combined["Syn"] > 0, "traffic_type"
] = "SYN"

combined.loc[
    combined["UDP"] > 0, "traffic_type"
] = "UDP"

combined.loc[
    (combined["Syn"] > 0) & (combined["UDP"] > 0),
    "traffic_type"
] = "MIXED"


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


training_df = combined[
    FEATURE_COLUMNS + ["label"]
]


# Sonuclari kaydet
training_df.to_csv(
    OUTPUT_DIR / "cic2019_egitim_verisi.csv",
    index=False
)

combined.to_csv(
    OUTPUT_DIR / "cic2019_detayli_veri.csv",
    index=False
)


print("\n--- CIC-DDOS2019 VERI OZETI ---")

print("Veri boyutu:", training_df.shape)

print("Beklenen pencere:", len(valid_windows))

print("Eslesen pencere:", len(combined))

print(
    "Eslesmeyen pencere:",
    len(valid_windows) - len(combined)
)

print("\nEtiket dagilimi:")

print(training_df["label"].value_counts())

print("\nTrafik turu dagilimi:")

print(combined["traffic_type"].value_counts())

print("\nEksik deger sayisi:")

print(training_df.isnull().sum().sum())

print("\nIlk 5 satir:")

print(training_df.head().to_string(index=False))

print("\nDosyalar kaydedildi.")