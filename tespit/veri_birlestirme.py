import pandas as pd
import numpy as np

from pathlib import Path


# ==================================================
# 1. DOSYA YOLLARI
# ==================================================

DATA_DIR = Path.home() / "Desktop" / "ddos-veri" / "islenmis"

CIC2017_PATH = DATA_DIR / "detayli_veri.csv"

CIC2019_PATH = DATA_DIR / "cic2019_detayli_veri.csv"


# ==================================================
# 2. MODEL OZELLIKLERI
# ==================================================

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


# ==================================================
# 3. CIC-IDS2017 VERI SETI
# ==================================================

def load_cic2017():

    df = pd.read_csv(CIC2017_PATH)

    df["dataset"] = "CIC-IDS2017"

    df["window_start"] = pd.to_datetime(
        df["window_start"],
        utc=True
    )

    attack_mapping = {
        "slowloris.pcap": "Slowloris",
        "slowhttptest.pcap": "SlowHTTPTest",
        "goldeneye.pcap": "GoldenEye",
        "hulk.pcap": "Hulk",
        "cuma_ddos.pcap": "DDoS"
    }

    df["traffic_type"] = "BENIGN"

    attack_mask = df["label"] == 1

    df.loc[attack_mask, "traffic_type"] = (
        df.loc[attack_mask, "file"].map(attack_mapping)
    )

    return df[
        FEATURE_COLUMNS + [
            "label",
            "dataset",
            "file",
            "window_start",
            "traffic_type"
        ]
    ].copy()


# ==================================================
# 4. CIC-DDOS2019 VERI SETI
# ==================================================

def load_cic2019():

    df = pd.read_csv(CIC2019_PATH)

    df["dataset"] = "CIC-DDoS2019"

    df["file"] = "PCAP-03-11.zip"

    df["window_start"] = pd.to_datetime(
        df["window_start"],
        utc=True
    )

    return df[
        FEATURE_COLUMNS + [
            "label",
            "dataset",
            "file",
            "window_start",
            "traffic_type"
        ]
    ].copy()


# ==================================================
# 5. VERI KALITESI KONTROLU
# ==================================================

def quality_check(df):

    print("\n--- VERI KALITESI KONTROLU ---")

    missing = df.isna().sum().sum()

    infinite = np.isinf(
        df[FEATURE_COLUMNS].to_numpy(dtype=float)
    ).sum()

    negative = (
        df[FEATURE_COLUMNS] < 0
    ).sum().sum()

    duplicate_windows = df.duplicated(
        subset=["dataset", "window_start"]
    ).sum()

    duplicate_features = df.duplicated(
        subset=FEATURE_COLUMNS
    ).sum()

    invalid_labels = (~df["label"].isin([0, 1])).sum()

    ratio_columns = [
        "tcp_ratio",
        "udp_ratio",
        "syn_ratio",
        "ack_ratio"
    ]

    invalid_ratios = (
        (df[ratio_columns] < 0)
        | (df[ratio_columns] > 1)
    ).sum().sum()

    invalid_packets = (
        (df["packet_count"] <= 0)
        | (
            df["tcp_count"] + df["udp_count"]
            > df["packet_count"]
        )
        | (df["syn_count"] > df["tcp_count"])
        | (df["ack_count"] > df["tcp_count"])
    ).sum()

    print("Eksik deger:", missing)
    print("Sonsuz deger:", infinite)
    print("Negatif ozellik degeri:", negative)
    print("Tekrar eden zaman penceresi:", duplicate_windows)
    print("Ayni ozelliklere sahip satir:", duplicate_features)
    print("Gecersiz etiket:", invalid_labels)
    print("Gecersiz oran:", invalid_ratios)
    print("Tutarsiz paket sayisi:", invalid_packets)

    critical_errors = (
        missing
        + infinite
        + negative
        + invalid_labels
        + invalid_ratios
        + invalid_packets
    )

    if critical_errors > 0:
        raise ValueError(
            "Veri kalitesi sorunu bulundu. Kontrol gerekli."
        )

    if duplicate_windows > 0:
        print(
            "UYARI: Tekrar eden zaman pencereleri incelenmeli."
        )


# ==================================================
# 6. ANA PROGRAM
# ==================================================

def main():

    print("=" * 55)
    print("VERI SETLERI BIRLESTIRILIYOR")
    print("=" * 55)

    df_2017 = load_cic2017()

    df_2019 = load_cic2019()

    print("\nCIC-IDS2017:", df_2017.shape)
    print("CIC-DDoS2019:", df_2019.shape)

    # Veri setlerini birlestir
    combined = pd.concat(
        [df_2017, df_2019],
        ignore_index=True
    )

    # Kronolojik siralama
    combined = combined.sort_values(
        ["dataset", "window_start"]
    ).reset_index(drop=True)

    # Veri kalitesi
    quality_check(combined)

    # Genel bilgiler
    print("\n--- BIRLESTIRILMIS VERI SETI ---")

    print("Toplam gozlem:", len(combined))
    print("Ozellik sayisi:", len(FEATURE_COLUMNS))

    print(
        "Normal:",
        (combined["label"] == 0).sum()
    )

    print(
        "Saldiri:",
        (combined["label"] == 1).sum()
    )

    # Sinif dagilimi
    print("\n--- SINIF DAGILIMI (%) ---")

    print(
        (
            combined["label"]
            .value_counts(normalize=True) * 100
        ).round(2)
    )

    # Trafik turleri
    print("\n--- TRAFIK TURU DAGILIMI ---")

    print(
        combined["traffic_type"].value_counts()
    )

    # Veri seti bazinda dagilim
    print("\n--- VERI SETI VE ETIKET DAGILIMI ---")

    print(
        pd.crosstab(
            combined["dataset"],
            combined["label"],
            margins=True
        )
    )

    # Saldiri turlerinin yuzdeleri
    attacks = combined[combined["label"] == 1]

    print("\n--- SALDIRI TURU ORANLARI (%) ---")

    print(
        (
            attacks["traffic_type"]
            .value_counts(normalize=True) * 100
        ).round(2)
    )

    # Model icin egitim tablosu
    training_data = combined[
        FEATURE_COLUMNS + ["label"]
    ].copy()

    # CSV dosyalarini kaydet
    combined.to_csv(
        DATA_DIR / "birlesik_detayli_veri.csv",
        index=False
    )

    training_data.to_csv(
        DATA_DIR / "birlesik_egitim_verisi.csv",
        index=False
    )

    print("\n--- KAYIT SONUCLARI ---")

    print("Detayli veri boyutu:", combined.shape)

    print("Egitim veri boyutu:", training_data.shape)

    print("\nKaydedilen dosyalar:")

    print("birlesik_detayli_veri.csv")
    print("birlesik_egitim_verisi.csv")

    print("\nIslem basariyla tamamlandi.")


if __name__ == "__main__":
    main()