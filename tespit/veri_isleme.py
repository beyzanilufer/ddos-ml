import pandas as pd
from pathlib import Path
from nfstream import NFStreamer
import dpkt
from datetime import datetime
from zoneinfo import ZoneInfo
from collections import Counter
import socket

# Veri setinin bulunduğu klasör
DATA_DIR = Path.home() / "Desktop" / "ddos-veri" / "CIC-IDS2017"
# İslenmis verilerin kaydedilecegi klasor
OUTPUT_DIR = DATA_DIR.parent / "islenmis"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

# Etiket dosyasını oku
labels = pd.read_csv(DATA_DIR / "etiketler.csv")

# Tarih ve saat sütunlarını dönüştür
labels["baslangic"] = pd.to_datetime(labels["baslangic"])
labels["bitis"] = pd.to_datetime(labels["bitis"])

# Etiket tablosunu göster
print("\n--- Etiket Tablosu ---")
print(labels.to_string(index=False))

# Mevcut PCAP dosyalarını bul
pcap_files = sorted(DATA_DIR.glob("*.pcap"))

print("\n--- Mevcut PCAP Dosyalari ---")

for file in pcap_files:
    size_mb = file.stat().st_size / (1024 ** 2)
    print(f"{file.name}: {size_mb:.2f} MB")
    
    # Türkiye saat dilimi
TIMEZONE = ZoneInfo("Europe/Istanbul")


def check_pcap_time(file_path):

    print(f"\nIncelenen dosya: {file_path.name}")

    first_time = None
    last_time = None
    packet_count = 0

    with open(file_path, "rb") as f:

        magic = f.read(4)
        f.seek(0)

        if magic == b"\x0a\x0d\x0d\x0a":
            pcap = dpkt.pcapng.Reader(f)
        else:
            pcap = dpkt.pcap.Reader(f)

        for timestamp, packet in pcap:

            timestamp = float(timestamp)

            if first_time is None or timestamp < first_time:
                first_time = timestamp

            if last_time is None or timestamp > last_time:
                last_time = timestamp

            packet_count += 1

    if packet_count == 0:
        print("Dosyada paket bulunamadi.")
        return

    start = datetime.fromtimestamp(first_time, TIMEZONE)
    end = datetime.fromtimestamp(last_time, TIMEZONE)

    duration = last_time - first_time

    print("Ilk paket:", start)
    print("Son paket:", end)
    print("Toplam paket:", packet_count)
    print("Sure (saniye):", round(duration, 2))
    print("Sure (dakika):", round(duration / 60, 2))


# Zaman kontrolü tamamlandı
# for file in pcap_files:
#     check_pcap_time(file)

# Zaman penceresi uzunluğu (saniye)
WINDOW_SIZE = 5
# Etiketleme icin kullanilacak IP adresleri
ATTACKER_IP = socket.inet_aton("172.16.0.1")
SERVER_IP = socket.inet_aton("192.168.10.50")

def get_label_intervals(file_name):

    # İlgili dosyanın etiketlerini seç
    file_labels = labels[labels["dosya"] == file_name]

    if file_labels.empty:
        raise ValueError(f"Etiket bulunamadi: {file_name}")

    attack_intervals = []
    skip_intervals = []

    for row in file_labels.itertuples():

        start = row.baslangic.timestamp()
        end = row.bitis.timestamp()

        if row.etiket == "saldiri":
            attack_intervals.append((start, end))

        elif row.etiket == "atla":
            skip_intervals.append((start, end))

    return attack_intervals, skip_intervals

def create_time_windows(file_path):

    print(f"\nIslenen dosya: {file_path.name}")

    windows = {}
    parse_errors = 0
    
    attack_intervals, skip_intervals = get_label_intervals(
    file_path.name
    )

    excluded_packets = 0
    attack_packets = 0

    with open(file_path, "rb") as f:

        magic = f.read(4)
        f.seek(0)

        if magic == b"\x0a\x0d\x0d\x0a":
            pcap = dpkt.pcapng.Reader(f)
        else:
            pcap = dpkt.pcap.Reader(f)

        if pcap.datalink() != 1:
            raise ValueError("Desteklenmeyen paket formati")

        for timestamp, packet in pcap:
            
            timestamp = float(timestamp)

            # Belirsiz zaman araliklarini atla
            if any(
                start <= timestamp < end
                for start, end in skip_intervals
            ):
                excluded_packets += 1
                continue

            # Saldiri zaman araliginda miyiz?
            is_attack_time = any(
                start <= timestamp < end
                for start, end in attack_intervals
            )

            # 5 saniyelik zaman penceresi
            window_start = (
                int(timestamp) // WINDOW_SIZE
            ) * WINDOW_SIZE

            # Yeni pencere oluştur
            if window_start not in windows:
                windows[window_start] = Counter()

            stats = windows[window_start]

            # Toplam paket ve byte sayısı
            stats["packet_count"] += 1
            stats["byte_count"] += len(packet)

            try:
                # Ethernet paketini ayrıştır
                ethernet = dpkt.ethernet.Ethernet(packet)
                ip = ethernet.data

                # IPv4 ve IPv6 kontrolü
                if not isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)):
                    continue

                # Saldirgan ve sunucu arasindaki trafigi kontrol et
                # Hedef IP cifti kontrolu
                is_target_pair = (
                    (ip.src == ATTACKER_IP and ip.dst == SERVER_IP)
                    or
                    (ip.src == SERVER_IP and ip.dst == ATTACKER_IP)
                )

                if is_target_pair:

                    # Saldiri saati disindaki hedef trafigini cikar
                    if not is_attack_time:

                        stats["packet_count"] -= 1
                        stats["byte_count"] -= len(packet)

                        excluded_packets += 1
                        continue

                    # Gecerli saldiri paketi
                    stats["target_pair_count"] += 1
                    attack_packets += 1
                transport = ip.data

                # TCP paketleri
                if isinstance(transport, dpkt.tcp.TCP):

                    stats["tcp_count"] += 1

                    if transport.flags & dpkt.tcp.TH_SYN:
                        stats["syn_count"] += 1

                    if transport.flags & dpkt.tcp.TH_ACK:
                        stats["ack_count"] += 1

                # UDP paketleri
                elif isinstance(transport, dpkt.udp.UDP):

                    stats["udp_count"] += 1

            except (dpkt.UnpackError, ValueError, IndexError):
                parse_errors += 1
                continue

    if not windows:
        return pd.DataFrame()

    rows = []

    for start in range(
        min(windows),
        max(windows) + WINDOW_SIZE,
        WINDOW_SIZE
    ):

        stats = windows.get(start, Counter())

        total = stats["packet_count"]
        # Kullanilabilir paketi olmayan pencereleri gec
        if total == 0:
            continue

        # Pencere etiketi
        label = 1 if stats["target_pair_count"] > 0 else 0

        # Sıfıra bölme hatasını önle
        denominator = max(total, 1)

        rows.append({

            "file": file_path.name,

            "window_start": datetime.fromtimestamp(
                start, TIMEZONE
            ),

            "window_end": datetime.fromtimestamp(
                start + WINDOW_SIZE, TIMEZONE
            ),

            "packet_count": total,
            "target_pair_count": stats["target_pair_count"],
            "label": label,

            "byte_count": stats["byte_count"],

            "avg_packet_size":
                stats["byte_count"] / denominator,

            "tcp_count": stats["tcp_count"],

            "udp_count": stats["udp_count"],

            "syn_count": stats["syn_count"],

            "ack_count": stats["ack_count"],

            "tcp_ratio":
                stats["tcp_count"] / denominator,

            "udp_ratio":
                stats["udp_count"] / denominator,

            "syn_ratio":
                stats["syn_count"] / denominator,

            "ack_ratio":
                stats["ack_count"] / denominator
        })

    print("Ayrıştırma hatasi:", parse_errors)
    print("Haric tutulan paket:", excluded_packets)
    print("Saldiri paketi:", attack_packets)

    return pd.DataFrame(rows)


# Model egitiminde kullanilacak ozellikler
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


# Ana calistirma fonksiyonu
def main():

    all_data = []

    for file in pcap_files:

        output_file = OUTPUT_DIR / f"{file.stem}.csv"

        # Daha once islenmisse CSV dosyasini oku
        if output_file.exists():

            print(f"\nHazir veri okundu: {output_file.name}")

            df_windows = pd.read_csv(output_file)

        else:

            # PCAP dosyasini isle
            df_windows = create_time_windows(file)

            if df_windows.empty:
                continue

            # Etiketleme icin kullanilan yardimci sutunu kaldir
            df_windows = df_windows.drop(
                columns=["target_pair_count"]
            )

            # Dosyaya ozel CSV kaydet
            df_windows.to_csv(output_file, index=False)

            print(f"Kaydedildi: {output_file.name}")

        all_data.append(df_windows)

        print("Toplam pencere:", len(df_windows))
        print("Normal:", (df_windows["label"] == 0).sum())
        print("Saldiri:", (df_windows["label"] == 1).sum())

    if not all_data:
        print("Islenecek veri bulunamadi.")
        return

    # Tum tablolari birlestir
    combined_df = pd.concat(all_data, ignore_index=True)

    # Model icin yalnizca ozellikler ve hedef degisken
    training_df = combined_df[FEATURE_COLUMNS + ["label"]]

    # Egitim tablosunu kaydet
    training_df.to_csv(
        OUTPUT_DIR / "egitim_verisi.csv",
        index=False
    )

    # Dosya ve zaman bilgilerini analiz icin sakla
    combined_df.to_csv(
        OUTPUT_DIR / "detayli_veri.csv",
        index=False
    )

    print("\n--- EGITIM VERISI OZETI ---")

    print("Veri boyutu:", training_df.shape)

    print("Normal:", (training_df["label"] == 0).sum())
    print("Saldiri:", (training_df["label"] == 1).sum())

    print("\nSinif dagilimi (%):")

    print(
        (training_df["label"]
         .value_counts(normalize=True) * 100)
        .round(2)
    )

    print("\nEksik deger sayisi:")
    print(training_df.isnull().sum().sum())

    print("\nSutunlar:")
    print(training_df.columns.tolist())

    print("\nKayit konumu:", OUTPUT_DIR)


if __name__ == "__main__":
    main()