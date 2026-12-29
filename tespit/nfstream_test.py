from nfstream import NFStreamer
from pathlib import Path

# PCAP dosyasının konumunu belirle
pcap_file = Path(__file__).resolve().parent.parent / "mininet" / "syn_saldiri.pcap"

# Ağ trafiğini oku
streamer = NFStreamer(
    source=str(pcap_file),
    statistical_analysis=True
)

# Verileri tabloya dönüştür
df = streamer.to_pandas()

# Sonuçları göster
print("Veri setinin boyutu:", df.shape)
print("\nİlk 5 satır:")
print(df.head())

print("\nSütun isimleri:")
print(df.columns.tolist())

# İncelemek istediğimiz sütunlar
selected_columns = [
    "src_ip",
    "dst_ip",
    "protocol",
    "bidirectional_duration_ms",
    "bidirectional_packets",
    "bidirectional_bytes",
    "bidirectional_syn_packets",
    "bidirectional_ack_packets"
]

print("\nSecilen ozellikler:")
print(df[selected_columns].head(10).to_string(index=False))

# Genel trafik istatistikleri
print("\n--- Trafik Ozeti ---")
print("Toplam akis sayisi:", len(df))
print("Toplam paket sayisi:", df["bidirectional_packets"].sum())
print("Toplam byte:", df["bidirectional_bytes"].sum())
print("Farkli kaynak IP sayisi:", df["src_ip"].nunique())
print("Farkli hedef IP sayisi:", df["dst_ip"].nunique())

# Kayit suresi
start_time = df["bidirectional_first_seen_ms"].min()
end_time = df["bidirectional_last_seen_ms"].max()

duration = (end_time - start_time) / 1000

print("Kayit suresi (saniye):", round(duration, 2))

# Protokol dagilimi
print("\nProtokol dagilimi:")
print(df["protocol"].value_counts())