"""CIC-IDS2017 / CICFlowMeter sütun adlarını ortak bir biçime çeviren yardımcılar.

Sorun: Aynı özellik farklı kaynaklarda farklı adla geçiyor.
  - CIC-IDS2017 MachineLearningCSV : "Total Fwd Packets"
  - CICFlowMeter-4 (Java)          : "Tot Fwd Pkts"
  - cicflowmeter (Python, pip)     : "tot_fwd_pkts"
Hepsini tek bir anahtara ("tot_fwd_pkts") çeviriyoruz ki CSV ile eğitilen model
canlı trafikten çıkarılan akışlarla da çalışabilsin.
"""
import re

import numpy as np
import pandas as pd


def norm(name: str) -> str:
    """Küçük harf + harf/rakam dışındaki her şey '_' olur."""
    return re.sub(r"[^a-z0-9]+", "_", str(name).strip().lower()).strip("_")


# CIC-IDS2017 uzun adları (norm uygulanmış hali) -> CICFlowMeter-4 kısa adları
ALIASES = {
    "total_fwd_packets": "tot_fwd_pkts",
    "total_backward_packets": "tot_bwd_pkts",
    "total_length_of_fwd_packets": "totlen_fwd_pkts",
    "total_length_of_bwd_packets": "totlen_bwd_pkts",
    "fwd_packet_length_max": "fwd_pkt_len_max",
    "fwd_packet_length_min": "fwd_pkt_len_min",
    "fwd_packet_length_mean": "fwd_pkt_len_mean",
    "fwd_packet_length_std": "fwd_pkt_len_std",
    "bwd_packet_length_max": "bwd_pkt_len_max",
    "bwd_packet_length_min": "bwd_pkt_len_min",
    "bwd_packet_length_mean": "bwd_pkt_len_mean",
    "bwd_packet_length_std": "bwd_pkt_len_std",
    "flow_bytes_s": "flow_byts_s",
    "flow_packets_s": "flow_pkts_s",
    "fwd_iat_total": "fwd_iat_tot",
    "bwd_iat_total": "bwd_iat_tot",
    "fwd_header_length": "fwd_header_len",
    "bwd_header_length": "bwd_header_len",
    "fwd_packets_s": "fwd_pkts_s",
    "bwd_packets_s": "bwd_pkts_s",
    "min_packet_length": "pkt_len_min",
    "max_packet_length": "pkt_len_max",
    "packet_length_mean": "pkt_len_mean",
    "packet_length_std": "pkt_len_std",
    "packet_length_variance": "pkt_len_var",
    "fin_flag_count": "fin_flag_cnt",
    "syn_flag_count": "syn_flag_cnt",
    "rst_flag_count": "rst_flag_cnt",
    "psh_flag_count": "psh_flag_cnt",
    "ack_flag_count": "ack_flag_cnt",
    "urg_flag_count": "urg_flag_cnt",
    "ece_flag_count": "ece_flag_cnt",
    "cwr_flag_count": "cwe_flag_count",
    "average_packet_size": "pkt_size_avg",
    "avg_fwd_segment_size": "fwd_seg_size_avg",
    "avg_bwd_segment_size": "bwd_seg_size_avg",
    "fwd_avg_bytes_bulk": "fwd_byts_b_avg",
    "fwd_avg_packets_bulk": "fwd_pkts_b_avg",
    "fwd_avg_bulk_rate": "fwd_blk_rate_avg",
    "bwd_avg_bytes_bulk": "bwd_byts_b_avg",
    "bwd_avg_packets_bulk": "bwd_pkts_b_avg",
    "bwd_avg_bulk_rate": "bwd_blk_rate_avg",
    "subflow_fwd_packets": "subflow_fwd_pkts",
    "subflow_fwd_bytes": "subflow_fwd_byts",
    "subflow_bwd_packets": "subflow_bwd_pkts",
    "subflow_bwd_bytes": "subflow_bwd_byts",
    "init_win_bytes_forward": "init_fwd_win_byts",
    "init_win_bytes_backward": "init_bwd_win_byts",
    "act_data_pkt_fwd": "fwd_act_data_pkts",
    "min_seg_size_forward": "fwd_seg_size_min",
    # Python cicflowmeter'daki küçük farklar
    "fwd_header_length_1": "fwd_header_len_dup",
}

# Modele girmemesi gereken alanlar: kimlik bilgisi / sızıntı riski / etiket
ID_COLS = {
    "flow_id", "src_ip", "source_ip", "dst_ip", "destination_ip",
    "src_port", "source_port", "dst_port", "destination_port",
    "timestamp", "label", "attempted_category", "fwd_header_len_dup",
}


def canonical(name: str) -> str:
    n = norm(name)
    return ALIASES.get(n, n)


def canonicalize_columns(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    df.columns = [canonical(c) for c in df.columns]
    # Aynı ada düşen sütun olursa ilkini tut
    return df.loc[:, ~df.columns.duplicated()]


def to_feature_matrix(df: pd.DataFrame, feature_names: list[str]) -> tuple[pd.DataFrame, list[str]]:
    """Canlı/yeni veriyi modelin beklediği sütun sırasına sokar.
    Eksik özellikler NaN ile doldurulur ve listesi döndürülür (tutarlılık kontrolü)."""
    df = canonicalize_columns(df)
    missing = [f for f in feature_names if f not in df.columns]
    for f in missing:
        df[f] = np.nan
    X = df[feature_names].apply(pd.to_numeric, errors="coerce").astype("float32")
    X = X.replace([np.inf, -np.inf], np.nan)
    return X, missing


def map_label(raw: str):
    """BENIGN -> 0, DoS/DDoS -> 1, diğer saldırılar ve 'Attempted' kayıtları -> None (atılır)."""
    s = str(raw).strip().lower()
    if "attempted" in s:
        return None
    if s == "benign":
        return 0
    if s.startswith("dos") or s.startswith("ddos"):
        return 1
    return None
