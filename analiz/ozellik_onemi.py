#!/usr/bin/env python3
"""DoS/DDoS projesi - son modelin özellik önem grafiği (Kişi 1)

Önem = özelliğin, ağaçlardaki bölmelerde hatayı azaltmaya toplam katkısı (gain),
yüzde olarak. CSV'ye bölme sayısı payı (split) da yazılır.

  python analiz/ozellik_onemi.py       (matplotlib gerekir)
Çıktı: analiz/ozellik_onemi_final.png ve .csv
"""
from pathlib import Path

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

BURASI = Path(__file__).resolve().parent
MODEL = BURASI.parent / "tespit/modeller/final/lightgbm_final.joblib"
ADLAR = {
    "packet_count": "Paket sayısı", "byte_count": "Bayt sayısı",
    "avg_packet_size": "Ortalama paket boyu", "tcp_count": "TCP paket sayısı",
    "udp_count": "UDP paket sayısı", "syn_count": "SYN paket sayısı",
    "ack_count": "ACK paket sayısı", "tcp_ratio": "TCP oranı", "udp_ratio": "UDP oranı",
    "syn_ratio": "SYN oranı", "ack_ratio": "ACK oranı"}


def onem():
    b = joblib.load(MODEL)["model"].booster_
    t = pd.DataFrame({tur: b.feature_importance(tur) for tur in ("gain", "split")},
                     index=pd.Index(b.feature_name(), name="ozellik"))
    return (100 * t / t.sum()).sort_values("gain", ascending=False).round(2)


def ciz(t):
    plt.rcParams.update({"font.size": 10, "axes.spines.top": False, "axes.spines.right": False,
                         "axes.spines.left": False})
    fig, ax = plt.subplots(figsize=(6.3, 4.0), layout="constrained")
    cubuk = ax.barh([ADLAR[i] for i in t.index], t.gain, color="#2F6F9F", height=0.68)
    ax.bar_label(cubuk, labels=[f"{x:.0f}" for x in t.gain], padding=3, fontsize=9)
    ax.invert_yaxis()
    ax.tick_params(axis="y", length=0)
    ax.tick_params(axis="x", labelsize=9)
    ax.set_xlim(0, t.gain.max() * 1.1)
    ax.set_xlabel("Modelin kararlarındaki önem payı (%)")
    return fig


if __name__ == "__main__":
    tablo = onem()
    tablo.to_csv(BURASI / "ozellik_onemi_final.csv")
    ciz(tablo).savefig(BURASI / "ozellik_onemi_final.png", dpi=300)
    print(tablo.to_string())
