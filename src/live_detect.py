"""Kademe 2-3: Canlı tespit servisi.

CICFlowMeter'ın yazdığı akış CSV'sini satır satır takip eder, her akışı modele verir,
aynı kaynaktan kısa sürede çok sayıda saldırı akışı gelirse ALARM üretir.
--block verilirse saldırgan IP'yi iptables ile engeller (Linux, root gerekir).

Kullanım:
  # Canlı: CICFlowMeter'ın yazdığı dosyayı izle
  python src/live_detect.py --model outputs/lgbm_model.joblib --follow flows.csv

  # Demo: hazır bir CSV'yi canlı akıyormuş gibi oynat (saniyede N akış)
  python src/live_detect.py --model outputs/lgbm_model.joblib --replay data/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv --rate 2000
"""
import argparse
import collections
import io
import os
import subprocess
import sys
import time

import joblib

try:  # Windows konsolunda Türkçe karakter/emoji hatasını önle
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass
import pandas as pd

from features import canonical, to_feature_matrix


class Detector:
    def __init__(self, bundle, threshold, window, min_hits, block, whitelist):
        self.model = bundle["model"]
        self.features = bundle["features"]
        self.threshold = threshold if threshold is not None else bundle.get("threshold", 0.5)
        self.window, self.min_hits = window, min_hits
        self.block, self.whitelist = block, set(whitelist)
        self.hits = collections.defaultdict(collections.deque)
        self.alarmed = set()
        self.checked_columns = False
        self.n_flows = self.n_attack = 0

    def process(self, chunk: pd.DataFrame):
        X, missing = to_feature_matrix(chunk, self.features)
        if not self.checked_columns:
            self.checked_columns = True
            ok = len(self.features) - len(missing)
            print(f"[kontrol] Modelin beklediği {len(self.features)} özellikten {ok} tanesi bulundu.")
            if missing:
                print(f"[UYARI] Eksik özellikler (NaN ile dolduruluyor): {missing}")
        prob = self.model.predict_proba(X)[:, 1]
        cols = {canonical(c): c for c in chunk.columns}
        src = chunk[cols["src_ip"]].astype(str).values if "src_ip" in cols else \
            chunk[cols["source_ip"]].astype(str).values if "source_ip" in cols else ["?"] * len(chunk)
        now = time.time()
        self.n_flows += len(chunk)
        for ip, p in zip(src, prob):
            if p < self.threshold:
                continue
            self.n_attack += 1
            q = self.hits[ip]
            q.append(now)
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) >= self.min_hits and ip not in self.alarmed:
                self.alarm(ip, len(q), p)

    def alarm(self, ip, n, p):
        self.alarmed.add(ip)
        ts = time.strftime("%H:%M:%S")
        who = ip if ip != "?" else "(bu CSV'de IP sütunu yok)"
        print(f"\n🚨 [{ts}] ALARM: {who} son {self.window:.0f} sn içinde {n} şüpheli akış (son olasılık {p:.3f})")
        if self.block and ip not in self.whitelist and ip != "?":
            cmd = ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"]
            try:
                subprocess.run(cmd, check=True)
                print(f"   ⛔ Engellendi: {' '.join(cmd)}")
            except Exception as e:  # noqa: BLE001
                print(f"   Engelleme başarısız ({e}). Komut: sudo {' '.join(cmd)}")

    def status(self):
        print(f"\r[durum] işlenen akış: {self.n_flows:,} | şüpheli: {self.n_attack:,} | alarm verilen IP: {len(self.alarmed)}",
              end="", flush=True)


def follow(path, det, poll=1.0):
    """CICFlowMeter'ın büyüyen CSV dosyasını 'tail -f' gibi izler."""
    while not os.path.exists(path):
        print(f"{path} bekleniyor...")
        time.sleep(poll)
    with open(path, "r", encoding="latin-1") as f:
        header = f.readline()
        while not header.strip():
            time.sleep(poll)
            header = f.readline()
        buf = ""
        while True:
            line = f.readline()
            if line:
                buf += line
                if buf.count("\n") >= 200:
                    det.process(pd.read_csv(io.StringIO(header + buf)))
                    buf = ""
                continue
            if buf:
                det.process(pd.read_csv(io.StringIO(header + buf)))
                buf = ""
            det.status()
            time.sleep(poll)


def replay(path, det, rate):
    """Hazır bir CSV'yi saniyede `rate` akış hızında modele verir (demo)."""
    batch = max(1, rate // 10)
    for chunk in pd.read_csv(path, chunksize=batch, low_memory=False, encoding="latin-1"):
        t = time.time()
        det.process(chunk)
        det.status()
        time.sleep(max(0.0, 0.1 - (time.time() - t)))
    print("\nOynatma bitti.")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="outputs/lgbm_model.joblib")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--follow", help="CICFlowMeter'ın yazdığı CSV (canlı)")
    g.add_argument("--replay", help="Hazır CSV'yi canlıymış gibi oynat (demo)")
    ap.add_argument("--rate", type=int, default=2000, help="--replay hızı (akış/sn)")
    ap.add_argument("--threshold", type=float, default=None)
    ap.add_argument("--window", type=float, default=10.0, help="Alarm penceresi (sn)")
    ap.add_argument("--min-hits", type=int, default=20, help="Pencere içinde alarm için gereken şüpheli akış")
    ap.add_argument("--block", action="store_true", help="Alarmda iptables ile engelle (root)")
    ap.add_argument("--whitelist", nargs="*", default=[], help="Asla engellenmeyecek IP'ler")
    a = ap.parse_args()

    det = Detector(joblib.load(a.model), a.threshold, a.window, a.min_hits, a.block, a.whitelist)
    print(f"Model yüklendi | eşik={det.threshold} | pencere={a.window}s | min_hits={a.min_hits} | engelleme={'AÇIK' if a.block else 'kapalı'}")
    try:
        follow(a.follow, det) if a.follow else replay(a.replay, det, a.rate)
    except KeyboardInterrupt:
        print("\nDurduruldu.")
    det.status()
    print()


if __name__ == "__main__":
    sys.exit(main())
