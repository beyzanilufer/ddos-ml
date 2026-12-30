"""CIC-DDoS2019 PCAP-03-11.zip üzerinde çevrimdışı 5 saniyelik tahmin.
Sadece kendi eğittiğiniz veya kaynağına güvendiğiniz joblib dosyasını kullanın.
Varsayılan hızlı kontrol. Tüm arşiv için --tam, farklı konum için --zip YOL.
"""
import argparse
from datetime import datetime, timezone
from pathlib import Path
import re
import zipfile
import dpkt
import joblib
import pandas as pd

BASE = Path(__file__).resolve().parent
FEATURES = "packet_count byte_count avg_packet_size tcp_count udp_count syn_count ack_count tcp_ratio udp_ratio syn_ratio ack_ratio".split()

def windows(archive, members, limit=None):
    # Parça değişse de aynı 5 saniyelik pencereyi biriktirmeye devam et.
    counts = {}
    first = last = None
    errors = 0
    for no, member in members:
        print("Okunuyor", member.filename, flush=True)
        with archive.open(member) as stream:
            reader = dpkt.pcap.Reader(stream)
            if reader.datalink() != 1:
                raise ValueError("Ethernet biçimi bekleniyor.")
            for timestamp, raw in reader:
                key = int(timestamp) // 5 * 5
                if first is None:
                    first = key
                if limit and key >= first + 5 * (limit + 1):
                    last = key
                    break
                last = key if last is None else max(last, key)
                c = counts.setdefault(key, [0]*6)
                c[0] += 1
                c[1] += len(raw)
                try:
                    ip = dpkt.ethernet.Ethernet(raw).data
                    if not isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)):
                        continue
                    transport = ip.data
                    if isinstance(transport, dpkt.tcp.TCP):
                        c[2] += 1
                        c[4] += int(bool(transport.flags & dpkt.tcp.TH_SYN))
                        c[5] += int(bool(transport.flags & dpkt.tcp.TH_ACK))
                    elif isinstance(transport, dpkt.udp.UDP):
                        c[3] += 1
                except (dpkt.Error, ValueError, IndexError):
                    errors += 1
        if limit and first is not None and last >= first + 5*(limit+1):
            break
    print("Ayrıştırma hatası", errors)
    for key, (n,b,t,u,s,a) in sorted(counts.items()):
        if key <= first or key >= last:
            continue  # Kesilmiş olabilecek ilk ve son pencere
        yield [datetime.fromtimestamp(key, timezone.utc),n,b,b/n,t,u,s,a,t/n,u/n,s/n,a/n]

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--zip", type=Path, default=Path.home()/"Downloads/PCAP-03-11.zip")
    p.add_argument("--model", type=Path, default=BASE/"modeller/final/lightgbm_final.joblib")
    p.add_argument("--tam", action="store_true")
    args = p.parse_args()
    for path in (args.zip, args.model):
        if not path.is_file():
            p.error(f"Dosya bulunamadı: {path}")
    package = joblib.load(args.model)
    model = package["model"]
    threshold = float(package["threshold"])
    if list(package["features"]) != FEATURES or package["window_size"] != 5:
        p.error("Model 11 özellik ve 5 saniyelik pencere ile uyumlu değil.")
    if not 0 <= threshold <= 1 or list(model.classes_) != [0,1]:
        p.error("Sınıflar veya karar eşiği geçersiz.")
    print("Model", args.model.name, "| Eşik", threshold)
    rows = []
    with zipfile.ZipFile(args.zip) as archive:
        parts = {}
        for member in archive.infolist():
            m = re.fullmatch(r"SAT-03-11-2018_(\d+)(?:\.pcap)?", Path(member.filename).name)
            if m and not member.is_dir():
                no = int(m[1])
                if no in parts:
                    p.error(f"Tekrarlanan parça {no}")
                parts[no] = member
        required = set(range(146)) if args.tam else {130,138}
        if required - parts.keys():
            p.error(f"Eksik parçalar: {sorted(required - parts.keys())}")
        if args.tam:
            rows.extend(windows(archive, [(i,parts[i]) for i in range(146)]))
        else:
            for i in (130,138):
                sample = list(windows(archive, [(i,parts[i])], 1))
                if not sample:
                    p.error(f"{i} parçasında tam pencere bulunamadı.")
                rows.extend(sample)
    if not rows:
        p.error("Kullanılabilir pencere yok.")
    df = pd.DataFrame(rows, columns=["window_start"]+FEATURES)
    df["score"] = model.predict_proba(df[FEATURES])[:,1]
    df["prediction"] = (df.score >= threshold).astype(int)
    df["karar"] = df.prediction.map({0:"NORMAL",1:"SALDIRI"})
    df["threshold"] = threshold
    print(df[["window_start","packet_count","score","karar"]].head(10).to_string(index=False))
    print("Pencere", len(df), "| Alarm", int(df.prediction.sum()))
    # Varsa önceki özelliklerle karşılaştır. Bu bir başarı ölçümü değildir.
    detail = Path.home()/"Desktop/ddos-veri/islenmis/birlesik_detayli_veri.csv"
    if detail.is_file():
        import numpy as np
        ref = pd.read_csv(detail)
        ref = ref.loc[ref.dataset == "CIC-DDoS2019"].copy()
        ref["window_start"] = pd.to_datetime(ref.window_start,utc=True)
        both = df.merge(ref[["window_start"]+FEATURES],on="window_start",suffixes=("","_ref"))
        if len(both):
            diff = [k for k in FEATURES if not np.allclose(both[k],both[k+"_ref"],rtol=1e-7,atol=1e-9)]
            print("Karşılaştırılan pencere",len(both),"| Farklı özellikler",diff or "yok")
        else:
            print("Referansla ortak pencere bulunamadı.")
    folder = Path.home()/"ddos-test-sonuclari"
    folder.mkdir(exist_ok=True)
    mode = "tam" if args.tam else "hizli"
    output = folder/f"{args.model.stem}_{mode}.csv"
    df.to_csv(output,index=False)
    print("Tahminler",output)
    print("Bu kontrol doğruluk ölçmez.")

if __name__ == "__main__":
    main()
