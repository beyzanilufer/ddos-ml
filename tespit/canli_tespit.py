"""5 saniyelik pasif trafik sınıflandırması. Yalnızca güvenilir proje modellerini yükleyin.
python tespit/canli_tespit.py --kontrol
python tespit/canli_tespit.py --pcap kayitlar/ornek/trafik.pcap
Linux Mininet yönlendiricisinden standart girdiye Ethernet PCAP akışı için --canli.
İlk ve son kısmi pencereler değerlendirilmez. Boş aralıklara etiket verilmez.
"""
import argparse
import csv
from datetime import datetime, timezone
import math
from pathlib import Path
import queue
import sys
import threading
import time
import zipfile
import dpkt
import joblib
import pandas as pd

BASE = Path(__file__).resolve().parent
FEATURES = "packet_count byte_count avg_packet_size tcp_count udp_count syn_count ack_count tcp_ratio udp_ratio syn_ratio ack_ratio".split()
HEADER = ["window_start", "model", "threshold", "score", "karar", "inference_ms", "errors"] + FEATURES

def packets(stream):
    reader = dpkt.pcap.Reader(stream)
    if reader.datalink() != 1:
        raise ValueError("Ethernet PCAP gerekli. Tek bir Ethernet arayüzü kullanın.")
    for ts, raw in reader:
        yield int(ts)//5*5, raw

def live(stream):
    # Yakalamayı ayrı okuyarak trafik durduğunda da tamamlanan pencereyi kapat.
    q = queue.Queue(maxsize=20000)
    def read():
        try:
            for event in packets(stream):
                q.put(event)
        except Exception as exc:
            q.put(exc)
        finally:
            q.put(None)
    threading.Thread(target=read, daemon=True).start()
    while True:
        try:
            item = q.get(timeout=0.2)
        except queue.Empty:
            yield int(time.time()-0.5)//5*5, None
            continue
        if item is None:
            return
        if isinstance(item, Exception):
            raise item
        yield item

def summarize(events):
    key = first = None
    for tick, raw in events:
        if first is None:
            if raw is None:
                continue
            first = tick
        if key is not None and tick < key:
            raise ValueError("Geç gelen paket veya sırasız kayıt. Pencere güvenilir değil.")
        if tick != key:
            if key is not None and key != first and n:
                yield key, errors, [n,b,b/n,t,u,s,a,t/n,u/n,s/n,a/n]
            key = tick
            n=b=t=u=s=a=errors=0
        if raw is None:
            continue
        n += 1
        b += len(raw)
        try:
            ip = dpkt.ethernet.Ethernet(raw).data
            if not isinstance(ip,(dpkt.ip.IP,dpkt.ip6.IP6)):
                continue
            transport = ip.data
            if isinstance(transport,dpkt.tcp.TCP):
                t += 1
                s += int(bool(transport.flags & dpkt.tcp.TH_SYN))
                a += int(bool(transport.flags & dpkt.tcp.TH_ACK))
            elif isinstance(transport,dpkt.udp.UDP):
                u += 1
        except (dpkt.Error,ValueError,IndexError):
            errors += 1

def samples(path):
    with zipfile.ZipFile(path) as archive:
        for suffix in ("0130","0138"):
            matches = [m for m in archive.infolist() if Path(m.filename).stem == "SAT-03-11-2018_"+suffix]
            if len(matches)!=1:
                raise ValueError("ZIP parçası bulunamadı veya tekrarlı: "+suffix)
            with archive.open(matches[0]) as stream:
                row = next(summarize(packets(stream)),None)
                if row is None:
                    raise ValueError("Tam pencere yok: "+suffix)
                yield row

def main():
    p=argparse.ArgumentParser(description=__doc__)
    mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--kontrol",action="store_true")
    mode.add_argument("--pcap",type=Path)
    mode.add_argument("--canli",action="store_true",help="Standart girdiden canlı PCAP")
    p.add_argument("--zip",type=Path,default=Path.home()/"Downloads/PCAP-03-11.zip")
    p.add_argument("--model",choices=["final","A","B","C","D"],default="final")
    p.add_argument("--cikti",type=Path)
    args=p.parse_args()
    path=BASE/"modeller"/("final/lightgbm_final.joblib" if args.model=="final" else f"deney_4/model_{args.model.lower()}.joblib")
    if not path.is_file():
        p.error(f"{path} yok. GitHub'da yalnızca final model var.")
    bundle=joblib.load(path)
    model=bundle["model"]
    threshold=float(bundle["threshold"])
    if (list(bundle["features"])!=FEATURES or bundle["window_size"]!=5 or
        list(model.classes_)!=[0,1] or not 0<=threshold<=1):
        p.error("Model biçimi uyumsuz.")
    if args.model=="final" and threshold!=0.8:
        p.error("Final modelinin eşiği 0,80 olmalı.")
    out=args.cikti or Path.home()/"ddos-test-sonuclari"/datetime.now().strftime("kararlar_%Y%m%d_%H%M%S_%f.csv")
    out.parent.mkdir(parents=True,exist_ok=True)
    print("Model",args.model,"| Eşik",threshold,"| CSV",out,flush=True)
    def source():
        if args.kontrol:
            yield from samples(args.zip)
        elif args.pcap:
            with args.pcap.open("rb") as stream:
                yield from summarize(packets(stream))
        else:
            yield from summarize(live(sys.stdin.buffer))
    observed={}
    count=alarms=0
    with out.open("x",newline="",encoding="utf-8") as dest:
        writer=csv.writer(dest)
        writer.writerow(HEADER)
        try:
            for key,errors,features in source():
                ts=datetime.fromtimestamp(key,timezone.utc).isoformat()
                x=pd.DataFrame([features],columns=FEATURES)
                start=time.perf_counter()
                score=float(model.predict_proba(x)[0,1])
                ms=(time.perf_counter()-start)*1000
                if not math.isfinite(score):
                    raise ValueError("Geçersiz model skoru")
                decision="SALDIRI" if score>=threshold else "NORMAL"
                alarms += int(score>=threshold)
                count += 1
                writer.writerow([ts,args.model,threshold,score,decision,round(ms,3),errors,*features])
                dest.flush()
                if args.kontrol:
                    observed[ts]=(features[0],score,decision)
                if args.canli or count<=5:
                    print(ts,features[0],"paket",f"{score:.6f}",decision,f"{ms:.2f} ms", "hata",errors,flush=True)
        except KeyboardInterrupt:
            print("Durduruldu.")
    print("Tam pencere",count,"| Alarm",alarms)
    if count==0:
        print("Tam pencere yok. Daha uzun bir kayıt kullanın.")
    if args.kontrol and args.model=="final":
        ref=Path.home()/"ddos-test-sonuclari/lightgbm_final_hizli.csv"
        if ref.exists():
            with ref.open(encoding="utf-8") as f:
                original={datetime.fromisoformat(r["window_start"]).isoformat():(int(r["packet_count"]),float(r["score"]),r["karar"]) for r in csv.DictReader(f)}
            if len(observed)!=2 or original.keys()!=observed.keys() or any(
                n!=original[k][0] or not math.isclose(v,original[k][1],abs_tol=1e-7) or d!=original[k][2]
                for k,(n,v,d) in observed.items()):
                raise ValueError("Önceki ZIP sonuçlarıyla fark bulundu.")
            print("ZIP testiyle eşleşme: 2/2")
        else:
            print("Önceki ZIP çıktısı bulunamadı. Karşılaştırma yapılmadı.")

if __name__=="__main__":
    main()
