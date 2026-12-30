"""Mininet r4 üzerinde üç Ethernet hattını pasif olarak izler. Müdahale yapmaz.
Mac: python tespit/mininet_canli.py --kontrol
Mininet CLI (proje kökünden, uygun Python ortamıyla):
r4 python3 tespit/mininet_canli.py --canli --sure 120
Yalnız güvenilir proje modelini kullanın. --esik ile geçici eşik verilebilir.
"""
import argparse
import csv
from datetime import datetime, timezone
import math
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import zipfile
import dpkt
import joblib
import pandas as pd
from canli_tespit import FEATURES, packets, summarize

BASE=Path(__file__).resolve().parent
LINES=("r4-r1","r4-r2","r4-r3")
GRACE=0.75

class Counters:
    def __init__(self):
        self.lock=threading.Lock()
        self.pending={}
        self.closed=-1
        self.late=0

    def add(self,i,tick,raw):
        tcp=udp=syn=ack=err=0
        try:
            ip=dpkt.ethernet.Ethernet(raw).data
            if isinstance(ip,(dpkt.ip.IP,dpkt.ip6.IP6)):
                segment=ip.data
                if isinstance(segment,dpkt.tcp.TCP):
                    tcp=1
                    syn=int(bool(segment.flags & dpkt.tcp.TH_SYN))
                    ack=int(bool(segment.flags & dpkt.tcp.TH_ACK))
                elif isinstance(segment,dpkt.udp.UDP):
                    udp=1
        except (dpkt.Error,ValueError,IndexError):
            err=1
        with self.lock:
            if tick<=self.closed:
                self.late+=1
                return
            c=self.pending.setdefault(tick,[0]*9)
            c[i]+=1
            c[3]+=len(raw)
            c[4]+=tcp
            c[5]+=udp
            c[6]+=syn
            c[7]+=ack
            c[8]+=err

    def finish(self,tick):
        with self.lock:
            self.closed=tick
            c=self.pending.pop(tick,[0]*9)
            for old in list(self.pending):
                if old<tick:
                    del self.pending[old]
        n=sum(c[:3])
        b,t,u,s,a=c[3:8]
        x=[n,b,b/n,t,u,s,a,t/n,u/n,s/n,a/n] if n else None
        return c[:3],c[8],x

def score(model,x):
    value=float(model.predict_proba(pd.DataFrame([x],columns=FEATURES))[0,1])
    if not 0<=value<=1:
        raise ValueError("Geçersiz model skoru")
    return value

def check(path,model,th):
    # Aynı örnek pencere üç sanal gruba dağıtılır ve tek akışla karşılaştırılır.
    with zipfile.ZipFile(path) as z:
        for suffix in ("0130","0138"):
            name=next(m for m in z.namelist() if Path(m).stem=="SAT-03-11-2018_"+suffix)
            counters=Counters()
            def distribute(stream):
                for j,(tick,raw) in enumerate(packets(stream)):
                    counters.add(j%3,tick,raw)
                    yield tick,raw
            with z.open(name) as f:
                tick,errors,reference=next(summarize(distribute(f)))
            nums,err,x=counters.finish(tick)
            if err!=errors or x!=reference or sum(nums)!=reference[0]:
                raise ValueError("Özellikler eşleşmedi")
            p=score(model,x)
            print(suffix,"|",sum(nums),"paket | 11/11 özellik eşleşti |",f"{p:.6f}",
                  "SALDIRI" if p>=th else "NORMAL")
    print("Birleştirme kontrolü geçti. Canlı ağ kullanılmadı.")

def run(model,th,seconds,out):
    if not sys.platform.startswith("linux") or not shutil.which("tcpdump"):
        sys.exit("Canlı mod için Mininet Ubuntu ve tcpdump gerekli.")
    if not set(LINES).issubset({n for _,n in socket.if_nameindex()}):
        sys.exit("Üç hat bulunamadı. Mininet içindeki r4 düğümünde çalıştırın.")
    out.parent.mkdir(parents=True,exist_ok=True)
    counters=Counters()
    errors=[]
    procs=[]
    threads=[]
    ready=[threading.Event() for _ in LINES]
    def read(i,p):
        try:
            reader=dpkt.pcap.Reader(p.stdout)
            if reader.datalink()!=1:
                raise ValueError("Ethernet kaydı gerekli")
            ready[i].set()
            for ts,raw in reader:
                counters.add(i,int(ts)//5*5,raw)
        except Exception as exc:
            errors.append(f"{LINES[i]}: {exc}")
    def health():
        if errors or any(p.poll() is not None for p in procs):
            raise RuntimeError("Yakalama durdu. "+" ".join(errors))
    with out.open("x",encoding="utf-8",newline="") as f:
        w=csv.writer(f)
        w.writerow(["window_start",*LINES,"errors","late_total","threshold","score","karar","inference_ms",*FEATURES])
        try:
            for i,line in enumerate(LINES):
                p=subprocess.Popen(["tcpdump","-p","-i",line,"-n","-s","0","-B","8192","-U","-w","-"],
                                   stdout=subprocess.PIPE,stdin=subprocess.DEVNULL)
                procs.append(p)
                t=threading.Thread(target=read,args=(i,p),daemon=True)
                threads.append(t)
                t.start()
            deadline=time.monotonic()+10
            while not all(e.is_set() for e in ready):
                health()
                if time.monotonic()>deadline:
                    raise RuntimeError("Hatlar hazır olmadı.")
                time.sleep(.05)
            start=time.time()
            tick=math.ceil(start/5)*5
            print("Üç hat hazır. İlk tam pencere bekleniyor.",out,flush=True)
            while tick+5<=start+seconds:
                time.sleep(max(0,tick+5+GRACE-time.time()))
                health()
                nums,err,x=counters.finish(tick)
                stamp=datetime.fromtimestamp(tick,timezone.utc).isoformat()
                value=ms=""
                decision="VERI_YOK"
                if x:
                    begin=time.perf_counter()
                    value=score(model,x)
                    ms=round(1000*(time.perf_counter()-begin),3)
                    decision="SALDIRI" if value>=th else "NORMAL"
                w.writerow([stamp,*nums,err,counters.late,th,value,decision,ms,*(x or [""]*11)])
                f.flush()
                print(stamp,nums,decision,value,"geç paket",counters.late,"hata",err,flush=True)
                tick+=5
        finally:
            for p in procs:
                if p.poll() is None:
                    p.send_signal(signal.SIGINT)
            for p in procs:
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
            for t in threads:
                t.join(timeout=1)
            print("Toplam geç paket",counters.late,"| CSV",out)
            print("Geç paket, ayrıştırma hatası veya tcpdump kaybı varsa sonucu kontrol edin.")

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    modes=parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--kontrol",action="store_true")
    modes.add_argument("--canli",action="store_true")
    parser.add_argument("--sure",type=int,default=120)
    parser.add_argument("--esik",type=float)
    parser.add_argument("--zip",type=Path,default=Path.home()/"Downloads/PCAP-03-11.zip")
    parser.add_argument("--cikti",type=Path,default=Path("sonuclar")/datetime.now().strftime("r4_%Y%m%d_%H%M%S.csv"))
    args=parser.parse_args()
    pack=joblib.load(BASE/"modeller/final/lightgbm_final.joblib")
    model=pack["model"]
    th=pack["threshold"] if args.esik is None else args.esik
    if (list(pack["features"])!=FEATURES or pack["window_size"]!=5 or
        list(model.classes_)!=[0,1] or not 0<=th<=1 or args.sure<10):
        parser.error("Model, eşik veya süre uyumsuz.")
    print("Eşik",th)
    if args.kontrol:
        check(args.zip,model,th)
    else:
        run(model,th,args.sure,args.cikti)
