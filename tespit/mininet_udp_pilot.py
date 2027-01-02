"""Mininet r4 için pilot savunma. Varsayılan pasif, --udp-mudahale yalnız UDP model kolunda.
--kontrol yerel denetim yapar. --canli gerçek r4 gerektirir.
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
import dpkt
import joblib
import pandas as pd
from canli_tespit import FEATURES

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

class Guard:
    def __init__(self, enabled, command):
        self.enabled = enabled
        self.command = command
        self.active = False

    def observe(self, decision, errors, late):
        if self.enabled and not self.active and decision == "SALDIRI" and not errors and not late:
            self.command("ac")
            self.active = True

    def close(self):
        if self.active:
            self.command("kapat")
            self.active = False


def command(action):
    proc = subprocess.run(["bash", str(BASE/"mudahale_udp.sh"), action],
                          text=True, capture_output=True, check=False)
    if proc.returncode:
        raise RuntimeError(f"UDP {action}: {proc.stderr} {proc.stdout}")
    print(datetime.now(timezone.utc).isoformat(), proc.stdout.strip(), flush=True)
    if action == "durum" and "filtresi kapalı" not in proc.stdout:
        raise RuntimeError("Filtre dolu. Mevcut kurala dokunulmadı.")


def verify():
    for enabled in (False, True):
        calls = []
        g = Guard(enabled, calls.append)
        for d,err,late in [("NORMAL",0,0),("VERI_YOK",0,0),("SALDIRI",1,0),("SALDIRI",0,1)]:
            g.observe(d,err,late)
        assert not calls
        for _ in range(2):
            g.observe("SALDIRI",0,0)
        g.close()
        g.close()
        assert calls == (["ac","kapat"] if enabled else [])
    command("kontrol")
    print("Müdahale mantığı simülasyonda doğrulandı. Ağ ayarı değişmedi.")


def run(model,th,seconds,out,guard):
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
    if guard.enabled:
        command("durum")
    with out.open("x",encoding="utf-8",newline="") as f:
        w=csv.writer(f)
        w.writerow(["window_start",*LINES,"errors","late_total","threshold","score","karar","inference_ms","karar_utc","udp_aktif","islem_sonu_utc",*FEATURES])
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
            previous_late=0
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
                when = datetime.now(timezone.utc).isoformat()
                late = counters.late
                guard.observe(decision, err, late > previous_late)
                previous_late = late
                w.writerow([stamp,*nums,err,late,th,value,decision,ms,when,int(guard.active),
                            datetime.now(timezone.utc).isoformat(),*(x or [""]*11)])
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
    parser.add_argument("--udp-mudahale",action="store_true")
    parser.add_argument("--sure",type=int,default=120)
    parser.add_argument("--cikti",type=Path,default=Path("sonuclar")/datetime.now().strftime("r4_%Y%m%d_%H%M%S.csv"))
    args=parser.parse_args()
    pack=joblib.load(BASE/"modeller/final/lightgbm_final.joblib")
    model=pack["model"]
    th=pack["threshold"]
    if (list(pack["features"])!=FEATURES or pack["window_size"]!=5 or
        list(model.classes_)!=[0,1] or not 0<=th<=1 or args.sure<10):
        parser.error("Model, eşik veya süre uyumsuz.")
    print("Eşik",th)
    if args.kontrol:
        verify()
    else:
        if th != 0.8:
            parser.error("Bu pilot için eşik 0.80 olmalı.")
        guard = Guard(args.udp_mudahale, command)
        def stop(sig, frame):
            raise KeyboardInterrupt
        signal.signal(signal.SIGTERM, stop)
        try:
            run(model,th,args.sure,args.cikti,guard)
        finally:
            guard.close()
