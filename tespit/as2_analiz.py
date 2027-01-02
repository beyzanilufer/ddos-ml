"""Mininet PCAP kayıtlarında çevrimdışı AS2. Deney başlatmaz.
--kontrol: örnek verilerle hesap denetimi
--klasor DIZIN: model analizi (deneyler.csv burada)
--klasor DIZIN --tara: Suricata kurulu cihazda yalnızca çevrimdışı tarama
--klasor DIZIN --alarmlar DOSYA: tarama JSON'u ile eşleşmiş analiz
"""
import argparse, csv, hashlib, json, math, re, shutil, subprocess, tempfile
from datetime import datetime, timezone
from pathlib import Path
from collections import Counter

BASE = Path(__file__).resolve().parent
SID = 1000001
RULE = BASE.parent / "mininet/suricata_kural.rules"

def digest(p):
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda:f.read(1024*1024), b""):
            h.update(chunk)
    return h.hexdigest()

def readmeta(root):
    with (root/"deneyler.csv").open(encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    ans = {}
    for raw in rows:
        r = {k:(v or "").strip() for k,v in raw.items() if k}
        if r["rol"] in ("kalibrasyon","inceleme"): continue
        if r["rol"] != "test": raise ValueError("Beklenmeyen deney rolü: "+r["rol"])
        key = r["dosya"]
        p = (root/key).resolve()
        if key in ans or not p.is_relative_to(root) or not p.is_file() or p.suffix.lower()!=".pcap":
            raise ValueError("Eksik, tekrarlı veya geçersiz PCAP: "+key)
        if not all(r[k] for k in ("baslangic","sure_sn","mudahale","senaryo")):
            raise ValueError("Deney bilgileri eksik: "+key)
        ans[key] = (p,r)
    if not ans: raise ValueError("Test kaydı bulunamadı.")
    return ans

def eve(path):
    times, total = [], 0
    with path.open(encoding="utf-8") as f:
        for line in f:
            e = json.loads(line)
            if e.get("event_type")=="stats":
                total=max(total,int(e["stats"].get("decoder",{}).get("pkts",0)))
            if e.get("event_type")=="alert" and e["alert"]["signature_id"]==SID:
                t=datetime.fromisoformat(e["timestamp"].replace("Z","+00:00"))
                if t.tzinfo is None: raise ValueError("EVE saat dilimi yok")
                times.append(t.timestamp())
    if total<1: raise ValueError("EVE stats.decoder.pkts eksik. Tarama doğrulanamadı.")
    return sorted(times),total

def scan(meta,dest):
    if not shutil.which("suricata"): raise ValueError("Bu adım Suricata kurulu cihazda çalışır.")
    text=RULE.read_text()
    if not re.search(r"(?m)^\s*alert\s+tcp\b.*sid:\s*1000001\s*;",text):
        raise ValueError("Beklenen SYN kuralı bulunamadı.")
    out={"sid":SID,"kural":digest(RULE),"kayit":{}}
    for key,(path,r) in meta.items():
        print("Çevrimdışı tarama",key,flush=True)
        with tempfile.TemporaryDirectory() as tmp:
            q=subprocess.run(["suricata","-r",str(path),"-S",str(RULE),"-l",tmp,"-k","none","--runmode","single"],
                             capture_output=True,text=True)
            log=q.stdout+q.stderr
            if q.returncode or re.search(r"\b0 rules successfully loaded\b|\b[1-9]\d* rules failed|<Error>",log):
                raise ValueError("Tarama başarısız "+key+" "+log[-600:])
            ts,n=eve(Path(tmp)/"eve.json")
            out["kayit"][key]=dict(sha=digest(path),zaman=ts,paket=n)
            (dest/"alarmlar.json").write_text(json.dumps(out),encoding="utf-8")
    print(dest/"alarmlar.json")

def metrics(rows):
    c=Counter((r["etiket"],r["tahmin"]) for r in rows)
    tp,fn,fp,tn=[c[x] for x in [(1,1),(1,0),(0,1),(0,0)]]
    def div(a,b): return round(a/b,6) if b else ""
    return dict(TP=tp,FN=fn,FP=fp,TN=tn,accuracy=div(tp+tn,len(rows)),
                precision=div(tp,tp+fp),recall=div(tp,tp+fn),FPR=div(fp,fp+tn),
                F1=div(2*tp,2*tp+fp+fn) if tp+fn else "")

def bins(ts):
    return Counter(int(t)//5*5 for t in ts)

def save(path,rows):
    with path.open("x",encoding="utf-8-sig",newline="") as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

def analyze(meta,dest,alerts):
    import joblib, pandas as pd
    from canli_tespit import FEATURES, packets, summarize
    from mininet_degerlendir import intervals, truth
    pack=joblib.load(BASE/"modeller/final/lightgbm_final.joblib")
    model=pack["model"]
    if list(pack["features"])!=FEATURES or pack["window_size"]!=5 or pack["threshold"]!=.8 or list(model.classes_)!=[0,1]:
        raise ValueError("Model şeması veya eşik değişmiş.")
    if alerts is not None and (alerts["sid"]!=SID or alerts["kural"]!=digest(RULE) or set(alerts["kayit"])!=set(meta)):
        raise ValueError("Kayıt listesi veya Suricata kuralı farklı.")
    windows,details=[],[]
    for key,(path,r) in meta.items():
        print("Okunuyor",key,flush=True)
        span=intervals(r)
        count=[0]
        def counted(f):
            for event in packets(f):
                count[0]+=1
                yield event
        with path.open("rb") as f: blocks=list(summarize(counted(f)))
        if not blocks: raise ValueError("Tam pencere yok: "+key)
        scores=model.predict_proba(pd.DataFrame([x for _,_,x in blocks],columns=FEATURES))[:,1]
        methods=["LightGBM"]
        events=Counter()
        if alerts is not None:
            a=alerts["kayit"][key]
            if a["sha"]!=digest(path) or a["paket"]!=count[0]:
                raise ValueError("PCAP içeriği veya taranan paket sayısı farklı: "+key)
            events=bins(a["zaman"])
            methods.append("Suricata_SYN")
        for method in methods:
            info=dict(dosya=key,senaryo=r["senaryo"],mudahale=r["mudahale"],yontem=method)
            group=[]
            for (k,err,_),s in zip(blocks,scores):
                if not 0<=s<=1: raise ValueError("Geçersiz skor")
                y=truth(k,span) if not err else None
                pred=int(s>=.80) if method=="LightGBM" else int(events[k]>0)
                row=dict(**info,utc=datetime.fromtimestamp(k,timezone.utc).isoformat(),etiket=y,
                         tahmin=pred,hata=err,skor=s if method=="LightGBM" else "",
                         alarm_sayisi=events[k] if method!="LightGBM" else "")
                windows.append(row)
                if y is not None: group.append(row)
            m=metrics(group)
            if not group or (span[2] is not None and not m["TP"]+m["FN"]):
                raise ValueError("Etiketlenebilir pencere eksik. Zamanları kontrol et: "+key)
            hits=[datetime.fromisoformat(v["utc"]).timestamp()+5 for v in group if v["etiket"] and v["tahmin"]]
            details.append(dict(**info,**m,disarida=len(blocks)-len(group),hata_paketi=sum(b[1] for b in blocks),
                                ilk_tespit_sn=round(min(hits)-span[2],3) if hits else ""))
    summary=[]
    for kind,arm,method in sorted(set((r["senaryo"],r["mudahale"],r["yontem"]) for r in details)):
        def match(r): return (r["senaryo"],r["mudahale"],r["yontem"])==(kind,arm,method)
        trials=[r for r in details if match(r)]
        g=[r for r in windows if match(r) and r["etiket"] is not None]
        summary.append(dict(senaryo=kind,mudahale=arm,yontem=method,deney=len(trials),
                            tespit_edilen_deney=sum(r["TP"]>0 for r in trials) if any(r["etiket"] for r in g) else "",
                            **metrics(g)))
    save(dest/"pencereler.csv",windows)
    save(dest/"deneyler_ozet.csv",details)
    save(dest/"gruplar.csv",summary)
    print(pd.DataFrame(summary).to_string(index=False))
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import numpy as np
    fig,ax=plt.subplots(figsize=(8,max(2.4,.65*len(summary)+1.4)),layout="constrained")
    mat=np.array([[float(r[k]) if r[k]!="" else np.nan for k in ["recall","FPR","F1"]] for r in summary])
    ax.imshow(mat,vmin=0,vmax=1,cmap="Blues",aspect="auto")
    ax.set_xticks(range(3),["Recall","Yanlış alarm oranı","F1"])
    ax.set_yticks(range(len(summary)),[f"{r['senaryo']} / {r['mudahale']} / {r['yontem']}" for r in summary])
    for (i,j),v in np.ndenumerate(mat):
        ax.text(j,i,"—" if np.isnan(v) else f"{v:.3f}",ha="center",va="center",color="white" if v>.6 else "black")
    ax.set_title("Beş saniyelik tam pencereler")
    fig.savefig(dest/"gruplar.png",dpi=180)
    plt.close(fig)
    print("Deney sayısı",len(meta),"| Sonuçlar",dest)
    if alerts is None: print("Yalnız model. Suricata değerlendirilmedi.")

def kontrol():
    from mininet_degerlendir import truth
    assert bins([100,101,104.99,105])=={100:3,105:1}
    assert [truth(t,(100,130,103,117)) for t in (100,105,115,120)]==[None,1,None,0]
    m=metrics([dict(etiket=y,tahmin=p) for y,p in [(0,1),(0,0),(1,0),(1,1)]])
    assert m["F1"]==m["FPR"]==.5
    print("Örnek zaman, alarm ve metrik kontrolleri geçti. Gerçek kayıt taranmadı.")

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    g=p.add_mutually_exclusive_group()
    g.add_argument("--kontrol",action="store_true")
    g.add_argument("--tara",action="store_true")
    g.add_argument("--alarmlar",type=Path)
    p.add_argument("--klasor",type=Path)
    p.add_argument("--cikti",type=Path,default=Path.home()/"ddos-test-sonuclari")
    a=p.parse_args()
    if a.kontrol: kontrol()
    else:
        if not a.klasor: p.error("--klasor gerekli")
        meta=readmeta(a.klasor.expanduser().resolve())
        dest=a.cikti.expanduser()/datetime.now().strftime("as2_%Y%m%d_%H%M%S_%f")
        dest.mkdir(parents=True)
        if a.tara: scan(meta,dest)
        else: analyze(meta,dest,json.loads(a.alarmlar.read_text()) if a.alarmlar else None)
