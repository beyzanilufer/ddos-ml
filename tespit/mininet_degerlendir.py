"""Kayıtlı Mininet deneylerini değerlendirir. canli_tespit.py ile aynı klasöre koyun.
--kontrol: yerel model ve örnek hesap kontrolü, deney sonucu üretmez.
--klasor YOL: alt dizinlerdeki .pcap dosyalarını bulur, deneyler.csv oluşturur.
Her PCAP için bir satır. Göreli dosya yolunu değiştirmeyin.
rol: kalibrasyon / test / inceleme (boşsa inceleme)
senaryo: normal / ani_yogunluk / syn / udp / http
baslangic: deneyin sıfır anı, Unix saniyesi veya saat dilimli ISO 8601
sure_sn: gerçek deney süresi. saldiri_bas_sn ve saldiri_son_sn: deney sıfırına göre.
mudahale bilgisi sadece rapora eklenir. Her deney ayrı klasörde olmalı.
Etiketsiz kayıtlarda yalnızca tahmin üretilir. Pencere zamanı UTC'dir.
"""
import argparse
import csv
from datetime import datetime, timezone
from pathlib import Path
import math
import statistics
import joblib
import pandas as pd
from canli_tespit import FEATURES, packets, summarize

BASE = Path(__file__).resolve().parent
FIELDS = "dosya rol senaryo baslangic sure_sn saldiri_bas_sn saldiri_son_sn mudahale".split()
NORMAL = {"normal", "ani_yogunluk"}
ATTACK = {"syn", "udp", "http"}

def number(x):
    n = float(x)
    if not math.isfinite(n):
        raise ValueError("Geçersiz sayı")
    return n

def epoch(x):
    try:
        return number(x)
    except ValueError:
        dt = datetime.fromisoformat(x.replace("Z","+00:00"))
        if dt.tzinfo is None:
            raise ValueError("Başlangıç saatine UTC farkını ekleyin.")
        return dt.timestamp()

def intervals(meta):
    role,kind = meta["rol"],meta["senaryo"]
    if role not in ("test","kalibrasyon","inceleme"):
        raise ValueError("Rol geçersiz")
    if role=="inceleme":
        return None
    if role=="kalibrasyon" and kind!="normal":
        raise ValueError("Kalibrasyonda yalnız normal kayıt kullanılır.")
    if kind not in NORMAL | ATTACK:
        raise ValueError("Senaryo eksik veya geçersiz")
    if kind in NORMAL:
        if meta["saldiri_bas_sn"] or meta["saldiri_son_sn"]:
            raise ValueError("Normal kayıtta saldırı saati olamaz.")
        if not meta["baslangic"] and not meta["sure_sn"]:
            return (-math.inf,math.inf,None,None)
    start = epoch(meta["baslangic"])
    length = number(meta["sure_sn"])
    if length<=0:
        raise ValueError("Süre pozitif olmalı")
    if kind in NORMAL:
        return start,start+length,None,None
    a,b = number(meta["saldiri_bas_sn"]),number(meta["saldiri_son_sn"])
    if not 0<=a<b<=length:
        raise ValueError("Saldırı aralığı deney süresine uymuyor")
    return start,start+length,start+a,start+b

def truth(k,span):
    if span is None:
        return None
    start,end,a,b = span
    if k<start or k+5>end:
        return None
    if a is None or k+5<=a or k>=b:
        return 0
    if k>=a and k+5<=b:
        return 1
    return None

def metrics(rows,span):
    out={"pencere":len(rows),"alarm":sum(p for k,p,y in rows)}
    if span is None:
        return out
    tp,fn,fp,tn = [sum((p,y)==pair for k,p,y in rows)
                   for pair in [(1,1),(0,1),(1,0),(0,0)]]
    hits=[k+5 for k,p,y in rows if p and y==1]
    out.update(TP=tp,FN=fn,FP=fp,TN=tn,disarida=len(rows)-tp-fn-fp-tn,
               FPR=round(fp/(fp+tn),5) if fp+tn else "",
               recall=round(tp/(tp+fn),5) if tp+fn else "",
               F1=round(2*tp/(2*tp+fp+fn),5) if tp+fn else "",
               ilk_tespit_sn=round(min(hits)-span[2],3) if hits else "")
    return out

def requests(path):
    if not path.exists():
        return {}
    with path.open(encoding="utf-8-sig",newline="") as f:
        r=csv.DictReader(f)
        if not {"durum","islem","sure_sn"}.issubset(r.fieldnames or []):
            return {"istek_notu":"Beklenmeyen sütunlar"}
        data=list(r)
    if not data:
        return {"istek":0}
    bad=sum(row["durum"]!="tamam" for row in data)
    times=[number(row["sure_sn"]) for row in data if row["islem"]=="sayfa"]
    return {"istek":len(data),"basarisiz":bad,"basarisiz_yuzde":round(100*bad/len(data),3),
            "ortanca_sayfa_sn":statistics.median(times) if times else ""}

def control(model):
    span=(100,135,107,123)
    rows=[(k,p,truth(k,span)) for k,p in zip(range(100,135,5),[1,1,0,1,1,0,0])]
    m=metrics(rows,span)
    assert (m["TP"],m["FN"],m["FP"],m["TN"],m["disarida"],m["ilk_tespit_sn"])==(1,1,1,2,2,13)
    assert truth(100,None) is None
    assert truth(100,(-math.inf,math.inf,None,None))==0
    x=pd.DataFrame([[10,1000,100,8,2,1,7,.8,.2,.1,.7]],columns=FEATURES)
    assert 0<=model.predict_proba(x)[0,1]<=1
    print("Model ve 11 özellik uyumlu. Örnek metrik ve zaman kontrolleri geçti.")
    print("Gerçek deney değerlendirilmedi.")

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--kontrol",action="store_true")
    parser.add_argument("--klasor",type=Path,default=BASE.parent/"mininet/kayitlar")
    parser.add_argument("--esik",type=float)
    args=parser.parse_args()
    pack=joblib.load(BASE/"modeller/final/lightgbm_final.joblib")
    model=pack["model"]
    th=pack["threshold"] if args.esik is None else args.esik
    if list(pack["features"])!=FEATURES or pack["window_size"]!=5 or not 0<=th<=1 or list(model.classes_)!=[0,1]:
        parser.error("Model veya eşik uyumsuz")
    print("Karar eşiği",th)
    if args.kontrol:
        return control(model)
    root=args.klasor.expanduser().resolve()
    files={p.relative_to(root).as_posix():p for p in sorted(root.rglob("*.pcap")) if p.is_file()}
    if not files:
        parser.error(f"PCAP bulunamadı: {root}")
    manifest=root/"deneyler.csv"
    known={}
    if manifest.exists():
        with manifest.open(encoding="utf-8-sig",newline="") as f:
            r=csv.DictReader(f)
            if r.fieldnames!=FIELDS:
                parser.error("deneyler.csv sütunları farklı")
            for row in r:
                if row["dosya"] in known:
                    parser.error("Aynı dosya iki kez listelenmiş")
                known[row["dosya"]]=row
    missing=[name for name in files if name not in known]
    if missing:
        with manifest.open("a",encoding="utf-8",newline="") as f:
            w=csv.DictWriter(f,fieldnames=FIELDS)
            if not known and f.tell()==0:
                w.writeheader()
            for name in missing:
                known[name]=dict.fromkeys(FIELDS,"")
                known[name].update(dosya=name,rol="inceleme")
                w.writerow(known[name])
    print("Deney bilgileri",manifest)
    dest=root/"degerlendirme"/datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    dest.mkdir(parents=True)
    result=[]
    for i,(name,path) in enumerate(files.items(),1):
        meta={k:(v or "").strip() for k,v in known[name].items()}
        meta["rol"]=meta["rol"] or "inceleme"
        item=dict(meta,esik=th)
        try:
            span=intervals(meta)
            with path.open("rb") as f:
                blocks=list(summarize(packets(f)))
            if not blocks:
                raise ValueError("Tam pencere yok")
            x=pd.DataFrame([r[2] for r in blocks],columns=FEATURES)
            scores=model.predict_proba(x)[:,1]
            if not all(0<=s<=1 for s in scores):
                raise ValueError("Geçersiz skor")
            rows=[(k,int(s>=th),truth(k,span) if not err else None)
                  for (k,err,_),s in zip(blocks,scores)]
            item.update(metrics(rows,span))
            item["hata_paketi"]=sum(b[1] for b in blocks)
            item["detay"]=f"pencereler_{i:03}.csv"
            pd.DataFrame([dict(utc=datetime.fromtimestamp(k,timezone.utc).isoformat(),
                skor=s,tahmin=p,etiket=y,hata=b[1],paket=b[2][0])
                for (k,p,y),s,b in zip(rows,scores,blocks)]).to_csv(dest/item["detay"],index=False)
            if path.name=="trafik.pcap":
                item.update(requests(path.with_name("istekler.csv")))
            if span and not item["TP"]+item["FN"]+item["FP"]+item["TN"]:
                item["uyari"]="Etiketlenebilir pencere yok, saatleri kontrol edin"
            elif span and span[2] is not None and not item["TP"]+item["FN"]:
                item["uyari"]="Saldırı aralığında tam pencere yok"
        except (ValueError,OSError,KeyError,EOFError) as exc:
            item["uyari"]=str(exc)
        result.append(item)
        print(name,"| Pencere",item.get("pencere","-"),"| Alarm",item.get("alarm","-"),item.get("uyari",""))
    pd.DataFrame(result).to_csv(dest/"ozet.csv",index=False,encoding="utf-8-sig")
    print("Özet",dest/"ozet.csv")
    print("İnceleme satırları etiketsizdir. İlk tespit, tam saldırı penceresinin sonuna göre tahmindir.")

if __name__=="__main__":
    main()
