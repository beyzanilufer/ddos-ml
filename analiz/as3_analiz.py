#!/usr/bin/env python3
"""DoS/DDoS projesi - AS3 analizi: müdahale ne kadar rahatlatıyor? (Kişi 1)

Deneyler bitince çalıştırılır:
  ~/ddos-venv/bin/python analiz/as3_analiz.py                 rolü "test" olan deneyler
  ~/ddos-venv/bin/python analiz/as3_analiz.py --rol inceleme  pilotlarla deneme (sonuç değildir)

1. Saldırı deneyleri: aynı saldırı, saldırgan sayısı ve hızdaki müdahalesiz ve müdahaleli
   deney eşleştirilir; 60 sn'lik bütün saldırı aşaması karşılaştırılır.
   Örnek birimi deneydir. Aynı koşulun tekrarları önce ortalanır.
   - Wilcoxon işaretli sıra testi (eşli), Holm düzeltmesi (bir grubun bütün testleri)
   - Farkların ortancası ve %95 güven aralığı (çiftler yeniden örneklenerek)
   - Etki büyüklüğü r: -1 müdahale her çiftte azalttı, 0 etki yok, +1 her çiftte artırdı
2. Ani yoğunluk ve normal: yanlış alarm oranı ve yanlış engellenen kullanıcı.

Her saldırı deneyinin klasöründe istekler.csv, asama_ozet.csv ve saldiri.json bulunmalı
(saldiri.json: saldirgan, istenen_hiz). SYN ve UDP deneyleri de aynı dosyaları yazmalı.
Çıktı: kayitlar/as3_sonuc/ içinde deneyler, ciftler, testler ve yanlis_alarm CSV'leri.
"""
import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd
from scipy import stats

KAYITLAR = Path(__file__).resolve().parent.parent / "mininet/kayitlar"
OLCUTLER = {                     # hepsinde küçük olması iyidir
    "gecikme_ms": "Gecikme, ortanca (ms)", "ping_kaybi": "Ping kaybı (%)",
    "basarisiz": "Başarısız istek (%)", "sayfa_sn": "Sayfa süresi, ortanca (sn)",
    "kuyruk": "r5-dar kuyruğu (paket)", "dusen": "r5-dar düşen paket (%)"}
KOSUL = ["senaryo", "saldirgan", "hiz"]
EN_AZ_CIFT = 6                   # daha azında Wilcoxon 0,05'in altına inemez


def saldiri_oku(klasor):
    """Bir saldırı deneyinin koşulu ve saldırı aşamasındaki ölçütleri."""
    bilgi = json.loads((klasor / "saldiri.json").read_text())
    ozet = pd.read_csv(klasor / "asama_ozet.csv").set_index("asama").loc["saldırı"]
    istek = pd.read_csv(klasor / "istekler.csv")
    istek = istek[(istek.saniye >= ozet.bas_sn) & (istek.saniye < ozet.son_sn)]
    return {"saldirgan": bilgi["saldirgan"], "hiz": bilgi["istenen_hiz"] or 0,   # 0: sınırsız
            "gecikme_ms": ozet.gecikme_ortanca_ms, "ping_kaybi": ozet.kayip_yuzde,
            "basarisiz": 100 * (istek.durum != "tamam").mean(),
            "sayfa_sn": istek[istek.islem == "sayfa"].sure_sn.median(),
            "kuyruk": ozet.r5_bekleyen_ort, "dusen": ozet.r5_dusen_yuzde}


def normal_oku(klasor, senaryo):
    """Saldırısız deneyde yanlış alarm ve yanlış engelleme."""
    karar = pd.read_csv(klasor / "kararlar.csv")
    if senaryo == "ani_yogunluk":            # yalnızca yoğun aşamanın tam pencereleri
        karar = karar[(karar.pencere_sn >= 30) & (karar.pencere_sn + 5 <= 90)]
    karar = karar[karar.karar != "VERI_YOK"]
    return {"pencere": len(karar), "alarm_yuzde": 100 * (karar.karar == "SALDIRI").mean(),
            "yanlis_engellenen": json.loads((klasor / "mudahale.json").read_text())
            ["yanlis_engellenen"]}


def topla(kok, rol):
    saldiri, normal = [], []
    liste = pd.read_csv(kok / "deneyler.csv")
    for d in liste[liste.rol == rol].itertuples():
        klasor = kok / Path(d.dosya).parent
        ortak = {"kayit": klasor.name, "senaryo": d.senaryo, "karar": d.mudahale}
        try:
            if d.senaryo in ("normal", "ani_yogunluk"):
                normal.append({**ortak, **normal_oku(klasor, d.senaryo)})
            else:
                saldiri.append({**ortak, **saldiri_oku(klasor)})
        except (OSError, KeyError) as e:
            print(f"ATLANDI {klasor.name}: {type(e).__name__} {e}")
    return pd.DataFrame(saldiri), pd.DataFrame(normal)


def eslestir(saldiri):
    """Her koşul ve karar kaynağı için müdahalesiz ve müdahaleli değerler yan yana."""
    ort = saldiri.groupby([*KOSUL, "karar"])[list(OLCUTLER)].mean().reset_index()
    yok = ort[ort.karar == "yok"].drop(columns="karar")
    return yok.merge(ort[ort.karar != "yok"], on=KOSUL, suffixes=("_yok", "_mudahale"))


def karsilastir(once, sonra, rast):
    """Eşli karşılaştırma: fark = müdahaleli - müdahalesiz."""
    fark = (sonra - once).dropna().to_numpy()
    n = len(fark)
    s = {"cift": n, "yok_ortanca": once.median(), "mudahale_ortanca": sonra.median()}
    if not n:
        return s
    s["fark_ortanca"] = np.median(fark)
    sifirsiz = fark[fark != 0]
    sira = stats.rankdata(np.abs(sifirsiz))
    s["etki_r"] = float((np.sign(sifirsiz) * sira).sum() / sira.sum()) if len(sifirsiz) else 0.0
    if n >= EN_AZ_CIFT:
        ornek = np.median(rast.choice(fark, (10000, n)), axis=1)
        s["ga_alt"], s["ga_ust"] = np.percentile(ornek, [2.5, 97.5])
        s["p"] = float(stats.wilcoxon(fark).pvalue) if len(sifirsiz) else 1.0
    return s


def holm(p):
    p = np.asarray(p, float)
    sira = np.argsort(p)
    d = np.maximum.accumulate(p[sira] * np.arange(len(p), 0, -1))
    sonuc = np.empty(len(p))
    sonuc[sira] = np.minimum(d, 1)
    return sonuc


def testler(cift):
    gruplar = [("hepsi", cift)]
    if cift.senaryo.nunique() > 1:
        gruplar += list(cift.groupby("senaryo"))
    parcalar = []
    for ad, g in gruplar:
        rast = np.random.default_rng(1)      # aynı veri, aynı aralık
        t = pd.DataFrame([{"grup": ad, "karar": k, "olcut": o,
                           **karsilastir(x[o + "_yok"], x[o + "_mudahale"], rast)}
                          for k, x in g.groupby("karar") for o in OLCUTLER])
        if "p" in t and t.p.notna().any():
            var = t.p.notna()
            t.loc[var, "p_holm"] = holm(t.p[var])
        parcalar.append(t)
    return pd.concat(parcalar, ignore_index=True)


def yanlis_alarm(normal):
    return normal.groupby(["senaryo", "karar"]).agg(
        deney=("kayit", "size"), pencere=("pencere", "sum"),
        alarm_yuzde_ort=("alarm_yuzde", "mean"),
        alarmli_deney=("alarm_yuzde", lambda x: int((x > 0).sum())),
        yanlis_engellenen_toplam=("yanlis_engellenen", "sum"),
        yanlis_engelli_deney=("yanlis_engellenen", lambda x: int((x > 0).sum()))).reset_index()


def main():
    p = argparse.ArgumentParser(description="AS3 analizi")
    p.add_argument("--kayitlar", type=Path, default=KAYITLAR)
    p.add_argument("--rol", choices=("test", "inceleme"), default="test")
    a = p.parse_args()
    saldiri, normal = topla(a.kayitlar, a.rol)
    cikti = a.kayitlar / ("as3_sonuc" if a.rol == "test" else "as3_pilot")
    cikti.mkdir(exist_ok=True)
    pd.set_option("display.width", 200, "display.max_columns", 30)
    if a.rol != "test":
        print("PİLOT KAYITLARI: rapor sonucu değildir.\n")

    if saldiri.empty or saldiri.karar.nunique() < 2 or "yok" not in set(saldiri.karar):
        print("Karşılaştırılacak müdahalesiz ve müdahaleli saldırı deneyi yok.")
    else:
        saldiri.to_csv(cikti / "deneyler.csv", index=False)
        cift = eslestir(saldiri)
        cift.to_csv(cikti / "ciftler.csv", index=False)
        eslesen = saldiri.merge(cift[KOSUL].drop_duplicates(), on=KOSUL).kayit.nunique()
        print(f"Saldırı deneyi: {len(saldiri)}, eşleşen: {eslesen}, çift: {len(cift)}")
        if len(cift):
            t = testler(cift)
            t.to_csv(cikti / "testler.csv", index=False)
            print(t.assign(olcut=t.olcut.map(OLCUTLER)).round(4).to_string(index=False))
            if t.cift.max() < EN_AZ_CIFT:
                print(f"Test ve güven aralığı için en az {EN_AZ_CIFT} çift gerekir.")
            eksik = t[(t.olcut == "gecikme_ms") & (t.grup == "hepsi")].cift.sum() < len(cift)
            if eksik:
                print("Not: bazı deneylerde hiç ping dönmedi; gecikme çiftleri bu yüzden eksik.")

    if len(normal):
        y = yanlis_alarm(normal)
        y.to_csv(cikti / "yanlis_alarm.csv", index=False)
        print("\nSaldırısız deneylerde yanlış alarm (ani yoğunlukta yalnızca 30-90. sn):")
        print(y.round(2).to_string(index=False))
        n = normal[normal.senaryo == "normal"].alarm_yuzde
        # karar yok iken de model izler, bu yüzden ikisi de modelin alarmıdır
        m = normal[(normal.senaryo == "ani_yogunluk") & normal.karar.isin(["yok", "model"])].alarm_yuzde
        if len(n) >= 3 and len(m) >= 3:
            if n.max() == m.max() == 0:
                print("Model iki durumda da hiç yanlış alarm vermedi; test gerekmez.")
            else:
                print(f"Normal ile ani yoğunluk farkı (Mann-Whitney): p = "
                      f"{stats.mannwhitneyu(n, m).pvalue:.4f}")
    print(f"\nTablolar: {cikti}")


if __name__ == "__main__":
    main()
