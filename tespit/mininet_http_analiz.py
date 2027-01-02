"""İki müdahalesiz HTTP pilot kaydı için çevrimdışı LightGBM analizi.
--klasor: mininet_degerlendir.py tarafından yazılan ozet.csv'nin klasörü.
Yalnızca kendi güvenilir proje modelinizle çalıştırın. Eşik ve model değişmez.
"""
import argparse
from datetime import datetime
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
from canli_tespit import FEATURES, packets, summarize
from mininet_degerlendir import intervals, truth

BASE = Path(__file__).resolve().parent
DEFAULT = Path.home() / "Desktop/ddos-veri/mininet/degerlendirme/20270102_140733_584487"
K = ["katki_" + f for f in FEATURES]


def incele(folder, meta, model, tur):
    path = folder.parent.parent / meta["dosya"]
    print("Okunuyor", path.parent.name, flush=True)
    ref = pd.read_csv(folder / meta["detay"])
    ref["utc"] = pd.to_datetime(ref["utc"], utc=True)
    span = intervals(meta)
    with path.open("rb") as stream:
        blocks = list(summarize(packets(stream)))
    times = pd.to_datetime([k for k, _, _ in blocks], unit="s", utc=True)
    if not len(blocks) or not times.equals(pd.DatetimeIndex(ref.utc).as_unit(times.unit)):
        raise ValueError("PCAP ve önceki pencere zamanları uyuşmuyor.")
    x = pd.DataFrame([v for _, _, v in blocks], columns=FEATURES)
    y = np.array([truth(k, span) if not err else None for k, err, _ in blocks], dtype=float)
    scores = model.predict_proba(x)[:, 1]
    if not (np.allclose(y, ref.etiket, equal_nan=True)
            and np.array_equal(ref.paket, x.packet_count)
            and np.array_equal(ref.hata, [b[1] for b in blocks])
            and np.allclose(scores, ref.skor, rtol=0, atol=1e-7)):
        raise ValueError("Önceki etiket, paket, hata veya skorlarla uyuşmazlık var.")
    # Son sütun sabit terim. Katkılar olasılık değil, ham model puanı birimindedir.
    c = np.asarray(model.booster_.predict(x, pred_contrib=True))
    raw = model.booster_.predict(x, raw_score=True)
    if c.shape != (len(x), len(FEATURES)+1) or not np.allclose(c.sum(axis=1), raw):
        raise ValueError("LightGBM katkı toplamı doğrulanamadı.")
    print(f"{len(x)} pencere doğrulandı.")
    d = pd.DataFrame(dict(tur=tur, utc=times, etiket=y, skor=scores,
                          ham=raw, sabit=c[:, -1]))
    d = pd.concat([d, x, pd.DataFrame(c[:, :-1], columns=K)], axis=1)
    d["baslangic_sn"] = [round(k-span[0], 3) for k, _, _ in blocks]
    return d


def main(folder):
    meta = pd.read_csv(folder / "ozet.csv", dtype=str, keep_default_na=False)
    test = meta[(meta.rol == "test") & (meta.senaryo == "http") & (meta.mudahale == "yok")]
    pack = joblib.load(BASE / "modeller/final/lightgbm_final.joblib")
    model = pack["model"]
    if (list(pack["features"]) != FEATURES or pack["window_size"] != 5
            or list(model.classes_) != [0, 1] or pack["threshold"] != 0.8
            or list(model.booster_.feature_name()) != FEATURES):
        raise ValueError("Model veya özellik sırası farklı.")
    data = {}
    for tur in ("DoS", "DDoS"):
        rows = test[test.dosya.str.startswith("http_" + tur + "_")]
        if len(rows) != 1:
            raise ValueError(f"Bir müdahalesiz HTTP {tur} kaydı bekleniyor.")
        data[tur] = incele(folder, rows.iloc[0].to_dict(), model, tur)
    full = pd.concat(data.values(), ignore_index=True)
    # Geçiş pencerelerini dışarıda tut. İki kayıtta da aynı dönemleri karşılaştır.
    a = full[full.etiket == 1].copy()
    if any((a.tur == t).sum() < 3 for t in data):
        raise ValueError("Yeterli tam saldırı penceresi yok.")
    a["donem"] = np.where(a.groupby("tur").cumcount() < 2, "ilk_2", "devam")
    g = a.groupby(["tur", "donem"], sort=False)
    print("\nTam saldırı pencereleri")
    print(g.skor.agg(["size", "min", "median", "max"]).round(4).to_string())
    med = g[FEATURES].median().T
    med.columns = ["_".join(col) for col in med.columns]
    print("\nÖzellik medyanları")
    print(med.round(5).to_string())
    contrasts = []
    for tur in data:
        z = a[a.tur == tur]
        start, rest = z[z.donem == "ilk_2"], z[z.donem == "devam"]
        delta = rest[K].mean() - start[K].mean()
        table = pd.DataFrame(dict(tur=tur, ozellik=FEATURES,
            ilk_2=start[K].mean().to_numpy(), devam=rest[K].mean().to_numpy(),
            fark=delta.to_numpy())).sort_values("fark")
        contrasts.append(table)
        print(f"\n{tur} | Ham skora ortalama katkı değişimi (devam − ilk 2)")
        print(table[table.fark < 0].head(4).round(4).to_string(index=False))
    out = folder / datetime.now().strftime("http_analiz_%Y%m%d_%H%M%S_%f")
    out.mkdir()
    med.to_csv(out / "medyanlar.csv", index_label="ozellik")
    pd.concat(contrasts).to_csv(out / "katkilar.csv", index=False)
    a.to_csv(out / "tam_saldiri.csv", index=False)
    full.to_csv(out / "tum_pencereler.csv", index=False)
    print("\nKeşifsel analiz. Katkı farkı nedensellik göstermez.")
    print("Kayıt klasörü", out)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--klasor", type=Path, default=DEFAULT)
    main(parser.parse_args().klasor.expanduser().resolve())
