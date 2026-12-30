import zipfile
import dpkt
import pandas as pd

from pathlib import Path
from datetime import datetime, timezone
from itertools import islice


ZIP_PATH = Path.home() / "Downloads" / "PCAP-03-11.zip"

OUTPUT_DIR = Path.home() / "Desktop" / "ddos-veri" / "islenmis"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

SAMPLE_SIZE = 5000

results = []


with zipfile.ZipFile(ZIP_PATH, "r") as archive:

    files = sorted(
        [
            name for name in archive.namelist()
            if not name.endswith("/")
        ],
        key=lambda name: int(name.split("_")[-1])
    )

    print("Toplam dosya:", len(files))

    for name in files:

        with archive.open(name) as f:

            magic = f.read(4)
            f.seek(0)

            if magic == b"\x0a\x0d\x0d\x0a":
                pcap = dpkt.pcapng.Reader(f)
            else:
                pcap = dpkt.pcap.Reader(f)

            packet_count = 0
            tcp_count = 0
            udp_count = 0
            syn_count = 0
            parse_errors = 0

            first_time = None

            for timestamp, packet in islice(pcap, SAMPLE_SIZE):

                if first_time is None:
                    first_time = datetime.fromtimestamp(
                        float(timestamp),
                        timezone.utc
                    )

                packet_count += 1

                try:
                    ethernet = dpkt.ethernet.Ethernet(packet)
                    ip = ethernet.data

                    if not isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)):
                        continue

                    transport = ip.data

                    if isinstance(transport, dpkt.tcp.TCP):

                        tcp_count += 1

                        if transport.flags & dpkt.tcp.TH_SYN:
                            syn_count += 1

                    elif isinstance(transport, dpkt.udp.UDP):

                        udp_count += 1

                except (dpkt.UnpackError, ValueError, IndexError):
                    parse_errors += 1

            if packet_count == 0:
                continue

            results.append({
                "file_no": int(name.split("_")[-1]),
                "time_utc": first_time.strftime("%H:%M:%S"),
                "tcp_pct": round(tcp_count / packet_count * 100, 2),
                "udp_pct": round(udp_count / packet_count * 100, 2),
                "syn_pct": round(syn_count / packet_count * 100, 2),
                "errors": parse_errors
            })


df = pd.DataFrame(results)

print("\n--- Trafik Analizi ---")
print(df.to_string(index=False))

df.to_csv(
    OUTPUT_DIR / "cic2019_kontrol.csv",
    index=False
)

print("\nAnaliz tamamlandi.")