#!/usr/bin/env python3
"""Teshis: SYN flood paketleri web sunucusuna neden ulasmiyor?"""
import os
import sys
import time

from mininet.clean import cleanup

from ag import agi_kur, agi_kapat, SUNUCULAR

WEB = SUNUCULAR["web"]


def main():
    if os.geteuid():
        sys.exit("sudo python3 tani.py")
    cleanup()
    print("Ag kuruluyor...", flush=True)
    net = agi_kur(kullanici=3, gecikme=False)
    try:
        a1 = net["a1"]
        web = net["web"]
        intf = str(web.defaultIntf())

        print("\n1) hping3 nerede:", a1.cmd("which hping3").strip(), flush=True)

        pr = a1.cmd("ping -c1 -W2 %s" % WEB)
        print("2) a1 -> web ping:",
              "ULASIYOR" if "1 received" in pr else "ULASMIYOR", flush=True)

        print("3) a1'den web'e 3 adet SYN gonderip cevap var mi:", flush=True)
        print(a1.cmd("hping3 -S -p 80 -c 3 -i u200000 %s 2>&1" % WEB), flush=True)

        # Flood baslat, web'e kac paket ulasiyor say
        print("4) 3 saniyelik flood sirasinda web'e ulasan tcp/80 paketi:",
              flush=True)
        proc = a1.popen("/usr/sbin/hping3 -S -p 80 --flood %s" % WEB, shell=True)
        time.sleep(1)
        n = web.cmd("timeout 3 tcpdump -ni %s -c 200000 'tcp and port 80' "
                    "2>/dev/null | wc -l" % intf).strip()
        try:
            proc.kill()
        except Exception:
            pass
        a1.cmd("pkill -9 -f hping3")
        print("   ULASAN PAKET:", n, flush=True)
    finally:
        agi_kapat(net)


if __name__ == "__main__":
    main()
