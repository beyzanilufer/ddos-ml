#!/bin/bash
# Test ağı için gereken programları kurar. Kullanım: bash kurulum.sh
set -e
sudo apt-get update
echo "wireshark-common wireshark-common/install-setuid boolean true" | sudo debconf-set-selections
echo "iperf3 iperf3/start_daemon boolean false" | sudo debconf-set-selections
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y \
  mininet openvswitch-switch bridge-utils iproute2 iputils-ping iptables ethtool curl \
  nginx-light dnsmasq-base dnsutils iperf3 tcpdump wireshark \
  tshark hping3 python3-venv
# nginx'i yalnızca test ağının içinde biz açacağız
sudo systemctl disable --now nginx 2>/dev/null || true
sudo modprobe sch_netem || {
  echo "HATA: gecikme modülü (sch_netem) yok. Çalıştır: sudo apt install linux-modules-extra-$(uname -r)"
  exit 1
}
echo "Kurulum tamam. Şimdi: sudo python3 ag.py --kontrol"
