#!/usr/bin/env bash
# Yalnızca proje Mininet r4 düğümünde, web sunucusuna giden UDP için.
# Modelin ikili alarmı tek başına UDP türünü belirlemez.
set -euo pipefail
export LC_ALL=C
dev=r4-dar
dst=10.0.10.10
pref=4915
handle=0xdda
rate=${UDP_MBIT:-2}
base=(dev "$dev" parent 1: protocol ip pref "$pref")
add=(tc filter add "${base[@]}" handle "$handle" flower dst_ip "$dst/32" ip_proto udp classid 1:1 action police rate "${rate}mbit" burst 32k conform-exceed drop/ok)
del=(tc filter del "${base[@]}" handle "$handle" flower)
case ${1:-} in
  kontrol|ac|kapat|durum) ;;
  *) echo "Kullanım: bash mudahale_udp.sh kontrol|ac|kapat|durum" >&2; exit 2 ;;
esac
if [[ $1 == ac || $1 == kontrol ]]; then
  [[ $rate =~ ^[1-9]$ ]] || { echo "UDP_MBIT 1 ile 9 arasında tam sayı olmalı" >&2; exit 2; }
fi
if [[ $1 == kontrol ]]; then
  echo "Önizleme. Ağ ayarı değiştirilmedi."
  echo "Hedef: $dst | UDP | $rate Mbit/s | $dev"
  echo "${add[*]}"
  echo "${del[*]}"
  exit 0
fi
fail() { echo "$*" >&2; exit 1; }
[[ $(uname -s) == Linux ]] || fail "Ubuntu Mininet r4 içinde çalıştırın."
for cmd in tc ip; do command -v "$cmd" >/dev/null || fail "$cmd eksik"; done
for line in r4-r1 r4-r2 r4-r3 r4-dar; do
  ip link show dev "$line" >/dev/null 2>&1 || fail "r4 arayüzü eksik: $line"
done
addr=$(ip -o -4 addr show dev "$dev")
[[ $addr == *" 10.1.4.1/30 "* ]] || fail "r4-dar adresi uyuşmuyor."
root=$(tc qdisc show dev "$dev")
[[ $root == *"qdisc htb 1: root"* ]] || fail "Beklenen HTB kuyruğu yok."
classes=$(tc class show dev "$dev")
[[ $classes == *"class htb 1:1 "* ]] || fail "1:1 sınıfı yok."
current=$(tc filter show dev "$dev" parent 1: pref "$pref")
case $1 in
  ac)
    [[ -z $current ]] || fail "Öncelik kullanımda. Önce durum ile kontrol edin."
    "${add[@]}"
    echo "UDP sınırı açıldı: $rate Mbit/s"
    ;;
  kapat)
    if [[ -z $current ]]; then echo "Zaten kapalı."; exit 0; fi
    [[ $current == *"flower"* && $current == *"handle $handle"* && $current == *"dst_ip $dst"* && $current == *"ip_proto udp"* && $current == *"police"* ]] || fail "Kural doğrulanamadı. Hiçbir kural kaldırılmadı."
    "${del[@]}"
    echo "Proje UDP filtresi kaldırıldı."
    ;;
  durum)
    if [[ -z $current ]]; then echo "UDP filtresi kapalı."; else tc -s filter show dev "$dev" parent 1: pref "$pref"; fi
    ;;
esac
