#!/bin/bash
# Records test/fixtures/frr-CASE.pcap: two FRR routers, a and b, on one
# Docker network of their own, captured on its bridge for 14 seconds.
# Run on a host with Docker and tcpdump, as a user who may sudo
# tcpdump. Each case's routers are removed after it.
#
#   test/fixtures/record-frr.sh            every case
#   test/fixtures/record-frr.sh md5 ripng  some
set -eu
IMG=${RIP4R_FRR_IMAGE:-quay.io/frrouting/frr:10.7.1}
OUT=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
trap 'docker rm -f rip4r-fx-a rip4r-fx-b >/dev/null 2>&1; docker network rm rip4r-fx >/dev/null 2>&1; rm -rf "$WORK"' EXIT

docker run --rm --entrypoint cat "$IMG" /etc/frr/daemons |
  sed -e 's/^ripd=no/ripd=yes/' -e 's/^ripngd=no/ripngd=yes/' > "$WORK/daemons"

# The configuration of router $2 (a is 1, b is 2) in case $1.
conf() {
  local i=$([ "$2" = a ] && echo 1 || echo 2) timers=' timers basic 5 15 10'
  echo "frr defaults traditional"; echo "hostname $2"
  case $1 in
    v1) printf 'ip route 172.%d.0.0/16 Null0\nip route 10.99.%d.0/24 Null0\nrouter rip\n version 1\n' $((15 + i)) $((10 + i)) ;;
    v2) printf 'ip route 10.%d.1.0/24 Null0\nip route 10.%d.2.0/24 Null0\nip route 10.%d.3.128/25 Null0\nrouter rip\n version 2\n' $i $i $i ;;
    text) printf 'ip route 10.%d.1.0/24 Null0\ninterface eth0\n ip rip authentication mode text\n ip rip authentication string secret\nrouter rip\n version 2\n' $i ;;
    md5) printf 'key chain k\n key 1\n  key-string secret\nip route 10.%d.1.0/24 Null0\ninterface eth0\n ip rip authentication mode md5\n ip rip authentication key-chain k\nrouter rip\n version 2\n' $i ;;
    md5rfc) printf 'key chain k\n key 7\n  key-string secret\nip route 10.%d.1.0/24 Null0\ninterface eth0\n ip rip authentication mode md5 auth-length rfc\n ip rip authentication key-chain k\nrouter rip\n version 2\n' $i ;;
    ripng) printf 'ipv6 route 2001:db8:%d::/48 Null0\nipv6 route 2001:db8:%d:1::/64 Null0\nrouter ripng\n' $i $i ;;
  esac
  printf ' network eth0\n redistribute static\n%s\n' "$timers"
}

for c in "${@:-v1 v2 text md5 md5rfc ripng}"; do
  for c in $c; do
    docker network create --ipv6 --subnet 10.99.0.0/24 --subnet fd99::/64 \
      -o com.docker.network.bridge.name=br-rip4rfx rip4r-fx >/dev/null
    for n in a b; do
      conf "$c" $n > "$WORK/$c-$n.conf"
      docker run -d --name rip4r-fx-$n --hostname $n --network rip4r-fx --privileged \
        -v "$WORK/daemons:/etc/frr/daemons:ro" -v "$WORK/$c-$n.conf:/etc/frr/frr.conf:ro" "$IMG" >/dev/null
    done
    sudo timeout 14 tcpdump -i br-rip4rfx -U -w "$WORK/$c.pcap" 'udp port 520 or udp port 521' 2>/dev/null || true
    sudo chown "$(id -u)" "$WORK/$c.pcap"
    cp "$WORK/$c.pcap" "$OUT/frr-$c.pcap"
    docker rm -f rip4r-fx-a rip4r-fx-b >/dev/null
    docker network rm rip4r-fx >/dev/null
    echo "frr-$c.pcap: $(tcpdump -nr "$OUT/frr-$c.pcap" 2>/dev/null | wc -l) datagrams"
  done
done
