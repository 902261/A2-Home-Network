#!/bin/bash
# a2-capture.sh - Port Mirroring capture script for Assignment 2 (NS + NM)
# Adapted from a2-gateway.sh (MIRROR mode) with 802.1Q VLAN support for
# TP-Link Omada SG2218 uplink mirroring on PROXMOX-LAB (VM 200 a2-capture).
#
# Usage:
#   sudo bash /opt/a2/a2-capture.sh test-mirror  # 10s check (VLAN tags, RX/TX)
#   sudo bash /opt/a2/a2-capture.sh capture      # start Zeek, Suricata, pcap ring, traffic.csv
#   sudo bash /opt/a2/a2-capture.sh status       # running processes, disk use, rx_bytes
#   sudo bash /opt/a2/a2-capture.sh stop         # stop capture cleanly & rename pcaps
#   sudo bash /opt/a2/a2-capture.sh pack-logs    # create home-logs.zip (without pcap) for Elastic

set -euo pipefail

IF=${MIRROR:-mirror0}
DATA=${DATA:-/opt/a2/a2-data}
STATE=/var/lib/a2
RING_MB=${RING_MB:-250}
RING_FILES=${RING_FILES:-80}

# Capture both untagged (VLAN 1 Default) and 802.1Q-tagged (VLANs 10,11,20,30,107) traffic
BPF='ip or ip6 or arp or (vlan and (ip or ip6 or arp))'

prep_if() {
    ip link set "$IF" up promisc on
    ethtool -K "$IF" gro off lro off tso off gso off rx off tx off >/dev/null 2>&1 || true
}

test_mirror() {
    prep_if
    echo "== Testing mirror interface $IF (20 packets or 10s, showing 802.1Q VLAN headers) =="
    timeout 10 tcpdump -i "$IF" -nn -e -c 20 "$BPF" || true
}

capture() {
    prep_if
    RUN="$DATA/capture-$(date -u +%Y%m%d-%H%M)"
    mkdir -p "$RUN/zeek" "$RUN/suricata" "$RUN/pcap" "$STATE"
    echo "$RUN" > "$STATE/run"

    cd "$RUN/zeek"
    nohup /opt/zeek/bin/zeek -C -i "$IF" -f "$BPF" \
        local policy/protocols/conn/mac-logging LogAscii::use_json=T \
        < /dev/null > zeek.out 2>&1 &
    cd /opt/a2

    nohup suricata -i "$IF" -l "$RUN/suricata" -k none "$BPF" \
        < /dev/null > "$RUN/suricata/suricata.out" 2>&1 &

    nohup tcpdump -i "$IF" -B 65536 -n -s 0 -Z root -C "$RING_MB" \
        -W "$RING_FILES" -w "$RUN/pcap/home.pcap" "$BPF" \
        < /dev/null > "$RUN/pcap/tcpdump.out" 2>&1 &

    nohup bash -c "f=/sys/class/net/$IF/statistics/rx_bytes
        echo time,bytes > $RUN/traffic.csv
        last=\$(cat \$f)
        while sleep 60; do
            now=\$(cat \$f)
            echo \$(date -u +%FT%TZ),\$((now - last)); last=\$now
        done >> $RUN/traffic.csv" < /dev/null > /dev/null 2>&1 &

    sleep 3
    status
}

status() {
    echo "== interface $IF"
    ip -br link show "$IF"
    echo "rx_bytes=$(cat /sys/class/net/$IF/statistics/rx_bytes) rx_dropped=$(cat /sys/class/net/$IF/statistics/rx_dropped)"
    echo "== capture processes"
    pgrep -a 'zeek|Suricata|suricata|tcpdump|statistics/rx_bytes' | cut -c1-100 || true
    echo "== disk"
    df -h "$DATA" | tail -1
    RUN=$(cat "$STATE/run" 2>/dev/null || true)
    if [ -n "$RUN" ] && [ -d "$RUN" ]; then
        echo "== active/last run: $RUN"
        du -sh "$RUN"/{zeek,suricata,pcap} 2>/dev/null || true
        [ -f "$RUN/traffic.csv" ] && tail -n 3 "$RUN/traffic.csv"
    fi
}

stop() {
    pkill -INT -f /opt/zeek/bin/zeek || true
    pkill -INT -x Suricata-Main || pkill -INT -x suricata || true
    pkill -INT -x tcpdump || true
    pkill -f statistics/rx_bytes || true
    sleep 2
    for f in "$DATA"/capture-*/pcap/home.pcap[0-9]*; do
        [ -e "$f" ] || continue
        n=${f##*.pcap}
        mv "$f" "${f%/*}/home-$n.pcap"
    done
    chown -R ubuntu:ubuntu "$DATA"
    echo "Capture stopped cleanly. Data in $DATA"
}

pack_logs() {
    cd /opt/a2
    if command -v zip >/dev/null 2>&1; then
        rm -f /opt/a2/home-logs.zip
        zip -rq /opt/a2/home-logs.zip a2-data -x '*/pcap/*'
        ls -lh /opt/a2/home-logs.zip
    else
        tar -czf /opt/a2/home-logs.tar.gz --exclude='pcap' a2-data
        ls -lh /opt/a2/home-logs.tar.gz
    fi
}

case "${1:-}" in
    test-mirror) test_mirror ;;
    capture) capture ;;
    status) status ;;
    stop) stop ;;
    pack-logs) pack_logs ;;
    *) sed -n '2,12p' "$0"; exit 1 ;;
esac
