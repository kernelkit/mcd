#!/bin/sh
# Verifies the per interface timers: query-interval, response-interval,
# last-member-interval and robustness for both protocols, the igmp- and
# mld- variants for one of them, also with vlan.  Each shows up as the
# effective value of its own family and in the derived router timeout,
# robustness * query-interval + response-interval / 2.  A robustness at
# the start of a line, after an iface line, is still the global one.

# shellcheck source=/dev/null
. "$(dirname "$0")/lib.sh"

print "Check deps ..."
check_dep jq

print "Creating world ..."
addif eth0 192.168.0.1/24
ip addr add fe80::1/64 dev eth0
addif eth1
addif eth2

print "Creating config ..."
cat <<CONF > "/tmp/$NM/config"
global-query-interval 20
iface eth0 enable igmp-query-interval 4 mld-query-interval 8 igmp-robustness 3
iface eth1 enable query-interval 10 response-interval 4 last-member-interval 2 robustness 3
robustness 4
iface eth2 enable igmp-response-interval 6 igmp-last-member-interval 3 mld-robustness 5
iface br0 enable vlan 10 igmp-query-interval 5 mld-robustness 3 vlan 20 mld-query-interval 6
CONF
cat "/tmp/$NM/config"

if command -v tshark >/dev/null; then
    collect eth0
    pcap=1
fi

print "Starting mcd ..."
../src/mcd -f "/tmp/$NM/config" -p "/tmp/$NM/pid" -u "/tmp/$NM/sock" -l debug -n > "/tmp/$NM/log" 2>&1 &
echo $! >> "/tmp/$NM/PIDs"
tenacious 10 test -S "/tmp/$NM/sock"

../src/mctl -p -u "/tmp/$NM/sock" show interfaces
../src/mctl -u "/tmp/$NM/sock" show interfaces json > "/tmp/$NM/ifaces.json"
../src/mctl -u "/tmp/$NM/sock" show status json > "/tmp/$NM/status.json"

fail=0
check()
{
    if [ "$2" = "$3" ]; then
	echo "ok:   $1 ($2)"
    else
	echo "FAIL: $1: got '$2', expected '$3'"
	fail=1
    fi
}

# One row per line: interface | family | vid, 0 for none | expected
# interval, response-interval, last-member-interval, robustness and
# router-timeout.
print "Checking effective timers ..."
while IFS='|' read -r ifname family vid expect; do
    got=$(jq -r --arg i "$ifname" --arg f "$family" --argjson v "$vid" \
	     '.[] | select(.interface == $i and .family == $f and (.vid // 0) == $v)
		  | "\(.interval) \(."response-interval") \(."last-member-interval") \(.robustness) \(."router-timeout")"' \
	     "/tmp/$NM/ifaces.json")
    check "$ifname $family vid $vid" "$got" "$expect"
done <<EOF2
eth0|ipv4|0|4 10 1 3 17
eth0|ipv6|0|8 10 1 4 37
eth1|ipv4|0|10 4 2 3 32
eth1|ipv6|0|10 4 2 3 32
eth2|ipv4|0|20 6 3 4 83
eth2|ipv6|0|20 10 1 5 105
br0|ipv4|10|5 10 1 4 25
br0|ipv6|10|20 10 1 3 65
br0|ipv4|20|5 10 1 4 25
br0|ipv6|20|6 10 1 3 23
EOF2

print "Checking global settings ..."
got=$(jq -r '"\(."query-interval") \(."query-response-interval") \(."query-last-member-interval") \(.robustness)"' \
	 "/tmp/$NM/status.json")
check "global interval, response, last member, robustness" "$got" "20 10 1 4"

if [ -n "$pcap" ]; then
    sleep 1
    kill_pids

    print "Analyzing pcap ..."
    tshark -n -r "/tmp/$NM/pcap" 2>/dev/null
    got=$(tshark -n -r "/tmp/$NM/pcap" -Y 'igmp.type == 0x11' -T fields -E separator=' ' \
		 -e igmp.qqic -e igmp.qrv 2>/dev/null | head -1)
    check "IGMP query QQIC and QRV" "$got" "4 3"
    got=$(tshark -n -r "/tmp/$NM/pcap" -Y 'icmpv6.type == 130' -T fields -E separator=' ' \
		 -e icmpv6.mld.qqi -e icmpv6.mld.flag.qrv 2>/dev/null | head -1)
    check "MLD query QQIC and QRV" "$got" "8 4"
else
    echo "No tshark, skipping check of the queries sent"
fi

[ "$fail" -eq 0 ] || FAIL

OK
