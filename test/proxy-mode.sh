#!/bin/sh
# Verifies proxy mode for one protocol only, and that a second iface
# line for the same interface adds to the first: eth0 sends MLD proxy
# queries, from ::, but IGMP queries from its own address.  eth1 has
# IGMP turned off by its second line and keeps MLD.

# shellcheck source=/dev/null
. "$(dirname "$0")/lib.sh"

print "Check deps ..."
check_dep tshark

print "Creating world ..."
for iface in eth0 eth1; do
    ip link add $iface type dummy
    ip link set $iface up
    ip link set $iface multicast on
done
ip addr add 192.168.0.1/24 dev eth0
ip addr add fe80::1/64 dev eth0

ip -br a

print "Creating config ..."
cat <<CONF > "/tmp/$NM/config"
iface eth0 enable proxy-mode
iface eth1 enable
iface eth0 igmp-proxy-mode off
iface eth1 igmp off
CONF
cat "/tmp/$NM/config"

collect eth0

print "Starting mcd ..."
../src/mcd -f "/tmp/$NM/config" -p "/tmp/$NM/pid" -u "/tmp/$NM/sock" -l debug -n > "/tmp/$NM/log" 2>&1 &
echo $! >> "/tmp/$NM/PIDs"
sleep 2

print "Querying interface status ..."
../src/mctl -p -u "/tmp/$NM/sock" show interfaces
../src/mctl -p -u "/tmp/$NM/sock" show interfaces > "/tmp/$NM/ifaces"
grep -q "^eth1 .*MLD "  "/tmp/$NM/ifaces" || FAIL "No MLD querier on eth1"
grep -q "^eth1 .*IGMP " "/tmp/$NM/ifaces" && FAIL "IGMP querier on eth1 despite igmp off"

kill_pids

print "Daemon log ..."
cat "/tmp/$NM/log"

print "Analyzing pcap ..."
tshark -n -r "/tmp/$NM/pcap" 2>/dev/null
igmp=$(tshark -n -r "/tmp/$NM/pcap" -Y 'igmp.type == 0x11 && ip.src == 192.168.0.1' 2>/dev/null | wc -l)
igmp0=$(tshark -n -r "/tmp/$NM/pcap" -Y 'igmp.type == 0x11 && ip.src == 0.0.0.0' 2>/dev/null | wc -l)
mld=$(tshark -n -r "/tmp/$NM/pcap" -Y 'icmpv6.type == 130 && ipv6.src == ::' 2>/dev/null | wc -l)
mld1=$(tshark -n -r "/tmp/$NM/pcap" -Y 'icmpv6.type == 130 && ipv6.src == fe80::1' 2>/dev/null | wc -l)

echo " => $igmp IGMP Query from 192.168.0.1, expected >= 1"
echo " => $igmp0 IGMP Query from 0.0.0.0, expected 0"
echo " => $mld MLD Query from ::, expected >= 1"
echo " => $mld1 MLD Query from fe80::1, expected 0"
# shellcheck disable=SC2086
[ $igmp -ge 1 ]  || FAIL
[ $igmp0 -eq 0 ] || FAIL
[ $mld -ge 1 ]   || FAIL
[ $mld1 -eq 0 ]  || FAIL

OK
