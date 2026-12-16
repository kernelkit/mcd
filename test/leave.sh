#!/bin/sh
# Verifies the last member queries: when the member of a group leaves,
# the first group specific query goes out at once, not one last member
# interval later, and the second follows after that interval.  The
# group then times out after 2 * 1 = 2 s.
#
#   mcd -- a0 ==== b0 -- member of 225.1.1.1

# shellcheck source=/dev/null
. "$(dirname "$0")/lib.sh"

GROUP=225.1.1.1

print "Check deps ..."
check_dep socat
check_dep tshark

print "Creating world ..."
ip link add a0 type veth peer b0
for i in a0 b0; do
    ip link set $i up
    ip link set $i multicast on
done
ip addr add 192.168.0.1/24 dev a0
ip addr add 192.168.0.2/24 dev b0
ip -br a

cat <<EOF > "/tmp/$NM/config"
iface a0 enable mld off
EOF
cat "/tmp/$NM/config"

collect a0

print "Starting mcd ..."
../src/mcd -f "/tmp/$NM/config" -p "/tmp/$NM/pid" -l debug -n -u "/tmp/$NM/sock" \
	   > "/tmp/$NM/log" 2>&1 &
echo $! >> "/tmp/$NM/PIDs"
tenacious 10 test -S "/tmp/$NM/sock"

print "Joining $GROUP on b0 ..."
socat -u UDP4-RECV:5000,ip-add-membership=$GROUP:b0 /dev/null &
member=$!
tenacious 5 grep -q "$GROUP" "/tmp/$NM/log"

print "Verifying mctl show members ..."
../src/mctl -p -u "/tmp/$NM/sock" show members
../src/mctl -u "/tmp/$NM/sock" show members json > "/tmp/$NM/members.json"
cat "/tmp/$NM/members.json"
if command -v jq >/dev/null; then
    jq -e --arg g "$GROUP" 'any(.[]; .interface == "a0" and .family == "ipv4" and .group == $g
           and ."last-reporter" == "192.168.0.2" and .static == false and .timeout > 0 and .uptime >= 0)' \
       "/tmp/$NM/members.json" >/dev/null || FAIL "$GROUP missing from show members"
fi

print "Leaving $GROUP ..."
kill $member
wait $member 2>/dev/null
for _ in 1 2 3 4 5; do
    grep -q "Group membership timeout for $GROUP on a0" "/tmp/$NM/log" && break
    sleep 1
done
kill_pids
cat "/tmp/$NM/log"
grep -q "Group membership timeout for $GROUP on a0" "/tmp/$NM/log" || FAIL "No group timeout"

# Epoch time of all frames matching a display filter
frames()
{
    tshark -n -r "/tmp/$NM/pcap" -Y "$1" -T fields -e frame.time_epoch 2>/dev/null
}

leave=$(frames "igmp.type == 0x22 && igmp.record_type == 3" | head -1)
queries=$(frames "igmp.type == 0x11 && ip.dst == $GROUP")
echo "leave at $leave, group specific queries at:"
echo "$queries"
[ -n "$leave" ] || FAIL "No leave seen"

# shellcheck disable=SC2086
echo $queries | awk -v leave="$leave" '
    NF != 2                  { print "expected 2 queries, got " NF; exit 1 }
    $1 - leave > 0.5         { print "first query " $1 - leave " s after the leave"; exit 1 }
    $2 - $1 < 0.5 || $2 - $1 > 1.5 { print "second query " $2 - $1 " s after the first"; exit 1 }
' || FAIL

OK
