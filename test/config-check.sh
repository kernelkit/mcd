#!/bin/sh
# Verifies mcd -t: checks the configuration file and exits, 0 when
# fine, otherwise non-zero with the error as FILE:LINE: message

# shellcheck source=/dev/null
. "$(dirname "$0")/lib.sh"

CONF=/tmp/$NM/config
mkdir -p "/tmp/$NM"

# One row per line: description | config (';' between lines) |
# exit code | expected text in the output
print "Checking configs ..."
fail=0
while IFS='|' read -r desc conf expect text; do
    if [ "$conf" = "MISSING" ]; then
	rm -f "$CONF"
    else
	printf '%s\n' "$conf" | tr ';' '\n' > "$CONF"
    fi

    ../src/mcd -t -f "$CONF" > "/tmp/$NM/out" 2>&1
    rc=$?

    if [ "$rc" -ne "$expect" ]; then
	echo "FAIL: $desc: exit $rc, expected $expect"
	cat "/tmp/$NM/out"
	fail=1
    elif ! grep -qF "$text" "/tmp/$NM/out"; then
	echo "FAIL: $desc: output lacks '$text'"
	cat "/tmp/$NM/out"
	fail=1
    else
	echo "ok:   $desc"
    fi
done <<EOF
plain config|iface eth0 enable igmpv3|0|is ok
comments and blank lines|# comment;;iface eth0 enable|0|is ok
globals|global-query-interval 10;robustness 3;iface eth0 enable|0|is ok
interface not in the system is only a warning|iface nosuch0 enable|0|is ok
include with no match|include /tmp/$NM/nosuch/*.conf;iface eth0 enable|0|is ok
bad value, on line 2|# comment;global-query-interval 0|65|$CONF:2:
mrd interval|mrd-interval 4;iface eth0 enable|0|is ok
mrd interval out of range|mrd-interval 3|65|$CONF:1:
mrd per protocol|iface eth0 enable igmp-mrd on mld-mrd off|0|is ok
unknown keyword|bogus 1|65|$CONF:1:
vlan out of range|iface eth0 vlan 5000 enable|65|$CONF:1:
interface timers|iface eth0 enable query-interval 10 response-interval 4 last-member-interval 2 robustness 3|0|is ok
igmp and mld timers|iface eth0 enable igmp-query-interval 10 mld-response-interval 4 igmp-last-member-interval 2 mld-robustness 3|0|is ok
interface timers with vlan|iface br0 enable vlan 10 igmp-robustness 3 vlan 20 mld-query-interval 10|0|is ok
response interval out of range|iface eth0 enable response-interval 0|65|$CONF:1:
igmp response interval out of range|iface eth0 enable igmp-response-interval 1025|65|$CONF:1:
last member interval out of range|iface eth0 enable last-member-interval 1025|65|$CONF:1:
mld last member interval out of range|iface eth0 enable mld-last-member-interval 0|65|$CONF:1:
mld query interval out of range|iface eth0 enable mld-query-interval 0|65|$CONF:1:
interface robustness out of range|iface eth0 enable robustness 1|65|$CONF:1:
igmp robustness out of range|iface eth0 enable igmp-robustness 11|65|$CONF:1:
mld robustness out of range|iface eth0 enable mld-robustness 1|65|$CONF:1:
global robustness after iface|iface eth0 enable;robustness 3|0|is ok
global robustness after iface, out of range|iface eth0 enable;robustness 11|65|$CONF:2:
igmp-robustness is not a global setting|igmp-robustness 3|65|$CONF:1:
join-group and its alias static-group|iface eth0 enable join-group 239.1.1.1 static-group ff05::1|0|is ok
missing file|MISSING|66|cannot open
EOF

[ "$fail" -eq 0 ] || FAIL

OK
