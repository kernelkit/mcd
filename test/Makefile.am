EXTRA_DIST         = lib.sh querier-takeover.sh group-timeout.sh leave.sh config-check.sh completion.sh topology.sh mrd.sh mrd-bridge.sh mrd-routers.sh basic.sh sleepy.sh two.sh ipc.sh ipc-errors.sh ipc-disconnect.sh router-timeout.sh iface-timers.sh late.sh router-ports.sh static-group.sh mld.sh proxy-mode.sh bridge-names.sh mctl-help.sh
CLEANFILES         = *~ *.trs *.log

TEST_EXTENSIONS    = .sh
TESTS_ENVIRONMENT  = unshare -mrun --map-auto

check_PROGRAMS     = solicit
solicit_SOURCES    = solicit.c

TESTS              = config-check.sh
TESTS             += sleepy.sh
TESTS             += basic.sh
TESTS             += ipc.sh
TESTS             += ipc-errors.sh
TESTS             += ipc-disconnect.sh
TESTS             += router-timeout.sh
TESTS             += iface-timers.sh
TESTS             += querier-takeover.sh
TESTS             += group-timeout.sh
TESTS             += leave.sh
TESTS             += late.sh
TESTS             += two.sh
TESTS             += router-ports.sh
TESTS             += static-group.sh
TESTS             += mld.sh
TESTS             += proxy-mode.sh
TESTS             += bridge-names.sh
TESTS             += mctl-help.sh
TESTS             += completion.sh
TESTS             += topology.sh
TESTS             += mrd.sh
TESTS             += mrd-bridge.sh
TESTS             += mrd-routers.sh
