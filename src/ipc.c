/* SPDX-License-Identifier: ISC */

/*
 * IPC API:
 *    - text based for compat with similar daemons
 *    - required commands: HELP, SHOW, VERSION
 *
 * Client asks daemon for available commands with HELP (help sep. w/ two spaces)
 * Client can also send VERSION to get daemon version
 * Client can send SHOW to get general status overview
 *
 * Daemon requires commands to be EXACT MATCH, so the client must
 * translate any short-commands to the full command before sending
 * it to the daemon.
 *
 * Example:
 *           echo "help" |socat - UNIX-CONNECT:/run/mcd.sock
 */

#include <ctype.h>
#include <fcntl.h>
#include <grp.h>
#include <stddef.h>
#include <sys/stat.h>

#include "bridge.h"
#include "defs.h"
#include "inet.h"
#include "ipc.h"

static struct sockaddr_un sun;
static int ipc_sockid =  0;
static int ipc_socket = -1;
int detail = 0;
int json = 0;
int prefix = 0;
int nested = 0;

enum {
	IPC_ERR = -1,
	IPC_OK  = 0,
	IPC_CHECK,
	IPC_HELP,
	IPC_VERSION,
	IPC_IGMP,
	IPC_IGMP_GRP,
	IPC_IGMP_IFACE,
	IPC_COMPAT,
	IPC_STATUS,
	IPC_MDB,
	IPC_ROUTER_PORTS,
	IPC_MRD_ROUTERS,
	IPC_MEMBERS,
};

struct ipcmd {
	int   op;
	char *cmd;
	char *arg;
	char *help;
} cmds[] = {
	{ IPC_HELP,         "help", NULL, "This help text" },
	{ IPC_CHECK,        "check", NULL, "Check tooling availability" },
	{ IPC_VERSION,      "version", NULL, "Show daemon version" },
	{ IPC_IGMP_GRP,     "show groups", "[json]", "Show IGMP/MLD group memberships" },
	{ IPC_IGMP_IFACE,   "show interfaces", "[json]", "Show IGMP/MLD interface status" },
	{ IPC_MEMBERS,      "show members", "[json]", "Show group memberships learned per interface" },
	{ IPC_ROUTER_PORTS, "show router-ports", "[json]", "Show multicast router ports per bridge" },
	{ IPC_MRD_ROUTERS,  "show routers", "[json]", "Show multicast routers heard, RFC 4286" },
	{ IPC_STATUS,       "show status", "[json]", "Show daemon status (default)" },
	{ IPC_IGMP,         "show igmp", "[json]", "Show interfaces and group memberships" },
	{ IPC_MDB,          "show mdb", NULL, "Show multicast forwarding database" },
	{ IPC_COMPAT,       "show compat", "[detail]", "Show legacy output (test compat mode)" },
	{ IPC_IGMP,         "show", "[json]", NULL }, /* hidden default */
};

static int tool_exists(FILE *fp, const char *tool, int verbose)
{
	int exists = 0;
	char cmd[256];
	FILE *pp;

	snprintf(cmd, sizeof(cmd), "command -v %s", tool);
	pp = popen(cmd, "r");
	if (pp) {
		int ch = fgetc(pp);

		if (ch != EOF) {
			ungetc(ch, pp);
			if (verbose && fgets(cmd, sizeof(cmd), pp))
				fprintf(fp, "%s", cmd);
			exists = 1;
		}
		pclose(pp);
	}

	return exists;
}

static int check_deps(FILE *fp, int verbose)
{
	const char *tools[] = { "ip", "bridge", "jq" };
	int not_found = 0;

	for (size_t i = 0; i < NELEMS(tools); i++) {
		if (verbose)
			fprintf(fp, "Checking for %6s: ", tools[i]);
		if (tool_exists(fp, tools[i], verbose))
			continue;

		if (verbose)
			fprintf(fp, "FAIL!\n");
		not_found++;
	}

	if (verbose)
		fprintf(fp, "\nResult: ");

	if (not_found)
		fprintf(fp, "FAIL!  Not all tools found in $PATH: %s\n", getenv("PATH") ?: "");
	else if (verbose)
		fprintf(fp, "OK.\n");

	return not_found;
}

static size_t strip(char *cmd, size_t len)
{
	char *ptr = cmd + len;

	len = strspn(ptr, " \t\n");
	if (len > 0)
		ptr += len;

	len = strlen(ptr);
	memmove(cmd, ptr, len + 1);

	return len;
}

static void check_opts(char *cmd, size_t len)
{
	json = prefix = nested = 0; /* reset before each command */
	detail = 0;

	len = strip(cmd, len);
	while (len > 0) {
		if (!strncasecmp(cmd, "detail", len))
			detail = 1;
		else if (!strncasecmp(cmd, "json", len))
			json = 1;

		len = strip(cmd, len);
	}
}

static int ipc_read(int sd, char *cmd, ssize_t len)
{
	ssize_t num;

	while ((num = read(sd, cmd, len - 1)) == -1) {
		switch (errno) {
		case EAGAIN:
		case EINTR:
			continue;
		default:
			break;
		}
		return IPC_ERR;
	}
	if (num == 0)
		return IPC_OK;

	cmd[num] = 0;
	chomp(cmd);
//	dbg("IPC cmd: '%s'", cmd);

	for (size_t i = 0; i < NELEMS(cmds); i++) {
		struct ipcmd *c = &cmds[i];
		size_t clen = strlen(c->cmd);

		if (!strncasecmp(cmd, c->cmd, clen)) {
			check_opts(cmd, clen);
			return c->op;
		}
	}

	errno = EBADMSG;
	return IPC_ERR;
}

static int ipc_write(int sd, char *msg, size_t sz)
{
	ssize_t len;

//	dbg("IPC rpl: '%s'", msg);

	while ((len = send(sd, msg, sz, MSG_NOSIGNAL))) {
		if (-1 == len) {
			switch (errno) {
			case EINTR:
			case EAGAIN:
				continue;
			default:
				break;
			}
		}
		break;
	}

	if (len != (ssize_t)sz)
		return IPC_ERR;

	return 0;
}

static int ipc_close(int sd)
{
	return shutdown(sd, SHUT_RDWR) ||
		close(sd);
}

static int ipc_send(int sd, char *buf, size_t len, FILE *fp)
{
	while (fgets(buf, len, fp)) {
		if (!ipc_write(sd, buf, strlen(buf)))
			continue;

		warn("Failed communicating with client");
		return IPC_ERR;
	}

	return ipc_close(sd);
}

static void ipc_show(int sd, int (*cb)(FILE *), char *buf, size_t len)
{
	FILE *fp;

	fp = tempfile();
	if (!fp) {
		warn("Failed opening temporary file");
		return;
	}

	if (check_deps(fp, 0))
		goto fail;

	if (cb(fp))
		return;

fail:
	rewind(fp);
	ipc_send(sd, buf, len, fp);
	fclose(fp);
}

static int ipc_err(int sd, char *buf, size_t len)
{
	switch (errno) {
	case EBADMSG:
		snprintf(buf, len, "No such command, see 'help' for available commands.");
		break;

	case EINVAL:
		snprintf(buf, len, "Invalid argument.");
		break;

	default:
		snprintf(buf, len, "Unknown error: %s", strerror(errno));
		break;
	}

	return ipc_write(sd, buf, strlen(buf));
}

/* wrap simple functions that don't use >768 bytes for I/O */
static int ipc_wrap(int sd, int (*cb)(char *, size_t), char *buf, size_t len)
{
	if (cb(buf, len))
		return IPC_ERR;

	return ipc_write(sd, buf, strlen(buf));
}

static const char *ifstate(struct ifi *ifi)
{
	if (ifi->ifi_flags & IFIF_DOWN)
		return "Down";

	if (ifi->ifi_flags & IFIF_DISABLED)
		return "Disabled";

	if (ifi->ifi_flags & IFIF_PROXY_QUERIER)
		return "Proxy";

	return "Up";
}

static int show_status(FILE *fp)
{
	if (json) {
		int first = 1;

		if (!nested) {
			fprintf(fp, "{\n");
			prefix += 2;
		}

		jprinti(fp, "pid", getpid(), &first);
		jprinti(fp, "query-interval", igmp_query_interval, &first);
		jprinti(fp, "query-response-interval", igmp_response_interval, &first);
		jprinti(fp, "query-last-member-interval", igmp_last_member_interval, &first);
		jprinti(fp, "robustness", igmp_robustness, &first);
		jprinti(fp, "router-timeout", iface_router_timeout(NULL), &first);
		jprintb(fp, "router-alert", router_alert, &first);
		jprintb(fp, "topology-query", topology_query, &first);
		jprinti(fp, "mrd-interval", mrd_interval, &first);

		if (!nested) {
			prefix -= 2;
			fprintf(fp, "\n%*s}", prefix, "");
		}
	} else {
		if (detail)
			fprintf(fp, "Process ID              : %d\n", getpid());
		fprintf(fp, "Query Interval (default): %d sec\n", igmp_query_interval);
		if (detail) {
			fprintf(fp, "Query Response Interval : %d sec\n", igmp_response_interval);
			fprintf(fp, "Last Member Interval    : %d\n", igmp_last_member_interval);
			fprintf(fp, "Robustness Value        : %d\n", igmp_robustness);
		}
		fprintf(fp, "Router Timeout (default): %d sec\n", iface_router_timeout(NULL));
		if (detail) {
			fprintf(fp, "Router Alert            : %s\n", ENABLED(router_alert));
			fprintf(fp, "Topology Query          : %s\n", ENABLED(topology_query));
			fprintf(fp, "MRD Interval            : %d\n", mrd_interval);
		}
	}

	return 0;
}

static int show_igmp_iface(FILE *fp, int family)
{
	struct ifi *ifi;
	int first = 1;

	if (json) {
		fprintf(fp, "[\n");
		prefix += 2;
	} else
		fprintf(fp, "%-15s%4s  %-5s  %-27s  %8s  %8s  %7s  %3s  %3s=\n", "Interface", "VID",
			"Proto", "Querier", "State", "Interval", "Timeout", "MRD", "Ver");

	for (ifi = config_iface_iter(1); ifi; ifi = config_iface_iter(0)) {
		int interval = ifi->ifi_query_interval, rt_tmo = -1;
		int oqpi = iface_router_timeout(ifi);
		char timeout[10];
		int version;

		if (family != AF_UNSPEC && ifi->ifi_family != family)
			continue;

		if (!ifi->ifi_querier) {
			inet_addr_fmt(&ifi->ifi_inaddr, s1, sizeof(s1));
			snprintf(timeout, sizeof(timeout), "None");
		} else {
			time_t t;

			inet_addr_fmt(&ifi->ifi_querier->al_addr, s1, sizeof(s1));
			interval = ifi->ifi_querier->al_interval;
			t = time(NULL) - ifi->ifi_querier->al_ctime;
			rt_tmo = (int)((time_t)oqpi - t);
			snprintf(timeout, sizeof(timeout), "%d", rt_tmo);
		}

		version = iface_pv(ifi, ifi->ifi_compat);

		if (json) {
			const char *State = ifstate(ifi);
			char state[strlen(State) + 1];
			int once = 1;

			fprintf(fp, "%s%*s{\n", first ? "" : ",\n", prefix, "");
			prefix += 2;

			for (size_t i = 0; i <= strlen(State); i++)
				state[i] = tolower(State[i]);

			jprint(fp, "interface", ifi->ifi_name, &once);
			jprint(fp, "family", ifi->ifi_family == AF_INET6 ? "ipv6" : "ipv4", &once);
			if (ifi->ifi_vlan)
				jprinti(fp, "vid", ifi->ifi_vlan, &once);
			jprint(fp, "state", state, &once);
			jprint(fp, "querier", s1, &once);
			if (rt_tmo > -1)
				jprinti(fp, "timeout", rt_tmo, &once);
			jprinti(fp, "interval", interval, &once);
			jprinti(fp, "response-interval", iface_response_interval(ifi), &once);
			jprinti(fp, "last-member-interval", iface_last_member_interval(ifi), &once);
			jprinti(fp, "robustness", iface_robustness(ifi), &once);
			jprinti(fp, "router-timeout", oqpi, &once);
			jprintb(fp, "mrd", ifi->ifi_flags & IFIF_MRD, &once);
			jprinti(fp, "version", version, &once);

			prefix -= 2;
			fprintf(fp, "\n%*s}", prefix, "");
			first = 0;
		} else {
			char vlan[5] = { 0 };

			if (ifi->ifi_vlan)
				snprintf(vlan, sizeof(vlan), "%4d", ifi->ifi_vlan);
			fprintf(fp, "%-15s%4s  %-5s  %-27s  %8s  %8d  %7s  %3s  %3d\n", ifi->ifi_name,
				vlan, iface_proto(ifi), s1, ifstate(ifi), interval, timeout,
				ifi->ifi_flags & IFIF_MRD ? "on" : "off", version);
		}
	}

	if (json) {
		prefix -= 2;
		fprintf(fp, "\n%*s]", prefix, "");
	}

	return 0;
}

static int show_igmp_ifaces(FILE *fp)
{
	return show_igmp_iface(fp, AF_UNSPEC);
}

static int show_mrd_routers(FILE *fp)
{
	time_t now = time(NULL);
	struct ifi *ifi;
	int first = 1;

	if (json) {
		fprintf(fp, "[\n");
		prefix += 2;
	} else
		fprintf(fp, "%-15s%4s  %-5s  %-27s  %8s  %5s  %3s  %7s=\n", "Interface", "VID",
			"Proto", "Router", "Interval", "Query", "QRV", "Expires");

	for (ifi = config_iface_iter(1); ifi; ifi = config_iface_iter(0)) {
		struct mrd_router *r;

		TAILQ_FOREACH(r, &ifi->ifi_mrd_routers, link) {
			int expires = (int)(r->expires - now);

			if (expires <= 0)
				continue;
			inet_addr_fmt(&r->addr, s1, sizeof(s1));
			if (json) {
				int once = 1;

				fprintf(fp, "%s%*s{\n", first ? "" : ",\n", prefix, "");
				prefix += 2;
				jprint(fp, "interface", ifi->ifi_name, &once);
				jprint(fp, "family", ifi->ifi_family == AF_INET6 ? "ipv6" : "ipv4", &once);
				if (ifi->ifi_vlan)
					jprinti(fp, "vid", ifi->ifi_vlan, &once);
				jprint(fp, "router", s1, &once);
				jprinti(fp, "interval", r->interval, &once);
				jprinti(fp, "query-interval", r->qqi, &once);
				jprinti(fp, "robustness", r->qrv, &once);
				jprinti(fp, "expires", expires, &once);
				prefix -= 2;
				fprintf(fp, "\n%*s}", prefix, "");
			} else {
				char vlan[5] = { 0 };

				if (ifi->ifi_vlan)
					snprintf(vlan, sizeof(vlan), "%4d", ifi->ifi_vlan);
				fprintf(fp, "%-15s%4s  %-5s  %-27s  %8d  %5d  %3d  %7d\n", ifi->ifi_name,
					vlan, iface_proto(ifi), s1, r->interval, r->qqi, r->qrv, expires);
			}
			first = 0;
		}
	}

	if (json) {
		prefix -= 2;
		fprintf(fp, "\n%*s]", prefix, "");
	}

	return 0;
}

static int show_members(FILE *fp)
{
	time_t now = time(NULL);
	struct ifi *ifi;
	int first = 1;

	if (json) {
		fprintf(fp, "[\n");
		prefix += 2;
	} else
		fprintf(fp, "%-15s%4s  %-5s  %-27s  %-27s  %3s  %7s  %7s=\n", "Interface", "VID",
			"Proto", "Group", "Reporter", "Ver", "Uptime", "Timeout");

	for (ifi = config_iface_iter(1); ifi; ifi = config_iface_iter(0)) {
		struct listaddr *g;

		TAILQ_FOREACH(g, &ifi->ifi_groups, al_link) {
			int is_static = g->al_flags & NBRF_STATIC_GROUP;
			int timeout = g->al_expires > now ? (int)(g->al_expires - now) : 0;
			int uptime = (int)(now - g->al_ctime);
			int version = iface_pv(ifi, g->al_pv);

			inet_addr_fmt(&g->al_addr, s1, sizeof(s1));
			inet_addr_fmt(&g->al_reporter, s2, sizeof(s2));
			if (json) {
				int once = 1;

				fprintf(fp, "%s%*s{\n", first ? "" : ",\n", prefix, "");
				prefix += 2;
				jprint(fp, "interface", ifi->ifi_name, &once);
				jprint(fp, "family", ifi->ifi_family == AF_INET6 ? "ipv6" : "ipv4", &once);
				if (ifi->ifi_vlan)
					jprinti(fp, "vid", ifi->ifi_vlan, &once);
				jprint(fp, "group", s1, &once);
				jprintb(fp, "static", is_static, &once);
				if (!is_static) {
					jprint(fp, "last-reporter", s2, &once);
					jprinti(fp, "timeout", timeout, &once);
				}
				jprinti(fp, "uptime", uptime, &once);
				jprinti(fp, "version", version, &once);
				prefix -= 2;
				fprintf(fp, "\n%*s}", prefix, "");
			} else {
				char vlan[5] = { 0 }, tmo[10] = "None";

				if (ifi->ifi_vlan)
					snprintf(vlan, sizeof(vlan), "%4d", ifi->ifi_vlan);
				if (!is_static)
					snprintf(tmo, sizeof(tmo), "%d", timeout);
				fprintf(fp, "%-15s%4s  %-5s  %-27s  %-27s  %3d  %7d  %7s\n", ifi->ifi_name, vlan,
					iface_proto(ifi), s1, is_static ? "static" : s2, version, uptime, tmo);
			}
			first = 0;
		}
	}

	if (json) {
		prefix -= 2;
		fprintf(fp, "\n%*s]", prefix, "");
	}

	return 0;
}

static int show_igmp(FILE *fp)
{
	int rc = 0;

	if (json) {
		fprintf(fp, "{\n");
		prefix += 2;
	} else
		fprintf(fp, "Multicast Overview=\n");

	nested = 1;
	show_status(fp);

	if (json) {
		fprintf(fp, ",\n%*s\"fast-leave-ports\": [", prefix, "");
		bridge_prop(fp, NULL, "fastleave");
		fprintf(fp, " ],\n");

		fprintf(fp, "%*s\"multicast-router-ports\": [", prefix, "");
		bridge_router_ports_all(fp);
		fprintf(fp, "\n%*s],\n", prefix, "");

		fprintf(fp, "%*s\"multicast-flood-ports\": [", prefix, "");
		bridge_prop(fp, NULL, "mcast_flood");
		fprintf(fp, " ]");
	} else {
		fprintf(fp, "%-23s :", "Fast Leave Ports"); bridge_prop(fp, NULL, "fastleave");
		fprintf(fp, "%-23s :", "Router Ports");     bridge_router_ports(fp, NULL);
		fprintf(fp, "%-23s :", "Flood Ports");      bridge_prop(fp, NULL, "mcast_flood");
		fprintf(fp, "\n");
	}

	if (json) {
		fprintf(fp, ",\n%*s\"multicast-queriers\": ", prefix, "");
		rc += show_igmp_iface(fp, AF_INET);
		fprintf(fp, ",\n%*s\"mld-queriers\": ", prefix, "");
		rc += show_igmp_iface(fp, AF_INET6);
	} else {
		rc += show_igmp_iface(fp, AF_UNSPEC);
		fprintf(fp, "\n");
	}

	if (json)
		fprintf(fp, ",\n%*s\"multicast-groups\": ", prefix, "");
	rc += show_bridge_groups(fp);

	if (json) {
		prefix -= 2;
		fprintf(fp, "}\n");
	}

	return rc;
}

/*
 * Silly wrapper around `bridge mdb show` to list group memberships in a
 * slightly different manner -- closer to "show fdb" in WeOS
 */
static int show_mdb(FILE *fp)
{
	const int devw = 6;	/* XXX: calculate width dynamically */
	char buf[256];
	FILE *pp;

	pp = popen("bridge mdb show", "r");
	if (!pp) {
		fprintf(fp, "Failed querying bridge for MDB entries: %s\n", strerror(errno));
		return 1;
	}

	fprintf(fp, "%-28s %4s %-*s %s=\n", "Group", "VLAN", devw, "Bridge", "Port(s)");
	while (fgets(buf, sizeof(buf), pp)) {
		char flags[16];
		char port[16];
		char dev[16];
		char grp[64];
		int vid, num;

		num = sscanf(buf, "dev %15s port %15s grp %63s %15s vid %d", dev, port, grp, flags, &vid);
		if (num < 5)
			fprintf(fp, "%-28s %4s %-*s %s\n", grp, "", devw, dev, port);
		else
			fprintf(fp, "%-28s %4d %-*s %s\n", grp, vid, devw, dev, port);
	}

	return pclose(pp);
}

static int show_router_ports(FILE *fp)
{
	const char *cmd = "ip -j link show type bridge | jq -r '.[].ifname'";
	char buf[IFNAMSIZ + 2];
	int first = 1;
	FILE *pp;

	if (json) {
		fprintf(fp, "[\n");
		prefix += 2;
	} else
		fprintf(fp, "%-15s : %s=\n", "Bridge", "Router Port(s)");

	pp = popen(cmd, "r");
	if (!pp)
		goto done;

	while (fgets(buf, sizeof(buf), pp)) {
		char brname[IFNAMSIZ];
		int once = 1;

		if (!chomp(buf) || !buf[0])
			continue;

		strlcpy(brname, buf, sizeof(brname));

		if (json) {
			fprintf(fp, "%s%*s{\n", first ? "" : ",\n", prefix, "");
			prefix += 2;
			jprint(fp, "bridge", brname, &once);
			fprintf(fp, ",\n%*s\"ports\": [", prefix, "");
			bridge_router_ports(fp, brname);
			fprintf(fp, " ]");
			prefix -= 2;
			fprintf(fp, "\n%*s}", prefix, "");
		} else {
			fprintf(fp, "%-15s :", brname);
			bridge_router_ports(fp, brname);
		}
		first = 0;
	}
	pclose(pp);

done:
	if (json) {
		prefix -= 2;
		fprintf(fp, "\n%*s]\n", prefix, "");
	}

	return 0;
}

static int show_version(char *buf, size_t len)
{
	snprintf(buf, len, "%s\n", versionstring);
	return 0;
}

static int ipc_deps(int sd, char *buf, size_t len)
{
	FILE *fp;

	fp = tempfile();
	if (!fp) {
		snprintf(buf, len, "Failed opening temporary file\n");
		return 0;
	}

	check_deps(fp, 1);	/* ignore return value here */

	rewind(fp);
	while (fgets(buf, len, fp)) {
		if (!ipc_write(sd, buf, strlen(buf)))
			continue;

		warn("Failed communicating with client");
	}

	fclose(fp);

	return 0;
}

static void ipc_help(int sd, char *buf, size_t len)
{
	FILE *fp;

	fp = tempfile();
	if (!fp) {
		int sz;

		sz = snprintf(buf, len, "Cannot create tempfile: %s", strerror(errno));
		if (ipc_write(sd, buf, sz))
			warn("Client closed connection");
		return;
	}

	for (size_t i = 0; i < NELEMS(cmds); i++) {
		struct ipcmd *c = &cmds[i];
		char tmp[50];

		snprintf(tmp, sizeof(tmp), "%s%s%s", c->cmd, c->arg ? " " : "", c->arg ?: "");
		fprintf(fp, "%s\t%s\n", tmp, c->help ? c->help : "");
	}
	rewind(fp);

	while (fgets(buf, len, fp)) {
		if (!ipc_write(sd, buf, strlen(buf)))
			continue;

		warn("Failed communicating with client");
	}

	fclose(fp);
}

static void ipc_handle(int sd, void *arg)
{
	char cmd[768] = { 0 };
	int client;
	int rc = 0;

	client = accept(sd, NULL, NULL);
	if (client < 0)
		return;

	switch (ipc_read(client, cmd, sizeof(cmd))) {
	case IPC_HELP:
		ipc_help(client, cmd, sizeof(cmd));
		break;

	case IPC_CHECK:
		ipc_deps(client, cmd, sizeof(cmd));
		break;

	case IPC_VERSION:
		ipc_wrap(client, show_version, cmd, sizeof(cmd));
		break;

	case IPC_IGMP_GRP:
		ipc_show(client, show_bridge_groups, cmd, sizeof(cmd));
		break;

	case IPC_IGMP_IFACE:
		ipc_show(client, show_igmp_ifaces, cmd, sizeof(cmd));
		break;

	case IPC_IGMP:
		ipc_show(client, show_igmp, cmd, sizeof(cmd));
		break;

	case IPC_MDB:
		ipc_show(client, show_mdb, cmd, sizeof(cmd));
		break;

	case IPC_ROUTER_PORTS:
		ipc_show(client, show_router_ports, cmd, sizeof(cmd));
		break;

	case IPC_MRD_ROUTERS:
		ipc_show(client, show_mrd_routers, cmd, sizeof(cmd));
		break;

	case IPC_MEMBERS:
		ipc_show(client, show_members, cmd, sizeof(cmd));
		break;

	case IPC_COMPAT:
		ipc_show(client, show_bridge_compat, cmd, sizeof(cmd));
		break;

	case IPC_STATUS:
		ipc_show(client, show_status, cmd, sizeof(cmd));
		break;

	case IPC_OK:
		/* client ping, ignore */
		break;

	case IPC_ERR:
		rc = errno;	/* for ipc_err(), past warn() */
		warn("Failed reading command from client");
		errno = rc;
		rc = IPC_ERR;
		break;

	default:
		warnx("Invalid IPC command: %s", cmd);
		break;
	}

	if (rc == IPC_ERR)
		ipc_err(client, cmd, sizeof(cmd));

	ipc_close(client);
}


void ipc_init(char *sockfile)
{
	struct group *grp;
	int uid, gid = 0;
	mode_t oldmask;
	socklen_t len;
	int sd;

	sd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (sd < 0) {
		err("failed creating IPC socket");
		exit(EX_OSERR);
	}

	/* Portable SOCK_NONBLOCK replacement, ignore any error. */
	(void)fcntl(sd, F_SETFD, fcntl(sd, F_GETFD) | O_NONBLOCK);

#ifdef HAVE_SOCKADDR_UN_SUN_LEN
	sun.sun_len = 0;	/* <- correct length is set by the OS */
#endif
	sun.sun_family = AF_UNIX;
	if (sockfile)
		strlcpy(sun.sun_path, sockfile, sizeof(sun.sun_path));
	else
		snprintf(sun.sun_path, sizeof(sun.sun_path), _PATH_MCD_SOCK, ident);

	uid = geteuid();
	if ((grp = getgrnam(DEFGROUP)) == NULL)
		warn("failed getting group %s gid", DEFGROUP);
	else
		gid = grp->gr_gid;

	unlink(sun.sun_path);
	oldmask = umask(0117);

	dbg("binding IPC socket to %s", sun.sun_path);
	len = offsetof(struct sockaddr_un, sun_path) + strlen(sun.sun_path);
	if (bind(sd, (struct sockaddr *)&sun, len) < 0 || listen(sd, 1)) {
		warn("failed binding IPC socket, client disabled");
		close(sd);
		return;
	}

	if (chown(sun.sun_path, uid, gid))
		warn("failed setting group %s on %s", DEFGROUP, sun.sun_path);

	umask(oldmask);

	ipc_sockid = pev_sock_add(sd, ipc_handle, NULL);
	if (ipc_sockid == -1)
		errx("failed registering IPC handler");

	ipc_socket = sd;
}

void ipc_exit(void)
{
	if (ipc_sockid > 0)
		pev_sock_del(ipc_sockid);
	if (ipc_socket > -1)
		close(ipc_socket);

	unlink(sun.sun_path);
	ipc_socket = -1;
	ipc_sockid = 0;
}

/**
 * Local Variables:
 *  indent-tabs-mode: t
 *  c-file-style: "linux"
 * End:
 */
