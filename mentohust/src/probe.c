#define _GNU_SOURCE
#include "probe.h"
#include "runtime_cfg.h"
#include "myfunc.h"
#include "mylog.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

extern char nic[];
extern u_int32_t pingHost;

static ProbeSnapshot g_snap = { PROBE_RES_OK, -1, "", "", 0 };

void probe_get_snapshot(ProbeSnapshot *out)
{
	if (out)
		*out = g_snap;
}

static void bind_to_wan(int sock)
{
#ifdef SO_BINDTODEVICE
	if (g_rt.probe_bind_nic && rt_validate_nic(nic))
		setsockopt(sock, SOL_SOCKET, SO_BINDTODEVICE, nic, (socklen_t)(strlen(nic) + 1));
#else
	(void)sock;
#endif
}

static int tcp_probe_one(const char *host_ip, uint16_t port, int timeout_ms, int *rtt_ms)
{
	int sock, flags, rc, so_err = 0;
	struct sockaddr_in addr;
	struct pollfd pfd;
	socklen_t slen = sizeof(so_err);
	unsigned long long t0 = rt_mono_ms();

	sock = socket(AF_INET, SOCK_STREAM, 0);
	if (sock < 0)
		return PROBE_RES_FAIL;
	bind_to_wan(sock);

	flags = fcntl(sock, F_GETFL, 0);
	if (flags >= 0)
		fcntl(sock, F_SETFL, flags | O_NONBLOCK);

	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_port = htons(port);
	if (inet_pton(AF_INET, host_ip, &addr.sin_addr) != 1) {
		close(sock);
		return PROBE_RES_FAIL;
	}

	rc = connect(sock, (struct sockaddr *)&addr, sizeof(addr));
	if (rc == 0) {
		close(sock);
		if (rtt_ms) *rtt_ms = (int)(rt_mono_ms() - t0);
		return PROBE_RES_OK;
	}
	if (errno != EINPROGRESS) {
		close(sock);
		return PROBE_RES_FAIL;
	}

	pfd.fd = sock;
	pfd.events = POLLOUT;
	pfd.revents = 0;
	rc = poll(&pfd, 1, timeout_ms);
	if (rc > 0 && getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0) {
		close(sock);
		if (rtt_ms) *rtt_ms = (int)(rt_mono_ms() - t0);
		return PROBE_RES_OK;
	}
	close(sock);
	return PROBE_RES_FAIL;
}

static int http204_probe_one(const char *url, int timeout_ms, int *rtt_ms, int *http_code_out,
                             char *location_out, size_t location_sz)
{
	char host[128] = "", path[192] = "/";
	int port = 80, sock, flags, rc, so_err = 0, http_code = 0;
	const char *p, *slash, *colon;
	struct sockaddr_in addr;
	socklen_t slen = sizeof(so_err);
	struct pollfd pfd;
	char req[512], resp[1024];
	ssize_t n;
	unsigned long long t0 = rt_mono_ms();

	if (http_code_out) *http_code_out = 0;
	if (location_out && location_sz > 0) location_out[0] = '\0';
	if (strncmp(url, "http://", 7) != 0)
		return PROBE_RES_FAIL;
	p = url + 7;
	slash = strchr(p, '/');
	if (slash) {
		size_t hlen = (size_t)(slash - p);
		if (hlen >= sizeof(host)) hlen = sizeof(host) - 1;
		memcpy(host, p, hlen);
		host[hlen] = '\0';
		rt_copy_str(path, sizeof(path), slash);
	} else {
		rt_copy_str(host, sizeof(host), p);
	}
	colon = strchr(host, ':');
	if (colon) {
		port = atoi(colon + 1);
		if (port <= 0 || port > 65535) port = 80;
		host[colon - host] = '\0';
	}
	if (!host[0])
		return PROBE_RES_FAIL;

	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_port = htons((uint16_t)port);
	if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
		struct addrinfo hints, *res = NULL;
		memset(&hints, 0, sizeof(hints));
		hints.ai_family = AF_INET;
		hints.ai_socktype = SOCK_STREAM;
		if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res)
			return PROBE_RES_FAIL;
		addr.sin_addr = ((struct sockaddr_in *)res->ai_addr)->sin_addr;
		freeaddrinfo(res);
	}

	sock = socket(AF_INET, SOCK_STREAM, 0);
	if (sock < 0)
		return PROBE_RES_FAIL;
	bind_to_wan(sock);

	flags = fcntl(sock, F_GETFL, 0);
	if (flags >= 0)
		fcntl(sock, F_SETFL, flags | O_NONBLOCK);

	rc = connect(sock, (struct sockaddr *)&addr, sizeof(addr));
	if (rc != 0 && errno != EINPROGRESS) {
		close(sock);
		return PROBE_RES_FAIL;
	}
	if (rc != 0) {
		pfd.fd = sock;
		pfd.events = POLLOUT;
		pfd.revents = 0;
		rc = poll(&pfd, 1, timeout_ms);
		if (rc <= 0 || getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
			close(sock);
			return PROBE_RES_FAIL;
		}
	}

	snprintf(req, sizeof(req),
		"GET %s HTTP/1.1\r\n"
		"Host: %s\r\n"
		"User-Agent: MentoHUST-Probe/0.4\r\n"
		"Cache-Control: no-cache\r\n"
		"Connection: close\r\n\r\n",
		path, host);
	if (send(sock, req, strlen(req), MSG_NOSIGNAL) <= 0) {
		close(sock);
		return PROBE_RES_FAIL;
	}

	pfd.fd = sock;
	pfd.events = POLLIN;
	pfd.revents = 0;
	if (poll(&pfd, 1, timeout_ms) <= 0) {
		close(sock);
		return PROBE_RES_FAIL;
	}
	n = recv(sock, resp, sizeof(resp) - 1, 0);
	close(sock);
	if (n <= 0)
		return PROBE_RES_FAIL;
	resp[n] = '\0';

	if (sscanf(resp, "HTTP/%*d.%*d %d", &http_code) != 1)
		return PROBE_RES_FAIL;
	if (http_code_out) *http_code_out = http_code;
	if (rtt_ms) *rtt_ms = (int)(rt_mono_ms() - t0);

	if (http_code == 204)
		return PROBE_RES_OK;
	if (http_code == 200 || http_code == 301 || http_code == 302 ||
	    http_code == 303 || http_code == 307 || http_code == 308) {
		if (location_out && location_sz > 0) {
			const char *loc = strcasestr(resp, "\nLocation:");
			if (loc) {
				const char *eol;
				size_t len;
				loc += 10;
				while (*loc == ' ' || *loc == '\t')
					loc++;
				eol = loc;
				while (*eol && *eol != '\r' && *eol != '\n')
					eol++;
				len = (size_t)(eol - loc);
				if (len >= location_sz)
					len = location_sz - 1;
				memcpy(location_out, loc, len);
				location_out[len] = '\0';
			}
		}
		return PROBE_RES_PORTAL;
	}
	return PROBE_RES_FAIL;
}

static uint16_t icmp_cksum(const uint16_t *addr, int len)
{
	uint32_t sum = 0;
	while (len > 1) {
		sum += *addr++;
		len -= 2;
	}
	if (len == 1)
		sum += *(const u_char *)addr;
	sum = (sum >> 16) + (sum & 0xFFFF);
	sum += (sum >> 16);
	return (uint16_t)(~sum);
}

static int icmp_probe_one(u_int32_t target_ip, int *rtt_ms)
{
	static uint16_t seq = 0;
	int sock, t;
	struct sockaddr_in dest, from;
	struct pollfd pfd;
	u_char pkt[64], rbuf[256];
	uint16_t pid = (uint16_t)(getpid() & 0xFFFF);

	if (target_ip == 0)
		return PROBE_RES_FAIL;
	sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
	if (sock < 0) {
		mh_log(MH_LOG_WARN, "ICMP 探测套接字创建失败: %s", strerror(errno));
		return PROBE_RES_FAIL;
	}
	bind_to_wan(sock);

	memset(&dest, 0, sizeof(dest));
	dest.sin_family = AF_INET;
	dest.sin_addr.s_addr = target_ip;
	pfd.fd = sock;
	pfd.events = POLLIN;

	for (t = 1; t <= 2; t++) {
		unsigned long long t0 = rt_mono_ms();
		memset(pkt, 0, sizeof(pkt));
		pkt[0] = 8;
		*(uint16_t *)(pkt + 4) = htons(pid);
		*(uint16_t *)(pkt + 6) = htons(++seq);
		memcpy(pkt + 8, "MentoHUST-Probe", 15);
		*(uint16_t *)(pkt + 2) = icmp_cksum((const uint16_t *)pkt, sizeof(pkt));

		if (sendto(sock, pkt, sizeof(pkt), 0, (struct sockaddr *)&dest, sizeof(dest)) >= 0) {
			if (poll(&pfd, 1, 1500) > 0) {
				socklen_t flen = sizeof(from);
				ssize_t n = recvfrom(sock, rbuf, sizeof(rbuf), 0, (struct sockaddr *)&from, &flen);
				if (n >= 28) {
					int ihl = (rbuf[0] & 0x0F) * 4;
					if (n >= ihl + 8 && rbuf[ihl] == 0 && *(uint16_t *)(rbuf + ihl + 4) == htons(pid)) {
						close(sock);
						if (rtt_ms) *rtt_ms = (int)(rt_mono_ms() - t0);
						return PROBE_RES_OK;
					}
				}
			}
		}
	}
	close(sock);
	return PROBE_RES_FAIL;
}

int probe_check_online(void)
{
	int mode = g_rt.probe_mode;
	int rtt = -1, res = PROBE_RES_FAIL;
	char copy[512], *targets[MAX_PROBE_TARGETS];
	int ntargets = 0, i;
	char *saveptr = NULL, *tok;

	if (!g_rt.probe_mode_explicit && pingHost != 0)
		mode = PROBE_MODE_ICMP;
	g_snap.last_time = time(NULL);

	if (mode == PROBE_MODE_OFF) {
		g_snap.last_result = PROBE_RES_OK;
		g_snap.last_rtt_ms = 0;
		snprintf(g_snap.last_target, sizeof(g_snap.last_target), "disabled");
		return PROBE_RES_OK;
	}

	if (mode == PROBE_MODE_ICMP) {
		u_int32_t tip = pingHost ? pingHost : inet_addr("223.6.6.6");
		res = icmp_probe_one(tip, &rtt);
		g_snap.last_result = res;
		g_snap.last_rtt_ms = rtt;
		snprintf(g_snap.last_target, sizeof(g_snap.last_target), "icmp://%s", formatIP(tip));
		return res;
	}

	snprintf(copy, sizeof(copy), "%s", g_rt.probe_targets_raw);
	for (tok = strtok_r(copy, ", \t\r\n", &saveptr); tok && ntargets < MAX_PROBE_TARGETS;
	     tok = strtok_r(NULL, ", \t\r\n", &saveptr)) {
		if (tok[0] != '\0')
			targets[ntargets++] = tok;
	}

	if (mode == PROBE_MODE_AUTO || mode == PROBE_MODE_HTTP204) {
		int saw_portal = 0, portal_code = 0;
		char portal_target[160] = "";
		char portal_loc[256] = "";
		for (i = 0; i < ntargets; i++) {
			int code = 0, r;
			char loc[256] = "";
			if (strncmp(targets[i], "http://", 7) != 0)
				continue;
			r = http204_probe_one(targets[i], 2000, &rtt, &code, loc, sizeof(loc));
			if (r == PROBE_RES_OK) {
				g_snap.last_result = PROBE_RES_OK;
				g_snap.last_rtt_ms = rtt;
				g_snap.portal_url[0] = '\0';
				snprintf(g_snap.last_target, sizeof(g_snap.last_target), "%s", targets[i]);
				return PROBE_RES_OK;
			}
			if (r == PROBE_RES_PORTAL) {
				saw_portal = 1;
				portal_code = code;
				rt_copy_str(portal_target, sizeof(portal_target), targets[i]);
				if (loc[0])
					rt_copy_str(portal_loc, sizeof(portal_loc), loc);
			}
		}
		if (saw_portal) {
			mh_log(MH_LOG_WARN, "检测到 HTTP Captive Portal 劫持 (%s 返回 HTTP %d%s%s)，判定已掉线",
				portal_target, portal_code, portal_loc[0] ? " -> " : "", portal_loc);
			g_snap.last_result = PROBE_RES_PORTAL;
			g_snap.last_rtt_ms = rtt;
			rt_copy_str(g_snap.portal_url, sizeof(g_snap.portal_url), portal_loc);
			snprintf(g_snap.last_target, sizeof(g_snap.last_target), "%.140s (HTTP %d)", portal_target, portal_code);
			return PROBE_RES_PORTAL;
		}
		if (mode == PROBE_MODE_HTTP204) {
			g_snap.last_result = PROBE_RES_FAIL;
			g_snap.last_rtt_ms = -1;
			g_snap.portal_url[0] = '\0';
			snprintf(g_snap.last_target, sizeof(g_snap.last_target), "http204-all-failed");
			return PROBE_RES_FAIL;
		}
	}

	if (mode == PROBE_MODE_AUTO || mode == PROBE_MODE_TCP) {
		for (i = 0; i < ntargets; i++) {
			char ipbuf[64];
			const char *colon;
			int port = 443;
			if (strncmp(targets[i], "http://", 7) == 0 || strncmp(targets[i], "https://", 8) == 0)
				continue;
			colon = strchr(targets[i], ':');
			if (colon) {
				size_t l = (size_t)(colon - targets[i]);
				if (l >= sizeof(ipbuf)) l = sizeof(ipbuf) - 1;
				memcpy(ipbuf, targets[i], l);
				ipbuf[l] = '\0';
				port = atoi(colon + 1);
				if (port <= 0 || port > 65535) port = 443;
			} else {
				rt_copy_str(ipbuf, sizeof(ipbuf), targets[i]);
			}
			if (tcp_probe_one(ipbuf, (uint16_t)port, 2000, &rtt) == PROBE_RES_OK) {
				g_snap.last_result = PROBE_RES_OK;
				g_snap.last_rtt_ms = rtt;
				snprintf(g_snap.last_target, sizeof(g_snap.last_target), "tcp://%s:%d", ipbuf, port);
				return PROBE_RES_OK;
			}
		}
	}

	g_snap.last_result = PROBE_RES_FAIL;
	g_snap.last_rtt_ms = -1;
	snprintf(g_snap.last_target, sizeof(g_snap.last_target), "all-failed");
	return PROBE_RES_FAIL;
}
