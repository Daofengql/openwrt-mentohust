#define _GNU_SOURCE
#include "mtu_probe.h"
#include "runtime_cfg.h"

#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#define MTU_MIN 1280
#define MTU_MAX 1500

static uint16_t mtu_icmp_cksum(const uint16_t *addr, int len)
{
	uint32_t sum = 0;
	while (len > 1) {
		sum += *addr++;
		len -= 2;
	}
	if (len == 1)
		sum += *(const unsigned char *)addr;
	sum = (sum >> 16) + (sum & 0xFFFF);
	sum += (sum >> 16);
	return (uint16_t)(~sum);
}

static int get_if_mtu(const char *ifname)
{
	int s;
	struct ifreq ifr;
	if (!rt_validate_nic(ifname))
		return -1;
	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s < 0)
		return -1;
	memset(&ifr, 0, sizeof(ifr));
	rt_copy_str(ifr.ifr_name, sizeof(ifr.ifr_name), ifname);
	if (ioctl(s, SIOCGIFMTU, &ifr) < 0) {
		close(s);
		return -1;
	}
	close(s);
	return ifr.ifr_mtu;
}

static int resolve_ipv4(const char *host, struct in_addr *out)
{
	struct addrinfo hints, *res = NULL;
	if (!host || !host[0])
		return -1;
	if (inet_pton(AF_INET, host, out) == 1)
		return 0;
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_DGRAM;
	if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res)
		return -1;
	*out = ((struct sockaddr_in *)res->ai_addr)->sin_addr;
	freeaddrinfo(res);
	return 0;
}

/* Returns: 0 = passed without frag, -2 = too big (EMSGSIZE or ICMP Frag Needed), -1 = timeout/err */
static int probe_mtu_size(int sock, struct in_addr dst_ip, int mtu, uint16_t *seq_io, int *hint_mtu)
{
	int icmp_len = mtu - 20; /* IPv4 header = 20 bytes */
	unsigned char pkt[MTU_MAX];
	unsigned char rbuf[2048];
	struct sockaddr_in dest, from;
	struct pollfd pfd;
	uint16_t pid = (uint16_t)(getpid() & 0xFFFF);
	int attempt;

	if (icmp_len < 16 || icmp_len > (int)sizeof(pkt))
		return -2;

	memset(&dest, 0, sizeof(dest));
	dest.sin_family = AF_INET;
	dest.sin_addr = dst_ip;

	for (attempt = 0; attempt < 2; attempt++) {
		uint16_t cur_seq = ++(*seq_io);
		unsigned long long deadline;

		memset(pkt, 0x4D, (size_t)icmp_len);
		pkt[0] = 8; /* Echo Request */
		pkt[1] = 0;
		pkt[2] = 0;
		pkt[3] = 0;
		*(uint16_t *)(pkt + 4) = htons(pid);
		*(uint16_t *)(pkt + 6) = htons(cur_seq);
		*(uint16_t *)(pkt + 2) = mtu_icmp_cksum((const uint16_t *)pkt, icmp_len);

		if (sendto(sock, pkt, (size_t)icmp_len, 0, (struct sockaddr *)&dest, sizeof(dest)) < 0) {
			if (errno == EMSGSIZE)
				return -2;
			return -1;
		}

		deadline = rt_mono_ms() + 650ULL;
		while (1) {
			unsigned long long now = rt_mono_ms();
			int rem = (now < deadline) ? (int)(deadline - now) : 0;
			int rc;
			socklen_t flen = sizeof(from);
			ssize_t n;
			int ihl;

			if (rem <= 0)
				break;
			pfd.fd = sock;
			pfd.events = POLLIN;
			pfd.revents = 0;
			rc = poll(&pfd, 1, rem);
			if (rc <= 0)
				break;
			n = recvfrom(sock, rbuf, sizeof(rbuf), 0, (struct sockaddr *)&from, &flen);
			if (n < 28)
				continue;
			ihl = (rbuf[0] & 0x0F) * 4;
			if (n < ihl + 8)
				continue;

			/* Echo Reply matching our pid & seq */
			if (rbuf[ihl] == 0 && rbuf[ihl + 1] == 0 &&
			    *(uint16_t *)(rbuf + ihl + 4) == htons(pid) &&
			    *(uint16_t *)(rbuf + ihl + 6) == htons(cur_seq)) {
				return 0;
			}

			/* ICMP Destination Unreachable / Fragmentation Needed (Type 3, Code 4) */
			if (rbuf[ihl] == 3 && rbuf[ihl + 1] == 4) {
				int nh_mtu = (int)ntohs(*(uint16_t *)(rbuf + ihl + 6));
				if (hint_mtu && nh_mtu >= MTU_MIN && nh_mtu < mtu)
					*hint_mtu = nh_mtu;
				return -2;
			}
		}
	}
	return -1;
}

int mtu_probe_cli(const char *ifname, const char *host_opt)
{
	const char *candidates[4];
	int ncand = 0, i;
	int sock;
	int cur_mtu = -1;
	uint16_t seq = 0;
	struct in_addr dst_ip;
	const char *chosen_host = NULL;
	unsigned long long t0 = rt_mono_ms();
	int lo = MTU_MIN, hi = MTU_MAX, best = -1, hint = 0, r;

	if (ifname && ifname[0]) {
		if (!rt_validate_nic(ifname)) {
			printf("{\"ok\":false,\"error\":\"invalid_nic\"}\n");
			return 1;
		}
		cur_mtu = get_if_mtu(ifname);
	}

	if (host_opt && host_opt[0] && strcmp(host_opt, "0.0.0.0") != 0)
		candidates[ncand++] = host_opt;
	candidates[ncand++] = "223.6.6.6";
	candidates[ncand++] = "1.12.12.12";
	candidates[ncand++] = "120.53.53.53";

	sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
	if (sock < 0) {
		printf("{\"ok\":false,\"error\":\"raw_socket_failed\",\"errno\":%d}\n", errno);
		return 1;
	}
#ifdef IP_MTU_DISCOVER
	{
		int pmtu_val = IP_PMTUDISC_DO;
		setsockopt(sock, IPPROTO_IP, IP_MTU_DISCOVER, &pmtu_val, sizeof(pmtu_val));
	}
#endif
#ifdef SO_BINDTODEVICE
	if (ifname && ifname[0])
		setsockopt(sock, SOL_SOCKET, SO_BINDTODEVICE, ifname, (socklen_t)(strlen(ifname) + 1));
#endif

	/* Step 1: Verify baseline MTU_MIN is reachable on first responding host */
	for (i = 0; i < ncand; i++) {
		if (resolve_ipv4(candidates[i], &dst_ip) != 0)
			continue;
		if (probe_mtu_size(sock, dst_ip, MTU_MIN, &seq, NULL) == 0) {
			chosen_host = candidates[i];
			best = MTU_MIN;
			break;
		}
	}

	if (!chosen_host) {
		close(sock);
		printf("{\"ok\":false,\"error\":\"icmp_unreachable\",\"current_mtu\":%d,\"ms\":%llu}\n",
			cur_mtu, (unsigned long long)(rt_mono_ms() - t0));
		return 1;
	}

	/* Cap search upper bound at current NIC MTU if known and within [MTU_MIN, MTU_MAX] */
	if (cur_mtu >= MTU_MIN && cur_mtu < hi)
		hi = cur_mtu;

	/* Step 2: Fast path check upper bound (usually 1500) */
	r = probe_mtu_size(sock, dst_ip, hi, &seq, &hint);
	if (r == 0) {
		best = hi;
	} else {
		/* RFC 1191 fast convergence if gateway reported Next-Hop MTU */
		if (hint >= MTU_MIN && hint < hi) {
			if (probe_mtu_size(sock, dst_ip, hint, &seq, NULL) == 0) {
				best = hint;
				lo = hint;
				hi = (hint + 1 <= hi) ? hint + 1 : hi;
			} else {
				hi = hint - 1;
			}
		} else {
			hi = hi - 1;
		}

		/* Step 3: Binary search remaining range */
		while (lo <= hi) {
			int mid = lo + (hi - lo) / 2;
			int h2 = 0;
			if (mid == best) {
				lo = mid + 1;
				continue;
			}
			r = probe_mtu_size(sock, dst_ip, mid, &seq, &h2);
			if (r == 0) {
				best = mid;
				lo = mid + 1;
			} else {
				if (h2 >= lo && h2 < mid)
					hi = h2;
				else
					hi = mid - 1;
			}
		}
	}

	close(sock);
	printf("{\"ok\":true,\"mtu\":%d,\"target\":\"%s\",\"nic\":\"%s\",\"current_mtu\":%d,\"ms\":%llu}\n",
		best, chosen_host, ifname ? ifname : "", cur_mtu, (unsigned long long)(rt_mono_ms() - t0));
	return 0;
}
