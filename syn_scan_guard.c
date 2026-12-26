/*
 * syn_scan_guard.c — Lightweight L2/L3 Passive TCP SYN Scan & Flood Probe
 * Uses Linux AF_PACKET raw sockets to inspect Ethernet/IPv4/TCP headers,
 * validate IPv4 header checksums, and detect abnormal SYN rates per source IP.
 *
 * Build: gcc -O3 -Wall -Wextra -std=c11 syn_scan_guard.c -o syn_scan_guard
 * Run:   sudo ./syn_scan_guard eth0
 */

#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MAX_TRACKED_IPS 1024
#define SYN_THRESHOLD_PER_SEC 25

typedef struct {
    uint32_t src_ip;
    uint32_t syn_count;
    time_t window_start;
    int alerted;
} ip_tracker_t;

static volatile sig_atomic_t keep_running = 1;

static void handle_sigint(int sig) {
    (void)sig;
    keep_running = 0;
}

static uint16_t ipv4_checksum(const void *vdata, size_t length) {
    const uint16_t *data = (const uint16_t *)vdata;
    uint32_t sum = 0;
    for (size_t i = 0; i < length / 2; i++) {
        sum += ntohs(data[i]);
    }
    if (length & 1) {
        sum += ((const uint8_t *)vdata)[length - 1] << 8;
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return (uint16_t)(~sum);
}

static void track_syn(ip_tracker_t *table, uint32_t src_ip, time_t now) {
    size_t slot = (ntohl(src_ip) * 2654435761u) % MAX_TRACKED_IPS;
    for (size_t i = 0; i < MAX_TRACKED_IPS; i++) {
        size_t idx = (slot + i) % MAX_TRACKED_IPS;
        if (table[idx].src_ip == 0 || table[idx].src_ip == src_ip) {
            if (table[idx].src_ip == 0 || (now - table[idx].window_start) >= 1) {
                table[idx].src_ip = src_ip;
                table[idx].syn_count = 1;
                table[idx].window_start = now;
                table[idx].alerted = 0;
            } else {
                table[idx].syn_count++;
                if (table[idx].syn_count >= SYN_THRESHOLD_PER_SEC && !table[idx].alerted) {
                    char ip_str[INET_ADDRSTRLEN];
                    struct in_addr addr = { .s_addr = src_ip };
                    inet_ntop(AF_INET, &addr, ip_str, sizeof(ip_str));
                    printf("[ALERT] Potential SYN Scan/Flood from %s (%u SYNs/sec)\n",
                           ip_str, table[idx].syn_count);
                    fflush(stdout);
                    table[idx].alerted = 1;
                }
            }
            return;
        }
    }
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "Usage: sudo %s <interface>\n", argv[0]);
        return EXIT_FAILURE;
    }

    const char *ifname = argv[1];
    signal(SIGINT, handle_sigint);
    signal(SIGTERM, handle_sigint);

    int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_IP));
    if (sock < 0) {
        perror("socket(AF_PACKET)");
        return EXIT_FAILURE;
    }

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
    if (ioctl(sock, SIOCGIFINDEX, &ifr) < 0) {
        perror("ioctl(SIOCGIFINDEX)");
        close(sock);
        return EXIT_FAILURE;
    }

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_ifindex = ifr.ifr_ifindex;
    sll.sll_protocol = htons(ETH_P_IP);

    if (bind(sock, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
        perror("bind(AF_PACKET)");
        close(sock);
        return EXIT_FAILURE;
    }

    ip_tracker_t *tracker = calloc(MAX_TRACKED_IPS, sizeof(ip_tracker_t));
    if (!tracker) {
        perror("calloc");
        close(sock);
        return EXIT_FAILURE;
    }

    uint8_t buf[2048];
    uint64_t total_pkts = 0, bad_csum = 0, syn_pkts = 0;

    printf("[*] Listening on %s (L2/L3 AF_PACKET)... Press Ctrl+C to stop.\n", ifname);

    while (keep_running) {
        ssize_t len = recvfrom(sock, buf, sizeof(buf), 0, NULL, NULL);
        if (len < 0) {
            if (errno == EINTR) continue;
            perror("recvfrom");
            break;
        }
        if ((size_t)len < sizeof(struct ethhdr) + sizeof(struct iphdr)) continue;

        total_pkts++;
        const struct iphdr *iph = (const struct iphdr *)(buf + sizeof(struct ethhdr));
        if (iph->version != 4) continue;

        size_t ip_hlen = (size_t)iph->ihl * 4;
        if (ip_hlen < 20 || (size_t)len < sizeof(struct ethhdr) + ip_hlen) continue;

        if (ipv4_checksum(iph, ip_hlen) != 0) {
            bad_csum++;
            continue;
        }

        if (iph->protocol != IPPROTO_TCP) continue;
        if ((size_t)len < sizeof(struct ethhdr) + ip_hlen + sizeof(struct tcphdr)) continue;

        const struct tcphdr *tcph = (const struct tcphdr *)((const uint8_t *)iph + ip_hlen);
        if (tcph->syn && !tcph->ack) {
            syn_pkts++;
            track_syn(tracker, iph->saddr, time(NULL));
        }
    }

    printf("\n[SUMMARY] Packets: %llu | TCP SYN: %llu | Bad IPv4 Checksums: %llu\n",
           (unsigned long long)total_pkts,
           (unsigned long long)syn_pkts,
           (unsigned long long)bad_csum);

    free(tracker);
    close(sock);
    return EXIT_SUCCESS;
}
