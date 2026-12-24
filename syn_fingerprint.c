/* syn_fingerprint.c - Lightweight Passive AF_PACKET TCP SYN Fingerprinter
 * Compile: gcc -O2 -Wall -Wextra syn_fingerprint.c -o syn_fingerprint
 * Usage:   sudo ./syn_fingerprint <interface>
 */
#define _GNU_SOURCE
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
#include <unistd.h>

static volatile sig_atomic_t keep_running = 1;

static void handle_sig(int sig) {
    (void)sig;
    keep_running = 0;
}

static const char *guess_os_profile(uint8_t ttl, uint16_t win, uint16_t mss, const char *opts) {
    if (ttl <= 64 && ttl > 32) {
        if (mss == 1460 && strstr(opts, "SACK,TS,NOP,WS"))
            return "Linux (Standard Kernel TCP Stack)";
        if (win == 65535 && strstr(opts, "NOP,WS,NOP,NOP,TS,SACK"))
            return "macOS / iOS (Darwin/XNU Stack)";
        return "Unix-like / Custom Tunnel / Container";
    }
    if (ttl <= 128 && ttl > 64) {
        if (strstr(opts, "MSS,NOP,WS,NOP,NOP,SACK"))
            return "Windows 10/11 / Server";
        return "Windows (Modified / VPN Encapsulated)";
    }
    if (ttl > 128)
        return "Network Appliance / Cisco / Solaris";
    return "Anomalous / Spoofed TTL";
}

static void parse_tcp_options(const uint8_t *opt_ptr, size_t opt_len,
                              uint16_t *mss, uint8_t *wscale, char *opt_str, size_t str_max) {
    size_t i = 0;
    size_t pos = 0;
    opt_str[0] = '\0';

    while (i < opt_len) {
        uint8_t kind = opt_ptr[i];
        if (kind == 0) {
            pos += snprintf(opt_str + pos, str_max - pos, "%sEOL", pos ? "," : "");
            break;
        }
        if (kind == 1) {
            pos += snprintf(opt_str + pos, str_max - pos, "%sNOP", pos ? "," : "");
            i++;
            continue;
        }
        if (i + 1 >= opt_len)
            break;
        uint8_t len = opt_ptr[i + 1];
        if (len < 2 || i + len > opt_len)
            break;

        if (kind == 2 && len == 4) {
            *mss = (uint16_t)((opt_ptr[i + 2] << 8) | opt_ptr[i + 3]);
            pos += snprintf(opt_str + pos, str_max - pos, "%sMSS", pos ? "," : "");
        } else if (kind == 3 && len == 3) {
            *wscale = opt_ptr[i + 2];
            pos += snprintf(opt_str + pos, str_max - pos, "%sWS", pos ? "," : "");
        } else if (kind == 4) {
            pos += snprintf(opt_str + pos, str_max - pos, "%sSACK", pos ? "," : "");
        } else if (kind == 8) {
            pos += snprintf(opt_str + pos, str_max - pos, "%sTS", pos ? "," : "");
        } else {
            pos += snprintf(opt_str + pos, str_max - pos, "%sOPT(%u)", pos ? "," : "", kind);
        }
        if (pos >= str_max - 16)
            break;
        i += len;
    }
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <interface>\n", argv[0]);
        return EXIT_FAILURE;
    }

    signal(SIGINT, handle_sig);
    signal(SIGTERM, handle_sig);

    int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_IP));
    if (sock < 0) {
        perror("socket(AF_PACKET)");
        return EXIT_FAILURE;
    }

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, argv[1], IFNAMSIZ - 1);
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

    printf("[*] Listening for raw TCP SYN packets on %s...\n", argv[1]);

    uint8_t buf[2048];
    while (keep_running) {
        ssize_t n = recvfrom(sock, buf, sizeof(buf), 0, NULL, NULL);
        if (n < (ssize_t)(sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct tcphdr)))
            continue;

        struct ethhdr *eth = (struct ethhdr *)buf;
        if (ntohs(eth->h_proto) != ETH_P_IP)
            continue;

        struct iphdr *ip = (struct iphdr *)(buf + sizeof(struct ethhdr));
        if (ip->protocol != IPPROTO_TCP)
            continue;

        size_t ip_hdr_len = ip->ihl * 4;
        if (ip_hdr_len < sizeof(struct iphdr) ||
            n < (ssize_t)(sizeof(struct ethhdr) + ip_hdr_len + sizeof(struct tcphdr)))
            continue;

        struct tcphdr *tcp = (struct tcphdr *)((uint8_t *)ip + ip_hdr_len);
        /* Pure SYN only (SYN=1, ACK=0) */
        if (!(tcp->syn && !tcp->ack))
            continue;

        size_t tcp_hdr_len = tcp->doff * 4;
        if (tcp_hdr_len < sizeof(struct tcphdr) ||
            n < (ssize_t)(sizeof(struct ethhdr) + ip_hdr_len + tcp_hdr_len))
            continue;

        uint16_t mss = 0;
        uint8_t wscale = 0;
        char opts[256];
        size_t opt_len = tcp_hdr_len - sizeof(struct tcphdr);
        parse_tcp_options((uint8_t *)tcp + sizeof(struct tcphdr), opt_len, &mss, &wscale, opts, sizeof(opts));

        char src_ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &ip->saddr, src_ip, sizeof(src_ip));
        uint16_t win = ntohs(tcp->window);

        printf("[SYN] %s:%u -> :%u | TTL=%u WIN=%u MSS=%u WS=%u OPTS=[%s] => %s\n",
               src_ip, ntohs(tcp->source), ntohs(tcp->dest),
               ip->ttl, win, mss, wscale, opts,
               guess_os_profile(ip->ttl, win, mss, opts));
    }

    close(sock);
    return 0;
}
