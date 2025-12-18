/*
 * Project        : libpcap-traffic-mirroring
 * File           : libpcap-traffic-mirroring.c
 *
 * Description    :
 *   A lightweight Layer‑2 traffic mirroring tool based on libpcap and
 *   raw packet sockets. It captures Ethernet frames from an ingress
 *   interface, rewrites L2 headers, and mirrors traffic to a target
 *   interface with minimal latency.
 *
 * Author         : Iman Homayouni
 * Repository     : https://gitlab.homayouni.info/
 * Contact        : iman@homayouni.info
 *
 * Version        : v2
 * Last Update    : Thu, 18 Dec 2025
 *
 * Notes          :
 *   - Requires root privileges.
 *   - Designed for passive monitoring, traffic analysis, and IDS feeding.
 *   - Review and validate before production deployment.
 *
 * License        : This Project is licensed under the GNU General Public License v3.0 (GPL‑3.0).
*/

#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <netpacket/packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <sys/ioctl.h>

#define SNAPLEN 65535

struct mirror_ctx {
    int tx_socket;
    int tx_ifindex;
    uint8_t tx_mac[ETH_ALEN];
    uint8_t monitor_mac[ETH_ALEN];
};

static volatile sig_atomic_t keep_running = 1;

static int parse_mac(const char *str, uint8_t *mac) {
    unsigned int v[ETH_ALEN];
    if (sscanf(str, "%x:%x:%x:%x:%x:%x",
               &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) != 6)
        return -1;
    for (int i = 0; i < ETH_ALEN; ++i) {
        if (v[i] > 0xFF) return -1;
        mac[i] = (uint8_t)v[i];
    }
    return 0;
}

static void handle_signal(int sig) {
    (void)sig;
    keep_running = 0;
}

static void rewrite_and_send(struct mirror_ctx *ctx,
                             const u_char *packet, uint32_t caplen) {
    if (caplen < sizeof(struct ether_header))
        return;

    size_t payload_len = caplen - sizeof(struct ether_header);
    uint8_t frame[SNAPLEN];

    memcpy(frame, ctx->monitor_mac, ETH_ALEN);                  // new dst
    memcpy(frame + ETH_ALEN, ctx->tx_mac, ETH_ALEN);            // new src
    memcpy(frame + 2 * ETH_ALEN,
           packet + 2 * ETH_ALEN, payload_len);                 // EtherType + payload

    struct sockaddr_ll addr = {
        .sll_family  = AF_PACKET,
        .sll_ifindex = ctx->tx_ifindex,
        .sll_halen   = ETH_ALEN
    };

    if (sendto(ctx->tx_socket, frame, caplen, 0,
               (struct sockaddr *)&addr, sizeof(addr)) == -1) {
        perror("[mirror] sendto failed");
    }
}

static void packet_handler(u_char *user,
                           const struct pcap_pkthdr *h,
                           const u_char *bytes) {
    struct mirror_ctx *ctx = (struct mirror_ctx *)user;
    if (h->caplen == 0) return;
    rewrite_and_send(ctx, bytes, h->caplen);
}

int main(int argc, char *argv[]) {
    if (argc != 4) {
        fprintf(stderr,
                "Usage: %s <ingress_iface> <mirror_iface> <monitor_mac>\n",
                argv[0]);
        return EXIT_FAILURE;
    }

    const char *ingress_iface = argv[1];
    const char *mirror_iface  = argv[2];
    const char *monitor_mac   = argv[3];

    struct mirror_ctx ctx = {0};
    if (parse_mac(monitor_mac, ctx.monitor_mac) != 0) {
        fprintf(stderr, "[mirror] invalid monitor MAC format\n");
        return EXIT_FAILURE;
    }

    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle = pcap_create(ingress_iface, errbuf);
    if (!handle) {
        fprintf(stderr, "[mirror] pcap_create failed: %s\n", errbuf);
        return EXIT_FAILURE;
    }
    if (pcap_set_snaplen(handle, SNAPLEN) != 0 ||
        pcap_set_promisc(handle, 1) != 0 ||
        pcap_set_timeout(handle, 1000) != 0 ||
        pcap_set_immediate_mode(handle, 1) != 0 ||
        pcap_activate(handle) != 0) {
        fprintf(stderr, "[mirror] pcap configuration failed: %s\n",
                pcap_geterr(handle));
        pcap_close(handle);
        return EXIT_FAILURE;
    }

    ctx.tx_socket = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (ctx.tx_socket == -1) {
        perror("[mirror] socket creation failed");
        pcap_close(handle);
        return EXIT_FAILURE;
    }

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, mirror_iface, IFNAMSIZ - 1);
    if (ioctl(ctx.tx_socket, SIOCGIFINDEX, &ifr) == -1) {
        perror("[mirror] ioctl SIOCGIFINDEX failed");
        close(ctx.tx_socket);
        pcap_close(handle);
        return EXIT_FAILURE;
    }
    ctx.tx_ifindex = ifr.ifr_ifindex;

    if (ioctl(ctx.tx_socket, SIOCGIFHWADDR, &ifr) == -1) {
        perror("[mirror] ioctl SIOCGIFHWADDR failed");
        close(ctx.tx_socket);
        pcap_close(handle);
        return EXIT_FAILURE;
    }
    memcpy(ctx.tx_mac, ifr.ifr_hwaddr.sa_data, ETH_ALEN);

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    while (keep_running) {
        int ret = pcap_dispatch(handle, 32, packet_handler, (u_char *)&ctx);
        if (ret == -1) {
            fprintf(stderr, "[mirror] pcap_dispatch error: %s\n",
                    pcap_geterr(handle));
            break;
        } else if (ret == 0) {
            usleep(1000);
        }
    }

    pcap_close(handle);
    close(ctx.tx_socket);
    return EXIT_SUCCESS;
}
