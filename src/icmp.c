#include "netstack.h"

#include <string.h>

size_t icmp_handle_echo(const IPv4Header *ip_hdr, const uint8_t *icmp_buf, size_t icmp_len,
                        uint8_t *out_ip_buf, size_t out_cap) {
    if (ip_hdr == NULL || icmp_buf == NULL || icmp_len < 8U || out_ip_buf == NULL) {
        return 0U;
    }
    if (icmp_buf[0] != 8U || icmp_buf[1] != 0U || rfc1071_checksum(icmp_buf, icmp_len) != 0U) {
        return 0U;
    }
    if (icmp_len > 1500U) {
        return 0U;
    }
    uint8_t reply[1500];
    memcpy(reply, icmp_buf, icmp_len);
    reply[0] = 0U;
    reply[1] = 0U;
    reply[2] = 0U;
    reply[3] = 0U;
    uint16_t csum = rfc1071_checksum(reply, icmp_len);
    net_write_u16(reply + 2U, csum);

    return ipv4_build(out_ip_buf, out_cap, ip_hdr->dst_ip, ip_hdr->src_ip,
                      IP_PROTO_ICMP, (uint16_t)(ip_hdr->ident + 1U), reply, icmp_len);
}

void netstack_init(NetStack *ns, const uint8_t mac[ETH_ALEN], uint32_t ip) {
    memset(ns, 0, sizeof(*ns));
    memcpy(ns->local_mac, mac, ETH_ALEN);
    ns->local_ip = ip;
}

size_t netstack_process_frame(NetStack *ns, const uint8_t *frame, size_t len, uint8_t *reply_frame, size_t reply_cap) {
    EthHeader eth;
    const uint8_t *eth_payload = NULL;
    size_t eth_plen = 0U;
    if (eth_parse(frame, len, &eth, &eth_payload, &eth_plen) != 0) {
        return 0U;
    }

    if (eth.ethertype == ETH_TYPE_ARP) {
        ArpPacket arp;
        if (arp_parse(eth_payload, eth_plen, &arp) != 0) {
            return 0U;
        }
        arp_cache_update(ns, arp.spa, arp.sha);
        if (arp.opcode == 1U && arp.tpa == ns->local_ip) {
            uint8_t arp_rep[28];
            size_t alen = arp_build_reply(arp_rep, sizeof(arp_rep), ns->local_mac, ns->local_ip, arp.sha, arp.spa);
            EthHeader rep_eth;
            memcpy(rep_eth.dst, arp.sha, ETH_ALEN);
            memcpy(rep_eth.src, ns->local_mac, ETH_ALEN);
            rep_eth.ethertype = ETH_TYPE_ARP;
            ns->arp_replies_sent++;
            return eth_build(reply_frame, reply_cap, &rep_eth, arp_rep, alen);
        }
        return 0U;
    }

    if (eth.ethertype == ETH_TYPE_IPV4) {
        IPv4Header ip;
        const uint8_t *ip_payload = NULL;
        size_t ip_plen = 0U;
        if (ipv4_parse(eth_payload, eth_plen, &ip, &ip_payload, &ip_plen) != 0) {
            return 0U;
        }
        arp_cache_update(ns, ip.src_ip, eth.src);
        if (ip.dst_ip == ns->local_ip && ip.proto == IP_PROTO_ICMP) {
            uint8_t ip_rep[1500];
            size_t ip_len = icmp_handle_echo(&ip, ip_payload, ip_plen, ip_rep, sizeof(ip_rep));
            if (ip_len > 0U) {
                EthHeader rep_eth;
                memcpy(rep_eth.dst, eth.src, ETH_ALEN);
                memcpy(rep_eth.src, ns->local_mac, ETH_ALEN);
                rep_eth.ethertype = ETH_TYPE_IPV4;
                ns->icmp_replies_sent++;
                return eth_build(reply_frame, reply_cap, &rep_eth, ip_rep, ip_len);
            }
        }
    }
    return 0U;
}
