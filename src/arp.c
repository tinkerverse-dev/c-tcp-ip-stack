#include "netstack.h"

#include <string.h>

int arp_parse(const uint8_t *buf, size_t len, ArpPacket *pkt) {
    if (buf == NULL || pkt == NULL || len < 28U) {
        return -1;
    }
    uint16_t htype = net_read_u16(buf);
    uint16_t ptype = net_read_u16(buf + 2U);
    if (htype != 1U || ptype != ETH_TYPE_IPV4 || buf[4] != ETH_ALEN || buf[5] != 4U) {
        return -1;
    }
    pkt->opcode = net_read_u16(buf + 6U);
    memcpy(pkt->sha, buf + 8U, ETH_ALEN);
    pkt->spa = net_read_u32(buf + 14U);
    memcpy(pkt->tha, buf + 18U, ETH_ALEN);
    pkt->tpa = net_read_u32(buf + 24U);
    return 0;
}

size_t arp_build_reply(uint8_t *out, size_t cap, const uint8_t src_mac[ETH_ALEN], uint32_t src_ip,
                       const uint8_t dst_mac[ETH_ALEN], uint32_t dst_ip) {
    if (out == NULL || src_mac == NULL || dst_mac == NULL || cap < 28U) {
        return 0U;
    }
    net_write_u16(out, 1U);
    net_write_u16(out + 2U, ETH_TYPE_IPV4);
    out[4] = ETH_ALEN;
    out[5] = 4U;
    net_write_u16(out + 6U, 2U);
    memcpy(out + 8U, src_mac, ETH_ALEN);
    net_write_u32(out + 14U, src_ip);
    memcpy(out + 18U, dst_mac, ETH_ALEN);
    net_write_u32(out + 24U, dst_ip);
    return 28U;
}

void arp_cache_update(NetStack *ns, uint32_t ip, const uint8_t mac[ETH_ALEN]) {
    if (ns == NULL || mac == NULL) {
        return;
    }
    for (size_t i = 0U; i < ARP_CACHE_MAX; i++) {
        if (ns->arp_cache[i].valid && ns->arp_cache[i].ip == ip) {
            memcpy(ns->arp_cache[i].mac, mac, ETH_ALEN);
            return;
        }
    }
    for (size_t i = 0U; i < ARP_CACHE_MAX; i++) {
        if (!ns->arp_cache[i].valid) {
            ns->arp_cache[i].ip = ip;
            memcpy(ns->arp_cache[i].mac, mac, ETH_ALEN);
            ns->arp_cache[i].valid = 1;
            return;
        }
    }
    size_t slot = ns->arp_evict_idx % ARP_CACHE_MAX;
    ns->arp_cache[slot].ip = ip;
    memcpy(ns->arp_cache[slot].mac, mac, ETH_ALEN);
    ns->arp_cache[slot].valid = 1;
    ns->arp_evict_idx = (slot + 1U) % ARP_CACHE_MAX;
}

const uint8_t *arp_cache_lookup(const NetStack *ns, uint32_t ip) {
    if (ns == NULL) {
        return NULL;
    }
    for (size_t i = 0U; i < ARP_CACHE_MAX; i++) {
        if (ns->arp_cache[i].valid && ns->arp_cache[i].ip == ip) {
            return ns->arp_cache[i].mac;
        }
    }
    return NULL;
}
