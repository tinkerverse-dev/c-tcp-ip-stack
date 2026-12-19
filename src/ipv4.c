#include "netstack.h"

#include <string.h>

int ipv4_parse(const uint8_t *buf, size_t len, IPv4Header *hdr, const uint8_t **payload, size_t *payload_len) {
    if (buf == NULL || hdr == NULL || len < 20U) {
        return -1;
    }
    uint8_t ver = (uint8_t)(buf[0] >> 4);
    uint8_t ihl = (uint8_t)((buf[0] & 0x0FU) * 4U);
    if (ver != 4U || ihl < 20U || len < ihl) {
        return -1;
    }
    if (rfc1071_checksum(buf, ihl) != 0U) {
        return -1;
    }
    uint16_t flags_frag = net_read_u16(buf + 6U);
    if ((flags_frag & 0x3FFFU) != 0U) {
        return -1;
    }
    uint16_t tot = net_read_u16(buf + 2U);
    if (tot < ihl || tot > len) {
        return -1;
    }
    hdr->ihl = ihl;
    hdr->ident = net_read_u16(buf + 4U);
    hdr->ttl = buf[8];
    hdr->proto = buf[9];
    hdr->src_ip = net_read_u32(buf + 12U);
    hdr->dst_ip = net_read_u32(buf + 16U);
    hdr->total_len = tot;
    if (payload != NULL) {
        *payload = buf + ihl;
    }
    if (payload_len != NULL) {
        *payload_len = (size_t)(tot - ihl);
    }
    return 0;
}

size_t ipv4_build(uint8_t *out, size_t cap, uint32_t src_ip, uint32_t dst_ip, uint8_t proto,
                  uint16_t ident, const uint8_t *payload, size_t payload_len) {
    if (out == NULL || (payload == NULL && payload_len > 0U) || payload_len > 65535U - 20U) {
        return 0U;
    }
    size_t tot = 20U + payload_len;
    if (cap < tot) {
        return 0U;
    }
    memset(out, 0, 20U);
    out[0] = 0x45U;
    net_write_u16(out + 2U, (uint16_t)tot);
    net_write_u16(out + 4U, ident);
    out[6] = 0x40U;
    out[8] = 64U;
    out[9] = proto;
    net_write_u32(out + 12U, src_ip);
    net_write_u32(out + 16U, dst_ip);
    uint16_t csum = rfc1071_checksum(out, 20U);
    net_write_u16(out + 10U, csum);
    if (payload != NULL && payload_len > 0U) {
        memcpy(out + 20U, payload, payload_len);
    }
    return tot;
}
