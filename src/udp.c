#include "netstack.h"

#include <string.h>

size_t udp_build(uint8_t *out, size_t cap, uint32_t src_ip, uint32_t dst_ip,
                 uint16_t src_port, uint16_t dst_port, const uint8_t *data, size_t len) {
    if (out == NULL || (data == NULL && len > 0U) || len > 65535U - 8U) {
        return 0U;
    }
    size_t tot = 8U + len;
    if (cap < tot) {
        return 0U;
    }
    net_write_u16(out, src_port);
    net_write_u16(out + 2U, dst_port);
    net_write_u16(out + 4U, (uint16_t)tot);
    out[6] = 0U;
    out[7] = 0U;
    if (data != NULL && len > 0U) {
        memcpy(out + 8U, data, len);
    }
    uint16_t csum = ipv4_pseudo_checksum(src_ip, dst_ip, IP_PROTO_UDP, out, tot);
    if (csum == 0U) {
        csum = 0xFFFFU;
    }
    net_write_u16(out + 6U, csum);
    return tot;
}

int udp_parse(const uint8_t *buf, size_t len, uint32_t src_ip, uint32_t dst_ip,
              UdpHeader *hdr, const uint8_t **payload, size_t *payload_len) {
    if (buf == NULL || hdr == NULL || len < 8U) {
        return -1;
    }
    uint16_t ulen = net_read_u16(buf + 4U);
    if (ulen < 8U || ulen > len) {
        return -1;
    }
    uint16_t rx_csum = net_read_u16(buf + 6U);
    if (rx_csum != 0U && ipv4_pseudo_checksum(src_ip, dst_ip, IP_PROTO_UDP, buf, ulen) != 0U) {
        return -1;
    }
    hdr->src_port = net_read_u16(buf);
    hdr->dst_port = net_read_u16(buf + 2U);
    hdr->length = ulen;
    hdr->checksum = rx_csum;
    if (payload != NULL) {
        *payload = buf + 8U;
    }
    if (payload_len != NULL) {
        *payload_len = (size_t)(ulen - 8U);
    }
    return 0;
}
