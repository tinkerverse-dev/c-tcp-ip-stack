#include "netstack.h"

#include <string.h>

int eth_parse(const uint8_t *buf, size_t len, EthHeader *hdr, const uint8_t **payload, size_t *payload_len) {
    if (buf == NULL || hdr == NULL || len < ETH_HLEN) {
        return -1;
    }
    memcpy(hdr->dst, buf, ETH_ALEN);
    memcpy(hdr->src, buf + ETH_ALEN, ETH_ALEN);
    hdr->ethertype = net_read_u16(buf + 12U);
    if (payload != NULL) {
        *payload = buf + ETH_HLEN;
    }
    if (payload_len != NULL) {
        *payload_len = len - ETH_HLEN;
    }
    return 0;
}

size_t eth_build(uint8_t *out, size_t cap, const EthHeader *hdr, const uint8_t *payload, size_t payload_len) {
    if (out == NULL || hdr == NULL || (payload == NULL && payload_len > 0U)) {
        return 0U;
    }
    if (cap < ETH_HLEN || payload_len > cap - ETH_HLEN) {
        return 0U;
    }
    memcpy(out, hdr->dst, ETH_ALEN);
    memcpy(out + ETH_ALEN, hdr->src, ETH_ALEN);
    net_write_u16(out + 12U, hdr->ethertype);
    if (payload != NULL && payload_len > 0U) {
        memcpy(out + ETH_HLEN, payload, payload_len);
    }
    return ETH_HLEN + payload_len;
}
