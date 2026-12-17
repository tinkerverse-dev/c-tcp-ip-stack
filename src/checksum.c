#include "netstack.h"

uint16_t net_read_u16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

uint32_t net_read_u32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

void net_write_u16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFFU);
}

void net_write_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

uint32_t ipv4_addr(uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
    return ((uint32_t)a << 24) | ((uint32_t)b << 16) | ((uint32_t)c << 8) | (uint32_t)d;
}

static uint32_t sum_words(const uint8_t *data, size_t len) {
    uint32_t sum = 0U;
    size_t i = 0U;
    while (i + 1U < len) {
        sum += net_read_u16(data + i);
        i += 2U;
    }
    if (i < len) {
        sum += ((uint32_t)data[i] << 8);
    }
    return sum;
}

uint16_t rfc1071_checksum(const uint8_t *data, size_t len) {
    uint32_t sum = sum_words(data, len);
    while ((sum >> 16) != 0U) {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xFFFFU);
}

uint16_t ipv4_pseudo_checksum(uint32_t src_ip, uint32_t dst_ip, uint8_t proto, const uint8_t *payload, size_t len) {
    uint8_t pseudo[12];
    net_write_u32(pseudo, src_ip);
    net_write_u32(pseudo + 4U, dst_ip);
    pseudo[8] = 0U;
    pseudo[9] = proto;
    net_write_u16(pseudo + 10U, (uint16_t)len);

    uint32_t sum = sum_words(pseudo, sizeof(pseudo)) + sum_words(payload, len);
    while ((sum >> 16) != 0U) {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xFFFFU);
}
