#include "netstack.h"

#include <string.h>

size_t dns_build_query(uint8_t *out, size_t cap, uint16_t id, const char *hostname, uint16_t qtype) {
    if (out == NULL || hostname == NULL || hostname[0] == '\0' || cap < 24U) {
        return 0U;
    }
    size_t hlen = strlen(hostname);
    if (hlen > 253U) {
        return 0U;
    }
    memset(out, 0, 12U);
    net_write_u16(out, id);
    net_write_u16(out + 2U, 0x0100U); /* RD = 1 */
    net_write_u16(out + 4U, 1U);      /* QDCOUNT = 1 */

    size_t pos = 12U;
    const char *p = hostname;
    while (*p != '\0') {
        const char *dot = strchr(p, '.');
        size_t label_len = (dot != NULL) ? (size_t)(dot - p) : strlen(p);
        if (label_len == 0U || label_len > 63U || pos + 1U + label_len + 5U > cap) {
            return 0U;
        }
        out[pos++] = (uint8_t)label_len;
        memcpy(out + pos, p, label_len);
        pos += label_len;
        if (dot == NULL) {
            break;
        }
        p = dot + 1;
        if (*p == '\0') {
            return 0U;
        }
    }
    out[pos++] = 0U;
    net_write_u16(out + pos, qtype);
    pos += 2U;
    net_write_u16(out + pos, 1U); /* QCLASS IN */
    pos += 2U;
    return pos;
}

static int dns_read_name(const uint8_t *msg, size_t len, size_t offset, char *out, size_t cap, size_t *after_offset) {
    size_t pos = offset;
    size_t out_pos = 0U;
    size_t wire_total = 0U;
    int jumped = 0;
    size_t jumps = 0U;
    if (after_offset != NULL) {
        *after_offset = offset;
    }

    while (pos < len) {
        uint8_t b = msg[pos];
        if ((b & 0xC0U) == 0xC0U) {
            if (pos + 1U >= len || ++jumps > 16U) {
                return -1;
            }
            size_t target = (size_t)(((uint16_t)(b & 0x3FU) << 8) | (uint16_t)msg[pos + 1U]);
            if (target < 12U || target >= len) {
                return -1;
            }
            if (!jumped && after_offset != NULL) {
                *after_offset = pos + 2U;
            }
            pos = target;
            jumped = 1;
            continue;
        }
        if ((b & 0xC0U) != 0U) {
            return -1;
        }
        if (b == 0U) {
            if (!jumped && after_offset != NULL) {
                *after_offset = pos + 1U;
            }
            if (out != NULL && cap > 0U) {
                out[out_pos < cap ? out_pos : cap - 1U] = '\0';
            }
            return 0;
        }
        pos++;
        if (pos + b > len) {
            return -1;
        }
        wire_total += (size_t)b + 1U;
        if (wire_total > 254U) {
            return -1;
        }
        if (out != NULL && out_pos > 0U && out_pos + 1U < cap) {
            out[out_pos++] = '.';
        }
        for (uint8_t k = 0U; k < b; k++) {
            if (msg[pos + k] == 0U) {
                return -1;
            }
            if (out != NULL && out_pos + 1U < cap) {
                out[out_pos++] = (char)msg[pos + k];
            }
        }
        pos += b;
    }
    return -1;
}

int dns_parse_first_a_record(const uint8_t *msg, size_t len, uint16_t expected_id,
                             char *resolved_name, size_t name_cap, uint32_t *ipv4_out) {
    if (msg == NULL || len < 12U || net_read_u16(msg) != expected_id) {
        return -1;
    }
    uint16_t qdcount = net_read_u16(msg + 4U);
    uint16_t ancount = net_read_u16(msg + 6U);
    size_t pos = 12U;

    for (uint16_t q = 0U; q < qdcount; q++) {
        size_t next = pos;
        if (dns_read_name(msg, len, pos, NULL, 0U, &next) != 0 || next + 4U > len) {
            return -1;
        }
        pos = next + 4U;
    }

    for (uint16_t a = 0U; a < ancount; a++) {
        size_t next = pos;
        char tmp_name[256];
        if (dns_read_name(msg, len, pos, tmp_name, sizeof(tmp_name), &next) != 0 || next + 10U > len) {
            return -1;
        }
        uint16_t rtype = net_read_u16(msg + next);
        uint16_t rdlen = net_read_u16(msg + next + 8U);
        pos = next + 10U;
        if (pos + rdlen > len) {
            return -1;
        }
        if (rtype == 1U && rdlen == 4U) {
            if (resolved_name != NULL && name_cap > 0U) {
                size_t cp = strlen(tmp_name);
                if (cp >= name_cap) {
                    cp = name_cap - 1U;
                }
                memcpy(resolved_name, tmp_name, cp);
                resolved_name[cp] = '\0';
            }
            if (ipv4_out != NULL) {
                *ipv4_out = net_read_u32(msg + pos);
            }
            return 0;
        }
        pos += rdlen;
    }
    return -1;
}
