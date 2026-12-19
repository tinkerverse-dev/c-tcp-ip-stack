#include "netstack.h"

#include <string.h>

static int seq_lt(uint32_t a, uint32_t b) {
    return (uint32_t)(a - b) > 0x80000000U;
}

static int seq_gt(uint32_t a, uint32_t b) {
    return (uint32_t)(b - a) > 0x80000000U;
}

static int seq_le(uint32_t a, uint32_t b) {
    return !seq_gt(a, b);
}

static int seq_ge(uint32_t a, uint32_t b) {
    return !seq_lt(a, b);
}

static size_t build_raw_segment(uint32_t local_ip, uint32_t remote_ip, uint16_t local_port,
                                uint16_t remote_port, uint8_t flags, uint32_t seq, uint32_t ack,
                                uint16_t window, const uint8_t *payload, size_t plen,
                                uint8_t *out, size_t cap) {
    if (out == NULL || (payload == NULL && plen > 0U) || plen > 65535U - 20U) {
        return 0U;
    }
    size_t tot = 20U + plen;
    if (cap < tot) {
        return 0U;
    }
    memset(out, 0, 20U);
    net_write_u16(out, local_port);
    net_write_u16(out + 2U, remote_port);
    net_write_u32(out + 4U, seq);
    net_write_u32(out + 8U, ack);
    out[12] = 0x50U;
    out[13] = flags;
    net_write_u16(out + 14U, window);
    if (payload != NULL && plen > 0U) {
        memcpy(out + 20U, payload, plen);
    }
    uint16_t csum = ipv4_pseudo_checksum(local_ip, remote_ip, IP_PROTO_TCP, out, tot);
    net_write_u16(out + 16U, csum);
    return tot;
}

static size_t build_segment(const TcpSocket *sock, uint8_t flags, uint32_t seq, uint32_t ack,
                            const uint8_t *payload, size_t plen, uint8_t *out, size_t cap) {
    return build_raw_segment(sock->local_ip, sock->remote_ip, sock->local_port, sock->remote_port,
                             flags, seq, ack, (uint16_t)sock->rcv_wnd, payload, plen, out, cap);
}

int tcp_parse(const uint8_t *buf, size_t len, uint32_t src_ip, uint32_t dst_ip, TcpSegment *seg) {
    if (buf == NULL || seg == NULL || len < 20U) {
        return -1;
    }
    size_t doff = (size_t)((buf[12] >> 4) & 0x0FU) * 4U;
    if (doff < 20U || doff > len) {
        return -1;
    }
    if (ipv4_pseudo_checksum(src_ip, dst_ip, IP_PROTO_TCP, buf, len) != 0U) {
        return -1;
    }
    seg->src_port = net_read_u16(buf);
    seg->dst_port = net_read_u16(buf + 2U);
    seg->seq = net_read_u32(buf + 4U);
    seg->ack = net_read_u32(buf + 8U);
    seg->flags = buf[13];
    seg->window = net_read_u16(buf + 14U);
    seg->payload_len = len - doff;
    seg->payload = (seg->payload_len > 0U) ? (buf + doff) : NULL;
    return 0;
}

size_t tcp_build_rst(uint32_t local_ip, uint32_t remote_ip, const TcpSegment *incoming, uint8_t *out, size_t cap) {
    if (incoming == NULL || out == NULL || (incoming->flags & TCP_FLAG_RST) != 0U) {
        return 0U;
    }
    if ((incoming->flags & TCP_FLAG_ACK) != 0U) {
        return build_raw_segment(local_ip, remote_ip, incoming->dst_port, incoming->src_port,
                                 TCP_FLAG_RST, incoming->ack, 0U, 0U, NULL, 0U, out, cap);
    }
    uint32_t seg_len = (uint32_t)incoming->payload_len;
    if ((incoming->flags & TCP_FLAG_SYN) != 0U) {
        seg_len++;
    }
    if ((incoming->flags & TCP_FLAG_FIN) != 0U) {
        seg_len++;
    }
    return build_raw_segment(local_ip, remote_ip, incoming->dst_port, incoming->src_port,
                             TCP_FLAG_RST | TCP_FLAG_ACK, 0U, incoming->seq + seg_len, 0U, NULL, 0U, out, cap);
}

void tcp_socket_init(TcpSocket *sock, TcpState initial, uint32_t lip, uint16_t lport, uint32_t rip, uint16_t rport) {
    memset(sock, 0, sizeof(*sock));
    sock->state = initial;
    sock->local_ip = lip;
    sock->local_port = lport;
    sock->remote_ip = rip;
    sock->remote_port = rport;
    sock->snd_wnd = 4096U;
    sock->rcv_wnd = 4096U;
    sock->max_retries = 5;
}

int tcp_fsm_connect(TcpSocket *sock, uint32_t isn, uint8_t *seg_out, size_t cap, size_t *out_len) {
    if (sock == NULL || seg_out == NULL || out_len == NULL || cap < 20U || sock->state != TCP_CLOSED) {
        if (out_len != NULL) {
            *out_len = 0U;
        }
        return -1;
    }
    size_t built = build_segment(sock, TCP_FLAG_SYN, isn, 0U, NULL, 0U, seg_out, cap);
    if (built == 0U) {
        *out_len = 0U;
        return -1;
    }
    sock->snd_una = isn;
    sock->snd_nxt = isn + 1U;
    sock->state = TCP_SYN_SENT;
    *out_len = built;
    return 0;
}

int tcp_fsm_send_data(TcpSocket *sock, const uint8_t *data, size_t len, uint8_t *seg_out, size_t cap, size_t *out_len) {
    if (sock == NULL || data == NULL || seg_out == NULL || out_len == NULL) {
        if (out_len != NULL) {
            *out_len = 0U;
        }
        return -1;
    }
    if (sock->state != TCP_ESTABLISHED || len == 0U || len > sizeof(sock->retx.data) || sock->retx.active || cap < 20U + len) {
        *out_len = 0U;
        return -1;
    }
    uint32_t in_flight = sock->snd_nxt - sock->snd_una;
    if (sock->snd_wnd == 0U || in_flight >= sock->snd_wnd || len > (size_t)(sock->snd_wnd - in_flight)) {
        *out_len = 0U;
        return -1;
    }
    uint32_t seq = sock->snd_nxt;
    size_t built = build_segment(sock, TCP_FLAG_ACK | TCP_FLAG_PSH, seq, sock->rcv_nxt, data, len, seg_out, cap);
    if (built == 0U) {
        *out_len = 0U;
        return -1;
    }
    sock->snd_nxt += (uint32_t)len;
    sock->retx.seq = seq;
    sock->retx.len = len;
    memcpy(sock->retx.data, data, len);
    sock->retx.retries = 0;
    sock->retx.active = 1;
    *out_len = built;
    return 0;
}

int tcp_fsm_tick_retransmit(TcpSocket *sock, uint8_t *seg_out, size_t cap, size_t *out_len) {
    if (sock == NULL || out_len == NULL) {
        return -1;
    }
    if (!sock->retx.active) {
        *out_len = 0U;
        return 0;
    }
    if (sock->max_retries > 0 && sock->retx.retries >= sock->max_retries) {
        sock->state = TCP_CLOSED;
        sock->retx.active = 0;
        *out_len = 0U;
        return -1;
    }
    sock->retx.retries++;
    *out_len = build_segment(sock, TCP_FLAG_ACK | TCP_FLAG_PSH, sock->retx.seq, sock->rcv_nxt,
                             sock->retx.data, sock->retx.len, seg_out, cap);
    return (*out_len > 0U) ? 0 : -1;
}

int tcp_fsm_close(TcpSocket *sock, uint8_t *seg_out, size_t cap, size_t *out_len) {
    if (sock == NULL || seg_out == NULL || out_len == NULL || cap < 20U) {
        if (out_len != NULL) {
            *out_len = 0U;
        }
        return -1;
    }
    if (sock->state == TCP_ESTABLISHED || sock->state == TCP_CLOSE_WAIT) {
        uint32_t seq = sock->snd_nxt;
        size_t built = build_segment(sock, TCP_FLAG_FIN | TCP_FLAG_ACK, seq, sock->rcv_nxt, NULL, 0U, seg_out, cap);
        if (built == 0U) {
            *out_len = 0U;
            return -1;
        }
        sock->snd_nxt++;
        sock->state = (sock->state == TCP_ESTABLISHED) ? TCP_FIN_WAIT_1 : TCP_LAST_ACK;
        *out_len = built;
        return 0;
    }
    *out_len = 0U;
    return -1;
}

static void process_ack(TcpSocket *sock, const TcpSegment *seg) {
    if ((seg->flags & TCP_FLAG_ACK) != 0U) {
        if (seq_gt(seg->ack, sock->snd_una) && seq_le(seg->ack, sock->snd_nxt)) {
            sock->snd_una = seg->ack;
            if (sock->retx.active && seq_ge(sock->snd_una, sock->retx.seq + (uint32_t)sock->retx.len)) {
                sock->retx.active = 0;
            }
        }
        sock->snd_wnd = seg->window;
    }
}

int tcp_fsm_on_segment(TcpSocket *sock, const TcpSegment *seg, uint8_t *reply_out, size_t cap, size_t *out_len) {
    if (sock == NULL || seg == NULL || out_len == NULL) {
        return -1;
    }
    *out_len = 0U;

    if (sock->state == TCP_CLOSED) {
        *out_len = tcp_build_rst(sock->local_ip, sock->remote_ip, seg, reply_out, cap);
        return 0;
    }

    if ((seg->flags & TCP_FLAG_RST) != 0U) {
        if (sock->state == TCP_LISTEN) {
            return 0;
        }
        sock->state = TCP_CLOSED;
        sock->retx.active = 0;
        return 0;
    }

    switch (sock->state) {
        case TCP_LISTEN:
            if ((seg->flags & TCP_FLAG_ACK) != 0U) {
                *out_len = tcp_build_rst(sock->local_ip, sock->remote_ip, seg, reply_out, cap);
            } else if ((seg->flags & TCP_FLAG_SYN) != 0U) {
                sock->remote_port = seg->src_port;
                sock->rcv_nxt = seg->seq + 1U;
                sock->snd_una = 7000U;
                sock->snd_nxt = 7001U;
                sock->snd_wnd = seg->window;
                sock->state = TCP_SYN_RECEIVED;
                *out_len = build_segment(sock, TCP_FLAG_SYN | TCP_FLAG_ACK, 7000U, sock->rcv_nxt, NULL, 0U, reply_out, cap);
            }
            break;
        case TCP_SYN_SENT:
            if ((seg->flags & (TCP_FLAG_SYN | TCP_FLAG_ACK)) == (TCP_FLAG_SYN | TCP_FLAG_ACK)) {
                if (seg->ack == sock->snd_nxt) {
                    sock->rcv_nxt = seg->seq + 1U;
                    sock->snd_una = seg->ack;
                    sock->snd_wnd = seg->window;
                    sock->state = TCP_ESTABLISHED;
                    *out_len = build_segment(sock, TCP_FLAG_ACK, sock->snd_nxt, sock->rcv_nxt, NULL, 0U, reply_out, cap);
                } else {
                    *out_len = tcp_build_rst(sock->local_ip, sock->remote_ip, seg, reply_out, cap);
                }
            } else if ((seg->flags & TCP_FLAG_ACK) != 0U) {
                *out_len = tcp_build_rst(sock->local_ip, sock->remote_ip, seg, reply_out, cap);
            }
            break;
        case TCP_SYN_RECEIVED:
            if ((seg->flags & TCP_FLAG_ACK) != 0U && seg->ack == sock->snd_nxt) {
                sock->snd_una = seg->ack;
                sock->snd_wnd = seg->window;
                sock->state = TCP_ESTABLISHED;
                if (seg->payload_len > 0U && seg->seq == sock->rcv_nxt) {
                    sock->rcv_nxt += (uint32_t)seg->payload_len;
                    *out_len = build_segment(sock, TCP_FLAG_ACK, sock->snd_nxt, sock->rcv_nxt, NULL, 0U, reply_out, cap);
                }
            }
            break;
        case TCP_ESTABLISHED:
            process_ack(sock, seg);
            if (seg->payload_len > 0U) {
                if (seg->seq == sock->rcv_nxt) {
                    sock->rcv_nxt += (uint32_t)seg->payload_len;
                    *out_len = build_segment(sock, TCP_FLAG_ACK, sock->snd_nxt, sock->rcv_nxt, NULL, 0U, reply_out, cap);
                } else {
                    sock->ooo_drops++;
                    sock->dup_acks_sent++;
                    *out_len = build_segment(sock, TCP_FLAG_ACK, sock->snd_nxt, sock->rcv_nxt, NULL, 0U, reply_out, cap);
                    return 0;
                }
            }
            if ((seg->flags & TCP_FLAG_FIN) != 0U) {
                if (seg->seq + (uint32_t)seg->payload_len == sock->rcv_nxt) {
                    sock->rcv_nxt++;
                    sock->state = TCP_CLOSE_WAIT;
                    *out_len = build_segment(sock, TCP_FLAG_ACK, sock->snd_nxt, sock->rcv_nxt, NULL, 0U, reply_out, cap);
                } else {
                    sock->ooo_drops++;
                    sock->dup_acks_sent++;
                    *out_len = build_segment(sock, TCP_FLAG_ACK, sock->snd_nxt, sock->rcv_nxt, NULL, 0U, reply_out, cap);
                }
            }
            break;
        case TCP_FIN_WAIT_1:
            process_ack(sock, seg);
            if ((seg->flags & (TCP_FLAG_FIN | TCP_FLAG_ACK)) == (TCP_FLAG_FIN | TCP_FLAG_ACK)
                && sock->snd_una == sock->snd_nxt) {
                sock->rcv_nxt = seg->seq + 1U;
                sock->state = TCP_TIME_WAIT;
                *out_len = build_segment(sock, TCP_FLAG_ACK, sock->snd_nxt, sock->rcv_nxt, NULL, 0U, reply_out, cap);
            } else if ((seg->flags & TCP_FLAG_FIN) != 0U) {
                sock->rcv_nxt = seg->seq + 1U;
                sock->state = TCP_CLOSING;
                *out_len = build_segment(sock, TCP_FLAG_ACK, sock->snd_nxt, sock->rcv_nxt, NULL, 0U, reply_out, cap);
            } else if ((seg->flags & TCP_FLAG_ACK) != 0U && sock->snd_una == sock->snd_nxt) {
                sock->state = TCP_FIN_WAIT_2;
            }
            break;
        case TCP_FIN_WAIT_2:
            process_ack(sock, seg);
            if ((seg->flags & TCP_FLAG_FIN) != 0U) {
                sock->rcv_nxt = seg->seq + 1U;
                sock->state = TCP_TIME_WAIT;
                *out_len = build_segment(sock, TCP_FLAG_ACK, sock->snd_nxt, sock->rcv_nxt, NULL, 0U, reply_out, cap);
            }
            break;
        case TCP_CLOSING:
            process_ack(sock, seg);
            if ((seg->flags & TCP_FLAG_ACK) != 0U && sock->snd_una == sock->snd_nxt) {
                sock->state = TCP_TIME_WAIT;
            }
            break;
        case TCP_LAST_ACK:
            process_ack(sock, seg);
            if ((seg->flags & TCP_FLAG_ACK) != 0U && sock->snd_una == sock->snd_nxt) {
                sock->state = TCP_CLOSED;
            }
            break;
        case TCP_CLOSE_WAIT:
            process_ack(sock, seg);
            break;
        case TCP_TIME_WAIT:
            if ((seg->flags & TCP_FLAG_FIN) != 0U) {
                *out_len = build_segment(sock, TCP_FLAG_ACK, sock->snd_nxt, sock->rcv_nxt, NULL, 0U, reply_out, cap);
            }
            break;
        case TCP_CLOSED:
            break;
    }
    return 0;
}
