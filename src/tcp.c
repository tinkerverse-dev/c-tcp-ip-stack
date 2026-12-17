#include "netstack.h"

#include <string.h>

static size_t build_segment(const TcpSocket *sock, uint8_t flags, uint32_t seq, uint32_t ack,
                            const uint8_t *payload, size_t plen, uint8_t *out, size_t cap) {
    size_t tot = 20U + plen;
    if (out == NULL || cap < tot) {
        return 0U;
    }
    memset(out, 0, 20U);
    net_write_u16(out, sock->local_port);
    net_write_u16(out + 2U, sock->remote_port);
    net_write_u32(out + 4U, seq);
    net_write_u32(out + 8U, ack);
    out[12] = 0x50U;
    out[13] = flags;
    net_write_u16(out + 14U, (uint16_t)sock->rcv_wnd);
    if (payload != NULL && plen > 0U) {
        memcpy(out + 20U, payload, plen);
    }
    uint16_t csum = ipv4_pseudo_checksum(sock->local_ip, sock->remote_ip, IP_PROTO_TCP, out, tot);
    net_write_u16(out + 16U, csum);
    return tot;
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
}

int tcp_fsm_connect(TcpSocket *sock, uint32_t isn, uint8_t *seg_out, size_t cap, size_t *out_len) {
    if (sock->state != TCP_CLOSED) {
        return -1;
    }
    sock->snd_una = isn;
    sock->snd_nxt = isn + 1U;
    sock->state = TCP_SYN_SENT;
    *out_len = build_segment(sock, TCP_FLAG_SYN, isn, 0U, NULL, 0U, seg_out, cap);
    return (*out_len > 0U) ? 0 : -1;
}

int tcp_fsm_send_data(TcpSocket *sock, const uint8_t *data, size_t len, uint8_t *seg_out, size_t cap, size_t *out_len) {
    if (sock->state != TCP_ESTABLISHED || len == 0U || len > sock->snd_wnd || len > sizeof(sock->retx.data)) {
        return -1;
    }
    uint32_t seq = sock->snd_nxt;
    sock->snd_nxt += (uint32_t)len;
    sock->retx.seq = seq;
    sock->retx.len = len;
    memcpy(sock->retx.data, data, len);
    sock->retx.retries = 0;
    sock->retx.active = 1;
    *out_len = build_segment(sock, TCP_FLAG_ACK | TCP_FLAG_PSH, seq, sock->rcv_nxt, data, len, seg_out, cap);
    return (*out_len > 0U) ? 0 : -1;
}

int tcp_fsm_tick_retransmit(TcpSocket *sock, uint8_t *seg_out, size_t cap, size_t *out_len) {
    if (!sock->retx.active) {
        *out_len = 0U;
        return 0;
    }
    sock->retx.retries++;
    *out_len = build_segment(sock, TCP_FLAG_ACK | TCP_FLAG_PSH, sock->retx.seq, sock->rcv_nxt,
                             sock->retx.data, sock->retx.len, seg_out, cap);
    return (*out_len > 0U) ? 0 : -1;
}

int tcp_fsm_close(TcpSocket *sock, uint8_t *seg_out, size_t cap, size_t *out_len) {
    if (sock->state == TCP_ESTABLISHED) {
        uint32_t seq = sock->snd_nxt++;
        sock->state = TCP_FIN_WAIT_1;
        *out_len = build_segment(sock, TCP_FLAG_FIN | TCP_FLAG_ACK, seq, sock->rcv_nxt, NULL, 0U, seg_out, cap);
        return 0;
    }
    if (sock->state == TCP_CLOSE_WAIT) {
        uint32_t seq = sock->snd_nxt++;
        sock->state = TCP_LAST_ACK;
        *out_len = build_segment(sock, TCP_FLAG_FIN | TCP_FLAG_ACK, seq, sock->rcv_nxt, NULL, 0U, seg_out, cap);
        return 0;
    }
    return -1;
}

int tcp_fsm_on_segment(TcpSocket *sock, const TcpSegment *seg, uint8_t *reply_out, size_t cap, size_t *out_len) {
    *out_len = 0U;
    if ((seg->flags & TCP_FLAG_RST) != 0U) {
        sock->state = TCP_CLOSED;
        sock->retx.active = 0;
        return 0;
    }

    if ((seg->flags & TCP_FLAG_ACK) != 0U && seg->ack > sock->snd_una) {
        sock->snd_una = seg->ack;
        if (sock->retx.active && sock->snd_una >= sock->retx.seq + (uint32_t)sock->retx.len) {
            sock->retx.active = 0;
        }
    }
    sock->snd_wnd = seg->window;

    switch (sock->state) {
        case TCP_LISTEN:
            if ((seg->flags & TCP_FLAG_SYN) != 0U) {
                sock->remote_ip = sock->remote_ip;
                sock->remote_port = seg->src_port;
                sock->rcv_nxt = seg->seq + 1U;
                sock->snd_una = 7000U;
                sock->snd_nxt = 7001U;
                sock->state = TCP_SYN_RECEIVED;
                *out_len = build_segment(sock, TCP_FLAG_SYN | TCP_FLAG_ACK, 7000U, sock->rcv_nxt, NULL, 0U, reply_out, cap);
            }
            break;
        case TCP_SYN_SENT:
            if ((seg->flags & (TCP_FLAG_SYN | TCP_FLAG_ACK)) == (TCP_FLAG_SYN | TCP_FLAG_ACK)) {
                sock->rcv_nxt = seg->seq + 1U;
                sock->snd_una = seg->ack;
                sock->state = TCP_ESTABLISHED;
                *out_len = build_segment(sock, TCP_FLAG_ACK, sock->snd_nxt, sock->rcv_nxt, NULL, 0U, reply_out, cap);
            }
            break;
        case TCP_SYN_RECEIVED:
            if ((seg->flags & TCP_FLAG_ACK) != 0U) {
                sock->state = TCP_ESTABLISHED;
            }
            break;
        case TCP_ESTABLISHED:
            if (seg->payload_len > 0U && seg->seq == sock->rcv_nxt) {
                sock->rcv_nxt += (uint32_t)seg->payload_len;
                *out_len = build_segment(sock, TCP_FLAG_ACK, sock->snd_nxt, sock->rcv_nxt, NULL, 0U, reply_out, cap);
            }
            if ((seg->flags & TCP_FLAG_FIN) != 0U) {
                sock->rcv_nxt++;
                sock->state = TCP_CLOSE_WAIT;
                *out_len = build_segment(sock, TCP_FLAG_ACK, sock->snd_nxt, sock->rcv_nxt, NULL, 0U, reply_out, cap);
            }
            break;
        case TCP_FIN_WAIT_1:
            if ((seg->flags & (TCP_FLAG_FIN | TCP_FLAG_ACK)) == (TCP_FLAG_FIN | TCP_FLAG_ACK)) {
                sock->rcv_nxt = seg->seq + 1U;
                sock->state = TCP_TIME_WAIT;
                *out_len = build_segment(sock, TCP_FLAG_ACK, sock->snd_nxt, sock->rcv_nxt, NULL, 0U, reply_out, cap);
            } else if ((seg->flags & TCP_FLAG_FIN) != 0U) {
                sock->rcv_nxt = seg->seq + 1U;
                sock->state = TCP_CLOSING;
                *out_len = build_segment(sock, TCP_FLAG_ACK, sock->snd_nxt, sock->rcv_nxt, NULL, 0U, reply_out, cap);
            } else if ((seg->flags & TCP_FLAG_ACK) != 0U) {
                sock->state = TCP_FIN_WAIT_2;
            }
            break;
        case TCP_FIN_WAIT_2:
            if ((seg->flags & TCP_FLAG_FIN) != 0U) {
                sock->rcv_nxt = seg->seq + 1U;
                sock->state = TCP_TIME_WAIT;
                *out_len = build_segment(sock, TCP_FLAG_ACK, sock->snd_nxt, sock->rcv_nxt, NULL, 0U, reply_out, cap);
            }
            break;
        case TCP_CLOSING:
            if ((seg->flags & TCP_FLAG_ACK) != 0U) {
                sock->state = TCP_TIME_WAIT;
            }
            break;
        case TCP_LAST_ACK:
            if ((seg->flags & TCP_FLAG_ACK) != 0U) {
                sock->state = TCP_CLOSED;
            }
            break;
        case TCP_CLOSE_WAIT:
        case TCP_TIME_WAIT:
        case TCP_CLOSED:
            break;
    }
    return 0;
}
