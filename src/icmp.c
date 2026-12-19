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
    ns->ip_ident = 1U;
}

void netstack_enable_udp_echo(NetStack *ns, uint16_t port) {
    if (ns != NULL) {
        ns->udp_echo_port = port;
    }
}

void netstack_enable_tcp_echo(NetStack *ns, uint16_t port) {
    if (ns != NULL) {
        ns->tcp_listen_port = port;
        tcp_socket_init(&ns->tcp_conn, TCP_LISTEN, ns->local_ip, port, 0U, 0U);
    }
}

static size_t wrap_ipv4_eth(NetStack *ns, const uint8_t dst_mac[ETH_ALEN], uint32_t dst_ip,
                            uint8_t proto, const uint8_t *l4_buf, size_t l4_len,
                            uint8_t *reply_frame, size_t reply_cap) {
    uint8_t ip_rep[1500];
    size_t ip_len = ipv4_build(ip_rep, sizeof(ip_rep), ns->local_ip, dst_ip,
                               proto, ns->ip_ident++, l4_buf, l4_len);
    if (ip_len == 0U) {
        return 0U;
    }
    EthHeader rep_eth;
    memcpy(rep_eth.dst, dst_mac, ETH_ALEN);
    memcpy(rep_eth.src, ns->local_mac, ETH_ALEN);
    rep_eth.ethertype = ETH_TYPE_IPV4;
    return eth_build(reply_frame, reply_cap, &rep_eth, ip_rep, ip_len);
}

size_t netstack_process_frame(NetStack *ns, const uint8_t *frame, size_t len, uint8_t *reply_frame, size_t reply_cap) {
    if (ns == NULL || frame == NULL || reply_frame == NULL) {
        return 0U;
    }
    EthHeader eth;
    const uint8_t *eth_payload = NULL;
    size_t eth_plen = 0U;
    if (eth_parse(frame, len, &eth, &eth_payload, &eth_plen) != 0) {
        return 0U;
    }

    if (eth.ethertype == ETH_TYPE_ARP) {
        ArpPacket arp;
        if (arp_parse(eth_payload, eth_plen, &arp) != 0 || (arp.opcode != 1U && arp.opcode != 2U)) {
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
            size_t out_len = eth_build(reply_frame, reply_cap, &rep_eth, arp_rep, alen);
            if (out_len > 0U) {
                ns->arp_replies_sent++;
            }
            return out_len;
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
        if (ip.dst_ip != ns->local_ip) {
            return 0U;
        }

        if (ip.proto == IP_PROTO_ICMP) {
            uint8_t ip_rep[1500];
            size_t ip_len = icmp_handle_echo(&ip, ip_payload, ip_plen, ip_rep, sizeof(ip_rep));
            if (ip_len > 0U) {
                EthHeader rep_eth;
                memcpy(rep_eth.dst, eth.src, ETH_ALEN);
                memcpy(rep_eth.src, ns->local_mac, ETH_ALEN);
                rep_eth.ethertype = ETH_TYPE_IPV4;
                size_t out_len = eth_build(reply_frame, reply_cap, &rep_eth, ip_rep, ip_len);
                if (out_len > 0U) {
                    ns->icmp_replies_sent++;
                }
                return out_len;
            }
            return 0U;
        }

        if (ip.proto == IP_PROTO_UDP && ns->udp_echo_port != 0U) {
            UdpHeader uh;
            const uint8_t *udp_data = NULL;
            size_t udp_dlen = 0U;
            if (udp_parse(ip_payload, ip_plen, ip.src_ip, ip.dst_ip, &uh, &udp_data, &udp_dlen) == 0
                && uh.dst_port == ns->udp_echo_port) {
                uint8_t udp_rep[1480];
                size_t ulen = udp_build(udp_rep, sizeof(udp_rep), ns->local_ip, ip.src_ip,
                                        ns->udp_echo_port, uh.src_port, udp_data, udp_dlen);
                if (ulen > 0U) {
                    size_t out_len = wrap_ipv4_eth(ns, eth.src, ip.src_ip, IP_PROTO_UDP, udp_rep, ulen, reply_frame, reply_cap);
                    if (out_len > 0U) {
                        ns->udp_replies_sent++;
                    }
                    return out_len;
                }
            }
            return 0U;
        }

        if (ip.proto == IP_PROTO_TCP) {
            TcpSegment seg;
            if (tcp_parse(ip_payload, ip_plen, ip.src_ip, ip.dst_ip, &seg) != 0) {
                return 0U;
            }
            uint8_t tcp_rep[512];
            size_t tcp_rlen = 0U;

            if (ns->tcp_listen_port != 0U && seg.dst_port == ns->tcp_listen_port) {
                if ((ns->tcp_conn.state == TCP_CLOSED || ns->tcp_conn.state == TCP_TIME_WAIT)
                    && (seg.flags & TCP_FLAG_SYN) != 0U && (seg.flags & TCP_FLAG_ACK) == 0U) {
                    tcp_socket_init(&ns->tcp_conn, TCP_LISTEN, ns->local_ip, ns->tcp_listen_port, ip.src_ip, seg.src_port);
                }
                if (ns->tcp_conn.state == TCP_LISTEN) {
                    ns->tcp_conn.remote_ip = ip.src_ip;
                }
                if (ns->tcp_conn.state != TCP_LISTEN
                    && (ns->tcp_conn.remote_ip != ip.src_ip || ns->tcp_conn.remote_port != seg.src_port)) {
                    tcp_rlen = tcp_build_rst(ns->local_ip, ip.src_ip, &seg, tcp_rep, sizeof(tcp_rep));
                    if (tcp_rlen > 0U) {
                        size_t out_len = wrap_ipv4_eth(ns, eth.src, ip.src_ip, IP_PROTO_TCP, tcp_rep, tcp_rlen, reply_frame, reply_cap);
                        if (out_len > 0U) {
                            ns->tcp_rsts_sent++;
                        }
                        return out_len;
                    }
                    return 0U;
                }

                int was_established = (ns->tcp_conn.state == TCP_ESTABLISHED);
                int in_order_data = (was_established && seg.payload_len > 0U && seg.seq == ns->tcp_conn.rcv_nxt);

                (void)tcp_fsm_on_segment(&ns->tcp_conn, &seg, tcp_rep, sizeof(tcp_rep), &tcp_rlen);

                if (in_order_data && ns->tcp_conn.state == TCP_ESTABLISHED
                    && seg.payload_len <= sizeof(ns->tcp_conn.retx.data) && !ns->tcp_conn.retx.active) {
                    size_t echo_len = 0U;
                    if (tcp_fsm_send_data(&ns->tcp_conn, seg.payload, seg.payload_len,
                                          tcp_rep, sizeof(tcp_rep), &echo_len) == 0 && echo_len > 0U) {
                        tcp_rlen = echo_len;
                    }
                } else if (ns->tcp_conn.state == TCP_CLOSE_WAIT) {
                    size_t fin_len = 0U;
                    if (tcp_fsm_close(&ns->tcp_conn, tcp_rep, sizeof(tcp_rep), &fin_len) == 0 && fin_len > 0U) {
                        tcp_rlen = fin_len;
                    }
                }

                if (tcp_rlen > 0U) {
                    size_t out_len = wrap_ipv4_eth(ns, eth.src, ip.src_ip, IP_PROTO_TCP, tcp_rep, tcp_rlen, reply_frame, reply_cap);
                    if (out_len > 0U) {
                        if (tcp_rlen >= 14U && (tcp_rep[13] & TCP_FLAG_RST) != 0U) {
                            ns->tcp_rsts_sent++;
                        } else {
                            ns->tcp_replies_sent++;
                        }
                    }
                    return out_len;
                }
                return 0U;
            }

            tcp_rlen = tcp_build_rst(ns->local_ip, ip.src_ip, &seg, tcp_rep, sizeof(tcp_rep));
            if (tcp_rlen > 0U) {
                size_t out_len = wrap_ipv4_eth(ns, eth.src, ip.src_ip, IP_PROTO_TCP, tcp_rep, tcp_rlen, reply_frame, reply_cap);
                if (out_len > 0U) {
                    ns->tcp_rsts_sent++;
                }
                return out_len;
            }
        }
    }
    return 0U;
}
