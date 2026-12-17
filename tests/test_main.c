#include "netstack.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_arp_ipv4_and_icmp_echo_reply(void) {
    NetStack ns;
    uint8_t our_mac[ETH_ALEN] = {0x02U, 0xAAU, 0xBBU, 0xCCU, 0xDDU, 0xEEU};
    uint8_t peer_mac[ETH_ALEN] = {0x02U, 0x01U, 0x02U, 0x03U, 0x04U, 0x05U};
    uint32_t our_ip = ipv4_addr(10U, 77U, 0U, 2U);
    uint32_t peer_ip = ipv4_addr(10U, 77U, 0U, 1U);
    netstack_init(&ns, our_mac, our_ip);

    /* 1. Build ARP Request Ethernet frame asking for 10.77.0.2 */
    uint8_t arp_req[28] = {0};
    net_write_u16(arp_req, 1U);
    net_write_u16(arp_req + 2U, ETH_TYPE_IPV4);
    arp_req[4] = 6U;
    arp_req[5] = 4U;
    net_write_u16(arp_req + 6U, 1U);
    memcpy(arp_req + 8U, peer_mac, ETH_ALEN);
    net_write_u32(arp_req + 14U, peer_ip);
    net_write_u32(arp_req + 24U, our_ip);

    EthHeader eth_req = {{0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU}, {0x02U, 0x01U, 0x02U, 0x03U, 0x04U, 0x05U}, ETH_TYPE_ARP};
    uint8_t frame[128];
    uint8_t reply[1536];
    size_t flen = eth_build(frame, sizeof(frame), &eth_req, arp_req, sizeof(arp_req));
    size_t rlen = netstack_process_frame(&ns, frame, flen, reply, sizeof(reply));
    assert(rlen == ETH_HLEN + 28U);
    assert(ns.arp_replies_sent == 1U);
    assert(memcmp(arp_cache_lookup(&ns, peer_ip), peer_mac, ETH_ALEN) == 0);

    /* 2. Build ICMP Echo Request -> expect ICMP Echo Reply */
    uint8_t icmp_req[12] = {8U, 0U, 0U, 0U, 0x12U, 0x34U, 0U, 1U, 'p', 'i', 'n', 'g'};
    net_write_u16(icmp_req + 2U, rfc1071_checksum(icmp_req, sizeof(icmp_req)));

    uint8_t ip_pkt[64];
    size_t iplen = ipv4_build(ip_pkt, sizeof(ip_pkt), peer_ip, our_ip, IP_PROTO_ICMP, 10U, icmp_req, sizeof(icmp_req));
    EthHeader eth_ip;
    memcpy(eth_ip.dst, our_mac, ETH_ALEN);
    memcpy(eth_ip.src, peer_mac, ETH_ALEN);
    eth_ip.ethertype = ETH_TYPE_IPV4;
    flen = eth_build(frame, sizeof(frame), &eth_ip, ip_pkt, iplen);

    rlen = netstack_process_frame(&ns, frame, flen, reply, sizeof(reply));
    assert(rlen > ETH_HLEN + 20U);
    assert(ns.icmp_replies_sent == 1U);
    assert(reply[ETH_HLEN + 20U] == 0U); /* Echo Reply type 0 */
}

static void test_udp_and_dns_compression(void) {
    uint32_t sip = ipv4_addr(192U, 168U, 1U, 10U);
    uint32_t dip = ipv4_addr(8U, 8U, 8U, 8U);
    uint8_t q[128];
    size_t qlen = dns_build_query(q, sizeof(q), 0x4242U, "api.example.com", 1U);
    assert(qlen > 20U);

    uint8_t udp_pkt[256];
    size_t ulen = udp_build(udp_pkt, sizeof(udp_pkt), sip, dip, 53000U, 53U, q, qlen);
    UdpHeader uh;
    const uint8_t *payload = NULL;
    size_t plen = 0U;
    assert(udp_parse(udp_pkt, ulen, sip, dip, &uh, &payload, &plen) == 0);
    assert(uh.dst_port == 53U && plen == qlen);

    /* Craft DNS reply with 0xC00C name compression pointer */
    uint8_t dns_rep[256];
    memcpy(dns_rep, q, qlen);
    net_write_u16(dns_rep + 2U, 0x8180U);
    net_write_u16(dns_rep + 6U, 1U); /* ANCOUNT = 1 */
    size_t p = qlen;
    dns_rep[p++] = 0xC0U;
    dns_rep[p++] = 0x0CU; /* pointer to question name at offset 12 */
    net_write_u16(dns_rep + p, 1U);
    p += 2U;
    net_write_u16(dns_rep + p, 1U);
    p += 2U;
    net_write_u32(dns_rep + p, 300U);
    p += 4U;
    net_write_u16(dns_rep + p, 4U);
    p += 2U;
    net_write_u32(dns_rep + p, ipv4_addr(93U, 184U, 216U, 34U));
    p += 4U;

    char name_out[64];
    uint32_t ip_out = 0U;
    assert(dns_parse_first_a_record(dns_rep, p, 0x4242U, name_out, sizeof(name_out), &ip_out) == 0);
    assert(strcmp(name_out, "api.example.com") == 0);
    assert(ip_out == ipv4_addr(93U, 184U, 216U, 34U));
}

static void test_tcp_11_state_fsm_retransmit_and_rst(void) {
    uint32_t cip = ipv4_addr(10U, 0U, 0U, 2U);
    uint32_t sip = ipv4_addr(10U, 0U, 0U, 1U);

    TcpSocket client;
    TcpSocket server;
    tcp_socket_init(&client, TCP_CLOSED, cip, 40000U, sip, 80U);
    tcp_socket_init(&server, TCP_LISTEN, sip, 80U, cip, 40000U);

    uint8_t seg_buf[512];
    size_t out_len = 0U;
    assert(tcp_fsm_connect(&client, 1000U, seg_buf, sizeof(seg_buf), &out_len) == 0);
    assert(client.state == TCP_SYN_SENT);

    TcpSegment syn = {40000U, 80U, 1000U, 0U, TCP_FLAG_SYN, 4096U, NULL, 0U};
    assert(tcp_fsm_on_segment(&server, &syn, seg_buf, sizeof(seg_buf), &out_len) == 0);
    assert(server.state == TCP_SYN_RECEIVED);

    TcpSegment syn_ack = {80U, 40000U, 7000U, 1001U, TCP_FLAG_SYN | TCP_FLAG_ACK, 4096U, NULL, 0U};
    assert(tcp_fsm_on_segment(&client, &syn_ack, seg_buf, sizeof(seg_buf), &out_len) == 0);
    assert(client.state == TCP_ESTABLISHED);

    TcpSegment ack3 = {40000U, 80U, 1001U, 7001U, TCP_FLAG_ACK, 4096U, NULL, 0U};
    assert(tcp_fsm_on_segment(&server, &ack3, seg_buf, sizeof(seg_buf), &out_len) == 0);
    assert(server.state == TCP_ESTABLISHED);

    /* Data send + retransmit queue + cumulative ACK clearing retx */
    const uint8_t payload[] = "GET /";
    assert(tcp_fsm_send_data(&client, payload, 5U, seg_buf, sizeof(seg_buf), &out_len) == 0);
    assert(client.retx.active == 1);
    assert(tcp_fsm_tick_retransmit(&client, seg_buf, sizeof(seg_buf), &out_len) == 0);
    assert(client.retx.retries == 1 && out_len == 25U);

    TcpSegment data_ack = {80U, 40000U, 7001U, 1006U, TCP_FLAG_ACK, 4096U, NULL, 0U};
    assert(tcp_fsm_on_segment(&client, &data_ack, seg_buf, sizeof(seg_buf), &out_len) == 0);
    assert(client.retx.active == 0);

    /* 4-way active & passive teardown through FIN_WAIT_1 -> FIN_WAIT_2 -> TIME_WAIT and CLOSE_WAIT -> LAST_ACK -> CLOSED */
    assert(tcp_fsm_close(&client, seg_buf, sizeof(seg_buf), &out_len) == 0);
    assert(client.state == TCP_FIN_WAIT_1);

    TcpSegment fin1 = {40000U, 80U, 1006U, 7001U, TCP_FLAG_FIN | TCP_FLAG_ACK, 4096U, NULL, 0U};
    assert(tcp_fsm_on_segment(&server, &fin1, seg_buf, sizeof(seg_buf), &out_len) == 0);
    assert(server.state == TCP_CLOSE_WAIT);

    TcpSegment fin_ack_c = {80U, 40000U, 7001U, 1007U, TCP_FLAG_ACK, 4096U, NULL, 0U};
    assert(tcp_fsm_on_segment(&client, &fin_ack_c, seg_buf, sizeof(seg_buf), &out_len) == 0);
    assert(client.state == TCP_FIN_WAIT_2);

    assert(tcp_fsm_close(&server, seg_buf, sizeof(seg_buf), &out_len) == 0);
    assert(server.state == TCP_LAST_ACK);

    TcpSegment fin2 = {80U, 40000U, 7001U, 1007U, TCP_FLAG_FIN | TCP_FLAG_ACK, 4096U, NULL, 0U};
    assert(tcp_fsm_on_segment(&client, &fin2, seg_buf, sizeof(seg_buf), &out_len) == 0);
    assert(client.state == TCP_TIME_WAIT);

    TcpSegment last_ack = {40000U, 80U, 1007U, 7002U, TCP_FLAG_ACK, 4096U, NULL, 0U};
    assert(tcp_fsm_on_segment(&server, &last_ack, seg_buf, sizeof(seg_buf), &out_len) == 0);
    assert(server.state == TCP_CLOSED);

    /* Explicit simultaneous close path (CLOSING) and RST reset */
    TcpSocket sim;
    tcp_socket_init(&sim, TCP_ESTABLISHED, cip, 1234U, sip, 80U);
    assert(tcp_fsm_close(&sim, seg_buf, sizeof(seg_buf), &out_len) == 0);
    TcpSegment sim_fin = {80U, 1234U, 50U, 0U, TCP_FLAG_FIN, 4096U, NULL, 0U};
    assert(tcp_fsm_on_segment(&sim, &sim_fin, seg_buf, sizeof(seg_buf), &out_len) == 0);
    assert(sim.state == TCP_CLOSING);
    TcpSegment rst = {80U, 1234U, 51U, 0U, TCP_FLAG_RST, 0U, NULL, 0U};
    assert(tcp_fsm_on_segment(&sim, &rst, seg_buf, sizeof(seg_buf), &out_len) == 0);
    assert(sim.state == TCP_CLOSED);
}

int main(void) {
    test_arp_ipv4_and_icmp_echo_reply();
    test_udp_and_dns_compression();
    test_tcp_11_state_fsm_retransmit_and_rst();
    printf("c-tcp-ip-stack: 3/3 protocol suites passed\n");
    return 0;
}
