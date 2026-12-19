#include "netstack.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_checksum_and_endianness(void) {
    uint8_t buf[6] = {0};
    net_write_u16(buf, 0x1234U);
    net_write_u32(buf + 2U, 0xDEADBEEFU);
    assert(net_read_u16(buf) == 0x1234U);
    assert(net_read_u32(buf + 2U) == 0xDEADBEEFU);
    assert(ipv4_addr(10U, 77U, 0U, 2U) == 0x0A4D0002U);

    /* RFC 1071 Section 3 canonical test vector */
    uint8_t rfc_vec[8] = {0x00U, 0x01U, 0xF2U, 0x03U, 0xF4U, 0xF5U, 0xF6U, 0xF7U};
    uint16_t csum = rfc1071_checksum(rfc_vec, sizeof(rfc_vec));
    assert((uint16_t)(~csum & 0xFFFFU) == 0xDDF2U);

    /* Odd-length payload checksum verification */
    uint8_t odd[7] = {0x45U, 0x00U, 0x00U, 0x00U, 0xABU, 0xCDU, 0xEFU};
    uint16_t oc = rfc1071_checksum(odd, sizeof(odd));
    net_write_u16(odd + 2U, oc);
    assert(rfc1071_checksum(odd, sizeof(odd)) == 0U);
}

static void test_ethernet_module(void) {
    EthHeader hdr = {{0x02U, 0xAAU, 0xBBU, 0xCCU, 0xDDU, 0xEEU},
                     {0x02U, 0x11U, 0x22U, 0x33U, 0x44U, 0x55U},
                     ETH_TYPE_IPV4};
    const uint8_t data[4] = {1U, 2U, 3U, 4U};
    uint8_t frame[32];

    assert(eth_build(frame, 10U, &hdr, data, sizeof(data)) == 0U);
    size_t flen = eth_build(frame, sizeof(frame), &hdr, data, sizeof(data));
    assert(flen == ETH_HLEN + sizeof(data));

    EthHeader parsed;
    const uint8_t *payload = NULL;
    size_t plen = 0U;
    assert(eth_parse(frame, 13U, &parsed, &payload, &plen) == -1);
    assert(eth_parse(NULL, flen, &parsed, &payload, &plen) == -1);
    assert(eth_parse(frame, flen, &parsed, &payload, &plen) == 0);
    assert(parsed.ethertype == ETH_TYPE_IPV4);
    assert(memcmp(parsed.dst, hdr.dst, ETH_ALEN) == 0);
    assert(memcmp(parsed.src, hdr.src, ETH_ALEN) == 0);
    assert(plen == sizeof(data) && memcmp(payload, data, sizeof(data)) == 0);
}

static void test_arp_module_and_cache_eviction(void) {
    NetStack ns;
    uint8_t our_mac[ETH_ALEN] = {0x02U, 0xAAU, 0xBBU, 0xCCU, 0xDDU, 0xEEU};
    uint32_t our_ip = ipv4_addr(10U, 77U, 0U, 2U);
    netstack_init(&ns, our_mac, our_ip);

    uint8_t bad_arp[28] = {0};
    ArpPacket ap;
    assert(arp_parse(bad_arp, 20U, &ap) == -1);
    assert(arp_parse(bad_arp, sizeof(bad_arp), &ap) == -1); /* htype != 1 */

    uint8_t peer_mac[ETH_ALEN] = {0x02U, 0x01U, 0x02U, 0x03U, 0x04U, 0x05U};
    uint8_t rep[28];
    assert(arp_build_reply(rep, 20U, our_mac, our_ip, peer_mac, ipv4_addr(10U, 77U, 0U, 1U)) == 0U);
    assert(arp_build_reply(rep, sizeof(rep), our_mac, our_ip, peer_mac, ipv4_addr(10U, 77U, 0U, 1U)) == 28U);
    assert(arp_parse(rep, sizeof(rep), &ap) == 0);
    assert(ap.opcode == 2U && ap.spa == our_ip && ap.tpa == ipv4_addr(10U, 77U, 0U, 1U));

    /* Fill cache past ARP_CACHE_MAX and confirm round-robin eviction */
    for (uint8_t i = 0U; i < ARP_CACHE_MAX + 2U; i++) {
        uint8_t m[ETH_ALEN] = {0x02U, 0x00U, 0x00U, 0x00U, 0x00U, i};
        arp_cache_update(&ns, ipv4_addr(10U, 0U, 0U, (uint8_t)(i + 1U)), m);
    }
    assert(arp_cache_lookup(&ns, ipv4_addr(10U, 0U, 0U, 1U)) == NULL);
    assert(arp_cache_lookup(&ns, ipv4_addr(10U, 0U, 0U, 2U)) == NULL);
    assert(arp_cache_lookup(&ns, ipv4_addr(10U, 0U, 0U, 3U)) != NULL);
    const uint8_t *last = arp_cache_lookup(&ns, ipv4_addr(10U, 0U, 0U, (uint8_t)(ARP_CACHE_MAX + 2U)));
    assert(last != NULL && last[5] == (uint8_t)(ARP_CACHE_MAX + 1U));
}

static void test_ipv4_and_icmp_edge_cases(void) {
    uint32_t sip = ipv4_addr(10U, 77U, 0U, 1U);
    uint32_t dip = ipv4_addr(10U, 77U, 0U, 2U);
    uint8_t icmp_req[12] = {8U, 0U, 0U, 0U, 0x12U, 0x34U, 0U, 1U, 'p', 'i', 'n', 'g'};
    net_write_u16(icmp_req + 2U, rfc1071_checksum(icmp_req, sizeof(icmp_req)));

    uint8_t ip_pkt[64];
    size_t iplen = ipv4_build(ip_pkt, sizeof(ip_pkt), sip, dip, IP_PROTO_ICMP, 42U, icmp_req, sizeof(icmp_req));
    assert(iplen == 32U);

    /* Ethernet padding beyond total_len must be ignored */
    memset(ip_pkt + iplen, 0xAA, 14U);
    IPv4Header hdr;
    const uint8_t *pl = NULL;
    size_t plen = 0U;
    assert(ipv4_parse(ip_pkt, iplen + 14U, &hdr, &pl, &plen) == 0);
    assert(plen == sizeof(icmp_req) && hdr.proto == IP_PROTO_ICMP);

    /* Corrupt IPv4 header checksum -> rejected */
    ip_pkt[19] ^= 0x01U;
    assert(ipv4_parse(ip_pkt, iplen, &hdr, &pl, &plen) == -1);
    ip_pkt[19] ^= 0x01U;

    /* Bad IPv4 version -> rejected */
    uint8_t bad_ver[32];
    memcpy(bad_ver, ip_pkt, iplen);
    bad_ver[0] = 0x65U;
    assert(ipv4_parse(bad_ver, iplen, &hdr, &pl, &plen) == -1);

    /* IPv4 header with 4 bytes of options (IHL=6 -> 24 bytes) */
    uint8_t opt_ip[36] = {0};
    opt_ip[0] = 0x46U;
    net_write_u16(opt_ip + 2U, 36U);
    opt_ip[8] = 64U;
    opt_ip[9] = IP_PROTO_ICMP;
    net_write_u32(opt_ip + 12U, sip);
    net_write_u32(opt_ip + 16U, dip);
    net_write_u16(opt_ip + 10U, rfc1071_checksum(opt_ip, 24U));
    memcpy(opt_ip + 24U, icmp_req, sizeof(icmp_req));
    assert(ipv4_parse(opt_ip, sizeof(opt_ip), &hdr, &pl, &plen) == 0);
    assert(hdr.ihl == 24U && plen == sizeof(icmp_req));

    /* ICMP Echo Reply success + corrupt ICMP checksum rejection + non-echo rejection */
    uint8_t reply_ip[64];
    assert(icmp_handle_echo(&hdr, pl, plen, reply_ip, sizeof(reply_ip)) == 32U);
    assert(reply_ip[20] == 0U && rfc1071_checksum(reply_ip + 20U, sizeof(icmp_req)) == 0U);

    uint8_t bad_icmp[12];
    memcpy(bad_icmp, icmp_req, sizeof(icmp_req));
    bad_icmp[11] ^= 0xFFU;
    assert(icmp_handle_echo(&hdr, bad_icmp, sizeof(bad_icmp), reply_ip, sizeof(reply_ip)) == 0U);
    assert(icmp_handle_echo(&hdr, reply_ip + 20U, sizeof(icmp_req), reply_ip, sizeof(reply_ip)) == 0U);
    assert(icmp_handle_echo(&hdr, icmp_req, 4U, reply_ip, sizeof(reply_ip)) == 0U);
}

static void test_udp_module_and_rfc768_edges(void) {
    uint32_t sip = ipv4_addr(10U, 77U, 0U, 1U);
    uint32_t dip = ipv4_addr(10U, 77U, 0U, 2U);
    const uint8_t body[] = "udp-payload";
    uint8_t pkt[64];

    size_t ulen = udp_build(pkt, sizeof(pkt), sip, dip, 50000U, 7777U, body, sizeof(body) - 1U);
    assert(ulen == 8U + sizeof(body) - 1U);

    UdpHeader uh;
    const uint8_t *pl = NULL;
    size_t plen = 0U;
    assert(udp_parse(pkt, ulen, sip, dip, &uh, &pl, &plen) == 0);
    assert(uh.src_port == 50000U && uh.dst_port == 7777U && plen == sizeof(body) - 1U);

    /* Corrupt payload -> checksum mismatch rejected */
    pkt[10] ^= 0x01U;
    assert(udp_parse(pkt, ulen, sip, dip, &uh, &pl, &plen) == -1);

    /* RFC 768: zero checksum field disables checksum verification */
    pkt[6] = 0U;
    pkt[7] = 0U;
    assert(udp_parse(pkt, ulen, sip, dip, &uh, &pl, &plen) == 0);

    /* Truncated / oversized length field rejected */
    assert(udp_parse(pkt, 7U, sip, dip, &uh, &pl, &plen) == -1);
    net_write_u16(pkt + 4U, 99U);
    assert(udp_parse(pkt, ulen, sip, dip, &uh, &pl, &plen) == -1);
}

static void test_dns_module_compression_and_malformed(void) {
    uint8_t q[128];
    assert(dns_build_query(q, sizeof(q), 1U, "", 1U) == 0U);
    assert(dns_build_query(q, sizeof(q), 1U, "bad..example.com", 1U) == 0U);
    assert(dns_build_query(q, sizeof(q), 1U, "trailing.", 1U) == 0U);

    size_t qlen = dns_build_query(q, sizeof(q), 0x4242U, "api.example.com", 1U);
    assert(qlen > 20U);

    /* Craft DNS reply with CNAME (type 5) followed by compressed A record (0xC00C) */
    uint8_t dns_rep[256];
    memcpy(dns_rep, q, qlen);
    net_write_u16(dns_rep + 2U, 0x8180U);
    net_write_u16(dns_rep + 6U, 2U); /* ANCOUNT = 2 */
    size_t p = qlen;

    /* Answer 1: CNAME record (skipped) */
    dns_rep[p++] = 0xC0U;
    dns_rep[p++] = 0x0CU;
    net_write_u16(dns_rep + p, 5U);
    p += 2U;
    net_write_u16(dns_rep + p, 1U);
    p += 2U;
    net_write_u32(dns_rep + p, 60U);
    p += 4U;
    net_write_u16(dns_rep + p, 2U);
    p += 2U;
    dns_rep[p++] = 0xC0U;
    dns_rep[p++] = 0x0CU;

    /* Answer 2: A record using 0xC00C compression pointer */
    dns_rep[p++] = 0xC0U;
    dns_rep[p++] = 0x0CU;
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
    assert(dns_parse_first_a_record(dns_rep, p, 0x9999U, name_out, sizeof(name_out), &ip_out) == -1);
    assert(dns_parse_first_a_record(dns_rep, p, 0x4242U, name_out, sizeof(name_out), &ip_out) == 0);
    assert(strcmp(name_out, "api.example.com") == 0);
    assert(ip_out == ipv4_addr(93U, 184U, 216U, 34U));

    /* Malformed DNS: self-referencing pointer loop at offset 12 -> rejected */
    uint8_t loop_msg[32] = {0};
    net_write_u16(loop_msg, 0x1111U);
    net_write_u16(loop_msg + 4U, 1U);
    loop_msg[12] = 0xC0U;
    loop_msg[13] = 0x0CU;
    assert(dns_parse_first_a_record(loop_msg, sizeof(loop_msg), 0x1111U, name_out, sizeof(name_out), &ip_out) == -1);

    /* Malformed DNS: out-of-bounds compression pointer -> rejected */
    loop_msg[12] = 0xC0U;
    loop_msg[13] = 0xFFU;
    assert(dns_parse_first_a_record(loop_msg, sizeof(loop_msg), 0x1111U, name_out, sizeof(name_out), &ip_out) == -1);

    /* Malformed DNS: reserved 0x40 label bits -> rejected */
    loop_msg[12] = 0x41U;
    assert(dns_parse_first_a_record(loop_msg, sizeof(loop_msg), 0x1111U, name_out, sizeof(name_out), &ip_out) == -1);
}

static void test_tcp_wire_parse_fsm_ooo_zerownd_wrap_and_rst(void) {
    uint32_t cip = ipv4_addr(10U, 0U, 0U, 2U);
    uint32_t sip = ipv4_addr(10U, 0U, 0U, 1U);

    TcpSocket client;
    TcpSocket server;
    tcp_socket_init(&client, TCP_CLOSED, cip, 40000U, sip, 80U);
    tcp_socket_init(&server, TCP_LISTEN, sip, 80U, cip, 40000U);

    /* Sequence wrap-around near 0xFFFFFFFC */
    uint8_t wire[512];
    size_t out_len = 0U;
    assert(tcp_fsm_connect(&client, 0xFFFFFFFCU, wire, sizeof(wire), &out_len) == 0);
    assert(client.state == TCP_SYN_SENT);
    assert(out_len == 20U);

    /* Parse raw SYN wire segment and verify corrupt checksum rejection */
    TcpSegment parsed;
    assert(tcp_parse(wire, out_len, cip, sip, &parsed) == 0);
    assert(parsed.seq == 0xFFFFFFFCU && parsed.flags == TCP_FLAG_SYN);
    wire[13] ^= 0x01U;
    assert(tcp_parse(wire, out_len, cip, sip, &parsed) == -1);
    wire[13] ^= 0x01U;
    assert(tcp_parse(wire, 19U, cip, sip, &parsed) == -1);

    /* Complete 3-way handshake using parsed wire segments */
    assert(tcp_fsm_on_segment(&server, &parsed, wire, sizeof(wire), &out_len) == 0);
    assert(server.state == TCP_SYN_RECEIVED && out_len == 20U);
    assert(tcp_parse(wire, out_len, sip, cip, &parsed) == 0);
    assert((parsed.flags & (TCP_FLAG_SYN | TCP_FLAG_ACK)) == (TCP_FLAG_SYN | TCP_FLAG_ACK));

    assert(tcp_fsm_on_segment(&client, &parsed, wire, sizeof(wire), &out_len) == 0);
    assert(client.state == TCP_ESTABLISHED && out_len == 20U);
    assert(tcp_parse(wire, out_len, cip, sip, &parsed) == 0);

    assert(tcp_fsm_on_segment(&server, &parsed, wire, sizeof(wire), &out_len) == 0);
    assert(server.state == TCP_ESTABLISHED);

    /* Data across 32-bit sequence wrap (0xFFFFFFFD + 5 -> 0x00000002) + retransmit + ACK */
    const uint8_t payload[] = "GET /";
    assert(tcp_fsm_send_data(&client, payload, 5U, wire, sizeof(wire), &out_len) == 0);
    assert(client.snd_nxt == 0x00000002U && client.retx.active == 1);
    assert(tcp_fsm_tick_retransmit(&client, wire, sizeof(wire), &out_len) == 0);
    assert(client.retx.retries == 1 && out_len == 25U);

    /* Out-of-order segment on server triggers dup-ACK without advancing rcv_nxt */
    TcpSegment ooo = {40000U, 80U, 0x00000010U, 7001U, TCP_FLAG_ACK | TCP_FLAG_PSH, 4096U, payload, 5U};
    uint32_t before_rcv = server.rcv_nxt;
    assert(tcp_fsm_on_segment(&server, &ooo, wire, sizeof(wire), &out_len) == 0);
    assert(server.rcv_nxt == before_rcv && server.ooo_drops == 1U && server.dup_acks_sent == 1U);
    assert(tcp_parse(wire, out_len, sip, cip, &parsed) == 0 && parsed.ack == before_rcv);

    /* In-order segment advances rcv_nxt and returns cumulative ACK with zero window */
    TcpSegment in_order = {40000U, 80U, 0xFFFFFFFDU, 7001U, TCP_FLAG_ACK | TCP_FLAG_PSH, 4096U, payload, 5U};
    assert(tcp_fsm_on_segment(&server, &in_order, wire, sizeof(wire), &out_len) == 0);
    assert(server.rcv_nxt == 0x00000002U);

    TcpSegment zwnd_ack = {80U, 40000U, 7001U, 0x00000002U, TCP_FLAG_ACK, 0U, NULL, 0U};
    assert(tcp_fsm_on_segment(&client, &zwnd_ack, wire, sizeof(wire), &out_len) == 0);
    assert(client.retx.active == 0 && client.snd_wnd == 0U);

    /* Zero window blocks sending new data until window re-opens */
    assert(tcp_fsm_send_data(&client, payload, 5U, wire, sizeof(wire), &out_len) == -1);
    TcpSegment wnd_open = {80U, 40000U, 7001U, 0x00000002U, TCP_FLAG_ACK, 4096U, NULL, 0U};
    assert(tcp_fsm_on_segment(&client, &wnd_open, wire, sizeof(wire), &out_len) == 0);
    assert(client.snd_wnd == 4096U);

    /* 4-way teardown: FIN_WAIT_1 -> FIN_WAIT_2 -> TIME_WAIT and CLOSE_WAIT -> LAST_ACK -> CLOSED */
    assert(tcp_fsm_close(&client, wire, sizeof(wire), &out_len) == 0);
    assert(client.state == TCP_FIN_WAIT_1);
    assert(tcp_parse(wire, out_len, cip, sip, &parsed) == 0);
    assert(tcp_fsm_on_segment(&server, &parsed, wire, sizeof(wire), &out_len) == 0);
    assert(server.state == TCP_CLOSE_WAIT);
    assert(tcp_parse(wire, out_len, sip, cip, &parsed) == 0);
    assert(tcp_fsm_on_segment(&client, &parsed, wire, sizeof(wire), &out_len) == 0);
    assert(client.state == TCP_FIN_WAIT_2);

    assert(tcp_fsm_close(&server, wire, sizeof(wire), &out_len) == 0);
    assert(server.state == TCP_LAST_ACK);
    assert(tcp_parse(wire, out_len, sip, cip, &parsed) == 0);
    assert(tcp_fsm_on_segment(&client, &parsed, wire, sizeof(wire), &out_len) == 0);
    assert(client.state == TCP_TIME_WAIT);
    assert(tcp_parse(wire, out_len, cip, sip, &parsed) == 0);
    assert(tcp_fsm_on_segment(&server, &parsed, wire, sizeof(wire), &out_len) == 0);
    assert(server.state == TCP_CLOSED);

    /* Simultaneous close (CLOSING), max retransmit abort, and RST handling */
    TcpSocket sim;
    tcp_socket_init(&sim, TCP_ESTABLISHED, cip, 1234U, sip, 80U);
    assert(tcp_fsm_close(&sim, wire, sizeof(wire), &out_len) == 0);
    TcpSegment sim_fin = {80U, 1234U, 50U, 0U, TCP_FLAG_FIN, 4096U, NULL, 0U};
    assert(tcp_fsm_on_segment(&sim, &sim_fin, wire, sizeof(wire), &out_len) == 0);
    assert(sim.state == TCP_CLOSING);
    TcpSegment rst = {80U, 1234U, 51U, 0U, TCP_FLAG_RST, 0U, NULL, 0U};
    assert(tcp_fsm_on_segment(&sim, &rst, wire, sizeof(wire), &out_len) == 0);
    assert(sim.state == TCP_CLOSED);

    /* Retransmit retry limit aborts stalled socket */
    TcpSocket stalled;
    tcp_socket_init(&stalled, TCP_ESTABLISHED, cip, 2222U, sip, 80U);
    stalled.max_retries = 2;
    assert(tcp_fsm_send_data(&stalled, payload, 5U, wire, sizeof(wire), &out_len) == 0);
    assert(tcp_fsm_tick_retransmit(&stalled, wire, sizeof(wire), &out_len) == 0);
    assert(tcp_fsm_tick_retransmit(&stalled, wire, sizeof(wire), &out_len) == 0);
    assert(tcp_fsm_tick_retransmit(&stalled, wire, sizeof(wire), &out_len) == -1);
    assert(stalled.state == TCP_CLOSED);
}

static size_t build_eth_ipv4(uint8_t *out, size_t cap, const uint8_t dst_mac[ETH_ALEN],
                             const uint8_t src_mac[ETH_ALEN], uint32_t sip, uint32_t dip,
                             uint8_t proto, const uint8_t *l4, size_t l4_len) {
    uint8_t ip_buf[1500];
    size_t iplen = ipv4_build(ip_buf, sizeof(ip_buf), sip, dip, proto, 1U, l4, l4_len);
    assert(iplen > 0U);
    EthHeader eh;
    memcpy(eh.dst, dst_mac, ETH_ALEN);
    memcpy(eh.src, src_mac, ETH_ALEN);
    eh.ethertype = ETH_TYPE_IPV4;
    return eth_build(out, cap, &eh, ip_buf, iplen);
}

static void test_netstack_e2e_arp_icmp_udp_tcp_and_rst(void) {
    NetStack ns;
    uint8_t our_mac[ETH_ALEN] = {0x02U, 0xAAU, 0xBBU, 0xCCU, 0xDDU, 0xEEU};
    uint8_t peer_mac[ETH_ALEN] = {0x02U, 0x01U, 0x02U, 0x03U, 0x04U, 0x05U};
    uint32_t our_ip = ipv4_addr(10U, 77U, 0U, 2U);
    uint32_t peer_ip = ipv4_addr(10U, 77U, 0U, 1U);
    netstack_init(&ns, our_mac, our_ip);
    netstack_enable_udp_echo(&ns, 7777U);
    netstack_enable_tcp_echo(&ns, 8080U);

    uint8_t frame[1536];
    uint8_t reply[1536];

    /* 1. ARP Request -> ARP Reply */
    uint8_t arp_req[28] = {0};
    net_write_u16(arp_req, 1U);
    net_write_u16(arp_req + 2U, ETH_TYPE_IPV4);
    arp_req[4] = 6U;
    arp_req[5] = 4U;
    net_write_u16(arp_req + 6U, 1U);
    memcpy(arp_req + 8U, peer_mac, ETH_ALEN);
    net_write_u32(arp_req + 14U, peer_ip);
    net_write_u32(arp_req + 24U, our_ip);
    EthHeader eth_arp = {{0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU}, {0x02U, 0x01U, 0x02U, 0x03U, 0x04U, 0x05U}, ETH_TYPE_ARP};
    size_t flen = eth_build(frame, sizeof(frame), &eth_arp, arp_req, sizeof(arp_req));
    assert(netstack_process_frame(&ns, frame, flen, reply, sizeof(reply)) == ETH_HLEN + 28U);
    assert(ns.arp_replies_sent == 1U);

    /* 2. ICMP Echo */
    uint8_t icmp_req[12] = {8U, 0U, 0U, 0U, 0x12U, 0x34U, 0U, 1U, 'p', 'i', 'n', 'g'};
    net_write_u16(icmp_req + 2U, rfc1071_checksum(icmp_req, sizeof(icmp_req)));
    flen = build_eth_ipv4(frame, sizeof(frame), our_mac, peer_mac, peer_ip, our_ip, IP_PROTO_ICMP, icmp_req, sizeof(icmp_req));
    assert(netstack_process_frame(&ns, frame, flen, reply, sizeof(reply)) > ETH_HLEN + 20U);
    assert(ns.icmp_replies_sent == 1U && reply[ETH_HLEN + 20U] == 0U);

    /* 3. UDP Echo over Ethernet/IPv4 */
    const uint8_t umsg[] = "echo-udp";
    uint8_t udp_buf[64];
    size_t ulen = udp_build(udp_buf, sizeof(udp_buf), peer_ip, our_ip, 44444U, 7777U, umsg, 8U);
    flen = build_eth_ipv4(frame, sizeof(frame), our_mac, peer_mac, peer_ip, our_ip, IP_PROTO_UDP, udp_buf, ulen);
    size_t rlen = netstack_process_frame(&ns, frame, flen, reply, sizeof(reply));
    assert(rlen > ETH_HLEN + 28U && ns.udp_replies_sent == 1U);
    UdpHeader uh;
    const uint8_t *upl = NULL;
    size_t uplen = 0U;
    assert(udp_parse(reply + ETH_HLEN + 20U, rlen - ETH_HLEN - 20U, our_ip, peer_ip, &uh, &upl, &uplen) == 0);
    assert(uplen == 8U && memcmp(upl, umsg, 8U) == 0);

    /* 4. TCP Echo handshake + payload + FIN teardown over Ethernet/IPv4 */
    TcpSocket cli;
    tcp_socket_init(&cli, TCP_CLOSED, peer_ip, 51000U, our_ip, 8080U);
    uint8_t tseg[256];
    size_t tlen = 0U;
    assert(tcp_fsm_connect(&cli, 500U, tseg, sizeof(tseg), &tlen) == 0);
    flen = build_eth_ipv4(frame, sizeof(frame), our_mac, peer_mac, peer_ip, our_ip, IP_PROTO_TCP, tseg, tlen);
    rlen = netstack_process_frame(&ns, frame, flen, reply, sizeof(reply));
    assert(rlen >= ETH_HLEN + 40U);

    TcpSegment srv_seg;
    assert(tcp_parse(reply + ETH_HLEN + 20U, rlen - ETH_HLEN - 20U, our_ip, peer_ip, &srv_seg) == 0);
    assert(tcp_fsm_on_segment(&cli, &srv_seg, tseg, sizeof(tseg), &tlen) == 0);
    flen = build_eth_ipv4(frame, sizeof(frame), our_mac, peer_mac, peer_ip, our_ip, IP_PROTO_TCP, tseg, tlen);
    (void)netstack_process_frame(&ns, frame, flen, reply, sizeof(reply));
    assert(ns.tcp_conn.state == TCP_ESTABLISHED);

    const uint8_t tmsg[] = "hello-tcp";
    assert(tcp_fsm_send_data(&cli, tmsg, 9U, tseg, sizeof(tseg), &tlen) == 0);
    flen = build_eth_ipv4(frame, sizeof(frame), our_mac, peer_mac, peer_ip, our_ip, IP_PROTO_TCP, tseg, tlen);
    rlen = netstack_process_frame(&ns, frame, flen, reply, sizeof(reply));
    assert(rlen >= ETH_HLEN + 40U + 9U);
    assert(tcp_parse(reply + ETH_HLEN + 20U, rlen - ETH_HLEN - 20U, our_ip, peer_ip, &srv_seg) == 0);
    assert(srv_seg.payload_len == 9U && memcmp(srv_seg.payload, tmsg, 9U) == 0);

    /* 5. TCP SYN to closed port -> RST|ACK */
    TcpSocket closed_cli;
    tcp_socket_init(&closed_cli, TCP_CLOSED, peer_ip, 52000U, our_ip, 9999U);
    assert(tcp_fsm_connect(&closed_cli, 900U, tseg, sizeof(tseg), &tlen) == 0);
    flen = build_eth_ipv4(frame, sizeof(frame), our_mac, peer_mac, peer_ip, our_ip, IP_PROTO_TCP, tseg, tlen);
    rlen = netstack_process_frame(&ns, frame, flen, reply, sizeof(reply));
    assert(rlen == ETH_HLEN + 40U && ns.tcp_rsts_sent == 1U);
    assert(tcp_parse(reply + ETH_HLEN + 20U, rlen - ETH_HLEN - 20U, our_ip, peer_ip, &srv_seg) == 0);
    assert((srv_seg.flags & (TCP_FLAG_RST | TCP_FLAG_ACK)) == (TCP_FLAG_RST | TCP_FLAG_ACK));
    assert(srv_seg.ack == 901U);
}


static void test_hardening_overflow_rst_mtu_dns_and_fuzz(void) {
    uint8_t buf[1536];
    uint8_t out[1536];
    uint8_t tiny[4];

    /* 1. SIZE_MAX overflow and NULL-payload guards */
    EthHeader eh = {{0x02U, 1U, 2U, 3U, 4U, 5U}, {0x02U, 6U, 7U, 8U, 9U, 10U}, ETH_TYPE_IPV4};
    assert(eth_build(buf, sizeof(buf), &eh, NULL, SIZE_MAX - 5U) == 0U);
    assert(eth_build(buf, sizeof(buf), &eh, NULL, 10U) == 0U);
    assert(ipv4_build(buf, sizeof(buf), 1U, 2U, IP_PROTO_UDP, 1U, NULL, SIZE_MAX - 10U) == 0U);
    assert(ipv4_build(buf, sizeof(buf), 1U, 2U, IP_PROTO_UDP, 1U, NULL, 8U) == 0U);
    assert(udp_build(buf, sizeof(buf), 1U, 2U, 1000U, 2000U, NULL, SIZE_MAX - 4U) == 0U);
    assert(udp_build(buf, sizeof(buf), 1U, 2U, 1000U, 2000U, NULL, 4U) == 0U);

    /* 2. IPv4 fragmented packets rejected */
    uint8_t dummy[8] = {0};
    size_t ip_len = ipv4_build(buf, sizeof(buf), ipv4_addr(10U, 0U, 0U, 1U), ipv4_addr(10U, 0U, 0U, 2U),
                               IP_PROTO_UDP, 7U, dummy, sizeof(dummy));
    assert(ip_len == 28U);
    buf[6] = 0x20U; /* MF flag set */
    buf[10] = 0U;
    buf[11] = 0U;
    net_write_u16(buf + 10U, rfc1071_checksum(buf, 20U));
    IPv4Header iph;
    assert(ipv4_parse(buf, ip_len, &iph, NULL, NULL) != 0);

    /* 3. RFC 793: incoming RST in TCP_LISTEN is ignored */
    TcpSocket srv;
    tcp_socket_init(&srv, TCP_LISTEN, ipv4_addr(10U, 0U, 0U, 1U), 8080U, 0U, 0U);
    TcpSegment rst_seg = {50000U, 8080U, 100U, 0U, TCP_FLAG_RST, 0U, NULL, 0U};
    size_t rlen = 99U;
    assert(tcp_fsm_on_segment(&srv, &rst_seg, out, sizeof(out), &rlen) == 0);
    assert(srv.state == TCP_LISTEN && rlen == 0U);

    /* 4. Buffer-too-small errors never mutate TCP FSM state */
    TcpSocket cli;
    tcp_socket_init(&cli, TCP_CLOSED, ipv4_addr(10U, 0U, 0U, 2U), 12345U, ipv4_addr(10U, 0U, 0U, 1U), 8080U);
    assert(tcp_fsm_connect(&cli, 1000U, tiny, sizeof(tiny), &rlen) != 0);
    assert(cli.state == TCP_CLOSED && cli.snd_nxt == 0U && rlen == 0U);
    tcp_socket_init(&cli, TCP_ESTABLISHED, ipv4_addr(10U, 0U, 0U, 2U), 12345U, ipv4_addr(10U, 0U, 0U, 1U), 8080U);
    cli.snd_una = 10U;
    cli.snd_nxt = 10U;
    assert(tcp_fsm_send_data(&cli, (const uint8_t *)"abc", 3U, tiny, sizeof(tiny), &rlen) != 0);
    assert(cli.snd_nxt == 10U && !cli.retx.active);
    assert(tcp_fsm_close(&cli, tiny, sizeof(tiny), &rlen) != 0);
    assert(cli.state == TCP_ESTABLISHED && cli.snd_nxt == 10U);

    /* 5. Exact 1500B MTU (1472B UDP payload) echo + small reply_cap counter invariance */
    NetStack ns;
    uint8_t smac[ETH_ALEN] = {0x02U, 1U, 2U, 3U, 4U, 5U};
    uint8_t cmac[ETH_ALEN] = {0x02U, 6U, 7U, 8U, 9U, 10U};
    uint32_t sip = ipv4_addr(10U, 77U, 0U, 2U);
    uint32_t cip = ipv4_addr(10U, 77U, 0U, 1U);
    netstack_init(&ns, smac, sip);
    netstack_enable_udp_echo(&ns, 7777U);
    netstack_enable_tcp_echo(&ns, 8080U);

    uint8_t max_udp_payload[1472];
    memset(max_udp_payload, 'Z', sizeof(max_udp_payload));
    uint8_t ubuf[1480];
    size_t ulen = udp_build(ubuf, sizeof(ubuf), cip, sip, 40000U, 7777U, max_udp_payload, sizeof(max_udp_payload));
    assert(ulen == 1480U);
    size_t flen = build_eth_ipv4(buf, sizeof(buf), smac, cmac, cip, sip, IP_PROTO_UDP, ubuf, ulen);
    assert(flen == 1514U);
    assert(netstack_process_frame(&ns, buf, flen, out, sizeof(out)) == 1514U);
    assert(ns.udp_replies_sent == 1U);
    assert(netstack_process_frame(&ns, buf, flen, tiny, sizeof(tiny)) == 0U);
    assert(ns.udp_replies_sent == 1U);

    /* 6. Invalid ARP opcode does not pollute ARP cache */
    uint8_t bad_arp[28] = {0};
    net_write_u16(bad_arp, 1U);
    net_write_u16(bad_arp + 2U, ETH_TYPE_IPV4);
    bad_arp[4] = 6U;
    bad_arp[5] = 4U;
    net_write_u16(bad_arp + 6U, 99U);
    memcpy(bad_arp + 8U, cmac, ETH_ALEN);
    net_write_u32(bad_arp + 14U, ipv4_addr(10U, 77U, 0U, 99U));
    EthHeader eth_bad_arp = {{0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU}, {0x02U, 6U, 7U, 8U, 9U, 10U}, ETH_TYPE_ARP};
    flen = eth_build(buf, sizeof(buf), &eth_bad_arp, bad_arp, sizeof(bad_arp));
    assert(netstack_process_frame(&ns, buf, flen, out, sizeof(out)) == 0U);
    assert(arp_cache_lookup(&ns, ipv4_addr(10U, 77U, 0U, 99U)) == NULL);

    /* 7. DNS compression pointer into 12-byte header rejected */
    uint8_t bad_dns[28];
    memset(bad_dns, 0, sizeof(bad_dns));
    net_write_u16(bad_dns, 0x1234U);
    net_write_u16(bad_dns + 6U, 1U);
    bad_dns[12] = 0xC0U;
    bad_dns[13] = 0x04U;
    net_write_u16(bad_dns + 14U, 1U);
    net_write_u16(bad_dns + 16U, 1U);
    net_write_u16(bad_dns + 22U, 4U);
    char dname[64];
    uint32_t dip = 0U;
    assert(dns_parse_first_a_record(bad_dns, sizeof(bad_dns), 0x1234U, dname, sizeof(dname), &dip) != 0);

    /* 8. Deterministic 4096-frame fuzzing of netstack_process_frame under ASan+UBSan */
    uint32_t seed = 0x51A7C0DEU;
    for (int iter = 0; iter < 4096; iter++) {
        uint8_t fuzz[256];
        seed = seed * 1664525U + 1013904223U;
        size_t sz = (size_t)(seed % sizeof(fuzz));
        for (size_t k = 0U; k < sz; k++) {
            seed = seed * 1664525U + 1013904223U;
            fuzz[k] = (uint8_t)(seed >> 24);
        }
        (void)netstack_process_frame(&ns, fuzz, sz, out, sizeof(out));
    }
}

int main(void) {
    test_checksum_and_endianness();
    test_ethernet_module();
    test_arp_module_and_cache_eviction();
    test_ipv4_and_icmp_edge_cases();
    test_udp_module_and_rfc768_edges();
    test_dns_module_compression_and_malformed();
    test_tcp_wire_parse_fsm_ooo_zerownd_wrap_and_rst();
    test_netstack_e2e_arp_icmp_udp_tcp_and_rst();
    test_hardening_overflow_rst_mtu_dns_and_fuzz();
    printf("c-tcp-ip-stack: 9/9 protocol suites passed\n");
    return 0;
}
