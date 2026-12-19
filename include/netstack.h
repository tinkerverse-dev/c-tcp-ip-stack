#ifndef TINKERVERSE_NETSTACK_H
#define TINKERVERSE_NETSTACK_H

#include <stddef.h>
#include <stdint.h>

#define ETH_ALEN 6U
#define ETH_HLEN 14U
#define ETH_TYPE_IPV4 0x0800U
#define ETH_TYPE_ARP 0x0806U

#define IP_PROTO_ICMP 1U
#define IP_PROTO_TCP 6U
#define IP_PROTO_UDP 17U

#define TCP_FLAG_FIN 0x01U
#define TCP_FLAG_SYN 0x02U
#define TCP_FLAG_RST 0x04U
#define TCP_FLAG_PSH 0x08U
#define TCP_FLAG_ACK 0x10U

typedef struct {
    uint8_t dst[ETH_ALEN];
    uint8_t src[ETH_ALEN];
    uint16_t ethertype;
} EthHeader;

#define ARP_CACHE_MAX 16U

typedef struct {
    uint32_t ip;
    uint8_t mac[ETH_ALEN];
    int valid;
} ArpEntry;

typedef struct {
    uint16_t opcode;
    uint8_t sha[ETH_ALEN];
    uint32_t spa;
    uint8_t tha[ETH_ALEN];
    uint32_t tpa;
} ArpPacket;

typedef struct {
    uint8_t ihl;
    uint8_t ttl;
    uint8_t proto;
    uint16_t total_len;
    uint16_t ident;
    uint32_t src_ip;
    uint32_t dst_ip;
} IPv4Header;

typedef struct {
    uint8_t type;
    uint8_t code;
    uint16_t checksum;
    uint16_t ident;
    uint16_t seq;
} IcmpEchoHeader;

typedef struct {
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t length;
    uint16_t checksum;
} UdpHeader;

typedef enum {
    TCP_CLOSED = 0,
    TCP_LISTEN,
    TCP_SYN_SENT,
    TCP_SYN_RECEIVED,
    TCP_ESTABLISHED,
    TCP_FIN_WAIT_1,
    TCP_FIN_WAIT_2,
    TCP_CLOSE_WAIT,
    TCP_CLOSING,
    TCP_LAST_ACK,
    TCP_TIME_WAIT
} TcpState;

typedef struct {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq;
    uint32_t ack;
    uint8_t flags;
    uint16_t window;
    const uint8_t *payload;
    size_t payload_len;
} TcpSegment;

typedef struct {
    uint32_t seq;
    size_t len;
    uint8_t data[256];
    int retries;
    int active;
} TcpRetransmitSlot;

typedef struct {
    TcpState state;
    uint32_t local_ip;
    uint32_t remote_ip;
    uint16_t local_port;
    uint16_t remote_port;
    uint32_t snd_una;
    uint32_t snd_nxt;
    uint32_t snd_wnd;
    uint32_t rcv_nxt;
    uint32_t rcv_wnd;
    uint32_t ooo_drops;
    uint32_t dup_acks_sent;
    int max_retries;
    TcpRetransmitSlot retx;
} TcpSocket;

typedef struct {
    uint8_t local_mac[ETH_ALEN];
    uint32_t local_ip;
    ArpEntry arp_cache[ARP_CACHE_MAX];
    size_t arp_evict_idx;
    uint16_t ip_ident;
    uint16_t udp_echo_port;
    uint16_t tcp_listen_port;
    TcpSocket tcp_conn;
    uint32_t arp_replies_sent;
    uint32_t icmp_replies_sent;
    uint32_t udp_replies_sent;
    uint32_t tcp_replies_sent;
    uint32_t tcp_rsts_sent;
} NetStack;

uint16_t net_read_u16(const uint8_t *p);
uint32_t net_read_u32(const uint8_t *p);
void net_write_u16(uint8_t *p, uint16_t v);
void net_write_u32(uint8_t *p, uint32_t v);
uint32_t ipv4_addr(uint8_t a, uint8_t b, uint8_t c, uint8_t d);

uint16_t rfc1071_checksum(const uint8_t *data, size_t len);
uint16_t ipv4_pseudo_checksum(uint32_t src_ip, uint32_t dst_ip, uint8_t proto, const uint8_t *payload, size_t len);

int eth_parse(const uint8_t *buf, size_t len, EthHeader *hdr, const uint8_t **payload, size_t *payload_len);
size_t eth_build(uint8_t *out, size_t cap, const EthHeader *hdr, const uint8_t *payload, size_t payload_len);

int arp_parse(const uint8_t *buf, size_t len, ArpPacket *pkt);
size_t arp_build_reply(uint8_t *out, size_t cap, const uint8_t src_mac[ETH_ALEN], uint32_t src_ip,
                       const uint8_t dst_mac[ETH_ALEN], uint32_t dst_ip);
void arp_cache_update(NetStack *ns, uint32_t ip, const uint8_t mac[ETH_ALEN]);
const uint8_t *arp_cache_lookup(const NetStack *ns, uint32_t ip);

int ipv4_parse(const uint8_t *buf, size_t len, IPv4Header *hdr, const uint8_t **payload, size_t *payload_len);
size_t ipv4_build(uint8_t *out, size_t cap, uint32_t src_ip, uint32_t dst_ip, uint8_t proto,
                  uint16_t ident, const uint8_t *payload, size_t payload_len);

size_t icmp_handle_echo(const IPv4Header *ip_hdr, const uint8_t *icmp_buf, size_t icmp_len,
                        uint8_t *out_ip_buf, size_t out_cap);

size_t udp_build(uint8_t *out, size_t cap, uint32_t src_ip, uint32_t dst_ip,
                 uint16_t src_port, uint16_t dst_port, const uint8_t *data, size_t len);
int udp_parse(const uint8_t *buf, size_t len, uint32_t src_ip, uint32_t dst_ip,
              UdpHeader *hdr, const uint8_t **payload, size_t *payload_len);

size_t dns_build_query(uint8_t *out, size_t cap, uint16_t id, const char *hostname, uint16_t qtype);
int dns_parse_first_a_record(const uint8_t *msg, size_t len, uint16_t expected_id,
                             char *resolved_name, size_t name_cap, uint32_t *ipv4_out);

int tcp_parse(const uint8_t *buf, size_t len, uint32_t src_ip, uint32_t dst_ip, TcpSegment *seg);
size_t tcp_build_rst(uint32_t local_ip, uint32_t remote_ip, const TcpSegment *incoming, uint8_t *out, size_t cap);

void tcp_socket_init(TcpSocket *sock, TcpState initial, uint32_t lip, uint16_t lport, uint32_t rip, uint16_t rport);
int tcp_fsm_connect(TcpSocket *sock, uint32_t isn, uint8_t *seg_out, size_t cap, size_t *out_len);
int tcp_fsm_send_data(TcpSocket *sock, const uint8_t *data, size_t len, uint8_t *seg_out, size_t cap, size_t *out_len);
int tcp_fsm_close(TcpSocket *sock, uint8_t *seg_out, size_t cap, size_t *out_len);
int tcp_fsm_on_segment(TcpSocket *sock, const TcpSegment *seg, uint8_t *reply_out, size_t cap, size_t *out_len);
int tcp_fsm_tick_retransmit(TcpSocket *sock, uint8_t *seg_out, size_t cap, size_t *out_len);

void netstack_init(NetStack *ns, const uint8_t mac[ETH_ALEN], uint32_t ip);
void netstack_enable_udp_echo(NetStack *ns, uint16_t port);
void netstack_enable_tcp_echo(NetStack *ns, uint16_t port);
size_t netstack_process_frame(NetStack *ns, const uint8_t *frame, size_t len, uint8_t *reply_frame, size_t reply_cap);

#endif
