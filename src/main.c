#include "netstack.h"

#include <stdio.h>
#include <string.h>

int main(void) {
    NetStack ns;
    uint8_t mac[ETH_ALEN] = {0x02U, 0x11U, 0x22U, 0x33U, 0x44U, 0x55U};
    netstack_init(&ns, mac, ipv4_addr(10U, 77U, 0U, 2U));

    uint8_t dns_q[128];
    size_t qlen = dns_build_query(dns_q, sizeof(dns_q), 0x1234U, "example.org", 1U);
    printf("c-tcp-ip-stack ready (local=10.77.0.2 dns_query_bytes=%zu)\n", qlen);
    return 0;
}
