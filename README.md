# c-tcp-ip-stack

A layered TCP/IP networking stack written from scratch in C11 with zero external libraries. It implements Ethernet II framing, ARP table resolution, IPv4 headers and RFC 1071 checksums, ICMP Echo Request/Reply, UDP checksums (RFC 768), DNS query encoding and compression-aware response parsing (RFC 1035), a complete 11-state TCP state machine with sliding window and retransmission tracking, plus a real Linux kernel `/dev/net/tun` (`TUNSETIFF`) driver.

## Protocol Layers

- `src/checksum.c`: RFC 1071 ones-complement checksum + IPv4 pseudo-header checksum
- `src/ethernet.c`: Ethernet II frame serialization and parsing
- `src/arp.c`: ARP cache and request/reply responder
- `src/ipv4.c` & `src/icmp.c`: IPv4 header builder/parser and ICMP Echo Reply responder
- `src/udp.c` & `src/dns.c`: UDP datagrams and RFC 1035 DNS queries/responses with `0xC0` pointer decompression
- `src/tcp.c`: 11-state TCP FSM, sliding window tracking, retransmission buffer, and RST handling
- `src/tuntap_linux.c`: Native Linux `open("/dev/net/tun")` + `ioctl(TUNSETIFF)` interface (`#ifdef __linux__`)

## Build and Test

```sh
make all
make test
make sanitize
make test-tuntap   # On Linux with CAP_NET_ADMIN and /dev/net/tun
make clean
```

## License

MIT
