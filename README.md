# c-tcp-ip-stack

[![CI](https://github.com/tinkerverse-dev/c-tcp-ip-stack/actions/workflows/ci.yml/badge.svg)](https://github.com/tinkerverse-dev/c-tcp-ip-stack/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A layered TCP/IP protocol stack written in C11 with zero external dependencies. It implements Ethernet II framing, ARP resolution with a bounded cache, IPv4 parsing and RFC 1071 checksums, ICMP Echo Reply, RFC 768 UDP datagrams, RFC 1035 DNS queries and compression-aware response decoding, an 11-state TCP state machine with modular sequence arithmetic and retransmission tracking, and a Linux `/dev/net/tun` (`TUNSETIFF`) TAP driver.

## Packet and Layer Architecture

```text
  Linux Kernel / Harness (tap0 Ethernet II frames)
                       |
                       v
  +--------------------------------------------------+
  | L2: src/ethernet.c  (14B header, EtherType mux)  |
  +-------------------------+------------------------+
          | 0x0806          | 0x0800
          v                 v
  +---------------+  +-------------------------------+
  | L2.5: arp.c   |  | L3: src/ipv4.c (IHL, RFC1071) |
  | 16-slot cache |  +---+-----------+---------------+
  +---------------+      | proto=1   | proto=17      | proto=6
                         v           v               v
                  +----------+ +-----------+  +---------------+
                  | icmp.c   | | udp.c     |  | tcp.c         |
                  | Echo Rep | | -> dns.c  |  | 11-state FSM  |
                  +----------+ +-----------+  | retx + RST    |
                                              +---------------+
```

## Modules

- `src/checksum.c`: RFC 1071 ones-complement checksum, IPv4 pseudo-header checksum, and big-endian integer helpers
- `src/ethernet.c`: Ethernet II frame serialization and parsing (`ETH_HLEN = 14`)
- `src/arp.c`: ARP request/reply codec and 16-entry cache with round-robin eviction
- `src/ipv4.c`: IPv4 header builder/parser supporting variable `IHL` options and Ethernet padding truncation
- `src/icmp.c`: ICMP Echo Reply handler and unified `netstack_process_frame()` L2-L4 dispatcher (ARP, ICMP, UDP echo, TCP echo, and closed-port TCP RST)
- `src/udp.c`: RFC 768 UDP datagram codec including the `0x0000 -> 0xFFFF` checksum rule
- `src/dns.c`: RFC 1035 DNS query encoder and answer parser with `0xC0` compression pointer bounds/loop checks
- `src/tcp.c`: Raw wire `tcp_parse()` (options + pseudo-header checksum), RFC 793 `tcp_build_rst()`, modular 32-bit sequence comparisons, sliding/zero-window enforcement, out-of-order duplicate-ACK handling, single-slot retransmission with retry limit, and full 11-state FSM
- `src/tuntap_linux.c`: Native Linux `/dev/net/tun` interface (`IFF_TAP | IFF_NO_PI`, compiled behind `#ifdef __linux__`)

## Build and Test

```sh
make all
make test
make sanitize
make test-tuntap   # Requires Linux with CAP_NET_ADMIN and /dev/net/tun
make clean
```

## Live Linux `tap0` Verification

Running `make test-tuntap` on Linux with `CAP_NET_ADMIN` and `/dev/net/tun` creates a real `tap0` device (`10.77.0.1/24` on the kernel side, `10.77.0.2` in userspace) and exercises the Linux kernel TCP/IP stack against this codebase over four live probes (ARP + `ping`, `SOCK_DGRAM` UDP echo on port `7777`, `SOCK_STREAM` TCP 3-way handshake + echo + 4-way FIN on port `8080`, and `SOCK_STREAM` closed-port RST on port `9999`):

```text
PING 10.77.0.2 (10.77.0.2) 56(84) bytes of data.
64 bytes from 10.77.0.2: icmp_seq=1 ttl=64 time=0.035 ms
TUNTAP_LIVE: dev=tap0 arp_replies=1 icmp_replies=1 udp_replies=1 tcp_replies=3 tcp_rsts=1 ping_exit=0 udp_ok=1 tcp_ok=1 rst_ok=1
```

## Design Trade-Offs and Scope

- Single-connection TCP listener: `NetStack` holds one active `TcpSocket` slot for the registered echo port and emits RFC 793 `RST` packets for closed ports or conflicting 4-tuples, keeping state inspection straightforward.
- Fixed single-slot retransmission buffer (256 bytes): avoids dynamic allocation inside packet handlers; no congestion control (Reno/CUBIC), SACK, or out-of-order reassembly queue is implemented.
- No IPv4 fragment reassembly: datagrams are assumed to fit within the standard 1500-byte Ethernet MTU.
- Synchronous `poll()` TAP loop: `tests/test_tuntap_linux.c` drives the stack in a single polling loop rather than a multi-threaded epoll worker pool.

## References

- RFC 791 (IPv4), RFC 792 (ICMP), RFC 768 (UDP), RFC 793 (TCP), RFC 1035 (DNS), RFC 1071 (Internet Checksum)
- Inspired by Sami Niiranen's *Let's code a TCP/IP stack* series

## License

MIT
