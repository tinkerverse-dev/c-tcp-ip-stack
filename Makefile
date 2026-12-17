CC ?= cc
CFLAGS ?= -std=c11 -Wall -Wextra -Werror -O2 -Iinclude
SAN_CFLAGS ?= -std=c11 -Wall -Wextra -Werror -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer -Iinclude

STACK_SRCS = src/checksum.c src/ethernet.c src/arp.c src/ipv4.c src/icmp.c src/udp.c src/dns.c src/tcp.c src/tuntap_linux.c
BIN_SRCS = $(STACK_SRCS) src/main.c
TEST_SRCS = $(STACK_SRCS) tests/test_main.c
TUNTAP_TEST_SRCS = $(STACK_SRCS) tests/test_tuntap_linux.c

.PHONY: all test sanitize test-tuntap clean

all: build/netstack_demo

build/netstack_demo: $(BIN_SRCS) include/netstack.h include/tuntap.h
	@mkdir -p build
	$(CC) $(CFLAGS) $(BIN_SRCS) -o build/netstack_demo

test: $(TEST_SRCS) include/netstack.h include/tuntap.h
	@mkdir -p build
	$(CC) $(CFLAGS) $(TEST_SRCS) -o build/test_netstack
	./build/test_netstack

sanitize: $(TEST_SRCS) include/netstack.h include/tuntap.h
	@mkdir -p build
	$(CC) $(SAN_CFLAGS) $(TEST_SRCS) -o build/test_netstack_san
	./build/test_netstack_san

build/test_tuntap_linux: $(TUNTAP_TEST_SRCS) include/netstack.h include/tuntap.h
	@mkdir -p build
	$(CC) $(CFLAGS) $(TUNTAP_TEST_SRCS) -o build/test_tuntap_linux

test-tuntap: build/test_tuntap_linux
	./build/test_tuntap_linux

clean:
	rm -rf build *.o *.dSYM
