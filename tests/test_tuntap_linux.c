#define _POSIX_C_SOURCE 200809L

#include "netstack.h"
#include "tuntap.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

static int run_ip_cmd(char *const argv[]) {
    pid_t pid = fork();
    if (pid == 0) {
        execvp("ip", argv);
        _exit(127);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) < 0) {
        return -1;
    }
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static int drive_tap_until_child_exits(int fd, NetStack *ns, pid_t child, int max_iters) {
    uint8_t rx[2048];
    uint8_t tx[2048];
    int done = 0;
    int rc = -1;

    for (int iter = 0; iter < max_iters && !done; iter++) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        if (poll(&pfd, 1, 50) > 0 && (pfd.revents & POLLIN) != 0) {
            ssize_t n = tuntap_read(fd, rx, sizeof(rx));
            if (n > 0) {
                size_t reply_len = netstack_process_frame(ns, rx, (size_t)n, tx, sizeof(tx));
                if (reply_len > 0U) {
                    ssize_t w = tuntap_write(fd, tx, reply_len);
                    assert(w == (ssize_t)reply_len);
                }
            }
        }
        int st = 0;
        pid_t r = waitpid(child, &st, WNOHANG);
        if (r == child) {
            done = 1;
            rc = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
        }
    }
    if (!done) {
        int st = 0;
        waitpid(child, &st, 0);
        rc = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
    }
    /* Drain one quick cycle for trailing ACKs (e.g. final TCP ACK after FIN) */
    for (int drain = 0; drain < 5; drain++) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        if (poll(&pfd, 1, 20) > 0 && (pfd.revents & POLLIN) != 0) {
            ssize_t n = tuntap_read(fd, rx, sizeof(rx));
            if (n > 0) {
                size_t reply_len = netstack_process_frame(ns, rx, (size_t)n, tx, sizeof(tx));
                if (reply_len > 0U) {
                    (void)tuntap_write(fd, tx, reply_len);
                }
            }
        }
    }
    return rc;
}

static int probe_udp_echo_child(void) {
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        return 10;
    }
    struct timeval tv;
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    (void)setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(7777);
    dst.sin_addr.s_addr = inet_addr("10.77.0.2");

    const char *msg = "hello-udp-tap";
    ssize_t sent = sendto(sock, msg, strlen(msg), 0, (struct sockaddr *)&dst, sizeof(dst));
    if (sent != (ssize_t)strlen(msg)) {
        close(sock);
        return 11;
    }

    char buf[64] = {0};
    ssize_t recvd = recvfrom(sock, buf, sizeof(buf) - 1U, 0, NULL, NULL);
    close(sock);
    if (recvd != (ssize_t)strlen(msg) || strcmp(buf, msg) != 0) {
        return 12;
    }
    return 0;
}

static int probe_tcp_echo_child(void) {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        return 20;
    }
    struct timeval tv;
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    (void)setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(8080);
    dst.sin_addr.s_addr = inet_addr("10.77.0.2");

    if (connect(sock, (struct sockaddr *)&dst, sizeof(dst)) != 0) {
        close(sock);
        return 21;
    }
    const char *msg = "hello-tcp-over-tap";
    size_t mlen = strlen(msg);
    if (send(sock, msg, mlen, 0) != (ssize_t)mlen) {
        close(sock);
        return 22;
    }
    char buf[64] = {0};
    size_t got = 0U;
    while (got < mlen) {
        ssize_t n = recv(sock, buf + got, mlen - got, 0);
        if (n <= 0) {
            close(sock);
            return 23;
        }
        got += (size_t)n;
    }
    close(sock);
    return (strcmp(buf, msg) == 0) ? 0 : 24;
}

static int probe_tcp_closed_rst_child(void) {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        return 30;
    }
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(9999);
    dst.sin_addr.s_addr = inet_addr("10.77.0.2");

    int rc = connect(sock, (struct sockaddr *)&dst, sizeof(dst));
    int saved_err = errno;
    close(sock);
    return (rc < 0 && saved_err == ECONNREFUSED) ? 0 : 31;
}

int main(void) {
    char dev[32] = {0};
    int fd = tuntap_open("tap0", 1, dev, sizeof(dev));
    if (fd < 0) {
        perror("tuntap_open(/dev/net/tun)");
        return 1;
    }

    char *const addr_argv[] = {"ip", "addr", "add", "10.77.0.1/24", "dev", dev, NULL};
    char *const up_argv[] = {"ip", "link", "set", "dev", dev, "up", NULL};
    assert(run_ip_cmd(addr_argv) == 0);
    assert(run_ip_cmd(up_argv) == 0);

    NetStack ns;
    uint8_t stack_mac[ETH_ALEN] = {0x02U, 0x77U, 0x00U, 0x00U, 0x00U, 0x02U};
    netstack_init(&ns, stack_mac, ipv4_addr(10U, 77U, 0U, 2U));
    netstack_enable_udp_echo(&ns, 7777U);
    netstack_enable_tcp_echo(&ns, 8080U);

    /* 1. Live ARP + ICMP Echo Reply */
    pid_t ping_pid = fork();
    assert(ping_pid >= 0);
    if (ping_pid == 0) {
        execlp("ping", "ping", "-c", "1", "-W", "2", "10.77.0.2", (char *)NULL);
        _exit(127);
    }
    int ping_rc = drive_tap_until_child_exits(fd, &ns, ping_pid, 80);

    /* 2. Live UDP Echo over tap0 */
    pid_t udp_pid = fork();
    assert(udp_pid >= 0);
    if (udp_pid == 0) {
        _exit(probe_udp_echo_child());
    }
    int udp_rc = drive_tap_until_child_exits(fd, &ns, udp_pid, 80);

    /* 3. Live TCP 3-way handshake + Echo + 4-way FIN over tap0 */
    pid_t tcp_pid = fork();
    assert(tcp_pid >= 0);
    if (tcp_pid == 0) {
        _exit(probe_tcp_echo_child());
    }
    int tcp_rc = drive_tap_until_child_exits(fd, &ns, tcp_pid, 80);

    /* 4. Live TCP RST on closed port */
    pid_t rst_pid = fork();
    assert(rst_pid >= 0);
    if (rst_pid == 0) {
        _exit(probe_tcp_closed_rst_child());
    }
    int rst_rc = drive_tap_until_child_exits(fd, &ns, rst_pid, 80);

    tuntap_close(fd);
    printf("TUNTAP_LIVE: dev=%s arp_replies=%u icmp_replies=%u udp_replies=%u tcp_replies=%u tcp_rsts=%u ping_exit=%d udp_ok=%d tcp_ok=%d rst_ok=%d\n",
           dev, ns.arp_replies_sent, ns.icmp_replies_sent, ns.udp_replies_sent,
           ns.tcp_replies_sent, ns.tcp_rsts_sent, ping_rc,
           udp_rc == 0 ? 1 : 0, tcp_rc == 0 ? 1 : 0, rst_rc == 0 ? 1 : 0);

    assert(ns.arp_replies_sent >= 1U);
    assert(ns.icmp_replies_sent >= 1U);
    assert(ns.udp_replies_sent >= 1U);
    assert(ns.tcp_replies_sent >= 3U);
    assert(ns.tcp_rsts_sent >= 1U);
    assert(ping_rc == 0);
    assert(udp_rc == 0);
    assert(tcp_rc == 0);
    assert(rst_rc == 0);
    return 0;
}
