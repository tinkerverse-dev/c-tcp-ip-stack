#define _POSIX_C_SOURCE 200809L

#include "netstack.h"
#include "tuntap.h"

#include <assert.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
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

    pid_t ping_pid = fork();
    assert(ping_pid >= 0);
    if (ping_pid == 0) {
        execlp("ping", "ping", "-c", "1", "-W", "2", "10.77.0.2", (char *)NULL);
        _exit(127);
    }

    int ping_done = 0;
    int ping_rc = -1;
    uint8_t rx[2048];
    uint8_t tx[2048];

    for (int iter = 0; iter < 50 && (!ping_done || ns.icmp_replies_sent == 0U); iter++) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        if (poll(&pfd, 1, 100) > 0 && (pfd.revents & POLLIN) != 0) {
            ssize_t n = tuntap_read(fd, rx, sizeof(rx));
            if (n > 0) {
                size_t reply_len = netstack_process_frame(&ns, rx, (size_t)n, tx, sizeof(tx));
                if (reply_len > 0U) {
                    ssize_t w = tuntap_write(fd, tx, reply_len);
                    assert(w == (ssize_t)reply_len);
                }
            }
        }
        if (!ping_done) {
            int st = 0;
            pid_t r = waitpid(ping_pid, &st, WNOHANG);
            if (r == ping_pid) {
                ping_done = 1;
                ping_rc = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
            }
        }
    }

    if (!ping_done) {
        int st = 0;
        waitpid(ping_pid, &st, 0);
        ping_rc = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
    }

    tuntap_close(fd);
    printf("TUNTAP_LIVE: dev=%s arp_replies=%u icmp_replies=%u ping_exit=%d\n",
           dev, ns.arp_replies_sent, ns.icmp_replies_sent, ping_rc);
    assert(ns.arp_replies_sent >= 1U);
    assert(ns.icmp_replies_sent >= 1U);
    assert(ping_rc == 0);
    return 0;
}
