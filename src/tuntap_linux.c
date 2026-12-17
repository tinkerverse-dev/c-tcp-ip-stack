#if defined(__linux__)
#define _DEFAULT_SOURCE
#include "tuntap.h"

#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

int tuntap_open(const char *dev_name, int is_tap, char *actual_name, size_t actual_cap) {
    int fd = open("/dev/net/tun", O_RDWR);
    if (fd < 0) {
        return -1;
    }
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = (short)((is_tap ? IFF_TAP : IFF_TUN) | IFF_NO_PI);
    if (dev_name != NULL && dev_name[0] != '\0') {
        snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", dev_name);
    }
    if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
        close(fd);
        return -1;
    }
    if (actual_name != NULL && actual_cap > 0U) {
        snprintf(actual_name, actual_cap, "%s", ifr.ifr_name);
    }
    return fd;
}

ssize_t tuntap_read(int fd, void *buf, size_t len) {
    return read(fd, buf, len);
}

ssize_t tuntap_write(int fd, const void *buf, size_t len) {
    return write(fd, buf, len);
}

void tuntap_close(int fd) {
    if (fd >= 0) {
        close(fd);
    }
}
#else
#include "tuntap.h"
#include <errno.h>

int tuntap_open(const char *dev_name, int is_tap, char *actual_name, size_t actual_cap) {
    (void)dev_name;
    (void)is_tap;
    (void)actual_name;
    (void)actual_cap;
    errno = ENOTSUP;
    return -1;
}

ssize_t tuntap_read(int fd, void *buf, size_t len) {
    (void)fd;
    (void)buf;
    (void)len;
    errno = ENOTSUP;
    return -1;
}

ssize_t tuntap_write(int fd, const void *buf, size_t len) {
    (void)fd;
    (void)buf;
    (void)len;
    errno = ENOTSUP;
    return -1;
}

void tuntap_close(int fd) {
    (void)fd;
}
#endif
