#ifndef TINKERVERSE_TUNTAP_H
#define TINKERVERSE_TUNTAP_H

#include <stddef.h>
#include <sys/types.h>

int tuntap_open(const char *dev_name, int is_tap, char *actual_name, size_t actual_cap);
ssize_t tuntap_read(int fd, void *buf, size_t len);
ssize_t tuntap_write(int fd, const void *buf, size_t len);
void tuntap_close(int fd);

#endif
