#ifndef os_H
#define os_H 1

#include "vpn.h"

ssize_t safe_read(const int fd, void *const buf_, size_t count, const int timeout);

ssize_t safe_write(const int fd, const void *const buf_, size_t count, const int timeout);

ssize_t safe_read_partial(const int fd, void *const buf_, const size_t max_count);

ssize_t safe_write_partial(const int fd, void *const buf_, const size_t max_count);

typedef struct Cmds {
    const char *const *set;
    const char *const *unset;
} Cmds;

Cmds firewall_rules_cmds(int is_server);

Cmds firewall_gw_cmds(int is_server);

Cmds firewall_ipv6_cmds(int is_server, int ipv6);

int server_forwarding_setup(int is_ipv6, const char *ext_if_name);

/*
 * Returns 0 on success and -1 on failure.
 * Commands with an empty placeholder don't apply to this setup, so they're skipped and return 1.
 */
int shell_cmd(const char *substs[][2], const char *args_str, int silent);

#ifndef __linux__
int get_default_gw_ip(char *gw, size_t sizeof_gw, int is_ipv6);

/*
 * Returns 1 and the router's address if the server is reached through a router.
 * Returns 0 if the server is on the local network.
 * Returns 2 if the route to the server goes into the VPN or a blackhole.
 */
int get_endpoint_gw_ip(const char *server_ip, int is_ipv6, const char *tun_if_name, char *gw,
                       size_t sizeof_gw);
#endif

int get_default_ext_if_name(char *if_name, size_t sizeof_if_name, int is_ipv6);

int tcp_opts(int fd);

/* Returns 1 when another tunnel on this host would take the replies meant for ours */
int tun_ips_in_use(const char *if_name, const char *local_tun_ip, const char *remote_tun_ip);

int tun_create(char if_name[IFNAMSIZ], const char *wanted_name);

int tun_set_mtu(const char *if_name, int mtu);

ssize_t tun_read(int fd, void *data, size_t size);

ssize_t tun_write(int fd, const void *data, size_t size);

#endif
