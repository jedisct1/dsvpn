#include "vpn.h"
#include "charm.h"
#include "os.h"

static const int POLLFD_TUN = 0, POLLFD_LISTENER = 1, POLLFD_CLIENT = 2, POLLFD_COUNT = 3;

typedef struct __attribute__((aligned(16))) Buf_ {
#if TAG_LEN < 16 - 2
    unsigned char _pad[16 - TAG_LEN - 2];
#endif
    unsigned char len[2];
    unsigned char tag[TAG_LEN];
    unsigned char data[MAX_PACKET_LEN];
    size_t        pos;
} Buf;

#define MAX_CMDS 32
#define CMD_BIT(i) ((uint32_t) 1U << (i))

typedef struct Context_ {
    const char *wanted_if_name;
    const char *local_tun_ip;
    const char *remote_tun_ip;
    const char *server_ip_or_name;
    const char *server_port;
    const char *wanted_ext_gw_ip;
    const char *(*substs)[2];
    char          local_tun_ip6[INET6_ADDRSTRLEN];
    char          remote_tun_ip6[INET6_ADDRSTRLEN];
    char          ext_if_name[64];
    char          ext_if_name6[64];
    char          client_ip[NI_MAXHOST];
    char          ext_gw_ip[64];
    char          server_ip[64];
    char          if_name[IFNAMSIZ];
    int           is_server;
    int           wanted_ipv6;
    int           ipv6;
    int           ipv6_available;
    int           server_is_ipv6;
    int           ext_gw_from_default;
    int           tun_fd;
    int           client_fd;
    int           listen_fd;
    int           firewall_rules_set;
    uint32_t      applied_gw;
    uint32_t      applied_base;
    uint32_t      applied_ipv6;
    Buf           client_buf;
    Buf           tx_buf;
    size_t        tx_off;
    size_t        tx_len;
    struct pollfd fds[3];
    uint32_t      uc_kx_st[12];
    uint32_t      uc_st[2][12];
} Context;

volatile sig_atomic_t exit_signal_received;

static void signal_handler(int sig)
{
    signal(sig, SIG_DFL);
    exit_signal_received = 1;
}

static int apply_cmds(const char *substs[][2], Cmds cmds, uint32_t *applied)
{
    size_t i;
    int    ret;

    if (cmds.set == NULL) {
        return 0;
    }
    for (i = 0; cmds.set[i] != NULL; i++) {
        if (i >= MAX_CMDS) {
            fprintf(stderr, "Too many routing commands\n");
            return -1;
        }
        if ((ret = shell_cmd(substs, cmds.set[i], 0)) < 0) {
            return -1;
        }
        if (ret == 0) {
            *applied |= CMD_BIT(i);
        }
    }
    return 0;
}

static int undo_cmds(const char *substs[][2], Cmds cmds, uint32_t *applied, int silent)
{
    size_t n      = 0;
    int    failed = 0;

    if (cmds.set == NULL || cmds.unset == NULL) {
        *applied = 0;
        return 0;
    }
    while (n < MAX_CMDS && cmds.set[n] != NULL) {
        n++;
    }
    while (n-- > 0) {
        if ((*applied & CMD_BIT(n)) == 0) {
            continue;
        }
        if (cmds.unset[n] != NULL && shell_cmd(substs, cmds.unset[n], silent) < 0) {
            failed = 1;
            continue;
        }
        *applied &= ~CMD_BIT(n);
    }
    return failed ? -1 : 0;
}

static void cleanup_stale_rules(const Context *context)
{
    const Cmds tables[] = { firewall_ipv6_cmds(0, 0), firewall_ipv6_cmds(0, 1),
                            firewall_rules_cmds(0), firewall_gw_cmds(0) };
    uint32_t   all;
    size_t     i;

    for (i = 0; i < sizeof tables / sizeof tables[0]; i++) {
        all = ~(uint32_t) 0;
        (void) undo_cmds(context->substs, tables[i], &all, 1);
    }
}

static int apply_ipv6_rules(Context *context)
{
    Cmds ipv6_cmds;

    /* Never switch while IPv6 rules are in place, since that could briefly leak IPv6 */
    if (context->applied_ipv6 == 0) {
        context->ipv6 = context->wanted_ipv6 && context->ipv6_available;
    }
    ipv6_cmds = firewall_ipv6_cmds(context->is_server, context->ipv6);
    if (apply_cmds(context->substs, ipv6_cmds, &context->applied_ipv6) == 0 &&
        (!context->is_server || server_forwarding_setup(1, context->ext_if_name6) == 0)) {
        return 0;
    }
    if (!context->ipv6 || (context->is_server && context->ext_if_name[0] == 0) ||
        undo_cmds(context->substs, ipv6_cmds, &context->applied_ipv6, 0) != 0) {
        return -1;
    }
    context->ipv6 = 0;
    if (apply_cmds(context->substs, firewall_ipv6_cmds(context->is_server, 0),
                   &context->applied_ipv6) != 0) {
        return -1;
    }
    fprintf(stderr, "Unable to set up IPv6, continuing with IPv4 only\n");
    return 0;
}

static int firewall_rules(Context *context, int set)
{
    const Cmds gw_cmds   = firewall_gw_cmds(context->is_server);
    const Cmds base_cmds = firewall_rules_cmds(context->is_server);
    int        failed    = 0;

    if (set ? context->firewall_rules_set == 1
            : (context->firewall_rules_set == 0 && context->applied_gw == 0 &&
               context->applied_base == 0 && context->applied_ipv6 == 0)) {
        return 0;
    }
    if (set) {
        if (base_cmds.set == NULL) {
            fprintf(stderr,
                    "Routing commands for that operating system have not been "
                    "added yet.\n");
            return 0;
        }
        if ((!context->is_server || server_forwarding_setup(0, context->ext_if_name) == 0) &&
            apply_cmds(context->substs, gw_cmds, &context->applied_gw) == 0 &&
            apply_cmds(context->substs, base_cmds, &context->applied_base) == 0 &&
            apply_ipv6_rules(context) == 0) {
            context->firewall_rules_set = 1;
            return 0;
        }
    }
    failed |= undo_cmds(context->substs, firewall_ipv6_cmds(context->is_server, context->ipv6),
                        &context->applied_ipv6, 0) != 0;
    failed |= undo_cmds(context->substs, base_cmds, &context->applied_base, 0) != 0;
    failed |= undo_cmds(context->substs, gw_cmds, &context->applied_gw, 0) != 0;
    context->firewall_rules_set = 0;
    return (set || failed) ? -1 : 0;
}

static int set_route_mark(int fd)
{
#if defined(SO_MARK) && !defined(NO_DEFAULT_ROUTES)
    return setsockopt(fd, SOL_SOCKET, SO_MARK, (char *) (unsigned int[]) { 42069U },
                      sizeof(unsigned int));
#else
    (void) fd;
    return 0;
#endif
}

static int tcp_client(const char *address, const char *port)
{
    struct addrinfo hints, *res;
    int             eai;
    int             client_fd;
    int             err;

    printf("Connecting to %s:%s...\n", address, port);
    memset(&hints, 0, sizeof hints);
    hints.ai_flags    = 0;
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_addr     = NULL;
    if ((eai = getaddrinfo(address, port, &hints, &res)) != 0 ||
        (res->ai_family != AF_INET && res->ai_family != AF_INET6)) {
        fprintf(stderr, "Unable to create the client socket: [%s]\n", gai_strerror(eai));
        errno = EINVAL;
        return -1;
    }
    if ((client_fd = socket(res->ai_family, SOCK_STREAM, IPPROTO_TCP)) == -1 ||
        tcp_opts(client_fd) != 0 || set_route_mark(client_fd) != 0 ||
        connect(client_fd, (const struct sockaddr *) res->ai_addr, res->ai_addrlen) != 0) {
        err = errno;
        freeaddrinfo(res);
        if (client_fd != -1) {
            (void) close(client_fd);
        }
        errno = err;
        return -1;
    }
    freeaddrinfo(res);
    return client_fd;
}

static int tcp_listener(const char *address, const char *port)
{
    struct addrinfo hints, *res;
    int             eai, err;
    int             listen_fd;
    int             backlog = 1;

    memset(&hints, 0, sizeof hints);
    hints.ai_flags    = AI_PASSIVE;
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_addr     = NULL;
#if defined(__OpenBSD__) || defined(__DragonFly__)
    if (address == NULL) {
        hints.ai_family = AF_INET;
    }
#endif
    if ((eai = getaddrinfo(address, port, &hints, &res)) != 0 ||
        (res->ai_family != AF_INET && res->ai_family != AF_INET6)) {
        fprintf(stderr, "Unable to create the listening socket: [%s]\n", gai_strerror(eai));
        errno = EINVAL;
        return -1;
    }
    if ((listen_fd = socket(res->ai_family, SOCK_STREAM, IPPROTO_TCP)) == -1 ||
        setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, (char *) (int[]) { 1 }, sizeof(int)) != 0) {
        err = errno;
        (void) close(listen_fd);
        freeaddrinfo(res);
        errno = err;
        return -1;
    }
#if defined(IPPROTO_IPV6) && defined(IPV6_V6ONLY)
    (void) setsockopt(listen_fd, IPPROTO_IPV6, IPV6_V6ONLY, (char *) (int[]) { 0 }, sizeof(int));
#endif
#ifdef TCP_DEFER_ACCEPT
    (void) setsockopt(listen_fd, SOL_TCP, TCP_DEFER_ACCEPT,
                      (char *) (int[]) { ACCEPT_TIMEOUT / 1000 }, sizeof(int));
#endif
    printf("Listening to %s:%s\n", address == NULL ? "*" : address, port);
    if (bind(listen_fd, (struct sockaddr *) res->ai_addr, (socklen_t) res->ai_addrlen) != 0 ||
        listen(listen_fd, backlog) != 0) {
        freeaddrinfo(res);
        return -1;
    }
    freeaddrinfo(res);

    return listen_fd;
}

static void client_disconnect(Context *context)
{
    if (context->client_fd == -1) {
        return;
    }
    (void) close(context->client_fd);
    context->client_fd          = -1;
    context->fds[POLLFD_CLIENT] = (struct pollfd) { .fd = -1, .events = 0 };
    context->tx_off             = 0;
    context->tx_len             = 0;
    memset(context->uc_st, 0, sizeof context->uc_st);
}

static const uint8_t kx_flags_marker[7] = { 'd', 's', 'v', 'p', 'n', 0, 1 };

#define KX_FLAGS_LEN (sizeof kx_flags_marker + 1)
#define KX_FLAG_IPV6 0x01

static void kx_mask_flags(const uint32_t st[12], uint8_t out[KX_FLAGS_LEN], const uint8_t reply[32])
{
    uint32_t st_copy[12];
    uint8_t  mask[32];
    size_t   i;

    memcpy(st_copy, st, sizeof st_copy);
    uc_hash(st_copy, mask, reply + KX_FLAGS_LEN, 32 - KX_FLAGS_LEN);
    for (i = 0; i < KX_FLAGS_LEN; i++) {
        out[i] = reply[i] ^ mask[i];
    }
}

static int server_key_exchange(Context *context, const int client_fd)
{
    uint32_t st[12];
    uint8_t  pkt1[32 + 8 + 32], pkt2[32 + 32];
    uint8_t  h[32];
    uint8_t  k[32];
    uint8_t  iv[16] = { 0 };
    uint64_t ts, now;

    memcpy(st, context->uc_kx_st, sizeof st);
    errno = EACCES;
    if (safe_read(client_fd, pkt1, sizeof pkt1, ACCEPT_TIMEOUT) != sizeof pkt1) {
        return -1;
    }
    uc_hash(st, h, pkt1, 32 + 8);
    if (memcmp(h, pkt1 + 32 + 8, 32) != 0) { /* Not constant-time, but this can't leak any keys */
        return -1;
    }
    memcpy(&ts, pkt1 + 32, 8);
    ts  = endian_swap64(ts);
    now = time(NULL);
    if ((ts > now && ts - now > TS_TOLERANCE) || (now > ts && now - ts > TS_TOLERANCE)) {
        fprintf(stderr,
                "Clock difference is too large: %" PRIu64 " (client) vs %" PRIu64 " (server)\n", ts,
                now);
        return -1;
    }
    uc_randombytes_buf(pkt2, 32);
    memcpy(pkt2, kx_flags_marker, sizeof kx_flags_marker);
    pkt2[sizeof kx_flags_marker] = context->ipv6 ? KX_FLAG_IPV6 : 0;
    kx_mask_flags(st, pkt2, pkt2);
    uc_hash(st, pkt2 + 32, pkt2, 32);
    if (safe_write_partial(client_fd, pkt2, sizeof pkt2) != sizeof pkt2) {
        return -1;
    }
    uc_hash(st, k, NULL, 0);
    iv[0] = context->is_server;
    uc_state_init(context->uc_st[0], k, iv);
    iv[0] ^= 1;
    uc_state_init(context->uc_st[1], k, iv);

    return 0;
}

static int tcp_accept(Context *context, int listen_fd)
{
    char                    client_ip[NI_MAXHOST] = { 0 };
    struct sockaddr_storage client_ss;
    socklen_t               client_ss_len = sizeof client_ss;
    int                     client_fd;
    int                     err;

    if ((client_fd = accept(listen_fd, (struct sockaddr *) &client_ss, &client_ss_len)) < 0) {
        return -1;
    }
    if (client_ss_len <= (socklen_t) 0U) {
        (void) close(client_fd);
        errno = EINTR;
        return -1;
    }
    if (tcp_opts(client_fd) != 0) {
        err = errno;
        (void) close(client_fd);
        errno = err;
        return -1;
    }
    getnameinfo((const struct sockaddr *) (const void *) &client_ss, client_ss_len, client_ip,
                sizeof client_ip, NULL, 0, NI_NUMERICHOST | NI_NUMERICSERV);
    printf("Connection attempt from [%s]\n", client_ip);
    fcntl(client_fd, F_SETFL, fcntl(client_fd, F_GETFL, 0) | O_NONBLOCK);
    if (context->client_fd != -1 &&
        memcmp(context->client_ip, client_ip, sizeof context->client_ip) != 0) {
        fprintf(stderr, "Closing: a session from [%s] is already active\n", context->client_ip);
        (void) close(client_fd);
        errno = EBUSY;
        return -1;
    }
    if (server_key_exchange(context, client_fd) != 0) {
        fprintf(stderr, "Authentication failed\n");
        (void) close(client_fd);
        errno = EACCES;
        return -1;
    }
    memcpy(context->client_ip, client_ip, sizeof context->client_ip);
    return client_fd;
}

static int client_key_exchange(Context *context)
{
    uint32_t st[12];
    uint8_t  pkt1[32 + 8 + 32], pkt2[32 + 32];
    uint8_t  flags[KX_FLAGS_LEN];
    uint8_t  h[32];
    uint8_t  k[32];
    uint8_t  iv[16] = { 0 };
    uint64_t now;

    memcpy(st, context->uc_kx_st, sizeof st);
    uc_randombytes_buf(pkt1, 32);
    now = endian_swap64(time(NULL));
    memcpy(pkt1 + 32, &now, 8);
    uc_hash(st, pkt1 + 32 + 8, pkt1, 32 + 8);
    if (safe_write(context->client_fd, pkt1, sizeof pkt1, TIMEOUT) != sizeof pkt1) {
        return -1;
    }
    errno = EACCES;
    if (safe_read(context->client_fd, pkt2, sizeof pkt2, TIMEOUT) != sizeof pkt2) {
        return -1;
    }
    kx_mask_flags(st, flags, pkt2);
    uc_hash(st, h, pkt2, 32);
    if (memcmp(h, pkt2 + 32, 32) != 0) { /* Not constant-time, but this can't leak any keys */
        return -1;
    }
    context->ipv6_available = memcmp(flags, kx_flags_marker, sizeof kx_flags_marker) == 0 &&
                              (flags[sizeof kx_flags_marker] & KX_FLAG_IPV6) != 0;
    uc_hash(st, k, NULL, 0);
    iv[0] = context->is_server;
    uc_state_init(context->uc_st[0], k, iv);
    iv[0] ^= 1;
    uc_state_init(context->uc_st[1], k, iv);

    return 0;
}

#if !defined(NO_DEFAULT_ROUTES) && !defined(__linux__)
static int init_ext_gw(Context *context)
{
    int ep;

    if (context->wanted_ext_gw_ip != NULL) {
        if (strlen(context->wanted_ext_gw_ip) >= sizeof context->ext_gw_ip) {
            fprintf(stderr, "Gateway IP is too long\n");
            return -1;
        }
        snprintf(context->ext_gw_ip, sizeof context->ext_gw_ip, "%s", context->wanted_ext_gw_ip);
        return 0;
    }
    ep = get_endpoint_gw_ip(context->server_ip, context->server_is_ipv6, NULL, context->ext_gw_ip,
                            sizeof context->ext_gw_ip);
    if (ep < 0) {
        fprintf(stderr, "Unable to automatically determine the gateway IP\n");
        return -1;
    }
    context->ext_gw_from_default = ep == 1;
    return 0;
}

static int update_gw_route(Context *context, const char *new_gw_ip)
{
    const Cmds gw_cmds = firewall_gw_cmds(0);

    if (undo_cmds(context->substs, gw_cmds, &context->applied_gw, 1) != 0) {
        fprintf(stderr, "Warning: unable to remove the old route to the server\n");
        context->applied_gw = 0;
    }
    snprintf(context->ext_gw_ip, sizeof context->ext_gw_ip, "%s", new_gw_ip);
    if (context->firewall_rules_set == 1 &&
        apply_cmds(context->substs, gw_cmds, &context->applied_gw) != 0) {
        context->ext_gw_ip[0] = 0;
        return -1;
    }
    return 0;
}

/*
 * After a network change, move the route to the server to the new gateway.
 * If the server was on the local network at startup, add that route once it no longer is.
 */
static int refresh_ext_gw(Context *context)
{
    char ext_gw_ip[64];
    int  was_on_link = !context->ext_gw_from_default;

    if (context->wanted_ext_gw_ip != NULL) {
        return 0;
    }
    if (was_on_link && get_endpoint_gw_ip(context->server_ip, context->server_is_ipv6,
                                          context->if_name, ext_gw_ip, sizeof ext_gw_ip) < 1) {
        return 0;
    }
    if (get_default_gw_ip(ext_gw_ip, sizeof ext_gw_ip, context->server_is_ipv6) != 0) {
        return was_on_link ? -1 : 0;
    }
    if (strcmp(ext_gw_ip, context->ext_gw_ip) == 0) {
        return 0;
    }
    printf("Gateway changed from [%s] to [%s]\n", context->ext_gw_ip, ext_gw_ip);
    if (update_gw_route(context, ext_gw_ip) != 0) {
        return -1;
    }
    context->ext_gw_from_default = 1;
    return 0;
}
#endif

static int client_connect(Context *context)
{
    context->client_buf.pos = 0;
    memset(context->client_buf.data, 0, sizeof context->client_buf.data);
#if !defined(NO_DEFAULT_ROUTES) && !defined(__linux__)
    if (refresh_ext_gw(context) != 0) {
        return -1;
    }
#endif
    memset(context->uc_st, 0, sizeof context->uc_st);
    context->uc_st[context->is_server][0] ^= 1;
    context->client_fd = tcp_client(context->server_ip, context->server_port);
    if (context->client_fd == -1) {
        perror("Client connection failed");
        return -1;
    }
    fcntl(context->client_fd, F_SETFL, fcntl(context->client_fd, F_GETFL, 0) | O_NONBLOCK);
    if (client_key_exchange(context) != 0) {
        fprintf(stderr, "Authentication failed\n");
        client_disconnect(context);
        sleep(1);
        return -1;
    }
    if (context->wanted_ipv6 && !context->ipv6_available) {
        puts(context->firewall_rules_set && context->ipv6
                 ? "The server doesn't support IPv6 anymore, so IPv6 sent through the VPN will be "
                   "dropped"
                 : "The server doesn't support IPv6, so IPv6 won't go through the VPN");
    }
    if (firewall_rules(context, 1) != 0) {
        client_disconnect(context);
        sleep(1);
        return -1;
    }
    context->fds[POLLFD_CLIENT] =
        (struct pollfd) { .fd = context->client_fd, .events = POLLIN, .revents = 0 };
    puts("Connected");

    return 0;
}

static int client_reconnect(Context *context)
{
    unsigned int i;

    client_disconnect(context);
    if (context->is_server) {
        return 0;
    }
    for (i = 0; exit_signal_received == 0 && i < RECONNECT_ATTEMPTS; i++) {
        puts("Trying to reconnect");
        sleep(i > 3 ? 3 : i);
        if (exit_signal_received != 0) {
            return -2;
        }
        if (client_connect(context) == 0) {
            return 0;
        }
    }
    return exit_signal_received != 0 ? -2 : -1;
}

static int try_tx_drain(Context *context)
{
    ssize_t writenb;

    if (context->tx_len == 0 || context->client_fd == -1) {
        return 0;
    }
    writenb = safe_write_partial(context->client_fd, context->tx_buf.len + context->tx_off,
                                 context->tx_len - context->tx_off);
    if (writenb < (ssize_t) 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return 0;
        }
        return -1;
    }
    context->tx_off += (size_t) writenb;
    if (context->tx_off >= context->tx_len) {
        context->tx_off = 0;
        context->tx_len = 0;
    }
    return 0;
}

static int valid_ip_packet(const unsigned char *data, size_t len, int allow_ipv6)
{
    if (len < 20) {
        return 0;
    }
    switch (data[0] >> 4) {
    case 4:
        return 1;
    case 6:
        return allow_ipv6 && len >= 40;
    default:
        return 0;
    }
}

static int event_loop(Context *context)
{
    struct pollfd *const fds        = context->fds;
    Buf                 *client_buf = &context->client_buf;
    ssize_t              len;
    int                  found_fds;
    int                  new_client_fd;

    if (exit_signal_received != 0) {
        return -2;
    }
    fds[POLLFD_TUN].events = (context->tx_len == 0) ? POLLIN : 0;
    if (context->client_fd != -1) {
        fds[POLLFD_CLIENT].events = POLLIN | (context->tx_len != 0 ? POLLOUT : 0);
    }
    if ((found_fds = poll(fds, POLLFD_COUNT, 1500)) == -1) {
        return errno == EINTR ? 0 : -1;
    }
    if (fds[POLLFD_LISTENER].revents & POLLIN) {
        new_client_fd = tcp_accept(context, context->listen_fd);
        if (new_client_fd == -1) {
            if (errno != EBUSY && errno != EACCES) {
                perror("Accepting a new client failed");
            }
            return 0;
        }
        if (context->client_fd != -1) {
            (void) close(context->client_fd);
            sleep(1);
        }
        context->client_fd = new_client_fd;
        client_buf->pos    = 0;
        context->tx_off    = 0;
        context->tx_len    = 0;
        memset(client_buf->data, 0, sizeof client_buf->data);
        puts("Session established");
        fds[POLLFD_CLIENT] = (struct pollfd) { .fd = context->client_fd, .events = POLLIN };
    }
    if ((fds[POLLFD_TUN].revents & POLLERR) || (fds[POLLFD_TUN].revents & POLLHUP)) {
        puts("HUP (tun)");
        return -1;
    }
    if (fds[POLLFD_TUN].revents & POLLIN) {
        len = tun_read(context->tun_fd, context->tx_buf.data, sizeof context->tx_buf.data);
        if (len <= 0) {
            if (exit_signal_received != 0) {
                return -2;
            }
            perror("tun_read");
            return -1;
        }
        if (context->client_fd != -1 && (size_t) len <= UINT16_MAX &&
            valid_ip_packet(context->tx_buf.data, (size_t) len, context->ipv6)) {
            unsigned char tag_full[16];
            uint16_t      binlen = endian_swap16((uint16_t) len);

            memcpy(context->tx_buf.len, &binlen, 2);
            uc_encrypt(context->uc_st[0], context->tx_buf.data, (size_t) len, tag_full);
            memcpy(context->tx_buf.tag, tag_full, TAG_LEN);
            context->tx_off = 0;
            context->tx_len = 2U + TAG_LEN + (size_t) len;
            if (try_tx_drain(context) != 0) {
                perror("Unable to write data to the TCP socket");
                return client_reconnect(context);
            }
        }
    }
    if ((fds[POLLFD_CLIENT].revents & POLLERR) || (fds[POLLFD_CLIENT].revents & POLLHUP)) {
        puts("Client disconnected");
        return client_reconnect(context);
    }
    if (fds[POLLFD_CLIENT].revents & POLLOUT) {
        if (try_tx_drain(context) != 0) {
            perror("Unable to write data to the TCP socket");
            return client_reconnect(context);
        }
    }
    if (fds[POLLFD_CLIENT].revents & POLLIN) {
        uint16_t binlen;
        size_t   len_with_header;
        ssize_t  readnb;

        if ((readnb = safe_read_partial(context->client_fd, client_buf->len + client_buf->pos,
                                        2 + TAG_LEN + MAX_PACKET_LEN - client_buf->pos)) <= 0) {
            puts("Client disconnected");
            return client_reconnect(context);
        }
        client_buf->pos += readnb;
        while (client_buf->pos >= 2 + TAG_LEN) {
            memcpy(&binlen, client_buf->len, 2);
            len = (ssize_t) endian_swap16(binlen);
            if (client_buf->pos < (len_with_header = 2 + TAG_LEN + (size_t) len)) {
                break;
            }
            if ((size_t) len > sizeof client_buf->data ||
                uc_decrypt(context->uc_st[1], client_buf->data, (size_t) len, client_buf->tag,
                           TAG_LEN) != 0) {
                fprintf(stderr, "Corrupted stream\n");
                sleep(1);
                return client_reconnect(context);
            }
            if (valid_ip_packet(client_buf->data, (size_t) len, context->ipv6) &&
                tun_write(context->tun_fd, client_buf->data, (size_t) len) != len) {
                perror("tun_write");
            }
            if (2 + TAG_LEN + MAX_PACKET_LEN != len_with_header) {
                unsigned char *rbuf      = client_buf->len;
                size_t         remaining = client_buf->pos - len_with_header;
                memmove(rbuf, rbuf + len_with_header, remaining);
            }
            client_buf->pos -= len_with_header;
        }
    }
    return 0;
}

static int doit(Context *context)
{
    int ret;

    context->client_fd = context->listen_fd = -1;
    context->fds[POLLFD_TUN] =
        (struct pollfd) { .fd = context->tun_fd, .events = POLLIN, .revents = 0 };
    context->fds[POLLFD_LISTENER] = (struct pollfd) { .fd = -1, .events = 0 };
    context->fds[POLLFD_CLIENT]   = (struct pollfd) { .fd = -1, .events = 0 };
    if (context->is_server) {
        if ((context->listen_fd = tcp_listener(context->server_ip_or_name, context->server_port)) ==
            -1) {
            perror("Unable to set up a TCP server");
            return -1;
        }
        context->fds[POLLFD_LISTENER] = (struct pollfd) {
            .fd     = context->listen_fd,
            .events = POLLIN,
        };
    }
    if (!context->is_server && (ret = client_reconnect(context)) != 0) {
        if (ret == -2) {
            return 0;
        }
        fprintf(stderr, "Unable to connect to server: [%s]\n", strerror(errno));
        return -1;
    }
    while ((ret = event_loop(context)) == 0)
        ;
    return ret == -2 ? 0 : -1;
}

static int load_key_file(Context *context, const char *file)
{
    unsigned char key[32];
    int           fd;

    if ((fd = open(file, O_RDONLY)) == -1) {
        return -1;
    }
    if (safe_read(fd, key, sizeof key, -1) != sizeof key) {
        (void) close(fd);
        return -1;
    }
    uc_state_init(context->uc_kx_st, key, (const unsigned char *) "VPN Key Exchange");
    uc_memzero(key, sizeof key);

    return close(fd);
}

__attribute__((noreturn)) static void usage(void)
{
    puts("DSVPN " VERSION_STRING
         " usage:\n"
         "\n"
         "dsvpn\t\"server\"\n\t<key file>\n\t<vpn server ip or name>|\"auto\"\n\t<vpn "
         "server port>|\"auto\"\n\t<tun interface>|\"auto\"\n\t<local tun "
         "ip>|\"auto\"\n\t<remote tun ip>|\"auto\"\n\t<external ip>|\"auto\"\n\t\"noipv6\"|\"auto\""
         "\n\n"
         "dsvpn\t\"client\"\n\t<key file>\n\t<vpn server ip or name>\n\t<vpn server "
         "port>|\"auto\"\n\t<tun interface>|\"auto\"\n\t<local tun "
         "ip>|\"auto\"\n\t<remote tun ip>|\"auto\"\n\t<gateway ip>|\"auto\"\n\t\"noipv6\"|\"auto\""
         "\n\n"
         "Example:\n\n[server]\n\tdd if=/dev/urandom of=vpn.key count=1 bs=32\t# create key\n"
         "\tbase64 < vpn.key\t\t# copy key as a string\n\tsudo ./dsvpn server vpn.key\t# listen on "
         "443\n\n[client]\n\techo ohKD...W4= | base64 --decode > vpn.key\t# paste key\n"
         "\tsudo ./dsvpn client vpn.key 34.216.127.34\n");
    exit(254);
}

static int make_tun6_address(char out[INET6_ADDRSTRLEN], const char *ipv4)
{
    struct in_addr  in4;
    struct in6_addr in6 = {
        .s6_addr = { 0xfd, 0x44, 0x53, 0x56, 0x50, 0x4e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    };

    if (inet_pton(AF_INET, ipv4, &in4) != 1) {
        return -1;
    }
    memcpy(&in6.s6_addr[12], &in4, 4);
    return inet_ntop(AF_INET6, &in6, out, INET6_ADDRSTRLEN) == NULL ? -1 : 0;
}

static int get_tun6_addresses(Context *context)
{
    if (make_tun6_address(context->local_tun_ip6, context->local_tun_ip) != 0 ||
        make_tun6_address(context->remote_tun_ip6, context->remote_tun_ip) != 0) {
        return -1;
    }
    return 0;
}

static int resolve_ip(char *ip, size_t sizeof_ip, const char *ip_or_name)
{
    struct addrinfo hints, *res = NULL;
    int             eai;

    memset(&hints, 0, sizeof hints);
    hints.ai_flags    = 0;
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_addr     = NULL;
    if ((eai = getaddrinfo(ip_or_name, NULL, &hints, &res)) != 0 ||
        (res->ai_family != AF_INET && res->ai_family != AF_INET6) ||
        (eai = getnameinfo(res->ai_addr, res->ai_addrlen, ip, (socklen_t) sizeof_ip, NULL, 0,
                           NI_NUMERICHOST | NI_NUMERICSERV)) != 0) {
        fprintf(stderr, "Unable to resolve [%s]: [%s]\n", ip_or_name, gai_strerror(eai));
        if (res != NULL) {
            freeaddrinfo(res);
        }
        return -1;
    }
    freeaddrinfo(res);
    return 0;
}

int main(int argc, char *argv[])
{
    Context context;
    int     ret;

    if (argc < 3 || argc > 10 ||
        (strcmp(argv[1], "server") != 0 && strcmp(argv[1], "client") != 0)) {
        usage();
    }
    memset(&context, 0, sizeof context);
    context.is_server = strcmp(argv[1], "server") == 0;
    if (load_key_file(&context, argv[2]) != 0) {
        fprintf(stderr, "Unable to load the key file [%s]\n", argv[2]);
        return 1;
    }
    context.server_ip_or_name = (argc <= 3 || strcmp(argv[3], "auto") == 0) ? NULL : argv[3];
    if (context.server_ip_or_name == NULL && !context.is_server) {
        usage();
    }
    context.server_port      = (argc <= 4 || strcmp(argv[4], "auto") == 0) ? DEFAULT_PORT : argv[4];
    context.wanted_if_name   = (argc <= 5 || strcmp(argv[5], "auto") == 0) ? NULL : argv[5];
    context.local_tun_ip     = (argc <= 6 || strcmp(argv[6], "auto") == 0)
                                   ? (context.is_server ? DEFAULT_SERVER_IP : DEFAULT_CLIENT_IP)
                                   : argv[6];
    context.remote_tun_ip    = (argc <= 7 || strcmp(argv[7], "auto") == 0)
                                   ? (context.is_server ? DEFAULT_CLIENT_IP : DEFAULT_SERVER_IP)
                                   : argv[7];
    context.wanted_ext_gw_ip = (argc <= 8 || strcmp(argv[8], "auto") == 0) ? NULL : argv[8];
    context.wanted_ipv6      = 1;
    if (argc > 9) {
        if (strcmp(argv[9], "noipv6") == 0) {
            context.wanted_ipv6 = 0;
        } else if (strcmp(argv[9], "auto") != 0) {
            usage();
        }
    }
    if (context.is_server) {
        (void) get_default_ext_if_name(context.ext_if_name, sizeof context.ext_if_name, 0);
        if (context.wanted_ipv6) {
            (void) get_default_ext_if_name(context.ext_if_name6, sizeof context.ext_if_name6, 1);
        }
        if (context.ext_if_name[0] == 0 && context.ext_if_name6[0] == 0) {
            fprintf(stderr, "Unable to automatically determine the external interface\n");
            return 1;
        }
        if (context.ext_if_name[0] == 0) {
            fprintf(stderr, "No IPv4 default route found, continuing with IPv6 only\n");
        }
        if (context.wanted_ipv6 && context.ext_if_name6[0] == 0) {
            fprintf(stderr, "No IPv6 default route found, continuing with IPv4 only\n");
        }
        context.ipv6_available = context.ext_if_name6[0] != 0;
    }
    if (get_tun6_addresses(&context) != 0) {
        fprintf(stderr, "Invalid local or remote tunnel IPv4 address\n");
        return 1;
    }
    context.tun_fd = tun_create(context.if_name, context.wanted_if_name);
    if (context.tun_fd == -1) {
        perror("tun device creation");
        return 1;
    }
    printf("Interface: [%s]\n", context.if_name);
    if (tun_set_mtu(context.if_name, DEFAULT_MTU) != 0) {
        perror("mtu");
    }
#ifdef __OpenBSD__
    pledge("stdio proc exec dns inet dns pf error", NULL);
#endif
    if (context.server_ip_or_name != NULL &&
        resolve_ip(context.server_ip, sizeof context.server_ip, context.server_ip_or_name) != 0) {
        return 1;
    }
    context.server_is_ipv6 = (strchr(context.server_ip, ':') != NULL);

    const char *substs[][2] = { { "$LOCAL_TUN_IP6", context.local_tun_ip6 },
                                { "$REMOTE_TUN_IP6", context.remote_tun_ip6 },
                                { "$LOCAL_TUN_IP", context.local_tun_ip },
                                { "$REMOTE_TUN_IP", context.remote_tun_ip },
                                { "$EXT_IP_AF", context.server_is_ipv6 ? "-inet6" : "-inet" },
                                { "$EXT_IP", context.server_ip },
                                { "$EXT_PORT", context.server_port },
                                { "$EXT_IF_NAME6", context.ext_if_name6 },
                                { "$EXT_IF_NAME", context.ext_if_name },
                                { "$EXT_GW_IP", context.ext_gw_ip },
                                { "$IF_NAME", context.if_name },
                                { NULL, NULL } };
    context.substs          = substs;

    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    signal(SIGPIPE, SIG_IGN);
    if (context.is_server) {
        if (firewall_rules(&context, 1) != 0) {
            return 1;
        }
#ifdef __OpenBSD__
        if (context.ipv6) {
            printf("\nAdd the following rules to /etc/pf.conf (adjusted to your policy):\n");
            if (context.ext_if_name[0] != 0) {
                printf("pass out from %s nat-to egress\n", context.remote_tun_ip);
            }
            printf("pass out on %s inet6 from %s/128 nat-to (%s:0)\n\n", context.ext_if_name6,
                   context.remote_tun_ip6, context.ext_if_name6);
        } else {
            printf("\nAdd the following rule to /etc/pf.conf:\npass out from %s nat-to egress\n\n",
                   context.remote_tun_ip);
        }
#endif
    } else {
        cleanup_stale_rules(&context);
#if !defined(__linux__) && !defined(NO_DEFAULT_ROUTES)
        if (init_ext_gw(&context) != 0) {
            return 1;
        }
#endif
    }
    ret = doit(&context);
    if (firewall_rules(&context, 0) != 0) {
        ret = -1;
    }
    if (ret != 0) {
        return 1;
    }
    puts("Done.");

    return 0;
}
