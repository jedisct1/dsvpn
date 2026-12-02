#include "os.h"
#include "vpn.h"

#include <ifaddrs.h>

#if defined(__DragonFly__)
#include <net/tun/if_tun.h>
#elif defined(__FreeBSD__) || defined(__NetBSD__)
#include <net/if_tun.h>
#endif
#if (defined(__FreeBSD__) || defined(__NetBSD__) || defined(__DragonFly__)) && !defined(TUNSIFHEAD)
#error "TUNSIFHEAD is required for IPv6 support on this platform"
#endif

ssize_t safe_read(const int fd, void *const buf_, size_t count, const int timeout)
{
    struct pollfd  pfd;
    unsigned char *buf    = (unsigned char *) buf_;
    ssize_t        readnb = (ssize_t) -1;

    while (readnb != 0 && count > (ssize_t) 0) {
        while ((readnb = read(fd, buf, count)) < (ssize_t) 0) {
            if (errno == EAGAIN) {
                pfd.fd     = fd;
                pfd.events = POLLIN;
                if (poll(&pfd, (nfds_t) 1, timeout) <= 0) {
                    return (ssize_t) -1;
                }
            } else if (errno != EINTR || exit_signal_received) {
                return (ssize_t) -1;
            }
        }
        count -= readnb;
        buf += readnb;
    }
    return (ssize_t) (buf - (unsigned char *) buf_);
}

ssize_t safe_write(const int fd, const void *const buf_, size_t count, const int timeout)
{
    struct pollfd pfd;
    const char   *buf = (const char *) buf_;
    ssize_t       written;

    while (count > (size_t) 0) {
        while ((written = write(fd, buf, count)) < (ssize_t) 0) {
            if (errno == EAGAIN) {
                pfd.fd     = fd;
                pfd.events = POLLOUT;
                if (poll(&pfd, (nfds_t) 1, timeout) <= 0) {
                    return (ssize_t) -1;
                }
            } else if (errno != EINTR || exit_signal_received) {
                return (ssize_t) -1;
            }
        }
        buf += written;
        count -= written;
    }
    return (ssize_t) (buf - (const char *) buf_);
}

ssize_t safe_read_partial(const int fd, void *const buf_, const size_t max_count)
{
    unsigned char *const buf = (unsigned char *) buf_;
    ssize_t              readnb;

    while ((readnb = read(fd, buf, max_count)) < (ssize_t) 0 && errno == EINTR &&
           !exit_signal_received)
        ;
    return readnb;
}

ssize_t safe_write_partial(const int fd, void *const buf_, const size_t max_count)
{
    unsigned char *const buf = (unsigned char *) buf_;
    ssize_t              writenb;

    while ((writenb = write(fd, buf, max_count)) < (ssize_t) 0 && errno == EINTR &&
           !exit_signal_received)
        ;
    return writenb;
}

#ifdef __linux__
int tun_create(char if_name[IFNAMSIZ], const char *wanted_name)
{
    struct ifreq ifr;
    int          fd;
    int          err;

    fd = open("/dev/net/tun", O_RDWR);
    if (fd == -1) {
        fprintf(stderr, "tun module not present. See https://sk.tl/2RdReigK\n");
        return -1;
    }
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    snprintf(ifr.ifr_name, IFNAMSIZ, "%s", wanted_name == NULL ? "" : wanted_name);
    if (ioctl(fd, TUNSETIFF, &ifr) != 0) {
        err = errno;
        (void) close(fd);
        errno = err;
        return -1;
    }
    snprintf(if_name, IFNAMSIZ, "%s", ifr.ifr_name);

    return fd;
}
#elif defined(__APPLE__)
static int tun_create_by_id(char if_name[IFNAMSIZ], unsigned int id)
{
    struct ctl_info     ci;
    struct sockaddr_ctl sc;
    int                 err;
    int                 fd;

    if ((fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL)) == -1) {
        return -1;
    }
    memset(&ci, 0, sizeof ci);
    snprintf(ci.ctl_name, sizeof ci.ctl_name, "%s", UTUN_CONTROL_NAME);
    if (ioctl(fd, CTLIOCGINFO, &ci)) {
        err = errno;
        (void) close(fd);
        errno = err;
        return -1;
    }
    memset(&sc, 0, sizeof sc);
    sc = (struct sockaddr_ctl) {
        .sc_id      = ci.ctl_id,
        .sc_len     = sizeof sc,
        .sc_family  = AF_SYSTEM,
        .ss_sysaddr = AF_SYS_CONTROL,
        .sc_unit    = id + 1,
    };
    if (connect(fd, (struct sockaddr *) &sc, sizeof sc) != 0) {
        err = errno;
        (void) close(fd);
        errno = err;
        return -1;
    }
    snprintf(if_name, IFNAMSIZ, "utun%u", id);

    return fd;
}

int tun_create(char if_name[IFNAMSIZ], const char *wanted_name)
{
    unsigned int id;
    int          fd;

    if (wanted_name == NULL || *wanted_name == 0) {
        for (id = 0; id < 32; id++) {
            if ((fd = tun_create_by_id(if_name, id)) != -1) {
                return fd;
            }
        }
        return -1;
    }
    if (sscanf(wanted_name, "utun%u", &id) != 1) {
        errno = EINVAL;
        return -1;
    }
    return tun_create_by_id(if_name, id);
}
#elif defined(__OpenBSD__) || defined(__FreeBSD__) || defined(__DragonFly__) || defined(__NetBSD__)
static int tun_open_bsd(const char *path)
{
    int fd = open(path, O_RDWR);
#ifdef TUNSIFHEAD
    if (fd != -1) {
        int on = 1;
        if (ioctl(fd, TUNSIFHEAD, &on) != 0) {
            int err = errno;
            (void) close(fd);
            errno = err;
            return -1;
        }
    }
#endif
    return fd;
}

int tun_create(char if_name[IFNAMSIZ], const char *wanted_name)
{
    char         path[64];
    unsigned int id;
    int          fd;

    if (wanted_name == NULL || *wanted_name == 0) {
        for (id = 0; id < 32; id++) {
            snprintf(if_name, IFNAMSIZ, "tun%u", id);
            snprintf(path, sizeof path, "/dev/%s", if_name);
            if ((fd = tun_open_bsd(path)) != -1) {
                return fd;
            }
        }
        return -1;
    }
    snprintf(if_name, IFNAMSIZ, "%s", wanted_name);
    snprintf(path, sizeof path, "/dev/%s", wanted_name);

    return tun_open_bsd(path);
}
#else
int tun_create(char if_name[IFNAMSIZ], const char *wanted_name)
{
    char path[64];

    if (wanted_name == NULL) {
        fprintf(stderr,
                "The tunnel device name must be specified on that platform "
                "(try 'tun0')\n");
        errno = EINVAL;
        return -1;
    }
    snprintf(if_name, IFNAMSIZ, "%s", wanted_name);
    snprintf(path, sizeof path, "/dev/%s", wanted_name);

    return open(path, O_RDWR);
}
#endif

int tun_set_mtu(const char *if_name, int mtu)
{
    struct ifreq ifr;
    int          fd;

    if ((fd = socket(AF_INET, SOCK_DGRAM, 0)) == -1) {
        return -1;
    }
    ifr.ifr_mtu = mtu;
    snprintf(ifr.ifr_name, IFNAMSIZ, "%s", if_name);
    if (ioctl(fd, SIOCSIFMTU, &ifr) != 0) {
        close(fd);
        return -1;
    }
    return close(fd);
}

#if !defined(__APPLE__) && !defined(__OpenBSD__) && !defined(TUNSIFHEAD)
ssize_t tun_read(int fd, void *data, size_t size)
{
    return safe_read_partial(fd, data, size);
}

ssize_t tun_write(int fd, const void *data, size_t size)
{
    return safe_write(fd, data, size, TIMEOUT);
}
#else
ssize_t tun_read(int fd, void *data, size_t size)
{
    ssize_t  ret;
    uint32_t family;

    struct iovec iov[2] = {
        {
            .iov_base = &family,
            .iov_len  = sizeof family,
        },
        {
            .iov_base = data,
            .iov_len  = size,
        },
    };

    while ((ret = readv(fd, iov, 2)) < (ssize_t) 0 && errno == EINTR && !exit_signal_received)
        ;
    if (ret <= (ssize_t) 0) {
        return -1;
    }
    if (ret <= (ssize_t) sizeof family) {
        return 0;
    }
    return ret - sizeof family;
}

ssize_t tun_write(int fd, const void *data, size_t size)
{
    uint32_t family;
    ssize_t  ret;

    if (size < 20) {
        return 0;
    }
    switch (*(const uint8_t *) data >> 4) {
    case 4:
        family = htonl(AF_INET);
        break;
    case 6:
        family = htonl(AF_INET6);
        break;
    default:
        errno = EINVAL;
        return -1;
    }
    struct iovec iov[2] = {
        {
            .iov_base = &family,
            .iov_len  = sizeof family,
        },
        {
            .iov_base = (void *) data,
            .iov_len  = size,
        },
    };
    ret = writev(fd, iov, 2);
    if (ret <= (ssize_t) 0) {
        return ret;
    }
    if (ret <= (ssize_t) sizeof family) {
        return 0;
    }
    return ret - sizeof family;
}
#endif

static int read_from_shell_command(char *result, size_t sizeof_result, const char *command)
{
    FILE *fp;
    char *pnt;

    if ((fp = popen(command, "r")) == NULL) {
        return -1;
    }
    if (fgets(result, (int) sizeof_result, fp) == NULL) {
        (void) pclose(fp);
        return -1;
    }
    if ((pnt = strchr(result, '\n')) != NULL) {
        *pnt = 0;
    } else if (!feof(fp)) {
        (void) pclose(fp);
        return -1;
    }
    if (pclose(fp) != 0) {
        return -1;
    }
    return *result == 0 ? -1 : 0;
}

#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || \
    defined(__DragonFly__) || defined(__NetBSD__)
static int route_get_default(const char *field, int is_ipv6, char *out, size_t sizeof_out)
{
    char cmd[128];

    snprintf(cmd, sizeof cmd, "route -n get %sdefault 2>/dev/null|awk '/%s:/{print $2;exit}'",
             is_ipv6 ? "-inet6 " : "", field);
    return read_from_shell_command(out, sizeof_out, cmd);
}
#endif

#ifndef __linux__
int get_default_gw_ip(char *gw, size_t sizeof_gw, int is_ipv6)
{
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || \
    defined(__DragonFly__) || defined(__NetBSD__)
    return route_get_default("gateway", is_ipv6, gw, sizeof_gw);
#else
    (void) gw;
    (void) sizeof_gw;
    (void) is_ipv6;
    return -1;
#endif
}

int get_endpoint_gw_ip(const char *server_ip, int is_ipv6, const char *tun_if_name, char *gw,
                       size_t sizeof_gw)
{
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || \
    defined(__DragonFly__) || defined(__NetBSD__)
    char        cmd[512];
    char        out[128];
    char       *sp, *rest;
    const char *p, *val;

    for (p = server_ip; *p != 0; p++) {
        if (!isalnum((unsigned char) *p) && *p != '.' && *p != ':' && *p != '%' && *p != '-' &&
            *p != '_') {
            return -1;
        }
    }
    if (snprintf(cmd, sizeof cmd,
                 "route -n get %s %s 2>/dev/null|awk "
                 "'/destination:/{d=$2}/gateway:/{g=$2}/interface:/{i=$2}"
                 "/flags:/{if(/BLACKHOLE/)b=1;if(/GATEWAY/)r=1}"
                 "END{if(!i||!d)exit 1;"
                 "if(b){print i\" blackhole\";exit}"
                 "if(!r&&d!=\"default\"&&d!=\"0.0.0.0\"&&d!=\"::\"){print i\" direct\";exit}"
                 "if(!g||g~/^link#/){print i\" nogw\";exit}"
                 "print i\" default \"g}'",
                 is_ipv6 ? "-inet6" : "-inet", server_ip) >= (int) sizeof cmd) {
        return -1;
    }
    if (read_from_shell_command(out, sizeof out, cmd) != 0) {
        return -1;
    }
    if ((sp = strchr(out, ' ')) == NULL) {
        return -1;
    }
    *sp  = 0;
    rest = sp + 1;
    if (tun_if_name != NULL && (strcmp(out, tun_if_name) == 0 || strcmp(rest, "blackhole") == 0)) {
        return 2;
    }
    if (strcmp(rest, "direct") == 0) {
        gw[0] = 0;
        return 0;
    }
    if (strncmp(rest, "default ", 8) != 0) {
        return -1;
    }
    val = rest + 8;
    if (strlen(val) >= sizeof_gw) {
        return -1;
    }
    snprintf(gw, sizeof_gw, "%s", val);
    return 1;
#else
    (void) server_ip;
    (void) is_ipv6;
    (void) tun_if_name;
    (void) sizeof_gw;
    gw[0] = 0;
    return 0;
#endif
}
#endif

int get_default_ext_if_name(char *if_name, size_t sizeof_if_name, int is_ipv6)
{
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || \
    defined(__DragonFly__) || defined(__NetBSD__)
    return route_get_default("interface", is_ipv6, if_name, sizeof_if_name);
#elif defined(__linux__)
    char cmd[160];

    snprintf(cmd, sizeof cmd,
             "ip %sroute show default 2>/dev/null|awk "
             "'/default/{for(i=1;i<=NF;i++)if($i==\"dev\"){print $(i+1);exit}}'",
             is_ipv6 ? "-6 " : "");
    return read_from_shell_command(if_name, sizeof_if_name, cmd);
#else
    (void) if_name;
    (void) sizeof_if_name;
    (void) is_ipv6;
    return -1;
#endif
}

int tcp_opts(int fd)
{
    int on = 1;

    (void) setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, (char *) &on, sizeof on);
#ifdef TCP_NODELAY
    (void) setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (char *) &on, sizeof on);
#endif
#ifdef TCP_QUICKACK
    (void) setsockopt(fd, IPPROTO_TCP, TCP_QUICKACK, (char *) &on, sizeof on);
#endif
#ifdef TCP_CONGESTION
    (void) setsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, OUTER_CONGESTION_CONTROL_ALG,
                      sizeof OUTER_CONGESTION_CONTROL_ALG - 1);
#endif
#if BUFFERBLOAT_CONTROL && defined(TCP_NOTSENT_LOWAT)
    (void) setsockopt(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT,
                      (char *) (unsigned int[]) { NOTSENT_LOWAT }, sizeof(unsigned int));
#endif
#ifdef TCP_USER_TIMEOUT
    (void) setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, (char *) (unsigned int[]) { TIMEOUT },
                      sizeof(unsigned int));
#endif
    return 0;
}

static int sockaddr_matches_ipv4(const struct sockaddr *sa, const struct in_addr *in)
{
    return sa != NULL && sa->sa_family == AF_INET &&
           ((const struct sockaddr_in *) (const void *) sa)->sin_addr.s_addr == in->s_addr;
}

int tun_ips_in_use(const char *if_name, const char *local_tun_ip, const char *remote_tun_ip)
{
    const struct sockaddr *peer;
    struct ifaddrs        *ifas, *ifa;
    struct in_addr         local, remote;
    const char            *used = NULL;

    if (inet_pton(AF_INET, local_tun_ip, &local) != 1 ||
        inet_pton(AF_INET, remote_tun_ip, &remote) != 1 || getifaddrs(&ifas) != 0) {
        return 0;
    }
    for (ifa = ifas; ifa != NULL; ifa = ifa->ifa_next) {
        if (strcmp(ifa->ifa_name, if_name) == 0) {
            continue;
        }
        /* A down interface keeps its own address, but its peer route is gone */
        peer = (ifa->ifa_flags & (IFF_UP | IFF_POINTOPOINT)) == (IFF_UP | IFF_POINTOPOINT)
                   ? ifa->ifa_dstaddr
                   : NULL;
        if (sockaddr_matches_ipv4(ifa->ifa_addr, &remote) || sockaddr_matches_ipv4(peer, &remote)) {
            used = remote_tun_ip;
        } else if (sockaddr_matches_ipv4(peer, &local)) {
            used = local_tun_ip;
        }
        if (used != NULL) {
            fprintf(stderr,
                    "Tunnel address [%s] is already used by [%s], probably by another VPN.\n"
                    "Pick different local and remote tunnel addresses.\n",
                    used, ifa->ifa_name);
            break;
        }
    }
    freeifaddrs(ifas);
    return used != NULL;
}

static void report_cmd_failure(char *const *args, const char *reason)
{
    size_t i;

    fprintf(stderr, "Command failed (%s): [", reason);
    for (i = 0; args[i] != NULL; i++) {
        fprintf(stderr, "%s%s", i == 0 ? "" : " ", args[i]);
    }
    fprintf(stderr, "]\n");
}

int shell_cmd(const char *substs[][2], const char *args_str, int silent)
{
    char        *args[64];
    char         cmdbuf[4096];
    char         reason[32];
    const char **match;
    pid_t        child;
    size_t       args_i = 0, cmdbuf_i = 0, args_str_i, match_len, sub_len, i;
    int          c, exit_status, is_space = 1;

    errno = ENOSPC;
    for (args_str_i = 0; (c = args_str[args_str_i]) != 0; args_str_i++) {
        if (isspace((unsigned char) c)) {
            if (!is_space) {
                if (cmdbuf_i >= sizeof cmdbuf) {
                    return -1;
                }
                cmdbuf[cmdbuf_i++] = 0;
            }
            is_space = 1;
            continue;
        }
        if (is_space) {
            if (args_i >= sizeof args / sizeof args[0]) {
                return -1;
            }
            args[args_i++] = &cmdbuf[cmdbuf_i];
        }
        is_space  = 0;
        match     = NULL;
        match_len = 0;
        for (i = 0; substs[i][0] != NULL; i++) {
            size_t pat_len = strlen(substs[i][0]);
            if (pat_len > match_len && !strncmp(substs[i][0], &args_str[args_str_i], pat_len)) {
                match     = substs[i];
                match_len = pat_len;
            }
        }
        if (match != NULL) {
            if ((sub_len = strlen(match[1])) == 0) {
                return 1;
            }
            if (sizeof cmdbuf - cmdbuf_i <= sub_len) {
                return -1;
            }
            memcpy(&cmdbuf[cmdbuf_i], match[1], sub_len);
            args_str_i += match_len - 1;
            cmdbuf_i += sub_len;
            continue;
        }
        if (cmdbuf_i >= sizeof cmdbuf) {
            return -1;
        }
        cmdbuf[cmdbuf_i++] = c;
    }
    if (!is_space) {
        if (cmdbuf_i >= sizeof cmdbuf) {
            return -1;
        }
        cmdbuf[cmdbuf_i++] = 0;
    }
    if (args_i >= sizeof args / sizeof args[0] || args_i == 0) {
        return -1;
    }
    args[args_i] = NULL;
    if ((child = fork()) == (pid_t) -1) {
        if (!silent) {
            report_cmd_failure(args, strerror(errno));
        }
        return -1;
    } else if (child == (pid_t) 0) {
        if (silent) {
            int devnull = open("/dev/null", O_WRONLY);
            if (devnull != -1) {
                (void) dup2(devnull, 1);
                (void) dup2(devnull, 2);
                if (devnull > 2) {
                    (void) close(devnull);
                }
            }
        }
        execvp(args[0], args);
        _exit(127);
    }
    while (waitpid(child, &exit_status, 0) == (pid_t) -1) {
        if (errno != EINTR) {
            if (!silent) {
                report_cmd_failure(args, strerror(errno));
            }
            return -1;
        }
    }
    if (WIFEXITED(exit_status) && WEXITSTATUS(exit_status) == 0) {
        return 0;
    }
    if (!silent) {
        if (!WIFEXITED(exit_status)) {
            report_cmd_failure(args, "terminated abnormally");
        } else if (WEXITSTATUS(exit_status) == 127) {
            fprintf(stderr, "Command not found: %s\n", args[0]);
        } else {
            snprintf(reason, sizeof reason, "exit %d", WEXITSTATUS(exit_status));
            report_cmd_failure(args, reason);
        }
    }
    return -1;
}

#ifdef __linux__
static int linux_read_sysctl_char(const char *path, char *val)
{
    int fd = open(path, O_RDONLY);

    if (fd == -1) {
        return -1;
    }
    if (read(fd, val, 1) != 1) {
        (void) close(fd);
        return -1;
    }
    (void) close(fd);
    return 0;
}

static int linux_write_sysctl_str(const char *path, const char *str)
{
    size_t len = strlen(str);
    int    fd  = open(path, O_WRONLY);

    if (fd == -1) {
        return -1;
    }
    if (write(fd, str, len) != (ssize_t) len) {
        (void) close(fd);
        return -1;
    }
    return close(fd);
}

static int linux_ipv6_supported(void)
{
    int fd = socket(AF_INET6, SOCK_DGRAM, 0);

    if (fd == -1) {
        return errno != EAFNOSUPPORT;
    }
    (void) close(fd);
    return 1;
}

static int linux_enable_sysctl(const char *path)
{
    char val;

    if (linux_read_sysctl_char(path, &val) != 0) {
        fprintf(stderr, "Unable to read %s\n", path);
        return -1;
    }
    if (val == '0' && linux_write_sysctl_str(path, "1\n") != 0) {
        fprintf(stderr, "Unable to enable %s\n", path);
        return -1;
    }
    return 0;
}

/*
 * Turns on forwarding for one address family, unless that family has no uplink.
 * It's only written when it's off, so containers with a read-only /proc/sys still work.
 * For IPv6, the uplink must keep accepting router advertisements or it loses its default route.
 */
int server_forwarding_setup(int is_ipv6, const char *ext_if_name)
{
    const char *fwd6_path = "/proc/sys/net/ipv6/conf/all/forwarding";
    char        path[128];
    char        fwd_val, ra_val;
    int         n;

    if (*ext_if_name == 0) {
        return 0;
    }
    if (!is_ipv6) {
        return linux_enable_sysctl("/proc/sys/net/ipv4/ip_forward");
    }
    if (strchr(ext_if_name, '/') != NULL) {
        return -1;
    }
    if (linux_read_sysctl_char(fwd6_path, &fwd_val) != 0) {
        fprintf(stderr, "Unable to read %s\n", fwd6_path);
        return -1;
    }
    if (fwd_val != '0') {
        return 0;
    }
    n = snprintf(path, sizeof path, "/proc/sys/net/ipv6/conf/%s/accept_ra", ext_if_name);
    if (n < 0 || (size_t) n >= sizeof path || linux_read_sysctl_char(path, &ra_val) != 0) {
        fprintf(stderr, "Unable to read accept_ra for %s\n", ext_if_name);
        return -1;
    }
    if (ra_val == '1' && linux_write_sysctl_str(path, "2\n") != 0) {
        fprintf(stderr, "Unable to set accept_ra=2 on %s\n", ext_if_name);
        return -1;
    }
    return linux_enable_sysctl(fwd6_path);
}
#else
int server_forwarding_setup(int is_ipv6, const char *ext_if_name)
{
    (void) is_ipv6;
    (void) ext_if_name;
    return 0;
}
#endif

Cmds firewall_rules_cmds(int is_server)
{
    if (is_server) {
#ifdef __linux__
        static const char *set_cmds
            [] = { "ip link set dev $IF_NAME up",
                   "ip addr replace $LOCAL_TUN_IP peer $REMOTE_TUN_IP dev $IF_NAME",
                   "iptables -t raw -I PREROUTING ! -i $IF_NAME -d $LOCAL_TUN_IP -m addrtype ! "
                   "--src-type LOCAL -j DROP",
                   "iptables -t nat -A POSTROUTING -o $EXT_IF_NAME -s $REMOTE_TUN_IP -j MASQUERADE",
                   "iptables -t filter -A FORWARD -i $EXT_IF_NAME -o $IF_NAME -m state --state "
                   "RELATED,ESTABLISHED -j ACCEPT",
                   "iptables -t filter -A FORWARD -i $IF_NAME -o $EXT_IF_NAME -j ACCEPT",
                   NULL },
   *unset_cmds[] = {
       NULL,
       "ip addr del $LOCAL_TUN_IP peer $REMOTE_TUN_IP dev $IF_NAME",
       "iptables -t raw -D PREROUTING ! -i $IF_NAME -d $LOCAL_TUN_IP -m addrtype ! "
       "--src-type LOCAL -j DROP",
       "iptables -t nat -D POSTROUTING -o $EXT_IF_NAME -s $REMOTE_TUN_IP -j MASQUERADE",
       "iptables -t filter -D FORWARD -i $EXT_IF_NAME -o $IF_NAME -m state --state "
       "RELATED,ESTABLISHED -j ACCEPT",
       "iptables -t filter -D FORWARD -i $IF_NAME -o $EXT_IF_NAME -j ACCEPT",
       NULL
   };
#elif defined(__APPLE__) || defined(__OpenBSD__) || defined(__FreeBSD__) || \
    defined(__DragonFly__) || defined(__NetBSD__)
        static const char *set_cmds[] = { "sysctl -w net.inet.ip.forwarding=1",
                                          "ifconfig $IF_NAME $LOCAL_TUN_IP $REMOTE_TUN_IP up",
                                          NULL };
        static const char *const *unset_cmds = NULL;
#else
        static const char *const *set_cmds = NULL, *const *unset_cmds = NULL;
#endif
        return (Cmds) { set_cmds, unset_cmds };
    } else {
#if defined(__APPLE__) || defined(__OpenBSD__) || defined(__FreeBSD__) || \
    defined(__DragonFly__) || defined(__NetBSD__)
        static const char *set_cmds[] = { "ifconfig $IF_NAME $LOCAL_TUN_IP $REMOTE_TUN_IP up",
#ifndef NO_DEFAULT_ROUTES
                                          "route add 0/1 $REMOTE_TUN_IP",
                                          "route add 128/1 $REMOTE_TUN_IP",
#endif
                                          NULL },
                          *unset_cmds[] = { NULL,
#ifndef NO_DEFAULT_ROUTES
                                            "route delete 0/1", "route delete 128/1",
#endif
                                            NULL };
#elif defined(__linux__)
        static const char *set_cmds
            [] = { "ip link set dev $IF_NAME up",
                   "iptables -t raw -I PREROUTING ! -i $IF_NAME -d $LOCAL_TUN_IP -m addrtype ! "
                   "--src-type LOCAL -j DROP",
                   "ip addr replace $LOCAL_TUN_IP peer $REMOTE_TUN_IP dev $IF_NAME",
#ifndef NO_DEFAULT_ROUTES
                   "ip route replace default dev $IF_NAME table 42069",
                   "ip rule add not fwmark 42069 table 42069 pref 32069",
                   "ip rule add table main suppress_prefixlength 0 pref 32068",
#endif
                   NULL },
   *unset_cmds[] = { NULL,
                     "iptables -t raw -D PREROUTING ! -i $IF_NAME -d $LOCAL_TUN_IP -m addrtype ! "
                     "--src-type LOCAL -j DROP",
                     "ip addr del $LOCAL_TUN_IP peer $REMOTE_TUN_IP dev $IF_NAME",
#ifndef NO_DEFAULT_ROUTES
                     "ip route delete default dev $IF_NAME table 42069",
                     "ip rule delete not fwmark 42069 table 42069 pref 32069",
                     "ip rule delete table main suppress_prefixlength 0 pref 32068",
#endif
                     NULL };
#else
        static const char *const *set_cmds = NULL, *const *unset_cmds = NULL;
#endif
        return (Cmds) { set_cmds, unset_cmds };
    }
}

Cmds firewall_gw_cmds(int is_server)
{
#if (defined(__APPLE__) || defined(__OpenBSD__) || defined(__FreeBSD__) || \
     defined(__DragonFly__) || defined(__NetBSD__)) &&                     \
    !defined(NO_DEFAULT_ROUTES)
    static const char *set_cmds[]   = { "route add $EXT_IP_AF -host $EXT_IP $EXT_GW_IP", NULL },
                      *unset_cmds[] = { "route delete $EXT_IP_AF -host $EXT_IP", NULL };

    if (!is_server) {
        return (Cmds) { set_cmds, unset_cmds };
    }
#else
    (void) is_server;
#endif
    return (Cmds) { NULL, NULL };
}

Cmds firewall_ipv6_cmds(int is_server, int ipv6)
{
    if (is_server) {
        if (!ipv6) {
            return (Cmds) { NULL, NULL };
        }
#ifdef __linux__
        static const char *set_cmds
            []   = { "ip -6 addr replace $LOCAL_TUN_IP6 peer $REMOTE_TUN_IP6/128 dev $IF_NAME",
                     "ip6tables -t raw -I PREROUTING ! -i $IF_NAME -d $LOCAL_TUN_IP6 -m addrtype ! "
                     "--src-type LOCAL -j DROP",
                     "ip6tables -t nat -A POSTROUTING -o $EXT_IF_NAME6 -s $REMOTE_TUN_IP6/128 -j "
                     "MASQUERADE",
                     "ip6tables -t filter -A FORWARD -i $EXT_IF_NAME6 -o $IF_NAME -d "
                     "$REMOTE_TUN_IP6/128 -m state --state RELATED,ESTABLISHED -j ACCEPT",
                     "ip6tables -t filter -A FORWARD -i $IF_NAME -o $EXT_IF_NAME6 -s "
                     "$REMOTE_TUN_IP6/128 -j ACCEPT",
                     NULL },
   *unset_cmds[] = {
       "ip -6 addr del $LOCAL_TUN_IP6 peer $REMOTE_TUN_IP6/128 dev $IF_NAME",
       "ip6tables -t raw -D PREROUTING ! -i $IF_NAME -d $LOCAL_TUN_IP6 -m addrtype ! "
       "--src-type LOCAL -j DROP",
       "ip6tables -t nat -D POSTROUTING -o $EXT_IF_NAME6 -s $REMOTE_TUN_IP6/128 -j MASQUERADE",
       "ip6tables -t filter -D FORWARD -i $EXT_IF_NAME6 -o $IF_NAME -d $REMOTE_TUN_IP6/128 -m "
       "state --state RELATED,ESTABLISHED -j ACCEPT",
       "ip6tables -t filter -D FORWARD -i $IF_NAME -o $EXT_IF_NAME6 -s $REMOTE_TUN_IP6/128 -j "
       "ACCEPT",
       NULL
   };
        return (Cmds) { set_cmds, unset_cmds };
#elif defined(__APPLE__) || defined(__OpenBSD__) || defined(__FreeBSD__) || \
    defined(__DragonFly__) || defined(__NetBSD__)
        static const char *set_cmds[] = {
#ifdef __FreeBSD__
            "sysctl -w net.inet6.ip6.rfc6204w3=1",
#endif
#ifndef __DragonFly__
            /* DragonFly would lose its IPv6 default route with forwarding on */
            "sysctl -w net.inet6.ip6.forwarding=1",
#endif
            "ifconfig $IF_NAME inet6 $LOCAL_TUN_IP6 $REMOTE_TUN_IP6 prefixlen 128 up", NULL
        };
        return (Cmds) { set_cmds, NULL };
#else
        return (Cmds) { NULL, NULL };
#endif
    } else {
#if defined(__APPLE__) || defined(__OpenBSD__) || defined(__FreeBSD__) || \
    defined(__DragonFly__) || defined(__NetBSD__)
#ifdef NO_DEFAULT_ROUTES
        if (!ipv6) {
            return (Cmds) { NULL, NULL };
        }
#endif
        static const char
            *set_cmds_block
                [] = { "ifconfig $IF_NAME inet6 $LOCAL_TUN_IP6 $REMOTE_TUN_IP6 prefixlen 128 up",
#ifndef NO_DEFAULT_ROUTES
                       "route add -inet6 -blackhole 0000::/1 $REMOTE_TUN_IP6",
                       "route add -inet6 -blackhole 8000::/1 $REMOTE_TUN_IP6",
#endif
                       NULL },
 *set_cmds_allow[] = { "ifconfig $IF_NAME inet6 $LOCAL_TUN_IP6 $REMOTE_TUN_IP6 prefixlen 128 up",
#ifndef NO_DEFAULT_ROUTES
                       "route add -inet6 0000::/1 $REMOTE_TUN_IP6",
                       "route add -inet6 8000::/1 $REMOTE_TUN_IP6",
#endif
                       NULL },
 *unset_cmds[] = { NULL,
#ifndef NO_DEFAULT_ROUTES
                   "route delete -inet6 0000::/1", "route delete -inet6 8000::/1",
#endif
                   NULL };
        return (Cmds) { ipv6 ? set_cmds_allow : set_cmds_block, unset_cmds };
#elif defined(__linux__)
        if (!linux_ipv6_supported()) {
            return (Cmds) { NULL, NULL };
        }
        if (!ipv6) {
#ifndef NO_DEFAULT_ROUTES
            static const char
                *set_cmds[]   = { "ip -6 route replace blackhole default table 42069",
                                  "ip -6 rule add not fwmark 42069 table 42069 pref 32069",
                                  "ip -6 rule add table main suppress_prefixlength 0 pref 32068",
                                  NULL },
                *unset_cmds[] = { "ip -6 route delete blackhole default table 42069",
                                  "ip -6 rule delete not fwmark 42069 table 42069 pref 32069",
                                  "ip -6 rule delete table main suppress_prefixlength 0 pref 32068",
                                  NULL };
            return (Cmds) { set_cmds, unset_cmds };
#else
            return (Cmds) { NULL, NULL };
#endif
        } else {
            static const char *set_cmds[] = {
                "ip6tables -t raw -I PREROUTING ! -i $IF_NAME -d $LOCAL_TUN_IP6 -m addrtype ! "
                "--src-type LOCAL -j DROP",
                "ip -6 addr replace $LOCAL_TUN_IP6 peer $REMOTE_TUN_IP6/128 dev $IF_NAME",
#ifndef NO_DEFAULT_ROUTES
                "ip -6 route replace default dev $IF_NAME table 42069",
                "ip -6 rule add not fwmark 42069 table 42069 pref 32069",
                "ip -6 rule add table main suppress_prefixlength 0 pref 32068",
#endif
                NULL
            },
            *unset_cmds[] = {
                "ip6tables -t raw -D PREROUTING ! -i $IF_NAME -d $LOCAL_TUN_IP6 -m addrtype ! "
                "--src-type LOCAL -j DROP",
                "ip -6 addr del $LOCAL_TUN_IP6 peer $REMOTE_TUN_IP6/128 dev $IF_NAME",
#ifndef NO_DEFAULT_ROUTES
                "ip -6 route delete default dev $IF_NAME table 42069",
                "ip -6 rule delete not fwmark 42069 table 42069 pref 32069",
                "ip -6 rule delete table main suppress_prefixlength 0 pref 32068",
#endif
                NULL
            };
            return (Cmds) { set_cmds, unset_cmds };
        }
#else
        (void) ipv6;
        return (Cmds) { NULL, NULL };
#endif
    }
}
