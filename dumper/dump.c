/* MC02 rootfs dumper, device-side server: listen on :60010 (AUTH/TOKEN ->
 * RMD1) and :60011 (shell); the PC connects to the known device address.
 * The original wifiapp/app keeps running the whole time.
 *
 * Wire: "RMD1" + records (u16 pathlen, u16 mode, u32 size, path, data) + "END".
 * For S_IFCHR/S_IFBLK the data is one u32 rdev in new_encode_dev layout.
 * Only the standard C library is used; build statically.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define PORT 60010
static unsigned file_cap = 4u * 1024u * 1024u;
static unsigned total_cap = 128u * 1024u * 1024u;
#define MAX_WALK_DEPTH 32

static FILE *logfp;
static void logmsg(const char *fmt, ...)
{
    char line[2048];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof line, fmt, ap);
    va_end(ap);
    if (n < 0)
        return;
    if (n > (int)sizeof line - 1)
        n = sizeof line - 1;
    flockfile(stderr);
    fwrite(line, 1, (size_t)n, stderr);
    fputc('\n', stderr);
    funlockfile(stderr);
    if (logfp) {
        flockfile(logfp);
        fwrite(line, 1, (size_t)n, logfp);
        fputc('\n', logfp);
        fflush(logfp);
        funlockfile(logfp);
    }
}

static unsigned enc_dev(unsigned maj, unsigned min)
{
    return (min & 0xff) | ((maj & 0xfff) << 8) | (((min >> 8) & 0xfff) << 20) |
           (((maj >> 12) & 0xfff) << 24);
}

static int run(const char *fmt, ...)
{
    char cmd[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cmd, sizeof cmd, fmt, ap);
    va_end(ap);
    logmsg("$ %s", cmd);
    int rc = system(cmd);
    return WIFEXITED(rc) ? WEXITSTATUS(rc) : -1;
}

static int run_quiet(const char *cmd)
{
    int rc = system(cmd);
    return WIFEXITED(rc) ? WEXITSTATUS(rc) : -1;
}

static const char *dump_token(void)
{
    return getenv("RMD_TOKEN") ? getenv("RMD_TOKEN") : "rmdump-shell";
}

/* Passive by default: reuse whatever wlan0 the running app already has.
   Only touch wpa/modules when RMD_WIFI_UP is set in the environment. */
static int net_ok(void)
{
    return run_quiet("ifconfig wlan0 2>/dev/null | grep -q 'inet addr'") == 0 ||
           run_quiet("ifconfig wlan0 2>/dev/null | grep -q 'inet '") == 0;
}

static void wait_for_net(void)
{
    unsigned waited = 0;
    for (;;) {
        if (net_ok())
            return;
        if (waited == 0 || waited % 10 == 0)
            logmsg("%swlan0 has no address, waiting for existing wifi", waited ? "still " : "");
        sleep(1);
        waited++;
    }
}

static int wifi_up(void)
{
    const char *ssid = getenv("RMD_SSID") ? getenv("RMD_SSID") : "RMDump";
    const char *psk = getenv("RMD_PSK") ? getenv("RMD_PSK") : "12345678";
    run("killall -q wpa_supplicant; killall -q udhcpc; ifconfig wlan0 down");
    run("rmmod ath9k; rmmod ath9k_common; rmmod ath9k_hw; rmmod ath; "
        "rmmod mac80211; rmmod cfg80211");
    run("insmod /lib/modules/3.10.49/cfg80211; insmod /lib/modules/3.10.49/mac80211; "
        "insmod /lib/modules/3.10.49/ath.ko default_country=1; "
        "insmod /lib/modules/3.10.49/ath9k_hw.ko; "
        "insmod /lib/modules/3.10.49/ath9k_common.ko; insmod /lib/modules/3.10.49/ath9k.ko");
    run("ifconfig wlan0 up");
    FILE *f = fopen("/tmp/RM-wpa.conf", "w");
    if (!f) {
        logmsg("open RM-wpa.conf: %s", strerror(errno));
        return -1;
    }
    fprintf(f, "network={\n scan_ssid=1\n key_mgmt=WPA-PSK\n proto=RSN WPA\n"
               " pairwise=CCMP TKIP\n ssid=\"%s\"\n psk=\"%s\"\n}\n", ssid, psk);
    fclose(f);
    run("wpa_supplicant -B -D nl80211 -i wlan0 -c /tmp/RM-wpa.conf");
    sleep(2);
    run("ifconfig wlan0 192.168.1.50 netmask 255.255.255.0");
    return 0;
}

struct sink {
    int fd;
    unsigned total;
    int stopped;
};

static int write_full(int fd, const void *buf, size_t n)
{
    const char *p = buf;
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

static int send_record(struct sink *s, const char *rel, unsigned mode,
                       const void *data, unsigned size)
{
    unsigned char h[8];
    unsigned pl = (unsigned)strlen(rel);
    h[0] = pl >> 8; h[1] = pl;
    h[2] = mode >> 8; h[3] = mode;
    h[4] = size >> 24; h[5] = size >> 16; h[6] = size >> 8; h[7] = size;
    if (write_full(s->fd, h, 8) || write_full(s->fd, rel, pl))
        return -1;
    if (size && write_full(s->fd, data, size))
        return -1;
    return 0;
}

static int send_file(struct sink *s, const char *rel, const char *full,
                     const struct stat *st)
{
    unsigned size = st->st_size > (off_t)file_cap ? file_cap : (unsigned)st->st_size;
    if (s->total + size > total_cap) {
        logmsg("total cap reached, stopping");
        s->stopped = 1;
        return 0;
    }
    int fd = open(full, O_RDONLY);
    if (fd < 0) {
        logmsg("skip %s: %s", rel, strerror(errno));
        return 0;
    }
    unsigned char h[8];
    unsigned pl = (unsigned)strlen(rel);
    h[0] = pl >> 8; h[1] = pl;
    h[2] = (st->st_mode & 0xffff) >> 8; h[3] = st->st_mode & 0xff;
    h[4] = size >> 24; h[5] = size >> 16; h[6] = size >> 8; h[7] = size;
    if (write_full(s->fd, h, 8) || write_full(s->fd, rel, pl)) {
        close(fd);
        return -1;
    }
    unsigned left = size;
    char buf[8192];
    while (left) {
        size_t want = left > sizeof buf ? sizeof buf : left;
        ssize_t r = read(fd, buf, want);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            r = 0;
        }
        if (r == 0)
            break;
        if (write_full(s->fd, buf, (size_t)r)) {
            close(fd);
            return -1;
        }
        left -= (unsigned)r;
    }
    close(fd);
    s->total += size - left;
    if (left)
        logmsg("short read %s (%u left)", rel, left);
    return 0;
}

static int walk(struct sink *s, const char *full, const char *rel, int depth)
{
    if (s->stopped || depth > MAX_WALK_DEPTH)
        return 0;
    DIR *d = opendir(full);
    if (!d) {
        logmsg("opendir %s: %s", full, strerror(errno));
        return 0;
    }
    struct dirent *de;
    while (!s->stopped && (de = readdir(d))) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
            continue;
        char cfull[1024], crel[1024];
        snprintf(cfull, sizeof cfull, "%s/%s", full, de->d_name);
        snprintf(crel, sizeof crel, "%s/%s", rel, de->d_name);
        if (!strcmp(crel, "proc") || !strcmp(crel, "sys") || !strcmp(crel, "tmp"))
            continue;
        struct stat st;
        if (lstat(cfull, &st))
            continue;
        if (S_ISDIR(st.st_mode)) {
            if (send_record(s, crel, (unsigned)st.st_mode, NULL, 0))
                return -1;
            walk(s, cfull, crel, depth + 1);
        } else if (S_ISLNK(st.st_mode)) {
            char tgt[1024];
            ssize_t n = readlink(cfull, tgt, sizeof tgt - 1);
            if (n < 0)
                continue;
            tgt[n] = 0;
            if (send_record(s, crel, (unsigned)st.st_mode, tgt, (unsigned)n))
                return -1;
        } else if (S_ISREG(st.st_mode)) {
            if (send_file(s, crel, cfull, &st))
                return -1;
        } else if (S_ISFIFO(st.st_mode)) {
            if (send_record(s, crel, (unsigned)st.st_mode, NULL, 0))
                return -1;
        } else if (S_ISCHR(st.st_mode) || S_ISBLK(st.st_mode)) {
            unsigned rdev = enc_dev(major(st.st_rdev), minor(st.st_rdev));
            if (send_record(s, crel, (unsigned)st.st_mode, &rdev, 4))
                return -1;
        }
    }
    closedir(d);
    return 0;
}

/* keep config/libs/modules ahead of bulky /usr */

static int read_full(int fd, void *buf, size_t n)
{
    char *p = buf;
    while (n) {
        ssize_t r = read(fd, p, n);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (r == 0)
            return -1;
        p += r;
        n -= (size_t)r;
    }
    return 0;
}

static int line_out(int fd, const char *fmt, ...)
{
    char b[1200];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(b, sizeof b, fmt, ap);
    va_end(ap);
    if (n < 0)
        return -1;
    if (n > (int)sizeof b - 1)
        n = sizeof b - 1;
    return write_full(fd, b, (size_t)n);
}

/* Bound the auth read so a stray connect cannot wedge a service thread. */
static int read_line_timeout(int fd, char *line, int max, int sec)
{
    int n = 0;
    time_t deadline = time(NULL) + sec;
    while (n < max - 1) {
        time_t left = deadline - time(NULL);
        if (left < 0)
            left = 0;
        fd_set r;
        FD_ZERO(&r);
        FD_SET(fd, &r);
        struct timeval tv = {(long)left, 0};
        int sr = select(fd + 1, &r, NULL, NULL, &tv);
        if (sr <= 0)
            return -1;
        char c;
        if (read(fd, &c, 1) != 1)
            return -1;
        if (c == '\n')
            break;
        line[n++] = c;
    }
    line[n] = 0;
    return 0;
}



/* Shell service on TCP 60011.  Line protocol:
 *   TOKEN <tok>                      (TCP only, first line)
 *   sh <command>                     run via popen, output + "DONE <rc>"
 *   put <abs-path> <size>            then raw bytes, answer OK/ERR
 *   get <abs-path>                   answer "OK <size>" + raw or ERR
 *   reboot
 *   quit
 * EOF ends the session; sessions have no idle timeout and run concurrently.
 */
static int shell_run(int fd, int idle_sec)
{
    char line[1024];
    const char *tok = getenv("RMD_TOKEN") ? getenv("RMD_TOKEN") : "rmdump-shell";
    {
        time_t auth_t0 = time(NULL);
        logmsg("shell auth wait");
        line_out(fd, "AUTH\n");
        int auth_rc = read_line_timeout(fd, line, sizeof line, 10);
        logmsg("shell auth rc=%d after %lds", auth_rc,
               (long)(time(NULL) - auth_t0));
        if (auth_rc) {
            line_out(fd, "ERR auth timeout\n");
            return 0;
        }
        if (strncmp(line, "TOKEN ", 6) || strcmp(line + 6, tok)) {
            line_out(fd, "ERR bad token\n");
            return 0;
        }
        line_out(fd, "OK\n");
    }
    for (;;) {
        int got = 0, n = 0;
        for (;;) {
            if (idle_sec > 0) {
                fd_set r;
                FD_ZERO(&r);
                FD_SET(fd, &r);
                struct timeval tv = {idle_sec, 0};
                int sr = select(fd + 1, &r, NULL, NULL, &tv);
                if (sr == 0) {
                    line_out(fd, "IDLE\n");
                    return 1;
                }
                if (sr < 0 && errno == EINTR)
                    continue;
            }
            char c;
            ssize_t r = read(fd, &c, 1);
            if (r <= 0)
                return 1;
            got = 1;
            if (c == '\n')
                break;
            if (n < (int)sizeof line - 1)
                line[n++] = c;
        }
        line[n] = 0;
        if (!got)
            return 0;
        if (!strcmp(line, "quit")) {
            line_out(fd, "OK bye\n");
            return 0;
        }
        if (!strncmp(line, "sh ", 3)) {
            FILE *pp = popen(line + 3, "r");
            if (!pp) {
                line_out(fd, "ERR popen: %s\n", strerror(errno));
                continue;
            }
            char b[512];
            size_t r;
            while ((r = fread(b, 1, sizeof b, pp)) > 0)
                write_full(fd, b, r);
            int rc = pclose(pp);
            line_out(fd, "\nDONE %d\n", WIFEXITED(rc) ? WEXITSTATUS(rc) : -1);
        } else if (!strncmp(line, "put ", 4)) {
            char path[1024];
            unsigned size;
            if (sscanf(line + 4, "%1023s %u", path, &size) != 2) {
                line_out(fd, "ERR usage: put path size\n");
                continue;
            }
            int out = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
            if (out < 0) {
                line_out(fd, "ERR open: %s\n", strerror(errno));
                continue;
            }
            unsigned left = size;
            char b[8192];
            int ok = 1;
            while (left) {
                size_t want = left > sizeof b ? sizeof b : left;
                if (read_full(fd, b, want)) { ok = 0; break; }
                if (write_full(out, b, want)) { ok = 0; break; }
                left -= want;
            }
            close(out);
            line_out(fd, ok ? "OK\n" : "ERR short data\n");
        } else if (!strncmp(line, "get ", 4)) {
            char path[1024];
            if (sscanf(line + 4, "%1023s", path) != 1) {
                line_out(fd, "ERR usage: get path\n");
                continue;
            }
            struct stat st;
            int in = open(path, O_RDONLY);
            if (in < 0 || fstat(in, &st) || !S_ISREG(st.st_mode)) {
                if (in >= 0)
                    close(in);
                line_out(fd, "ERR open\n");
                continue;
            }
            line_out(fd, "OK %u\n", (unsigned)st.st_size);
            char b[8192];
            ssize_t r;
            while ((r = read(in, b, sizeof b)) > 0)
                write_full(fd, b, (size_t)r);
            close(in);
        } else if (!strcmp(line, "uninstall")) {
            run("rm -f /usr/bin/rmdump");
            run("if [ -f /etc/init.d/S99rmdump ]; then rm -f /etc/init.d/S99rmdump; fi");
            run("if [ -f /etc/rc.local ]; then sed -i '/rmdump/d' /etc/rc.local; fi");
            run("rm -f /tmp/rmdump.log /tmp/rmd.log /tmp/file1.sh /tmp/file2.bin "
                "/tmp/file3.bin /tmp/RM-wpa.conf");
            line_out(fd, "OK uninstalled\n");
        } else if (!strcmp(line, "reboot")) {
            line_out(fd, "OK rebooting\n");
            run("sync");
            run("reboot");
        } else if (!strcmp(line, "help")) {
            line_out(fd, "sh|put|get|uninstall|reboot|quit\n");
        } else {
            line_out(fd, "ERR unknown\n");
        }
    }
}


static void *shell_conn(void *arg)
{
    int fd = (int)(intptr_t)arg;
    logmsg("shell client connected");
    shell_run(fd, 0);
    close(fd);
    logmsg("shell client gone");
    return NULL;
}

static int shell_server(int port)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0)
        return -1;
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    if (bind(s, (struct sockaddr *)&sa, sizeof sa) || listen(s, 4)) {
        close(s);
        return -1;
    }
    logmsg("shell listening on :%d", port);
    for (;;) {
        fd_set r;
        FD_ZERO(&r);
        FD_SET(s, &r);
        struct timeval tv = {180, 0};
        int sr = select(s + 1, &r, NULL, NULL, &tv);
        if (sr < 0 && errno == EINTR)
            continue;
        if (sr == 0) {
            logmsg("shell still listening");
            continue;
        }
        int c = accept(s, NULL, NULL);
        if (c < 0)
            continue;
        pthread_t th;
        if (pthread_create(&th, NULL, shell_conn, (void *)(intptr_t)c) == 0) {
            pthread_detach(th);
            continue;
        }
        shell_conn((void *)(intptr_t)c);
    }
}

static void *shell_thread(void *arg)
{
    (void)arg;
    for (;;) {
        if (shell_server(60011) != 0) {
            logmsg("shell server failed");
            sleep(5);
        } else {
            logmsg("no shell client, still listening");
        }
    }
    return NULL;
}

static const char *roots[] = { "etc", "lib", "bin", "sbin", "usr",
                               "root", "var", "dev", "boot", NULL };

static int dump_all(int fd)
{
    struct sink s = { fd, 0, 0 };
    const char *pfx = getenv("RMD_ROOT") ? getenv("RMD_ROOT") : "";
    if (write_full(fd, "RMD1", 4))
        return -1;
    for (int i = 0; roots[i] && !s.stopped; i++) {
        char full[1024];
        snprintf(full, sizeof full, "%s/%s", pfx, roots[i]);
        struct stat st;
        snprintf(full, sizeof full, "%s/%s", pfx, roots[i]);
        if (lstat(full, &st) || !S_ISDIR(st.st_mode))
            continue;
        if (send_record(&s, roots[i], (unsigned)st.st_mode, NULL, 0))
            return -1;
        if (walk(&s, full, roots[i], 0))
            return -1;
    }
    if (write_full(fd, "END", 3))
        return -1;
    logmsg("dump done: %u bytes in dump", s.total);
    return 0;
}

/* Device-side dump service: AUTH/TOKEN, then the RMD1 stream on the socket. */
static int dump_server(int port, int wait_sec)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0)
        return -1;
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    if (bind(s, (struct sockaddr *)&sa, sizeof sa) || listen(s, 1)) {
        close(s);
        return -1;
    }
    logmsg("dump service listening on :%d", port);
    fd_set r;
    FD_ZERO(&r);
    FD_SET(s, &r);
    struct timeval tv = {wait_sec, 0};
    int sr = select(s + 1, &r, NULL, NULL, &tv);
    if (sr <= 0) {
        close(s);
        return 1;
    }
    int c = accept(s, NULL, NULL);
    close(s);
    if (c < 0)
        return 1;
    line_out(c, "AUTH\n");
    char line[256];
    if (read_line_timeout(c, line, sizeof line, 10)) {
        line_out(c, "ERR auth timeout\n");
        close(c);
        return 1;
    }
    if (strncmp(line, "TOKEN ", 6) || strcmp(line + 6, dump_token())) {
        line_out(c, "ERR bad token\n");
        close(c);
        return 1;
    }
    line_out(c, "OK\n");
    logmsg("dump client accepted");
    if (dump_all(c))
        logmsg("dump aborted");
    close(c);
    return 0;
}

static void *dump_thread(void *arg)
{
    int wait_sec = *(int *)arg;
    for (;;) {
        int rv = dump_server(60010, wait_sec);
        if (rv < 0) {
            logmsg("dump server failed to listen");
            sleep(5);
        } else if (rv > 0) {
            logmsg("no dump client within %ds, still listening", wait_sec);
        }
    }
    return NULL;
}

int main(void)
{
    signal(SIGPIPE, SIG_IGN);
    logfp = fopen("/tmp/rmd.log", "w");
    logmsg("RMDump dumper start");
    if (getenv("RMD_MAX_FILE"))
        file_cap = (unsigned)strtoul(getenv("RMD_MAX_FILE"), NULL, 0);
    if (getenv("RMD_MAX_TOTAL"))
        total_cap = (unsigned)strtoul(getenv("RMD_MAX_TOTAL"), NULL, 0);
    if (!getenv("RMD_NOWIFI")) {
        if (getenv("RMD_WIFI_UP") && !net_ok()) {
            logmsg("RMD_WIFI_UP set, running active wifi setup");
            if (wifi_up())
                logmsg("wifi setup not ready, waiting for wlan0 address");
        }
        wait_for_net();
        logmsg("wlan0 has an address, services enabled");
    }
    int wait_sec = getenv("RMD_TCP_WAIT") ? atoi(getenv("RMD_TCP_WAIT")) : 180;
    pthread_t td;
    if (pthread_create(&td, NULL, dump_thread, &wait_sec) != 0) {
        logmsg("cannot start dump thread");
        return 1;
    }
    pthread_detach(td);
    if (!getenv("RMD_NO_SHELL")) {
        pthread_t ts;
        if (pthread_create(&ts, NULL, shell_thread, NULL) != 0)
            logmsg("cannot start shell thread");
        else
            pthread_detach(ts);
    }
    logmsg("services ready");
    for (;;)
        sleep(3600);
}
