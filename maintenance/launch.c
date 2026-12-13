/* Maintenance launcher and runtime app switcher. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void close_inherited(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (d) {
        struct dirent *e;
        while ((e = readdir(d))) {
            char *end;
            long fd = strtol(e->d_name, &end, 10);
            if (*end == 0 && fd >= 3 && fd != dirfd(d)) close((int)fd);
        }
        closedir(d);
    } else {
        struct rlimit lim;
        if (getrlimit(RLIMIT_NOFILE, &lim) || lim.rlim_max == RLIM_INFINITY)
            _exit(1); /* Never launch with an unknown set of inherited resources. */
        for (rlim_t fd = 3; fd < lim.rlim_max; ++fd) close((int)fd);
    }
}

static unsigned long long start_time(pid_t pid)
{
    char path[64], buf[4096], *p, *end;
    snprintf(path, sizeof path, "/proc/%ld/stat", (long)pid);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    if (!fgets(buf, sizeof buf, f)) { fclose(f); return 0; }
    fclose(f);
    p = strrchr(buf, ')');
    if (!p) return 0;
    p += 2;
    if (*p == 'Z' || *p == 'X') return 0;
    for (int field = 3; field < 22; ++field) {
        p = strchr(p, ' ');
        if (!p) return 0;
        ++p;
    }
    return strtoull(p, &end, 10);
}

enum {
    SAMPLE_MS = 25,
    DEBOUNCE_SAMPLES = 2,
    RETRY_GPIO_MS = 500,
    MAX_PRESS_MS = 500,
    MAX_CLICK_GAP_MS = 600,
    CLICK_WINDOW_MS = 2500,
    COOLDOWN_MS = 1500,
    STOP_GRACE_MS = 1500,
    STRAY_SCAN_MS = 500,
    SHORT_RUN_MS = 1000,
    RESPAWN_DELAY_MS = 200,
};

struct clicks {
    int sample, confirmed;
    unsigned equal_samples, count;
    int64_t pressed_at, first_at, last_at, cooldown_until;
};

struct process {
    pid_t pid;
    unsigned long long started;
};

struct app_watch {
    const char *root;
    char stock[PATH_MAX], v2[PATH_MAX], v2_log[PATH_MAX];
    bool use_v2;
    pid_t stock_child, v2_child;
    struct process existing_v2;
    int64_t v2_started_at, respawn_at, next_scan_at, stray_deadline;
};

static volatile sig_atomic_t watch_stopping;

static void stop_watch(int sig)
{
    (void)sig;
    watch_stopping = 1;
}

static int64_t monotonic_ms(void)
{
    struct timespec now;

    if (clock_gettime(CLOCK_MONOTONIC, &now) < 0) return -1;
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static void sleep_ms(long ms)
{
    struct timespec pause = {ms / 1000, ms % 1000 * 1000000};

    nanosleep(&pause, NULL);
}

static bool count_click(struct clicks *clicks, int sample, int64_t now)
{
    if (sample != clicks->sample) {
        clicks->sample = sample;
        clicks->equal_samples = 1;
        return false;
    }
    if (clicks->equal_samples < DEBOUNCE_SAMPLES) ++clicks->equal_samples;
    if (clicks->equal_samples < DEBOUNCE_SAMPLES || sample == clicks->confirmed)
        return false;

    int old = clicks->confirmed;
    clicks->confirmed = sample;
    if (sample == '0') {
        clicks->pressed_at = old == '1' && now >= clicks->cooldown_until ? now : -1;
        return false;
    }

    int64_t pressed_at = clicks->pressed_at;
    clicks->pressed_at = -1;
    if (pressed_at < 0 || now - pressed_at > MAX_PRESS_MS) {
        clicks->count = 0;
        return false;
    }
    if (clicks->count && (now - clicks->last_at > MAX_CLICK_GAP_MS ||
                          now - clicks->first_at > CLICK_WINDOW_MS))
        clicks->count = 0;
    if (!clicks->count) clicks->first_at = pressed_at;
    clicks->last_at = now;
    if (++clicks->count != 5) return false;
    clicks->count = 0;
    clicks->cooldown_until = now + COOLDOWN_MS;
    return true;
}

static ssize_t read_proc(pid_t pid, const char *file, char *buf, size_t cap)
{
    char path[64];

    snprintf(path, sizeof path, "/proc/%ld/%s", (long)pid, file);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t len = read(fd, buf, cap - 1);
    close(fd);
    if (len >= 0) buf[len] = '\0';
    return len;
}

/* A prefixed run owns only apps under its test or maintenance root. For
 * scripts, the interpreter puts the script path in argv[1]. */
static bool process_in_root(pid_t pid, const char *root)
{
    size_t len = strlen(root);
    char path[64], buf[PATH_MAX * 2 + 2];

    while (len && root[len - 1] == '/') --len;
    if (!len) return true;
    snprintf(path, sizeof path, "/proc/%ld/exe", (long)pid);
    ssize_t size = readlink(path, buf, sizeof buf);
    if (size > (ssize_t)len && !memcmp(buf, root, len) && buf[len] == '/')
        return true;
    size = read_proc(pid, "cmdline", buf, sizeof buf);
    const char *arg = buf;
    for (int i = 0; i < 2 && size > 0 && arg < buf + size; ++i) {
        if (!strncmp(arg, root, len) && arg[len] == '/') return true;
        arg += strlen(arg) + 1;
    }
    return false;
}

static bool process_named(pid_t pid, const char *name)
{
    char comm[32];
    ssize_t len = read_proc(pid, "comm", comm, sizeof comm);

    if (len > 0 && comm[len - 1] == '\n') comm[len - 1] = '\0';
    return len > 0 && !strcmp(comm, name);
}

static struct process scan_apps(const char *root, const char *name, int sig)
{
    struct process first = {0};
    DIR *proc = opendir("/proc");
    if (!proc) return first;

    struct dirent *entry;
    while (!watch_stopping && (entry = readdir(proc))) {
        char *end;
        long pid = strtol(entry->d_name, &end, 10);
        if (*end || pid <= 1 || pid > INT_MAX) continue;
        if (!process_named((pid_t)pid, name)) continue;
        unsigned long long started = start_time((pid_t)pid);
        if (!started || !process_in_root((pid_t)pid, root)) continue;
        /* Check the identity again before signaling a PID found via /proc. */
        if (sig && (!process_named((pid_t)pid, name) || start_time((pid_t)pid) != started))
            continue;
        if (!first.pid) first = (struct process){(pid_t)pid, started};
        if (!sig) break;
        kill((pid_t)pid, sig);
    }
    closedir(proc);
    return first;
}

static bool reap_app(pid_t *child, int options)
{
    if (*child <= 0) return false;
    pid_t result = waitpid(*child, NULL, options);
    if (result != *child && !(result < 0 && errno == ECHILD)) return false;
    *child = 0;
    return true;
}

static void stop_apps(const char *root, const char *name, pid_t *child)
{
    int64_t deadline = monotonic_ms() + STOP_GRACE_MS;

    if (*child > 0) kill(*child, SIGTERM);
    scan_apps(root, name, SIGTERM);
    while (!watch_stopping && monotonic_ms() < deadline) {
        reap_app(child, WNOHANG);
        if (!*child && !scan_apps(root, name, 0).pid) return;
        sleep_ms(SAMPLE_MS);
    }
    if (watch_stopping) return;
    scan_apps(root, name, SIGKILL);
    if (*child > 0) {
        kill(*child, SIGKILL);
        while (!watch_stopping && !reap_app(child, 0) && errno == EINTR)
            ;
    }
}

static pid_t spawn_app(const char *path, const char *log)
{
    pid_t child = fork();
    if (child < 0) {
        perror(path);
        return 0;
    }
    if (child > 0) return child;

    signal(SIGTERM, SIG_DFL);
    signal(SIGINT, SIG_DFL);
    signal(SIGHUP, SIG_DFL);
    signal(SIGPIPE, SIG_DFL);
    if (log) {
        int fd = open(log, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
        if (fd < 0 || dup2(fd, STDOUT_FILENO) < 0 || dup2(fd, STDERR_FILENO) < 0) {
            perror(log);
            _exit(126);
        }
        if (fd == STDOUT_FILENO || fd == STDERR_FILENO) {
            if (fcntl(fd, F_SETFD, 0) < 0) _exit(126);
        } else {
            close(fd);
        }
    }
    char *const args[] = {(char *)path, NULL};
    execv(path, args);
    perror(path);
    _exit(127);
}

static void toggle_app(struct app_watch *watch)
{
    watch->use_v2 = !watch->use_v2;
    if (watch->use_v2) {
        stop_apps(watch->root, "wifiapp", &watch->stock_child);
        watch->existing_v2 = scan_apps(watch->root, "wifiapp_v2", 0);
        watch->respawn_at = watch->next_scan_at = watch->stray_deadline = 0;
    } else {
        stop_apps(watch->root, "wifiapp_v2", &watch->v2_child);
        watch->existing_v2 = (struct process){0};
        if (!watch_stopping && !scan_apps(watch->root, "rm_deamon", 0).pid &&
            !scan_apps(watch->root, "wifiapp", 0).pid)
            watch->stock_child = spawn_app(watch->stock, NULL);
    }
}

static bool supervise_apps(struct app_watch *watch, int64_t now)
{
    bool started_v2 = false;

    reap_app(&watch->stock_child, WNOHANG);
    if (!watch->use_v2) return false;

    if (reap_app(&watch->v2_child, WNOHANG))
        watch->respawn_at = now + (now - watch->v2_started_at < SHORT_RUN_MS ?
                                   RESPAWN_DELAY_MS : 0);
    if (watch->existing_v2.pid &&
        start_time(watch->existing_v2.pid) != watch->existing_v2.started)
        watch->existing_v2 = (struct process){0};
    if (!watch->v2_child && !watch->existing_v2.pid && now >= watch->respawn_at) {
        watch->v2_child = spawn_app(watch->v2, watch->v2_log);
        started_v2 = watch->v2_child > 0;
        watch->v2_started_at = now;
        watch->respawn_at = now + RESPAWN_DELAY_MS;
    }

    if (now >= watch->next_scan_at) {
        int sig = watch->stray_deadline && now >= watch->stray_deadline ? SIGKILL : SIGTERM;
        struct process stray = scan_apps(watch->root, "wifiapp", sig);
        if (!stray.pid || sig == SIGKILL)
            watch->stray_deadline = 0;
        else if (!watch->stray_deadline)
            watch->stray_deadline = now + STOP_GRACE_MS;
        watch->next_scan_at = now + STRAY_SCAN_MS;
    }
    return started_v2;
}

static void reset_gpio(int *fd, struct clicks *clicks)
{
    if (*fd >= 0) close(*fd);
    *fd = -1;
    *clicks = (struct clicks){.pressed_at = -1, .cooldown_until = clicks->cooldown_until};
}

static int watch_switch(const char *root)
{
    struct app_watch watch = {.root = root};
    char dir[PATH_MAX], lock[PATH_MAX], gpio[PATH_MAX];
    const char *gpio_override = getenv("RM_MAINT_GPIO_BACK");
    struct flock claim = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
    struct sigaction stop = {.sa_handler = stop_watch};
    struct clicks clicks = {.pressed_at = -1};
    int gpio_fd = -1, result = 0;
    int64_t reopen_at = 0;

    if ((*root && *root != '/') ||
        snprintf(dir, sizeof dir, "%s/tmp/rm-maint", root) >= (int)sizeof dir ||
        snprintf(lock, sizeof lock, "%s/app-switch.lock", dir) >= (int)sizeof lock ||
        snprintf(gpio, sizeof gpio, "%s/sys/class/gpio/gpio14/value", root) >= (int)sizeof gpio ||
        snprintf(watch.stock, sizeof watch.stock, "%s/usr/bin/wifiapp", root) >= (int)sizeof watch.stock ||
        snprintf(watch.v2, sizeof watch.v2, "%s/etc/rm-maint/bin/wifiapp_v2", root) >= (int)sizeof watch.v2 ||
        snprintf(watch.v2_log, sizeof watch.v2_log, "%s/wifiapp_v2.log", dir) >= (int)sizeof watch.v2_log)
        return 2;
    const char *gpio_path = gpio_override && *gpio_override ? gpio_override : gpio;

    close_inherited();
    umask(077);
    if (mkdir(dir, 0700) < 0 && errno != EEXIST) return 1;
    int lock_fd = open(lock, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
    if (lock_fd < 0) return 1;
    if (fcntl(lock_fd, F_SETLK, &claim) < 0)
        return errno == EACCES || errno == EAGAIN ? 0 : 1;
    sigemptyset(&stop.sa_mask);
    if (sigaction(SIGTERM, &stop, NULL) < 0 || sigaction(SIGINT, &stop, NULL) < 0)
        return 1;
    signal(SIGHUP, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);
    signal(SIGCHLD, SIG_DFL);

    watch.existing_v2 = scan_apps(root, "wifiapp_v2", 0);
    watch.use_v2 = watch.existing_v2.pid != 0;
    while (!watch_stopping) {
        int64_t now = monotonic_ms();
        if (now < 0) {
            result = 1;
            break;
        }
        if (gpio_fd < 0 && now >= reopen_at) {
            gpio_fd = open(gpio_path, O_RDONLY | O_CLOEXEC);
            reopen_at = now + RETRY_GPIO_MS;
        }
        if (gpio_fd >= 0) {
            char value;
            ssize_t len = pread(gpio_fd, &value, 1, 0);
            if (len <= 0) {
                reset_gpio(&gpio_fd, &clicks);
                reopen_at = now + RETRY_GPIO_MS;
            } else if (value != '0' && value != '1') {
                clicks = (struct clicks){.pressed_at = -1, .cooldown_until = clicks.cooldown_until};
            } else if (count_click(&clicks, value, now) && !watch_stopping) {
                toggle_app(&watch);
                now = monotonic_ms();
                /* The exiting app can unexport GPIO 14 before its replacement starts. */
                reset_gpio(&gpio_fd, &clicks);
                reopen_at = now;
            }
        }
        if (!watch_stopping && supervise_apps(&watch, now)) {
            reset_gpio(&gpio_fd, &clicks);
            reopen_at = now;
        }
        if (!watch_stopping) sleep_ms(SAMPLE_MS);
    }
    if (gpio_fd >= 0) close(gpio_fd);
    close(lock_fd);
    return result;
}

static int launch_locked_runtime(const char *root)
{
    char lock[PATH_MAX], script[PATH_MAX];
    struct flock claim = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
    const int lock_fd = 9;

    if ((*root && *root != '/') ||
        snprintf(lock, sizeof lock, "%s/tmp/rm-maint/runtime.lock.guard", root) >= (int)sizeof lock ||
        snprintf(script, sizeof script, "%s/etc/rm-maint/runtime.sh", root) >= (int)sizeof script)
        return 2;
    int fd = open(lock, O_WRONLY | O_CREAT, 0600);
    if (fd < 0) return 1;
    if (fd != lock_fd) {
        if (dup2(fd, lock_fd) < 0) return 1;
        close(fd);
    }
    /* POSIX record locks survive exec, stay with the runtime process, and
     * are released on death even if a daemon inherited the descriptor. */
    if (fcntl(lock_fd, F_SETLK, &claim) < 0)
        return errno == EACCES || errno == EAGAIN ? 0 : 1;
    if (setenv("RM_MAINT_ROOT", root, 1)) return 1;
    execl("/bin/sh", "sh", script, "--runtime-locked", (char *)NULL);
    return 1;
}

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "--lock-runtime"))
        return launch_locked_runtime(argv[2]);
    if (argc == 3 && !strcmp(argv[1], "--watch-switch"))
        return watch_switch(argv[2]);
    int wifi_only = argc == 4 && !strcmp(argv[1], "--wifi");
    if (argc != 3 && !wifi_only) {
        fprintf(stderr, "usage: launch [--wifi] PARENT_PID ROOT_PREFIX\n"
                        "       launch --watch-switch ROOT_PREFIX\n");
        return 2;
    }
    char *end;
    long parent = strtol(argv[wifi_only ? 2 : 1], &end, 10);
    if (*end || parent <= 1 || parent > INT_MAX) return 2;
    const char *root = argv[wifi_only ? 3 : 2];
    if (*root && *root != '/') return 2;
    unsigned long long stamp = start_time((pid_t)parent);
    if (!stamp) return 1;
    close_inherited();
    sigset_t empty;
    sigemptyset(&empty);
    sigprocmask(SIG_SETMASK, &empty, NULL);
    signal(SIGCHLD, SIG_DFL);
    signal(SIGINT, SIG_DFL);
    signal(SIGQUIT, SIG_DFL);
    signal(SIGTERM, SIG_DFL);
    signal(SIGHUP, SIG_DFL);
    char log[PATH_MAX], script[PATH_MAX];
    if (snprintf(log, sizeof log, "%s/tmp/rm-maint", root) >= (int)sizeof log)
        return 2;
    if (mkdir(log, 0700) && errno != EEXIST) return 1;
    if (snprintf(log, sizeof log, "%s/tmp/rm-maint/launcher.log", root) >= (int)sizeof log ||
        snprintf(script, sizeof script, "%s/etc/rm-maint/%s", root,
                 wifi_only ? "boot-wifi.sh" : "runtime.sh") >= (int)sizeof script)
        return 2;
    int input = open("/dev/null", O_RDONLY);
    int output = open(log, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (input < 0 || output < 0) return 1;
    if (dup2(input, 0) < 0 || dup2(output, 1) < 0 || dup2(output, 2) < 0) return 1;
    if (input > 2) close(input);
    if (output > 2) close(output);
    pid_t child = fork();
    if (child < 0) return 1;
    if (child > 0) return 0;
    if (setsid() < 0) _exit(1);
    child = fork();
    if (child < 0) _exit(1);
    if (child > 0) _exit(0);
    umask(077);
    if (chdir("/") || setenv("RM_MAINT_ROOT", root, 1)) _exit(1);
    for (int i = 0; i < 60; ++i) {
        if (start_time((pid_t)parent) != stamp) {
            execl("/bin/sh", "sh", script, (char *)NULL);
            perror("exec runtime");
            _exit(1);
        }
        sleep(1);
    }
    fprintf(stderr, "installer did not exit within 60 seconds; services not started\n");
    return 1;
}
