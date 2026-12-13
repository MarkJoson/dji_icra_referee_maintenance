#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef OLED_DEVICE
#define OLED_DEVICE "/dev/rm_oled"
#endif
#define FRAME_SIZE 1024
#define NS_PER_SECOND 1000000000L

static void die(const char *message)
{
    perror(message);
    exit(EXIT_FAILURE);
}

static long parse_number(const char *text, long max)
{
    char *end;
    errno = 0;
    long number = strtol(text, &end, 10);
    if (errno || end == text || *end || number < 1 || number > max) {
        fprintf(stderr, "Invalid number: %s\n", text);
        exit(EXIT_FAILURE);
    }
    return number;
}

static char wifiapp_state(pid_t app)
{
    char path[48];
    char name[16] = "";
    char state = '\0';
    char line[128];
    snprintf(path, sizeof path, "/proc/%ld/status", (long)app);
    FILE *status = fopen(path, "r");
    if (!status)
        die(path);
    while (fgets(line, sizeof line, status) && (!name[0] || !state)) {
        if (sscanf(line, "Name: %15s", name) != 1)
            sscanf(line, "State: %c", &state);
    }
    fclose(status);
    if (!state || strcmp(name, "wifiapp")) {
        fprintf(stderr, "PID %ld is not wifiapp\n", (long)app);
        exit(EXIT_FAILURE);
    }
    return state;
}

static pid_t pause_wifiapp(pid_t app, int *resume_pipe)
{
    char state = wifiapp_state(app);
    if (state != 'R' && state != 'S' && state != 'D') {
        fprintf(stderr, "wifiapp is in state %c\n", state);
        exit(EXIT_FAILURE);
    }

    int guard_pipe[2];
    sigset_t blocked, previous;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGHUP);
    sigaddset(&blocked, SIGINT);
    sigaddset(&blocked, SIGTERM);
    if (pipe(guard_pipe) || sigprocmask(SIG_BLOCK, &blocked, &previous))
        die("set up wifiapp recovery");
    pid_t guard = fork();
    if (guard < 0)
        die("fork wifiapp recovery");
    if (!guard) {
        // EOF also arrives if the player is killed or its SSH session closes.
        char unused;
        (void)setsid();
        close(guard_pipe[1]);
        while (read(guard_pipe[0], &unused, 1) < 0 && errno == EINTR)
            ;
        _exit(kill(app, SIGCONT) ? EXIT_FAILURE : EXIT_SUCCESS);
    }
    close(guard_pipe[0]);
    *resume_pipe = guard_pipe[1];
    if (kill(app, SIGSTOP) || sigprocmask(SIG_SETMASK, &previous, NULL))
        die("pause wifiapp");

    // Let already-running OLED writes complete before drawing the first frame.
    const struct timespec settle = {0, 50000000L};
    nanosleep(&settle, NULL);
    if (wifiapp_state(app) != 'T') {
        fprintf(stderr, "wifiapp did not stop\n");
        exit(EXIT_FAILURE);
    }
    return guard;
}

int main(int argc, char **argv)
{
    if (argc != 3 && argc != 4) {
        fprintf(stderr, "Usage: %s FPS FRAMES [WIFIAPP_PID]\n", argv[0]);
        return EXIT_FAILURE;
    }
    long fps = parse_number(argv[1], 60);
    pid_t app = argc == 4 ? (pid_t)parse_number(argv[3], 4194304) : 0;
    int input = open(argv[2], O_RDONLY);
    if (input < 0)
        die(argv[2]);
    struct stat file;
    if (fstat(input, &file))
        die("stat frames");
    if (!S_ISREG(file.st_mode) || file.st_size <= 0 || file.st_size % FRAME_SIZE) {
        fprintf(stderr, "Expected a file of complete %d-byte frames\n", FRAME_SIZE);
        return EXIT_FAILURE;
    }
    int oled = open(OLED_DEVICE, O_WRONLY);
    if (oled < 0 || flock(oled, LOCK_EX | LOCK_NB))
        die(OLED_DEVICE);
    int resume_pipe = -1;
    pid_t guard = app ? pause_wifiapp(app, &resume_pipe) : 0;

    uint32_t frame[FRAME_SIZE / sizeof(uint32_t)];
    long frames = file.st_size / FRAME_SIZE;
    struct timespec deadline;
    if (clock_gettime(CLOCK_MONOTONIC, &deadline))
        die("clock_gettime");
    printf("Playing %ld frames at %ld fps\n", frames, fps);
    fflush(stdout);
    for (long i = 0; i < frames; i++) {
        if (read(input, frame, sizeof frame) != sizeof frame) {
            fprintf(stderr, "Could not read frame %ld\n", i + 1);
            return EXIT_FAILURE;
        }
        if (write(oled, frame, sizeof frame) != sizeof frame) {
            fprintf(stderr, "OLED write failed on frame %ld\n", i + 1);
            return EXIT_FAILURE;
        }
        deadline.tv_nsec += NS_PER_SECOND / fps;
        if (deadline.tv_nsec >= NS_PER_SECOND) {
            deadline.tv_sec++;
            deadline.tv_nsec -= NS_PER_SECOND;
        }
        int result;
        do {
            result = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &deadline, NULL);
        } while (result == EINTR);
        if (result) {
            errno = result;
            die("clock_nanosleep");
        }
    }
    if (guard) {
        int status;
        close(resume_pipe);
        if (waitpid(guard, &status, 0) != guard ||
            !WIFEXITED(status) || WEXITSTATUS(status)) {
            fprintf(stderr, "Could not resume wifiapp\n");
            return EXIT_FAILURE;
        }
    }
    printf("Displayed %ld frames\n", frames);
    return EXIT_SUCCESS;
}
