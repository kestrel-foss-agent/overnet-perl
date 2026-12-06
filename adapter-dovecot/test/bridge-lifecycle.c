/* GPL-3.0-only. Run with: cc -I. bridge-io.c test/bridge-lifecycle.c -o /tmp/bridge-lifecycle */
#include "bridge-io.h"
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>

static void check(int pass, const char *message)
{
    if (!pass) {
        fprintf(stderr, "%s\n", message);
        exit(1);
    }
}

static rlim_t cap(rlim_t inherited, rlim_t ceiling)
{
    return inherited == RLIM_INFINITY || inherited > ceiling ? ceiling : inherited;
}

static struct rlimit restrict_limit(int resource, rlim_t soft, rlim_t hard)
{
    struct rlimit limit;
    check(getrlimit(resource, &limit) == 0, "getrlimit failed");
    limit.rlim_cur = cap(limit.rlim_cur, soft);
    limit.rlim_max = cap(limit.rlim_max, hard);
    check(setrlimit(resource, &limit) == 0, "test could not lower inherited limit");
    return limit;
}

static void check_reaped(void)
{
    int status;
    check(waitpid(-1, &status, WNOHANG) == -1 && errno == ECHILD,
          "bridge left a live or unreaped helper");
}

int main(int argc, char **argv)
{
    struct rlimit as, cpu;
    unsigned char *reply;
    size_t len;
    char expected[256];
    if (argc > 1) {
        char line[16];
        check(fgets(line, sizeof(line), stdin) != NULL &&
              strcmp(line, "probe\n") == 0, "helper did not receive request");
        check(getrlimit(RLIMIT_AS, &as) == 0 && getrlimit(RLIMIT_CPU, &cpu) == 0,
              "helper could not read limits");
        printf("%ju %ju %ju %ju\n", (uintmax_t)as.rlim_cur, (uintmax_t)as.rlim_max,
               (uintmax_t)cpu.rlim_cur, (uintmax_t)cpu.rlim_max);
        return strcmp(argv[1], "/failure") == 0 ? 7 : 0;
    }
    /* First exercise the bridge's own ceilings without relaxing the caller's
     * limits, then give AS and CPU stricter, distinct soft and hard limits. */
    check(getrlimit(RLIMIT_AS, &as) == 0 && getrlimit(RLIMIT_CPU, &cpu) == 0,
          "test could not read inherited limits");
    for (int stricter = 0; stricter <= 1; stricter++) {
        if (stricter) {
            as = restrict_limit(RLIMIT_AS, 160U * 1024U * 1024U, 192U * 1024U * 1024U);
            cpu = restrict_limit(RLIMIT_CPU, 5, 6);
        }
        snprintf(expected, sizeof(expected), "%ju %ju %ju %ju\n",
                 (uintmax_t)cap(as.rlim_cur, 256U * 1024U * 1024U),
                 (uintmax_t)cap(as.rlim_max, 256U * 1024U * 1024U),
                 (uintmax_t)cap(cpu.rlim_cur, 8), (uintmax_t)cap(cpu.rlim_max, 8));
        check(overnet_bridge_request("/proc/self/exe", "/success", "probe\n",
                                     sizeof(expected), &reply, &len) == 0,
              "bridge rejected a successful helper");
        check(len == strlen(expected) && memcmp(reply, expected, len) == 0,
              "bridge did not preserve or lower the inherited limits");
        free(reply);
        check_reaped();
    }
    check(overnet_bridge_request("/proc/self/exe", "/failure", "probe\n",
                                 sizeof(expected), &reply, &len) < 0 &&
          reply == NULL && len == 0, "failed helper returned a response");
    check_reaped();
    check(overnet_bridge_request("/proc/self/exe", "/success", "probe\n",
                                 1, &reply, &len) < 0 && reply == NULL && len == 0,
          "oversized helper response was accepted");
    check_reaped();
    return 0;
}
