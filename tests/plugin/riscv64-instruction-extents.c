/* Exercise the exact producer check, including its protocol_failure path. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

static void protocol_failure(const char *message)
{
    (void)message;
    _exit(125);
}

#include "focaccia-riscv.h"

static void check(size_t size, uint8_t low, bool available, bool online, int status)
{
    pid_t pid = fork();
    assert(pid >= 0);
    if (!pid) {
        check_riscv_instruction_extent(size, low, available, online);
        _exit(0);
    }
    int result;
    assert(waitpid(pid, &result, 0) == pid);
    assert(WIFEXITED(result) && WEXITSTATUS(result) == status);
}

int main(void)
{
    for (int online = 0; online <= 1; online++) {
        check(2, 0x01, true, online, 0);
        check(4, 0x13, true, online, 0);
        /* Supported encodings with incorrect extents always fail closed. */
        check(4, 0x01, true, online, 125);
        check(2, 0x13, true, online, 125);
        check(0, 0x01, true, online, 125);
        check(2, 0x01, false, online, 125);
        check(2, 0x1f, false, online, 125);
        /* Only online capture can preserve a paused unsupported descriptor. */
        for (size_t size = 2; size <= 6; size += 2) {
            check(size, 0x1f, true, online, online ? 0 : 125);
            check(size, 0x3f, true, online, online ? 0 : 125);
        }
    }
    return 0;
}
