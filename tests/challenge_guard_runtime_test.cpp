#include "challenge_guard.h"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <sys/socket.h>
#include <unistd.h>

int main() {
    std::fprintf(stderr, "loading fixture\n");
    void* engine = dlopen("./engine.so", RTLD_NOW);
    if (!engine) { std::fprintf(stderr, "%s\n", dlerror()); return 1; }
    using Send = ssize_t (*)(int, const void*, std::size_t);
    auto* sendto = reinterpret_cast<Send>(dlsym(engine, "engine_sendto"));
    auto* send = reinterpret_cast<Send>(dlsym(engine, "engine_send"));
    auto* sendmsg = reinterpret_cast<Send>(dlsym(engine, "engine_sendmsg"));
    if (!sendto || !send || !sendmsg) return 2;
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) != 0) return 3;
    const unsigned char valid[] = {0xff, 0xff, 0xff, 0xff, 'A', 1, 2, 3, 4};
    const unsigned char bad[] = {0xff, 0xff, 0xff, 0xff, 'A', 1};
    if (sendto(pair[0], bad, sizeof(bad)) != sizeof(bad)) return 4;
    unsigned char received[32];
    if (recv(pair[1], received, sizeof(received), 0) != sizeof(bad)) return 5;
    std::fprintf(stderr, "installing hook\n");
    legacyfix::ChallengeGuard guard;
    if (!guard.install(true) || !guard.active()) return 6;
    std::fprintf(stderr, "sending through hook\n");
    if (sendto(pair[0], valid, sizeof(valid)) != sizeof(valid) ||
        recv(pair[1], received, sizeof(received), 0) != sizeof(valid)) return 7;
    errno = 0;
    if (sendto(pair[0], bad, sizeof(bad)) != -1 || errno != EMSGSIZE) return 8;
    errno = 0;
    if (send(pair[0], bad, sizeof(bad)) != -1 || errno != EMSGSIZE) return 9;
    errno = 0;
    if (sendmsg(pair[0], bad, sizeof(bad)) != -1 || errno != EMSGSIZE) return 10;
    close(pair[0]);
    close(pair[1]);
    dlclose(engine);
    std::puts("challenge guard runtime test passed");
}
