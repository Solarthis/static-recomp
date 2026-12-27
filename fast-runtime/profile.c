/* Development aid: link this file into a program and set FAST_PROFILE=file. Every ms of CPU time the program counter is noted, as an
 * offset in the main executable (0 for system libraries). profile.py adds the names. */
#include <mach-o/dyld.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/time.h>
#include <sys/ucontext.h>
enum { MAX = 1 << 16 };
static uint64_t pc[MAX], lr[MAX];
static _Atomic unsigned count;
static void note(int s, siginfo_t *i, void *c) {
    (void)s; (void)i;
    const unsigned n = count++;
    if (n < MAX) { pc[n] = __darwin_arm_thread_state64_get_pc(((ucontext_t *)c)->uc_mcontext->__ss); lr[n] = __darwin_arm_thread_state64_get_lr(((ucontext_t *)c)->uc_mcontext->__ss); }
}
static void done(void) {
    const struct itimerval off = {{0, 0}, {0, 0}};
    setitimer(ITIMER_PROF, &off, 0);
    FILE *f = fopen(getenv("FAST_PROFILE"), "w");
    for (unsigned n = 0; f && n < count && n < MAX; n++) fprintf(f, "%llx %llx\n", pc[n] - (uint64_t)_dyld_get_image_vmaddr_slide(0), lr[n] - (uint64_t)_dyld_get_image_vmaddr_slide(0));
    if (f) fclose(f);
}
__attribute__((constructor)) static void begin(void) {
    if (!getenv("FAST_PROFILE")) return;
    struct sigaction a = {.sa_sigaction = note, .sa_flags = SA_SIGINFO | SA_RESTART};
    sigaction(SIGPROF, &a, 0);
    const struct itimerval t = {{0, 1000}, {0, 1000}};
    setitimer(ITIMER_PROF, &t, 0);
    atexit(done);
}
