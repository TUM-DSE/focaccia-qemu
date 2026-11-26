/*
 * Deterministic platform errors for the Carbonara RQ6 application experiment.
 *
 * This header is only reached by the regression-injected builds
 * (with-focaccia-plugin-rq6-*), which compile with
 *   -DFOCACCIA_RQ6_INJECT_KIND=<1|2|3> -DFOCACCIA_RQ6_INJECT_NTH=<N>.
 * Exactly one error is injected, at the N-th (1-based) occurrence of its
 * syscall in the process; every other occurrence and every other syscall is
 * emulated unchanged. Nothing is printed: guest stdout/stderr stay intact.
 *
 *   1  read-descriptor: at the N-th AArch64 read(2) SVC the guest's X0 (the
 *      descriptor) is replaced by a fresh host duplicate of that descriptor
 *      (F_DUPFD_CLOEXEC, >= 64). The duplicate shares the open file
 *      description, so read returns identical bytes at the identical offset,
 *      and X0 is overwritten by the result: registers and memory after the
 *      response agree with an unmodified run, only the request differs.
 *   2  sendto-byte: at the N-th sendto(2) the byte at offset
 *      FOCACCIA_RQ6_INJECT_OFFSET (default 0, clamped to the length) of the
 *      buffer is XORed with 0x01 in a private copy that is sent instead of
 *      the guest buffer; guest memory is unchanged.
 *   3  sigreturn-register: at the N-th rt_sigreturn the saved general
 *      register X<FOCACCIA_RQ6_INJECT_REGISTER> (default 19) read from the
 *      signal frame is XORed with 0x1 before it is restored.
 */
#ifndef FOCACCIA_RQ6_INJECT_H
#define FOCACCIA_RQ6_INJECT_H

#ifdef FOCACCIA_RQ6_INJECT_KIND
#ifndef FOCACCIA_RQ6_INJECT_NTH
#error "FOCACCIA_RQ6_INJECT_NTH is required"
#endif
#ifndef FOCACCIA_RQ6_INJECT_OFFSET
#define FOCACCIA_RQ6_INJECT_OFFSET 0
#endif
#ifndef FOCACCIA_RQ6_INJECT_REGISTER
#define FOCACCIA_RQ6_INJECT_REGISTER 19
#endif
#define FOCACCIA_RQ6_READ_DESCRIPTOR 1
#define FOCACCIA_RQ6_SENDTO_BYTE 2
#define FOCACCIA_RQ6_SIGRETURN_REGISTER 3

/* True exactly once: at the N-th call for the configured kind. */
static inline bool focaccia_rq6_fire(int kind)
{
    static unsigned long occurrences;
    if (kind != FOCACCIA_RQ6_INJECT_KIND) {
        return false;
    }
    return ++occurrences == (unsigned long)FOCACCIA_RQ6_INJECT_NTH;
}
#endif

#endif
