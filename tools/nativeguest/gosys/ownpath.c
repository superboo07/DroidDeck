// The code a copy of a static program is given for its readlinkat calls (hook/static_programs.c), built
// freestanding as gosys.c is. The kernel's answer for the program's own /proc/<pid>/exe is what was
// started: the copy, or libddexec.so. The call is then made on a link that holds the program's path, so
// the kernel answers it as for the program (sizes, faults, errors).

#include <stdint.h>

typedef int64_t i64;
typedef uint64_t u64;

#define AT_FDCWD (-100)
#define ENOENT 2
#define O_OF_A_LINK (010000000 | 0100000 | 02000000) // O_PATH | O_NOFOLLOW | O_CLOEXEC on AArch64
enum { NR_FACCESSAT = 48, NR_OPENAT = 56, NR_CLOSE = 57, NR_READLINKAT = 78 };

// Written by the hook after the code
struct own_path {
    u64 copy_len;
    char paths[];  // the copy's path as the kernel names it, then the link's
};
extern const struct own_path own_path_data __attribute__((visibility("hidden")));

// In place of a "svc #0" that x8 says is readlinkat: every register but x0 is kept, as by the kernel
__asm__(
    ".pushsection .text.own_path_entry, \"ax\"\n"
    ".globl own_path_entry\n.hidden own_path_entry\n"
    "own_path_entry:\n"
    "  hint #34\n"                // bti c: the program's code may be guarded
    "  sub sp, sp, #176\n"
    "  stp x1, x2, [sp]\n"
    "  stp x3, x4, [sp, #16]\n"
    "  stp x5, x6, [sp, #32]\n"
    "  stp x7, x8, [sp, #48]\n"
    "  stp x9, x10, [sp, #64]\n"
    "  stp x11, x12, [sp, #80]\n"
    "  stp x13, x14, [sp, #96]\n"
    "  stp x15, x16, [sp, #112]\n"
    "  stp x17, x18, [sp, #128]\n"
    "  mrs x9, nzcv\n"
    "  stp x9, x30, [sp, #144]\n"
    "  bl own_readlinkat\n"
    "  ldp x9, x30, [sp, #144]\n"
    "  msr nzcv, x9\n"
    "  ldp x17, x18, [sp, #128]\n"
    "  ldp x15, x16, [sp, #112]\n"
    "  ldp x13, x14, [sp, #96]\n"
    "  ldp x11, x12, [sp, #80]\n"
    "  ldp x9, x10, [sp, #64]\n"
    "  ldp x7, x8, [sp, #48]\n"
    "  ldp x5, x6, [sp, #32]\n"
    "  ldp x3, x4, [sp, #16]\n"
    "  ldp x1, x2, [sp]\n"
    "  add sp, sp, #176\n"
    "  ret\n"
    ".popsection\n");

static inline i64 sc(i64 nr, i64 a0, i64 a1, i64 a2, i64 a3) {
    register i64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = a0;
    register i64 x1 __asm__("x1") = a1;
    register i64 x2 __asm__("x2") = a2;
    register i64 x3 __asm__("x3") = a3;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory", "cc");
    return x0;
}

// What follows `lit` at the start of `s`, or 0
static const char *after(const char *s, const char *lit) {
    while (*lit)
        if (*s++ != *lit++) return 0;
    return s;
}

static const char *after_number(const char *s) {
    const char *p = s;
    while (*p >= '0' && *p <= '9') p++;
    return p == s ? 0 : p;
}

static char *put(char *out, const char *s, u64 n) {
    while (n--) *out++ = *s++;
    return out;
}

// Whether `path` is the exe link of this process, or of a thread of it
static int names_own_exe(const char *path) {
    const char *p = after(path, "/proc/"), *q;
    if (!p) return 0;
    if ((q = after(p, "self/")) || (q = after(p, "thread-self/"))) {
        p = q;
    } else {
        q = after_number(p);
        if (!q || *q != '/' || q - p > 10) return 0;
        char task[32];
        *put(put(task, "/proc/self/task/", 16), p, (u64)(q - p)) = '\0';
        if (sc(NR_FACCESSAT, AT_FDCWD, (i64)task, 0, 0) != 0) return 0;
        p = q + 1;
    }
    if ((q = after(p, "task/")) && (q = after_number(q)) && *q == '/') p = q + 1;
    p = after(p, "exe");
    return p && !*p;
}

// The same for a link the kernel has answered for, however it was named
static int asks_for_own_exe(i64 dirfd, const char *path) {
    if (names_own_exe(path)) return 1;
    u64 len = 0;
    while (path[len]) len++;
    i64 link = dirfd;
    if (len) {
        if (len < 3 || !after(path + len - 3, "exe") || (len > 3 && path[len - 4] != '/')) return 0;
        link = sc(NR_OPENAT, dirfd, (i64)path, O_OF_A_LINK, 0);
    }
    if ((int)link < 0) return 0;
    char fd[32], digits[12], name[128];
    int n = 0;
    for (unsigned v = (unsigned)link; v || !n; v /= 10) digits[n++] = (char)('0' + v % 10);
    char *end = put(fd, "/proc/self/fd/", 14);
    while (n) *end++ = digits[--n];
    *end = '\0';
    i64 got = sc(NR_READLINKAT, AT_FDCWD, (i64)fd, (i64)name, sizeof(name) - 1);
    if (len) sc(NR_CLOSE, link, 0, 0, 0);
    if (got <= 0) return 0;
    name[got] = '\0';
    return names_own_exe(name);
}

__attribute__((used)) i64 own_readlinkat(i64 dirfd, const char *path, char *buf, i64 size) {
    const struct own_path *own = &own_path_data;
    u64 len = own->copy_len;
    char *answer = __builtin_alloca(len + 11);
    i64 n = sc(NR_READLINKAT, dirfd, (i64)path, (i64)answer, (i64)len + 11);
    int ours = 0;
    if (n >= (i64)len) {
        u64 i = 0;
        while (i < len && answer[i] == own->paths[i]) i++;
        answer[n < (i64)len + 11 ? n : (i64)len + 10] = '\0';
        const char *deleted = after(answer + len, " (deleted)");
        ours = i == len && (n == (i64)len || (n == (i64)len + 10 && deleted));
    }
    if (n > 0 && (ours || asks_for_own_exe(dirfd, path))) {
        n = sc(NR_READLINKAT, AT_FDCWD, (i64)(own->paths + len + 1), (i64)buf, size);
        if (n != -ENOENT) return n;
    }
    return sc(NR_READLINKAT, dirfd, (i64)path, (i64)buf, size);
}
