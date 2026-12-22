// The code The native userland adds to a static Go program so that it sees the rootfs (see gosys_abi.h).
//
// Built freestanding (scripts/build-gosys.sh) as a flat, position-independent binary with no
// writable data, no libc and no relocations: the hook copies it into the program's file. It is
// entered from the one place where Go's system calls are made, in place of the "svc #0" of
// internal/runtime/syscall.Syscall6, with the registers of that call: arguments in x0 to x5,
// the number in x8 (passed again as the eighth argument). It returns what the kernel would, and it
// may use every register but x28 (the current goroutine), x29, x30 and sp, which it keeps.
//
// It does for Go what libddnatv-hook.so does for C programs: maps absolute Ubuntu paths into the
// rootfs (the same rules as hook/paths.c), shortens the Unix socket paths that do not fit, shows
// the program the paths it expects from getcwd and /proc/self/exe, and starts Ubuntu programs
// through the rootfs's dynamic linker and env, which then go through the hook.

#include "gosys_abi.h"
#include "../root_alias.h"

typedef int64_t i64;
typedef uint64_t u64;
typedef uint32_t u32;
typedef uint16_t u16;

#define AT_FDCWD (-100)
#define SLOT_PATH_A 0u
#define SLOT_PATH_B 4096u
#define SLOT_ARGV 8192u
#define SLOT_ENV 16384u
#define SLOT_STACK_END 40960u
#define SLOT_PATH_CAP 4096u
#define ARGV_CAP 1000u   // entries of the argv array that starts a program
#define ENV_CAP 2000u

// The numbers of AArch64 Linux (the same for every kernel)
enum {
    NR_SETXATTR = 5, NR_LSETXATTR = 6, NR_GETXATTR = 8, NR_LGETXATTR = 9, NR_LISTXATTR = 11,
    NR_LLISTXATTR = 12, NR_REMOVEXATTR = 14, NR_LREMOVEXATTR = 15, NR_GETCWD = 17,
    NR_INOTIFY_ADD_WATCH = 27, NR_MKNODAT = 33, NR_MKDIRAT = 34, NR_UNLINKAT = 35, NR_SYMLINKAT = 36,
    NR_LINKAT = 37, NR_RENAMEAT = 38, NR_STATFS = 43, NR_TRUNCATE = 45, NR_FACCESSAT = 48,
    NR_CHDIR = 49, NR_CHROOT = 51, NR_FCHMODAT = 53, NR_FCHOWNAT = 54, NR_OPENAT = 56,
    NR_READLINKAT = 78, NR_NEWFSTATAT = 79, NR_UTIMENSAT = 88, NR_BIND = 200, NR_CONNECT = 203,
    NR_EXECVE = 221, NR_NAME_TO_HANDLE_AT = 264, NR_RENAMEAT2 = 276, NR_STATX = 291,
    NR_OPENAT2 = 437, NR_FACCESSAT2 = 439, NR_FCHMODAT2 = 452, NR_SETREGID = 143, NR_SETGID = 144,
    NR_SETREUID = 145, NR_SETUID = 146, NR_SETRESUID = 147, NR_GETRESUID = 148, NR_SETRESGID = 149,
    NR_GETRESGID = 150, NR_SETGROUPS = 159, NR_GETUID = 174, NR_GETEUID = 175, NR_GETGID = 176,
    NR_GETEGID = 177, NR_FSTAT = 80, NR_CLOSE = 57,
    NR_READ = 63, NR_FTRUNCATE = 46, NR_FCNTL = 25, NR_FCHMOD = 52, NR_FLOCK = 32, NR_PREAD64 = 67, NR_PWRITE64 = 68,
};

__attribute__((section(".hdr"), used))
static const volatile struct gosys_hdr g_hdr = { .magic = "CXGOSYS1", .version = GOSYS_VERSION };

// Filled by the patcher; the instructions that connect the call site to cxgo_entry
__attribute__((section(".thunks"), used))
static const volatile u32 g_thunks[GOSYS_THUNK_BYTES / 4];

__attribute__((section(".trailer"), used))
static const volatile struct gosys_trailer g_trailer = { .magic = "CXGOEND1", .version = GOSYS_VERSION };

static inline const struct gosys_hdr *hdr(void) {
    const struct gosys_hdr *h = (const struct gosys_hdr *)&g_hdr;
    __asm__("" : "+r"(h)); // the compiler must not assume it knows the contents
    return h;
}

static inline i64 sc(i64 nr, i64 a0, i64 a1, i64 a2, i64 a3, i64 a4, i64 a5) {
    register i64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = a0;
    register i64 x1 __asm__("x1") = a1;
    register i64 x2 __asm__("x2") = a2;
    register i64 x3 __asm__("x3") = a3;
    register i64 x4 __asm__("x4") = a4;
    register i64 x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
    return x0;
}

static u64 slen(const char *s) {
    u64 n = 0;
    while (s[n]) n++;
    return n;
}

static void mcopy(char *d, const char *s, u64 n) {
    for (u64 i = 0; i < n; i++) d[i] = s[i];
}

// Moves n bytes down (d < s)
static void mmove_down(char *d, const char *s, u64 n) {
    for (u64 i = 0; i < n; i++) d[i] = s[i];
}

static int pre(const char *path, const char *lit, u64 n) {
    for (u64 i = 0; i < n; i++)
        if (path[i] != lit[i]) return 0;
    return path[n] == '/' || path[n] == '\0';
}

// Whether path is the rootfs or in it
static int in_root(const struct gosys_hdr *h, const char *p) {
    u64 n = h->root_len;
    if (n == 0) return 0;
    for (u64 i = 0; i < n; i++)
        if (p[i] != h->root[i]) return 0;
    return p[n] == '/' || p[n] == '\0';
}

// Android's own mounts and files, which must never be redirected into the rootfs (hook/paths.c)
static int is_host_path(const char *path) {
    switch (path[1]) {
    case 'a': return pre(path, "/apex", 5);
    case 'c': return pre(path, "/config", 7);
    case 'd': return pre(path, "/dev", 4) || pre(path, "/d", 2) || pre(path, "/data", 5);
    case 'l': return pre(path, "/linkerconfig", 13);
    case 'o': return pre(path, "/odm", 4) || pre(path, "/oem", 4);
    case 'p': return pre(path, "/proc", 5) || pre(path, "/product", 8);
    case 's': return pre(path, "/sbin/su", 8) || pre(path, "/su", 3) || pre(path, "/sys", 4) ||
                      pre(path, "/system", 7) || pre(path, "/system_ext", 11) ||
                      pre(path, "/sdcard", 7) || pre(path, "/storage", 8);
    case 'v': return pre(path, "/vendor", 7);
    default:  return 0;
    }
}

// An absolute Ubuntu path mapped into the rootfs: `path` itself when it needs no change, else buf
// (hook/paths.c rewrite_path_in_root). A result that would not fit is the path unchanged: the
// kernel then answers as it would for a path that long.
static const char *rw_path(const struct gosys_hdr *h, const char *path, char *buf, u64 cap) {
    if (path[0] != '/' || h->root_len == 0) return path;
    while (path[0] == '/' && path[1] == '/') path++;
    while (path[0] == '/' && path[1] == '.' && (path[2] == '/' || path[2] == '\0')) {
        if (path[2] == '/') {
            path += 2;
        } else {
            path = "/";
            break;
        }
    }
    u64 rl = h->root_len;
    if (path[1] == '\0') {
        mcopy(buf, h->root, rl);
        buf[rl] = '\0';
        return buf;
    }
    if (in_root(h, path)) return path;
    const char *alias = ddnatv_root_alias_suffix(path, h->root);
    if (alias) {
        u64 rest = slen(alias);
        if (rl + rest + 1 > cap) return path;
        mcopy(buf, h->root, rl);
        mcopy(buf + rl, alias, rest + 1);
        return buf;
    }
    if (pre(path, "/dev/shm", 8)) {
        u64 rest = slen(path + 8);
        if (rl + 8 + rest + 1 > cap) return path;
        mcopy(buf, h->root, rl);
        mcopy(buf + rl, "/tmp/shm", 8);
        mcopy(buf + rl + 8, path + 8, rest + 1);
        return buf;
    }
    if (is_host_path(path)) return path;
    u64 pl = slen(path);
    if (rl + pl + 1 > cap) return path;
    mcopy(buf, h->root, rl);
    mcopy(buf + rl, path, pl + 1);
    return buf;
}

// Whether the rootfs is where the code was told it is. In root mode the program runs in a chroot of
// that very rootfs, where the real paths are the Ubuntu ones and the rootfs's own path does not
// exist: then nothing is mapped and the program works as any other. Looked at once for each process
// (the scratch memory starts as zero, and a forked child keeps what its parent found).
static int rewriting(const struct gosys_hdr *h) {
    volatile u32 *mode = (volatile u32 *)((char *)h + h->scratch_rel + 4);
    u32 m = *mode;
    if (m == 0) {
        m = sc(NR_FACCESSAT, AT_FDCWD, (i64)h->root, 0, 0, 0, 0) == 0 ? 1u : 2u;
        *mode = m;
    }
    return m == 1;
}

#define NO_SLOT 0xffffffffu
#define NR_SCHED_YIELD 124

// Who is making the call: the goroutine (x28 holds it, and the code is built not to touch x28). A
// goroutine makes one call at a time, and the vfork child that a goroutine makes runs with the same
// x28 as the goroutine does. (TPIDR_EL0 does not tell the threads of a Go program apart: its runtime
// leaves it unset without cgo.)
static inline u64 thread_tag(void) {
    u64 t;
    __asm__ volatile("mov %0, x28" : "=r"(t));
    return t;
}

// How many execve calls have not returned (state area, offset 8). One that works never does: it is
// made by a vfork child, and the slot its path was in stays marked as the goroutine's, which goes on
// when the child is gone (the same x28, a call of its own). Without this, goroutines that each
// started a program held a slot each for good, and after the sixty-fourth all the others waited.
static inline u32 *execs_on_their_way(const struct gosys_hdr *h) {
    return (u32 *)((char *)h + h->scratch_rel + 8);
}

static void count_down(u32 *count) {
    u32 n = __atomic_load_n(count, __ATOMIC_RELAXED);
    while (n != 0 && !__atomic_compare_exchange_n(count, &n, n - 1, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
    }
}

// Gives back what this goroutine's vfork child left (see above). Every call looks at one counter
// for it; the list of slots is only looked through while an execve is on its way.
static void reclaim_left_slots(const struct gosys_hdr *h) {
    u32 *count = execs_on_their_way(h);
    if (__atomic_load_n(count, __ATOMIC_RELAXED) == 0) return;
    u64 *owner = (u64 *)((char *)h + h->scratch_rel + 64);
    u64 me = thread_tag() | 1;
    for (u32 i = 0; i < GOSYS_SLOTS; i++) {
        if (__atomic_load_n(&owner[i], __ATOMIC_RELAXED) != me) continue;
        __atomic_store_n(&owner[i], 0, __ATOMIC_RELEASE);
        count_down(count);
    }
}

// A slot for the call this goroutine is making; *held is its number, to give back when the call is
// done. Each slot has a word of its own that holds who has it (0: nobody), so that taking one is one
// compare-and-swap, and no other goroutine can ever mistake it for its own.
static char *take_slot(const struct gosys_hdr *h, u32 *held) {
    char *base = (char *)h + h->scratch_rel;
    u64 *owner = (u64 *)(base + 64);
    u64 me = thread_tag() | 1; // never 0
    u32 mine = NO_SLOT;
    // A slot of this goroutine that is still taken now (reclaim_left_slots gives back those of its vfork
    // children) is its own again
    for (u32 i = 0; i < GOSYS_SLOTS; i++) {
        if (__atomic_load_n(&owner[i], __ATOMIC_RELAXED) != me) continue;
        if (mine == NO_SLOT)
            mine = i;
        else
            __atomic_store_n(&owner[i], 0, __ATOMIC_RELEASE);
    }
    while (mine == NO_SLOT) {
        for (u32 i = 0; i < GOSYS_SLOTS && mine == NO_SLOT; i++) {
            u64 none = 0;
            if (__atomic_load_n(&owner[i], __ATOMIC_RELAXED) == 0 &&
                __atomic_compare_exchange_n(&owner[i], &none, me, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
                mine = i;
        }
        if (mine == NO_SLOT) sc(NR_SCHED_YIELD, 0, 0, 0, 0, 0, 0); // all taken: the others finish soon
    }
    *held = mine;
    return base + GOSYS_STATE_SIZE + (u64)mine * GOSYS_SLOT_SIZE;
}

static void put_slot(const struct gosys_hdr *h, u32 held) {
    if (held == NO_SLOT) return;
    char *base = (char *)h + h->scratch_rel;
    __atomic_store_n((u64 *)(base + 64) + held, 0, __ATOMIC_RELEASE);
}

// A path as the program expects to see it, from one of the kernel's: the rootfs prefix removed.
// Returns the new length of the n bytes at buf (a path, not NUL-terminated unless `nul`).
static i64 unmap_prefix(const struct gosys_hdr *h, char *buf, i64 n, int nul) {
    u64 rl = h->root_len;
    if (rl == 0 || n <= 0 || (u64)n < rl + (nul ? 1 : 0)) return n;
    for (u64 i = 0; i < rl; i++)
        if (buf[i] != h->root[i]) return n;
    u64 end = (u64)n - (nul ? 1 : 0); // the path's own length
    if (end == rl) { // exactly the rootfs
        buf[0] = '/';
        if (nul) {
            buf[1] = '\0';
            return 2;
        }
        return 1;
    }
    if (buf[rl] != '/') return n;
    mmove_down(buf, buf + rl, (u64)n - rl);
    return n - (i64)rl;
}

// ---- Unix sockets ------------------------------------------------------------------------

static void put_hex16(char *out, u64 v) {
    static const char digits[] = "0123456789abcdef";
    for (int i = 15; i >= 0; i--) {
        out[i] = digits[v & 15];
        v >>= 4;
    }
}

// bind() and connect() of a Unix socket with a path: mapped like hook/setup.c does, and hashed
// into /tmp when it does not fit the 108 bytes of sun_path (the same name, so a Go server and a
// program using the C library find each other)
// ---- Starting programs -------------------------------------------------------------------

static int starts_with(const char *s, const char *lit) {
    for (u64 i = 0; lit[i]; i++)
        if (s[i] != lit[i]) return 0;
    return 1;
}

// A program of Android's gets the environment it expects, as from hook/env.c clean_env_for_system():
// without the hook and the rootfs's libraries, and with Android's directories in its PATH
static i64 exec_host(const struct gosys_hdr *h, char *slot, const char *p, i64 a1, char *const *envp) {
    (void)h;
    static const char android_path[] = "PATH=/system/bin:/system/xbin:/sbin:/vendor/bin";
    u32 envc = 0;
    while (envp && envp[envc]) envc++;
    if (envc + 2 > ENV_CAP) return sc(NR_EXECVE, (i64)p, a1, (i64)envp, 0, 0, 0);
    char **ne = (char **)(slot + SLOT_ENV);
    char *path_str = slot + SLOT_PATH_B;
    u32 n = 0;
    int has_path = 0;
    for (u32 i = 0; i < envc; i++) {
        char *e = envp[i];
        if (starts_with(e, "LD_PRELOAD=") || starts_with(e, "LD_LIBRARY_PATH=") || starts_with(e, "GLIBC_TUNABLES="))
            continue;
        if (starts_with(e, "PATH=")) {
            u64 len = slen(e);
            has_path = 1;
            if (len + sizeof(android_path) + 1 < SLOT_PATH_CAP) {
                mcopy(path_str, android_path, sizeof(android_path) - 1);
                path_str[sizeof(android_path) - 1] = ':';
                mcopy(path_str + sizeof(android_path), e + 5, len - 5 + 1);
                ne[n++] = path_str;
                continue;
            }
        }
        ne[n++] = e;
    }
    if (!has_path) ne[n++] = (char *)android_path;
    ne[n] = 0;
    return sc(NR_EXECVE, (i64)p, a1, (i64)ne, 0, 0, 0);
}

// execve(): a program of the rootfs is started as
//   <ld.so> --preload <hook> --library-path <dirs> <bash> -c 'exec -a "$0" "$@"' <argv0> <path> <args>...
// so that bash, a program of the rootfs with the hook loaded, starts it the way every program of
// The native userland is started (Ubuntu's dynamic programs through ld.so, scripts through their interpreter,
// static programs patched first), with the argv[0] the caller chose. Without bash it is env,
// which cannot set argv[0]. The path is passed as the caller wrote it.
static i64 with_execve(const struct gosys_hdr *h, u32 *held, i64 a0, i64 a1, i64 a2) {
    const char *path = (const char *)a0;
    char *const *argv = (char *const *)a1;
    char *const *envp = (char *const *)a2;
    if (!path || path[0] == '\0') return sc(NR_EXECVE, a0, a1, a2, 0, 0, 0);

    char *slot = take_slot(h, held);
    const char *p = path[0] == '/' ? rw_path(h, path, slot + SLOT_PATH_A, SLOT_PATH_CAP) : path;
    int wrap = h->ldso_len != 0 && h->runner_len != 0 && (path[0] != '/' || in_root(h, p));
    if (!wrap) {
        if (path[0] == '/' && !in_root(h, p)) return exec_host(h, slot, p, a1, envp);
        return sc(NR_EXECVE, (i64)p, a1, a2, 0, 0, 0);
    }

    // A program that is not there is reported to the caller, as execve() does
    i64 r = sc(NR_FACCESSAT, AT_FDCWD, (i64)p, 0, 0, 0, 0);
    if (r < 0) return r;

    u32 argc = 0;
    while (argv && argv[argc]) argc++;
    if (argc + 12 > ARGV_CAP) return sc(NR_EXECVE, (i64)p, a1, a2, 0, 0, 0);

    // DDNATV_ROOT must reach env even when the caller built an environment of its own
    char *const *env = envp;
    u32 envc = 0;
    int has_root = 0;
    while (envp && envp[envc]) {
        const char *e = envp[envc];
        if (e[0] == 'D' && e[1] == 'D' && e[2] == 'N' && e[3] == 'A' && e[4] == 'T' && e[5] == 'V' &&
            e[6] == '_' && e[7] == 'R' && e[8] == 'O' && e[9] == 'O' && e[10] == 'T' && e[11] == '=')
            has_root = 1;
        envc++;
    }
    if (!has_root) {
        if (envc + 2 > ENV_CAP) return sc(NR_EXECVE, (i64)p, a1, a2, 0, 0, 0);
        char **ne = (char **)(slot + SLOT_ENV);
        char *kv = slot + SLOT_PATH_B;
        mcopy(kv, "DDNATV_ROOT=", 12);
        mcopy(kv + 12, h->root, h->root_len + 1);
        for (u32 i = 0; i < envc; i++) ne[i] = envp[i];
        ne[envc] = kv;
        ne[envc + 1] = 0;
        env = ne;
    }

    char **v = (char **)(slot + SLOT_ARGV);
    u32 n = 0;
    v[n++] = (char *)h->ldso;
    if (h->hook_len) {
        v[n++] = (char *)"--preload";
        v[n++] = (char *)h->hook;
    }
    v[n++] = (char *)"--library-path";
    v[n++] = (char *)h->libs;
    v[n++] = (char *)h->runner;
    if (h->flags & GOSYS_FLAG_RUNNER_IS_BASH) {
        v[n++] = (char *)"-c";
        v[n++] = (char *)"exec -a \"$0\" \"$@\"";
        v[n++] = (argc > 0 && argv[0]) ? argv[0] : (char *)path;
    } else {
        v[n++] = (char *)"--";
    }
    // Pass the same rooted file we checked, not the suffix of an Android alias.
    v[n++] = (char *)(ddnatv_root_alias_suffix(path, h->root) ? p : path);
    for (u32 i = 1; i < argc; i++) v[n++] = argv[i];
    v[n] = 0;
    return sc(NR_EXECVE, (i64)h->ldso, (i64)v, (i64)env, 0, 0, 0);
}

#define E_NOENT 2
#define E_INVAL 22
#define AT_EMPTY_PATH_ 0x1000
#define O_CREAT_ 0100
#define O_DIRECTORY_ 040000
#define O_CLOEXEC_ 02000000
#define O_PATH_ 010000000
#define O_NOFOLLOW_ 0100000
#define AT_SYMLINK_NOFOLLOW_ 0x100
#define S_IFMT_ 0170000u
#define S_IFDIR_ 0040000u
#define S_IFREG_ 0100000u

static int same_str(const char *a, const char *b) {
    while (*a && *a == *b) a++, b++;
    return *a == *b;
}

// ---- The entry ---------------------------------------------------------------------------

static i64 with_sockaddr(const struct gosys_hdr *h, u32 *held, i64 nr, i64 a0, i64 a1, i64 a2) {
    const unsigned char *sa = (const unsigned char *)a1;
    if (!sa || a2 < 4 || a2 > 128 || sa[0] != 1 /* AF_UNIX */ || sa[1] != 0 || sa[2] != '/')
        return sc(nr, a0, a1, a2, 0, 0, 0);
    char *slot = take_slot(h, held);
    char *orig = slot + SLOT_PATH_A;
    u64 max = (u64)a2 - 2;
    if (max > 108) max = 108;
    mcopy(orig, (const char *)sa + 2, max);
    orig[max] = '\0';
    const char *rw = rw_path(h, orig, slot + SLOT_PATH_B, SLOT_PATH_CAP);
    u64 rl = slen(rw);
    char *out = slot + SLOT_ARGV;
    out[0] = 1;
    out[1] = 0;
    if (rl < 108) {
        mcopy(out + 2, rw, rl + 1);
        return sc(nr, a0, (i64)out, (i64)(2 + rl + 1), 0, 0, 0);
    }
    u64 hash = 14695981039346656037ULL;
    for (const char *p = rw; *p; p++) {
        hash ^= (unsigned char)*p;
        hash *= 1099511628211ULL;
    }
    u64 n = h->root_len;
    if (n + 5 + 11 + 16 + 1 > 108) return sc(nr, a0, a1, a2, 0, 0, 0);
    mcopy(out + 2, h->root, n);
    mcopy(out + 2 + n, "/tmp/.ctx_sock_", 15);
    put_hex16(out + 2 + n + 15, hash);
    out[2 + n + 15 + 16] = '\0';
    return sc(nr, a0, (i64)out, (i64)(2 + n + 15 + 16 + 1), 0, 0, 0);
}

// Whether `p` names this process's own executable in /proc
static int self_exe_link(const char *p) {
    if (!p || !pre(p, "/proc", 5) || p[5] != '/') return 0;
    p += 6;
    if (same_str(p, "self/exe") || same_str(p, "thread-self/exe")) return 1;
    u64 pid = 0;
    const char *d = p;
    while (*d >= '0' && *d <= '9') pid = pid * 10 + (u64)(*d++ - '0');
    return d > p && same_str(d, "/exe") && (i64)pid == sc(172 /* getpid */, 0, 0, 0, 0, 0, 0);
}

// ---- Given rights ------------------------------------------------------------------------
// The mode a file or folder is shown with that was given its owner's rights: hook/lend.c, whose files, order and
// lock these keep to.

#define LENT_TEXT 4096u  // LENT_MAX of hook/lend.c, in the slot's environment area
// What is too large for a goroutine's stack is where these calls, which have one path, need no second one
#define LENT_SB(text, i) ((u64 *)((text) - SLOT_ENV + SLOT_PATH_B) + 16 * (i))
#define S_ISUID_ 04000u
#define S_ISVTX_ 01000u
#define E_INTR 4
#define E_NOSPC 28
#define E_NODATA 61
#define E_OPNOTSUPP 95

static const char k_lent_xattr[] = "user.droiddeck.mode";

static u32 lent_mark(u32 mode) {
    return (mode & S_IFMT_) == S_IFDIR_ ? S_ISUID_ : (mode & S_IFMT_) == S_IFREG_ ? S_ISVTX_ : 0;
}

static u32 lent_mode_of(const u64 *sb) { return ((const u32 *)sb)[4]; }

static u64 lent_put(char *out, u64 v, u32 base) {
    char d[24];
    u64 k = 0;
    do { d[k++] = (char)('0' + v % base); v /= base; } while (v);
    for (u64 j = 0; j < k; j++) out[j] = d[k - 1 - j];
    return k;
}

// A number and the space or end after it; 0 when there is none
static int lent_num(const char **p, const char *end, u32 base, u64 *v) {
    const char *s = *p;
    *v = 0;
    while (s < end && *s >= '0' && (u32)(*s - '0') < base) *v = *v * base + (u64)(*s++ - '0');
    if (s == *p) return 0;
    if (s < end && *s == ' ') s++;
    *p = s;
    return 1;
}

static void lent_notes_path(const struct gosys_hdr *h, char *text) {
    static const char name[] = "/var/lib/droiddeck-lent";
    mcopy(text, h->root, h->root_len);
    mcopy(text + h->root_len, name, sizeof(name));
}

// The notes' file; its path is in `text`
static i64 lent_open_notes(const struct gosys_hdr *h, char *text) {
    static const char dirs[] = "/var/lib";
    const i64 flags = 2 /* O_RDWR */ | O_CREAT_;
    if (h->root_len == 0) return -E_NOENT;
    lent_notes_path(h, text);
    i64 fd = sc(NR_OPENAT, AT_FDCWD, (i64)text, flags | O_CLOEXEC_ | O_NOFOLLOW_, 0600, 0, 0);
    if (fd != -E_NOENT) return fd;
    for (u64 n = 4; n <= sizeof(dirs) - 1; n += 4) {
        text[h->root_len + n] = '\0';
        sc(NR_MKDIRAT, AT_FDCWD, (i64)text, 0755, 0, 0, 0);
        text[h->root_len + n] = '/';
    }
    return sc(NR_OPENAT, AT_FDCWD, (i64)text, flags | O_CLOEXEC_ | O_NOFOLLOW_, 0600, 0, 0);
}

static i64 lent_lock(const struct gosys_hdr *h, char *text, int how) {
    i64 fd = lent_open_notes(h, text);
    if (fd < 0) return fd;
    i64 r;
    while ((r = sc(NR_FLOCK, fd, how, 0, 0, 0, 0)) == -E_INTR) {}
    if (r == 0) return fd;
    sc(NR_CLOSE, fd, 0, 0, 0, 0, 0);
    return r;
}

static void lent_unlock(i64 fd) {
    if (fd < 0) return;
    sc(NR_FLOCK, fd, 8 /* LOCK_UN */, 0, 0, 0, 0);
    sc(NR_CLOSE, fd, 0, 0, 0, 0, 0);
}

static void lent_link(char *out, i64 fd) {
    static const char dir[] = "/proc/self/fd/";
    mcopy(out, dir, sizeof(dir) - 1);
    out[sizeof(dir) - 1 + lent_put(out + sizeof(dir) - 1, (u64)fd, 10)] = '\0';
}

// 1, 0 when nothing is kept, -1 when it cannot be read
static int lent_kept(i64 fd, u32 *mode, u32 *given) {
    char link[40], text[32];
    lent_link(link, fd);
    i64 n = sc(NR_GETXATTR, (i64)link, (i64)k_lent_xattr, (i64)text, sizeof(text), 0, 0);
    if (n < 0) return n == -E_NODATA || n == -E_OPNOTSUPP ? 0 : -1;
    const char *p = text;
    u64 m, g;
    if (!lent_num(&p, text + n, 8, &m) || !lent_num(&p, text + n, 8, &g)) return 0;
    *mode = (u32)m;
    *given = (u32)g;
    return 1;
}

// The last note of the file `sb` is, that has the mode it was given. With `older`, its notes before there go.
static int lent_noted(i64 notes, char *text, const u64 *sb, u32 *mode, i64 older) {
    i64 n = sc(NR_PREAD64, notes, (i64)text, LENT_TEXT, 0, 0, 0);
    int found = 0;
    const char *end = text + (n > 0 ? n : 0);
    for (const char *p = text; p < end;) {
        const char *e = p;
        while (e < end && *e != '\n') e++;
        u64 dev, ino, m, given;
        i64 line = p - text;
        if (e < end && lent_num(&p, e, 10, &dev) && lent_num(&p, e, 10, &ino) && lent_num(&p, e, 8, &m) && lent_num(&p, e, 8, &given) &&
            dev == sb[0] && ino == sb[1]) {
            if (line < older) sc(NR_PWRITE64, notes, (i64)"x", 1, line, 0, 0);
            if (given == (lent_mode_of(sb) & 07777u)) {
                *mode = (u32)m;
                found = 1;
            }
        }
        p = e + 1;
    }
    return found;
}

static i64 lent_open(i64 dirfd, const char *path, i64 flags) {
    if (path && !path[0] && dirfd == AT_FDCWD) path = ".";
    if (!path || !path[0]) return dirfd;
    return sc(NR_OPENAT, dirfd, (i64)path, O_PATH_ | O_CLOEXEC_ | ((flags & AT_SYMLINK_NOFOLLOW_) ? O_NOFOLLOW_ : 0), 0, 0, 0);
}

static int lent_exhausted(i64 err) { return err == -12 /* ENOMEM */ || err == -23 /* ENFILE */ || err == -24 /* EMFILE */; }

static void lent_close(i64 fd, i64 dirfd) {
    if (fd >= 0 && fd != dirfd) sc(NR_CLOSE, fd, 0, 0, 0, 0, 0);
}

// hook/lend.c lent_present(), with -errno
static i64 lent_present(const struct gosys_hdr *h, char *text, u64 dev, u64 ino, u32 *mode, i64 dirfd, const char *path, i64 flags) {
    i64 fd = lent_open(dirfd, path, flags);
    u64 *sb = LENT_SB(text, 0), *size = LENT_SB(text, 1);
    i64 same = 0;
    if (fd < 0 && lent_exhausted(fd)) return fd;
    if (fd >= 0 && sc(NR_FSTAT, fd, (i64)sb, 0, 0, 0, 0) == 0 && sb[0] == dev && sb[1] == ino && lent_mode_of(sb) == *mode) {
        same = 1;
        u32 shown = 0, given = 0;
        lent_notes_path(h, text);
        int quiet = sc(NR_NEWFSTATAT, AT_FDCWD, (i64)text, (i64)size, AT_SYMLINK_NOFOLLOW_, 0, 0) == 0 && size[6] == 0;
        if (!quiet || lent_kept(fd, &shown, &given) != 1 || given != (*mode & 07777u)) {
            shown = *mode & 07777u;
            i64 notes = lent_lock(h, text, 2 /* LOCK_EX */);
            if (notes >= 0) {
                same = sc(NR_FSTAT, fd, (i64)sb, 0, 0, 0, 0) == 0 && lent_mode_of(sb) == *mode;
                u32 kept;
                if (same && (lent_noted(notes, text, sb, &kept, 0) || (lent_kept(fd, &kept, &given) == 1 && given == shown))) shown = kept;
            } else if (lent_exhausted(notes)) {
                same = notes;
            }
            lent_unlock(notes);
        }
        if (same > 0) *mode = (*mode & S_IFMT_) | shown;
    }
    lent_close(fd, dirfd);
    return same;
}

// What newfstatat(), fstat() or statx() gave, with the mode to show; the call is made again when the file changed
static i64 lent_shown(const struct gosys_hdr *h, char *text, i64 nr, const i64 *a, i64 r) {
    while (r == 0) {
        u32 mode;
        u64 dev, ino;
        if (nr == NR_STATX) {
            const u32 *sx = (const u32 *)a[4];
            if ((sx[0] & 0x103u) != 0x103u /* STATX_TYPE, STATX_MODE, STATX_INO */) return r;
            mode = ((const u16 *)sx)[14];
            dev = (sx[35] & 0xffu) | ((u64)sx[34] << 8) | ((u64)(sx[35] & ~0xffu) << 12);
            ino = ((const u64 *)sx)[4];
        } else {
            const u64 *sb = (const u64 *)(nr == NR_FSTAT ? a[1] : a[2]);
            mode = lent_mode_of(sb);
            dev = sb[0];
            ino = sb[1];
        }
        if (!(mode & lent_mark(mode))) return r;
        i64 told = lent_present(h, text, dev, ino, &mode, a[0], nr == NR_FSTAT ? 0 : (const char *)a[1], nr == NR_STATX ? a[2] : nr == NR_NEWFSTATAT ? a[3] : 0);
        if (told < 0) return told;
        if (told) {
            if (nr == NR_STATX) ((u16 *)a[4])[14] = (u16)mode;
            else ((u32 *)(nr == NR_FSTAT ? a[1] : a[2]))[4] = mode;
            return r;
        }
        r = sc(nr, a[0], a[1], a[2], a[3], a[4], a[5]);
    }
    return r;
}

// Whether a stat has a mode that lent_shown() has to look at
static int lent_asks(i64 nr, const i64 *a) {
    u32 mode = nr == NR_STATX ? ((const u16 *)a[4])[14] : lent_mode_of((const u64 *)(nr == NR_FSTAT ? a[1] : a[2]));
    return (mode & lent_mark(mode)) != 0;
}

// hook/lend.c lent_chmod_marked(): 1 when nothing is kept, and the call is made as any other
static i64 lent_chmod_marked(i64 notes, char *text, i64 dirfd, const char *path, u32 mode, i64 flags) {
    i64 fd = lent_open(dirfd, path, flags), r = 1;
    u64 *sb = LENT_SB(text, 0), *then = LENT_SB(text, 1), *at = LENT_SB(text, 2);
    char link[40];
    // fchmod() of an O_PATH descriptor is the kernel's to refuse
    if (!path) {
        i64 had = sc(NR_FCNTL, dirfd, 3 /* F_GETFL */, 0, 0, 0, 0);
        if (had >= 0 && (had & O_PATH_)) return r;
    }
    if (fd < 0 && lent_exhausted(fd)) return fd;
    if (fd < 0 || sc(NR_FSTAT, fd, (i64)sb, 0, 0, 0, 0) != 0 || !(mode & lent_mark(lent_mode_of(sb)))) {
        lent_close(fd, dirfd);
        return r;
    }
    for (int i = 0; i < 16; i++) then[i] = sb[i];
    ((u32 *)then)[4] = (lent_mode_of(sb) & S_IFMT_) | mode;
    u32 was = 0, given = 0;
    int kept = lent_kept(fd, &was, &given), noted = lent_noted(notes, text, then, &was, 0);
    if (noted || kept < 0 || (kept == 1 && given == mode)) {
        lent_link(link, fd);
        u64 n = lent_put(text, sb[0], 10);
        text[n++] = ' ';
        n += lent_put(text + n, sb[1], 10);
        for (int i = 0; i < 2; i++) {
            text[n++] = ' ';
            n += lent_put(text + n, mode, 8);
        }
        text[n++] = ' ';
        i64 l = sc(NR_READLINKAT, AT_FDCWD, (i64)link, (i64)(text + n), 4095, 0, 0);
        for (i64 i = 0; i < l; i++)
            if (text[n + (u64)i] == '\n') l = 0;
        r = -E_NOSPC;
        if (sc(NR_FSTAT, notes, (i64)at, 0, 0, 0, 0) == 0) {
            if (l > 0 && at[6] + n + (u64)l + 1 < LENT_TEXT) n += (u64)l;
            text[n++] = '\n';
            if (at[6] + n < LENT_TEXT && sc(NR_PWRITE64, notes, (i64)text, (i64)n, (i64)at[6], 0, 0) == (i64)n) {
                lent_noted(notes, text, then, &was, (i64)at[6]);
                r = sc(NR_FCHMODAT, AT_FDCWD, (i64)link, mode, 0, 0, 0);
            }
            i64 gone = r == 0 ? sc(NR_REMOVEXATTR, (i64)link, (i64)k_lent_xattr, 0, 0, 0, 0) : 0;
            if (gone == 0 || gone == -E_NODATA) sc(NR_FTRUNCATE, notes, (i64)at[6], 0, 0, 0, 0);
        }
    }
    lent_close(fd, dirfd);
    return r;
}

static i64 lent_chmod(const struct gosys_hdr *h, char *text, i64 nr, const i64 *a) {
    u32 mode = (u32)(nr == NR_FCHMOD ? a[1] : a[2]) & 07777u;
    i64 flags = nr == NR_FCHMODAT2 ? a[3] : 0, r = 1;
    const char *path = nr == NR_FCHMOD ? 0 : (const char *)a[1];
    int marked = (mode & (S_ISUID_ | S_ISVTX_)) != 0;
    i64 notes = lent_lock(h, text, marked ? 2 /* LOCK_EX */ : 1 /* LOCK_SH */);
    if (lent_exhausted(notes)) return notes;
    int whole = nr == NR_FCHMOD || (path && (path[0] || (flags & AT_EMPTY_PATH_)));
    if (marked && notes >= 0 && whole && !(flags & ~(i64)(AT_SYMLINK_NOFOLLOW_ | AT_EMPTY_PATH_)))
        r = lent_chmod_marked(notes, text, a[0], path, mode, flags);
    if (r == 1) r = sc(nr, a[0], a[1], a[2], a[3], a[4], a[5]);
    lent_unlock(notes);
    return r;
}

// Rewrites the path arguments `i1` and `i2` (an index into a[], -1: none) that are absolute, makes
// the call, and shows the program the paths it expects in what the call returns.
static i64 with_paths(const struct gosys_hdr *h, u32 *held, i64 nr, i64 *a, int i1, int i2) {
    char *slot = take_slot(h, held);
    // the program runs from a patched copy: its own path is the one it was started by
    if (nr == NR_READLINKAT && h->exe_len && h->exe_len < GOSYS_PATH_MAX && self_exe_link((const char *)a[1])) {
        if (a[3] <= 0) return -E_INVAL;
        char *out = slot + SLOT_PATH_A;
        mcopy(out, h->exe, h->exe_len);
        i64 n = unmap_prefix(h, out, (i64)h->exe_len, 0);
        if ((u64)n > (u64)a[3]) n = a[3];
        mcopy((char *)a[2], out, (u64)n);
        return n;
    }
    int proc_link = 0;
    int idx[2] = { i1, i2 };
    for (int k = 0; k < 2; k++) {
        int i = idx[k];
        if (i < 0) continue;
        const char *p = (const char *)a[i];
        if (!p || p[0] != '/') continue;
        if (nr == NR_READLINKAT && k == 0 && pre(p, "/proc", 5)) proc_link = 1;
        a[i] = (i64)rw_path(h, p, slot + (k ? SLOT_PATH_B : SLOT_PATH_A), SLOT_PATH_CAP);
    }
    i64 r = nr == NR_FCHMODAT || nr == NR_FCHMODAT2 ? lent_chmod(h, slot + SLOT_ENV, nr, a) : sc(nr, a[0], a[1], a[2], a[3], a[4], a[5]);
    if (r == 0 && (nr == NR_NEWFSTATAT || nr == NR_STATX) && lent_asks(nr, a)) r = lent_shown(h, slot + SLOT_ENV, nr, a, r);
    if (proc_link && r > 0) r = unmap_prefix(h, (char *)a[2], r, 0);
    return r;
}

// The calls that need more than the program's stack is sure to have, on the slot's (see cxgo_entry)
static i64 handle(const struct gosys_hdr *h, u32 *held, i64 nr, i64 *a) {
    const i64 a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3], a4 = a[4], a5 = a[5];
    switch (nr) {
    case NR_OPENAT: case NR_FACCESSAT: case NR_FACCESSAT2: case NR_FCHMODAT: case NR_FCHMODAT2:
    case NR_FCHOWNAT: case NR_NEWFSTATAT: case NR_STATX: case NR_READLINKAT: case NR_MKDIRAT:
    case NR_MKNODAT: case NR_UNLINKAT: case NR_UTIMENSAT: case NR_OPENAT2: case NR_NAME_TO_HANDLE_AT:
    case NR_INOTIFY_ADD_WATCH:
        return with_paths(h, held, nr, a, 1, -1);
    case NR_CHDIR: case NR_CHROOT: case NR_STATFS: case NR_TRUNCATE: case NR_SETXATTR:
    case NR_LSETXATTR: case NR_GETXATTR: case NR_LGETXATTR: case NR_LISTXATTR: case NR_LLISTXATTR:
    case NR_REMOVEXATTR: case NR_LREMOVEXATTR:
        return with_paths(h, held, nr, a, 0, -1);
    case NR_RENAMEAT: case NR_RENAMEAT2: case NR_LINKAT:
        return with_paths(h, held, nr, a, 1, 3);
    case NR_SYMLINKAT: // the target is data, only the link is a path
        return with_paths(h, held, nr, a, 2, -1);
    case NR_FSTAT: {
        i64 r = sc(nr, a0, a1, 0, 0, 0, 0);
        if (r == 0 && lent_asks(nr, a)) r = lent_shown(h, take_slot(h, held) + SLOT_ENV, nr, a, r);
        return r;
    }
    case NR_FCHMOD:
        return lent_chmod(h, take_slot(h, held) + SLOT_ENV, nr, a);
    case NR_GETCWD: {
        i64 r = sc(nr, a0, a1, 0, 0, 0, 0);
        return r > 0 ? unmap_prefix(h, (char *)a0, r, 1) : r;
    }
    case NR_BIND: case NR_CONNECT:
        return with_sockaddr(h, held, nr, a0, a1, a2);
    case NR_EXECVE: {
        // Counted while it is on its way: when it works it does not return (see execs_on_their_way)
        u32 *count = execs_on_their_way(h);
        __atomic_fetch_add(count, 1, __ATOMIC_RELAXED);
        i64 r = with_execve(h, held, a0, a1, a2);
        count_down(count); // it did return: it failed, and with_slot gives its slot back
        return r;
    }
    default:
        return sc(nr, a0, a1, a2, a3, a4, a5);
    }
}

struct on_slot {
    const struct gosys_hdr *h;
    i64 nr, a[6];
    u32 held;
};

__attribute__((noinline)) static i64 handle_on_slot(struct on_slot *c) { return handle(c->h, &c->held, c->nr, c->a); }

// Go calls Syscall6 with no more than some hundred bytes of stack to be sure of (its nosplit limit is 800, callers
// included), and what is below may be another's: only a small part runs there. The signals have their own stack.
__attribute__((noinline)) static i64 with_slot(const struct gosys_hdr *h, i64 nr, i64 a0, i64 a1, i64 a2, i64 a3, i64 a4, i64 a5) {
    u32 held;
    char *end = take_slot(h, &held) + SLOT_STACK_END;
    struct on_slot *c = (struct on_slot *)(end - 128);
    _Static_assert(sizeof(*c) <= 128, "the arguments fit");
    c->h = h;
    c->nr = nr;
    c->a[0] = a0; c->a[1] = a1; c->a[2] = a2; c->a[3] = a3; c->a[4] = a4; c->a[5] = a5;
    c->held = held;
    register i64 x0 __asm__("x0") = (i64)c;
    register i64 x1 __asm__("x1") = (i64)handle_on_slot;
    __asm__ volatile("mov x19, sp\n\tmov sp, x0\n\tblr x1\n\tmov sp, x19"
                     : "+r"(x0), "+r"(x1)
                     :
                     : "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17",
                       "x19", "x30", "memory", "cc");
    put_slot(h, held);
    return x0;
}

static i64 dispatch(const struct gosys_hdr *h, i64 nr, i64 a0, i64 a1, i64 a2, i64 a3, i64 a4, i64 a5) {
    switch (nr) {
    case NR_OPENAT: case NR_FACCESSAT: case NR_FACCESSAT2: case NR_FCHMODAT: case NR_FCHMODAT2:
    case NR_FCHOWNAT: case NR_NEWFSTATAT: case NR_STATX: case NR_READLINKAT: case NR_MKDIRAT:
    case NR_MKNODAT: case NR_UNLINKAT: case NR_UTIMENSAT: case NR_OPENAT2: case NR_NAME_TO_HANDLE_AT:
    case NR_INOTIFY_ADD_WATCH: case NR_CHDIR: case NR_CHROOT: case NR_STATFS: case NR_TRUNCATE:
    case NR_SETXATTR: case NR_LSETXATTR: case NR_GETXATTR: case NR_LGETXATTR: case NR_LISTXATTR:
    case NR_LLISTXATTR: case NR_REMOVEXATTR: case NR_LREMOVEXATTR: case NR_RENAMEAT: case NR_RENAMEAT2:
    case NR_LINKAT: case NR_SYMLINKAT: case NR_GETCWD: case NR_BIND: case NR_CONNECT: case NR_EXECVE: case NR_FSTAT:
    case NR_FCHMOD:
        // The calls that carry paths: not mapped where the rootfs is not in its own place (above)
        if (!rewriting(h)) break;
        return with_slot(h, nr, a0, a1, a2, a3, a4, a5);
    case NR_GETUID: case NR_GETEUID: case NR_GETGID: case NR_GETEGID: case NR_SETUID: case NR_SETGID:
    case NR_SETREUID: case NR_SETREGID: case NR_SETRESUID: case NR_SETRESGID: case NR_SETGROUPS:
        if (!rewriting(h)) break;
        return 0;
    case NR_GETRESUID: case NR_GETRESGID: {
        if (!rewriting(h)) break;
        i64 r = sc(nr, a0, a1, a2, 0, 0, 0);
        if (r == 0) *(u32 *)a0 = *(u32 *)a1 = *(u32 *)a2 = 0;
        return r;
    }
    default:
        break;
    }
    return sc(nr, a0, a1, a2, a3, a4, a5);
}

__attribute__((section(".text.cxgo_entry"), used, noinline))
i64 cxgo_entry(i64 a0, i64 a1, i64 a2, i64 a3, i64 a4, i64 a5, i64 unused, i64 nr) {
    (void)unused;
    const struct gosys_hdr *h = hdr();
    reclaim_left_slots(h);
    return dispatch(h, nr, a0, a1, a2, a3, a4, a5);
}
