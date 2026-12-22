// The code a copy of a static program that is not Go's is given (hook/static_programs.c): gosys.c for calls
// made anywhere in the program, on any stack and by any thread, signal handler or vfork child.

#define GOSYS_STATIC 1
#include "gosys.c"

#define E_NOMEM 12
#define E_NOEXEC 8
#define NR_TKILL 130

// ---- Starting programs -------------------------------------------------------------------
// The arguments of an execve() are in the memory of the caller, which a vfork child shares with its parent and
// never gives back when it starts a program. They are kept in a list: the parent takes them out when the call
// that made the child returns (forget_child), and others whose thread is gone go with them.

struct exec_memory {
    struct exec_memory *next;
    u64 size;
    u32 owner, done;
};

static struct exec_memory **exec_list(const struct gosys_hdr *h) {
    return (struct exec_memory **)((char *)h + h->scratch_rel + 16);
}

static void exec_keep(struct exec_memory **list, struct exec_memory *m) {
    struct exec_memory *head = __atomic_load_n(list, __ATOMIC_RELAXED);
    do m->next = head; while (!__atomic_compare_exchange_n(list, &head, m, 0, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}

static void exec_forget(const struct gosys_hdr *h, u32 child) {
    struct exec_memory **list = exec_list(h);
    if (!__atomic_load_n(list, __ATOMIC_RELAXED)) return;
    struct exec_memory *m = __atomic_exchange_n(list, 0, __ATOMIC_ACQUIRE), *next;
    for (; m; m = next) {
        next = m->next;
        if (m->owner == child || __atomic_load_n(&m->done, __ATOMIC_ACQUIRE) || sc(NR_TKILL, m->owner, 0, 0, 0, 0, 0) == -3 /* ESRCH */)
            sc(NR_MUNMAP, (i64)m, (i64)m->size, 0, 0, 0, 0);
        else
            exec_keep(list, m);
    }
}

static u64 count(char *const *v) {
    u64 n = 0;
    while (v && v[n]) n++;
    return n;
}

static int is_own_loader(const char *path) {
    u64 n = slen(path);
    return n > 13 && same_str(path + n - 13, "/libddexec.so");
}

// What the kernel would refuse the file for, or 0: bash gives no error to the caller
static i64 exec_refused(const char *p) {
    i64 r = sc(NR_FACCESSAT, AT_FDCWD, (i64)p, 1 /* X_OK */, 0, 0, 0);
    if (r < 0) return r;
    u64 sb[16];
    r = sc(NR_NEWFSTATAT, AT_FDCWD, (i64)p, (i64)sb, 0, 0, 0);
    if (r < 0) return r;
    if ((((u32 *)sb)[4] & S_IFMT_) != S_IFREG_) return -E_ACCES;
    i64 fd = sc(NR_OPENAT, AT_FDCWD, (i64)p, O_CLOEXEC_, 0, 0, 0);
    if (fd < 0) return 0;
    char magic[4] = { 0 };
    sc(NR_READ, fd, (i64)magic, 4, 0, 0, 0);
    sc(NR_CLOSE, fd, 0, 0, 0, 0, 0);
    return (magic[0] == '#' && magic[1] == '!') || (magic[0] == 0x7f && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F') ? 0 : -E_NOEXEC;
}

static char *put_str(char *out, const char *s) {
    u64 n = slen(s);
    mcopy(out, s, n + 1);
    return out + n;
}

#define EXEC_PATHS 5u  // the program, its place in the rootfs, the loader, and two variables with a path each
#define EXEC_VAR (4096u + 32u)

static i64 start_program(const struct gosys_hdr *h, char *mem, const char *path, char *const *argv, char *const *envp, u64 argc, u64 envc) {
    char *own = mem, *place = mem + EXEC_VAR, *loader = mem + 2 * EXEC_VAR, *root_var = mem + 3 * EXEC_VAR, *loader_var = mem + 4 * EXEC_VAR;
    char **v = (char **)(mem + EXEC_PATHS * EXEC_VAR), **e = v + argc + 16;
    char *path_var = (char *)(e + envc + 4);
    static const char android_path[] = "PATH=/system/bin:/system/xbin:/sbin:/vendor/bin";

    if (names_own_exe(path) && own_target(own) > 0) path = own;
    const char *p = path;
    if (path[0] == '/') {
        p = rw_path(h, path, place, 4096);
    } else if (slen(path) < 4094) {
        // bash looks in PATH for a name without a folder
        put_str(put_str(place, "./"), path);
        p = path = place;
    }
    u64 n = 0, k = 0;
    if (path[0] == '/' && !in_root(h, p)) {
        int has_path = 0;
        // Android's own, with the environment it expects (exec_host)
        for (u64 i = 0; i < envc; i++) {
            const char *s = envp[i];
            if (after(s, "LD_PRELOAD=") || after(s, "LD_LIBRARY_PATH=") || after(s, "GLIBC_TUNABLES=")) continue;
            const char *dirs = after(s, "PATH=");
            if (dirs) {
                put_str(put_str(put_str(path_var, android_path), ":"), dirs);
                has_path = 1;
            }
            e[k++] = dirs ? path_var : (char *)s;
        }
        if (!has_path) e[k++] = (char *)android_path;
        return sc(NR_EXECVE, (i64)p, (i64)argv, (i64)e, 0, 0, 0);
    }
    if (!h->ldso_len || !h->runner_len) return sc(NR_EXECVE, (i64)p, (i64)argv, (i64)envp, 0, 0, 0);
    i64 r = exec_refused(p);
    if (r < 0) return r;

    int has_root = 0, has_loader = 0;
    for (u64 i = 0; i < envc; i++) {
        e[k++] = envp[i];
        if (after(envp[i], "DDNATV_ROOT=")) has_root = 1;
        if (after(envp[i], "DDNATV_EXEC=")) has_loader = 1;
    }
    // an app may not start its own files: libddexec.so, which this program was started by, does
    r = sc(NR_READLINKAT, AT_FDCWD, (i64)"/proc/self/exe", (i64)loader, 4095, 0, 0);
    int loaded = r > 0 && (loader[r] = '\0', is_own_loader(loader));
    if (!has_root) {
        put_str(put_str(root_var, "DDNATV_ROOT="), h->root);
        e[k++] = root_var;
    }
    if (loaded && !has_loader) {
        put_str(put_str(loader_var, "DDNATV_EXEC="), loader);
        e[k++] = loader_var;
    }
    if (loaded) {
        v[n++] = loader;
        v[n++] = (char *)h->ldso;
    }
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
        v[n++] = (char *)"exec -a \"$0\" -- \"$@\"";
        v[n++] = argc && argv[0] ? argv[0] : (char *)path;
    } else {
        v[n++] = (char *)"--";
    }
    v[n++] = (char *)(path[0] == '/' && ddnatv_root_alias_suffix(path, h->root) ? p : path);
    for (u64 i = 1; i < argc; i++) v[n++] = argv[i];
    return sc(NR_EXECVE, loaded ? (i64)loader : (i64)h->ldso, (i64)v, (i64)e, 0, 0, 0);
}

static i64 static_execve(const struct gosys_hdr *h, i64 dirfd, i64 path, i64 argv, i64 envp, i64 flags) {
    char *const *av = (char *const *)argv, *const *ev = (char *const *)envp;
    const char *p = (const char *)path;
    // a file named by a descriptor is the kernel's to start
    if (!p || !p[0] || (p[0] != '/' && dirfd != AT_FDCWD) || flags)
        return flags || dirfd != AT_FDCWD ? sc(NR_EXECVEAT, dirfd, path, argv, envp, flags, 0) : sc(NR_EXECVE, path, argv, envp, 0, 0, 0);
    u64 argc = count(av), envc = count(ev), longest = 0;
    for (u64 i = 0; i < envc; i++)
        if (after(ev[i], "PATH=") && slen(ev[i]) > longest) longest = slen(ev[i]);
    u64 size = sizeof(struct exec_memory) + EXEC_PATHS * EXEC_VAR + (argc + 16 + envc + 4) * 8 + longest + 64;
    struct exec_memory *m = (struct exec_memory *)map_memory(size);
    if (!m) return -E_NOMEM;
    m->size = size;
    m->owner = (u32)sc(NR_GETTID, 0, 0, 0, 0, 0, 0);
    exec_keep(exec_list(h), m);
    i64 r = start_program(h, (char *)(m + 1), p, av, ev, argc, envc);
    __atomic_store_n(&m->done, 1, __ATOMIC_RELEASE);
    exec_forget(h, 0);
    return r;
}

// ---- A dynamic linker the program loads itself --------------------------------------------
// Some starters (sharun's) start a program without an execve(): they map its ld.so and jump to it. No hook
// is loaded that way. The first instructions of the ld.so are replaced where it is mapped, and start it with an
// execve() when they are run.

#define NR_MPROTECT 226
#define NR_MREMAP 216
#define PROT_RW 3
#define PROT_RX 5

struct loaded {
    char path[4096];
    char *entry, *pages;
    u64 size;
    char code[32];  // what is at the entry
};

__asm__(
    ".pushsection .text.loaded, \"ax\"\n"
    ".hidden loaded_stub\nloaded_stub:\n"  // its two last words are filled in
    "  ldr x16, . + 16\n"
    "  ldr x17, . + 20\n"
    "  br x17\n"
    "  nop\n"
    ".hidden loaded_entry\nloaded_entry:\n"
    "  hint #34\n"
    "  mov x0, sp\n"
    "  mov x1, x16\n"
    "  mov x19, sp\n"
    "  bl loaded_start\n"
    "  mov sp, x19\n"
    "  mov x16, x0\n"
    "  mov x0, #0\n"
    "  br x16\n"
    ".popsection\n");
extern const char loaded_stub[] __attribute__((visibility("hidden"))), loaded_entry[] __attribute__((visibility("hidden")));

static void code_changed(char *p, u64 n) {
    char *end = p + n;
    for (char *c = (char *)((u64)p & ~15ull); c < end; c += 16) __asm__ volatile("dc cvau, %0" : : "r"(c));
    __asm__ volatile("dsb ish");
    for (char *c = (char *)((u64)p & ~15ull); c < end; c += 16) __asm__ volatile("ic ivau, %0" : : "r"(c));
    __asm__ volatile("dsb ish\n\tisb");
}

static int names_ld_so(const char *path) {
    const char *base = path;
    for (const char *p = path; *p; p++)
        if (*p == '/') base = p + 1;
    if (after(base, "ld-linux") || after(base, "ld-musl-")) return 1;
    u64 n = slen(base);  // ld-2.31.so
    return after(base, "ld-") && base[3] >= '0' && base[3] <= '9' && n > 6 && same_str(base + n - 3, ".so");
}

static u64 page_size(void) {
    u64 aux[2], size = 0;
    i64 fd = sc(NR_OPENAT, AT_FDCWD, (i64)"/proc/self/auxv", O_CLOEXEC_, 0, 0, 0);
    if (fd < 0) return 0;
    while (sc(NR_READ, fd, (i64)aux, sizeof(aux), 0, 0, 0) == sizeof(aux) && aux[0])
        if (aux[0] == 6 /* AT_PAGESZ */) size = aux[1];
    sc(NR_CLOSE, fd, 0, 0, 0, 0, 0);
    return size;
}

// Where in the file the entry of the ELF `fd` is, or -1 when it is not one that starts by itself
static i64 entry_offset(i64 fd) {
    u64 eh[8], ph[7];
    if (sc(NR_PREAD64, fd, (i64)eh, 64, 0, 0, 0) != 64 || (u32)eh[0] != 0x464c457fu || ((u32 *)eh)[4] != (3u | 183u << 16) /* ET_DYN, AArch64 */) return -1;
    u64 entry = eh[3], n = ((u16 *)eh)[28];
    i64 at = -1;
    for (u64 i = 0; i < n; i++) {
        if (sc(NR_PREAD64, fd, (i64)ph, 56, (i64)(eh[4] + i * 56), 0, 0) != 56 || (u32)ph[0] == 3 /* PT_INTERP */) return -1;
        if ((u32)ph[0] == 1 /* PT_LOAD */ && entry >= ph[2] && entry - ph[2] + 32 <= ph[4]) at = (i64)(entry - ph[2] + ph[1]);
    }
    return entry ? at : -1;
}

// After an mmap() of executable code from the file `fd`, at `map`
static void ld_so_mapped(char *map, u64 len, i64 prot, i64 fd, u64 offset) {
    struct loaded *l = (struct loaded *)map_memory(sizeof(*l));
    if (!l) return;
    char link[32], *copy = 0;
    fd_link(link, (u32)fd);
    i64 n = sc(NR_READLINKAT, AT_FDCWD, (i64)link, (i64)l->path, sizeof(l->path) - 1, 0, 0);
    i64 at = n > 0 && l->path[0] == '/' && names_ld_so(l->path) ? entry_offset(fd) : -1;
    u64 page = at >= (i64)offset && (u64)at + 32 <= offset + len ? page_size() : 0;
    if (page) {
        u64 from = (u64)at & ~(page - 1), code = (u64)at - from;
        l->size = (code + 32 + page - 1) & ~(page - 1);
        l->pages = map + (from - offset);
        l->entry = l->pages + code;
        copy = (char *)map_memory(l->size);
        if (copy && sc(NR_PREAD64, fd, (i64)copy, (i64)l->size, (i64)from, 0, 0) >= (i64)(code + 32)) {
            mcopy(l->code, copy + code, 32);
            mcopy(copy + code, loaded_stub, 16);
            *(u64 *)(copy + code + 16) = (u64)l;
            *(u64 *)(copy + code + 24) = (u64)loaded_entry;
            if (sc(NR_MPROTECT, (i64)copy, (i64)l->size, prot, 0, 0, 0) == 0 &&
                sc(NR_MREMAP, (i64)copy, (i64)l->size, (i64)l->size, 3 /* MREMAP_MAYMOVE | MREMAP_FIXED */, (i64)l->pages, 0) == (i64)l->pages) {
                code_changed(l->entry, 32);
                return;
            }
        }
        if (copy) sc(NR_MUNMAP, (i64)copy, (i64)l->size, 0, 0, 0, 0);
    }
    sc(NR_MUNMAP, (i64)l, sizeof(*l), 0, 0, 0, 0);
}

// The ld.so runs, with the stack the kernel would have made. Returns where it goes on when it cannot be started.
__attribute__((used)) char *loaded_start(u64 *sp, struct loaded *l) {
    char *const *argv = (char *const *)(sp + 1), *const *envp = argv + sp[0] + 1;
    const char *path = l->path;
    const u64 *aux = (const u64 *)(envp + count(envp) + 1);
    u64 entry = 0, name = 0;
    for (; aux[0]; aux += 2) {
        if (aux[0] == 9 /* AT_ENTRY */) entry = aux[1];
        if (aux[0] == 31 /* AT_EXECFN */) name = aux[1];
    }
    // it was mapped for a program that is mapped too
    if (entry && entry != (u64)l->entry) path = (const char *)name;
    if (path) static_execve(hdr(), AT_FDCWD, (i64)path, (i64)argv, (i64)envp, 0);
    if (sc(NR_MPROTECT, (i64)l->pages, (i64)l->size, PROT_RW, 0, 0, 0) != 0) sc(94 /* exit_group */, 127, 0, 0, 0, 0, 0);
    mcopy(l->entry, l->code, 32);
    sc(NR_MPROTECT, (i64)l->pages, (i64)l->size, PROT_RX, 0, 0, 0);
    code_changed(l->entry, 32);
    return l->entry;
}

static i64 static_mmap(const i64 *a) {
    i64 r = sc(NR_MMAP, a[0], a[1], a[2], a[3], a[4], a[5]);
    if (r > 0 || r < -4095) ld_so_mapped((char *)r, (u64)a[1], a[2], (u32)a[4], (u64)a[5]);
    return r;
}

// ---- The entry ---------------------------------------------------------------------------

struct regs {
    u64 x[19];
    u64 nzcv, lr, pad;
};
_Static_assert(sizeof(struct regs) == 176, "the entry's frame");

struct answer {
    i64 r;     // x0
    i64 done;  // 0: the call is still to be made, where the program makes it
};

// In place of a "svc #0": every register but x0 is kept, as by the kernel, and x29, which the thunk has kept and
// says with it what is asked (STATIC_*)
__asm__(
    ".pushsection .text.static_entry, \"ax\"\n"
    ".globl static_entry\n.hidden static_entry\n"
    "static_entry:\n"
    "  hint #34\n"  // bti c: the program's code may be guarded
    "  sub sp, sp, #176\n"
    "  stp x0, x1, [sp]\n"
    "  stp x2, x3, [sp, #16]\n"
    "  stp x4, x5, [sp, #32]\n"
    "  stp x6, x7, [sp, #48]\n"
    "  stp x8, x9, [sp, #64]\n"
    "  stp x10, x11, [sp, #80]\n"
    "  stp x12, x13, [sp, #96]\n"
    "  stp x14, x15, [sp, #112]\n"
    "  stp x16, x17, [sp, #128]\n"
    "  mrs x9, nzcv\n"
    "  stp x18, x9, [sp, #144]\n"
    "  str x30, [sp, #160]\n"
    "  mov x0, sp\n"
    "  mov x1, x29\n"
    "  bl static_call\n"
    "  mov x29, x1\n"
    "  ldp x18, x9, [sp, #144]\n"
    "  msr nzcv, x9\n"
    "  ldr x30, [sp, #160]\n"
    "  ldp x16, x17, [sp, #128]\n"
    "  ldp x14, x15, [sp, #112]\n"
    "  ldp x12, x13, [sp, #96]\n"
    "  ldp x10, x11, [sp, #80]\n"
    "  ldp x8, x9, [sp, #64]\n"
    "  ldp x6, x7, [sp, #48]\n"
    "  ldp x4, x5, [sp, #32]\n"
    "  ldp x2, x3, [sp, #16]\n"
    "  ldr x1, [sp, #8]\n"
    "  add sp, sp, #176\n"
    "  ret\n"
    ".popsection\n");

// Whether the call is made here. One that is not stays where the program makes it, where musl can cancel a
// thread that waits in it.
static int served(const struct gosys_hdr *h, i64 nr, const i64 *a) {
    if (nr == NR_READLINKAT) return 1;
    if (!rewriting(h)) return 0;
    struct ph_state *st = ph(h);
    u32 folders = __atomic_load_n(&st->known, __ATOMIC_ACQUIRE);
    switch (nr) {
    case NR_OPENAT:
        return folders != 1 || (a[1] && *(const char *)a[1] == '/');
    case NR_BIND: case NR_CONNECT:
        return a[1] && a[2] > 2 && *(const u16 *)a[1] == 1 /* AF_UNIX */;
    case NR_CLOSE: case NR_DUP: case NR_DUP3: case NR_FCHDIR: case NR_GETDENTS64:
        return folders != 1;
    case NR_MMAP:
        return (a[2] & 4 /* PROT_EXEC */) && !(a[3] & 0x21 /* MAP_SHARED | MAP_ANONYMOUS */) && (int)a[4] >= 0;
    case NR_FCNTL:
        return folders != 1 && (a[1] == 0 /* F_DUPFD */ || a[1] == 1030 /* F_DUPFD_CLOEXEC */);
    case NR_FACCESSAT: case NR_FACCESSAT2: case NR_FCHMODAT: case NR_FCHMODAT2: case NR_FCHOWNAT:
    case NR_NEWFSTATAT: case NR_STATX: case NR_MKDIRAT: case NR_MKNODAT: case NR_UNLINKAT: case NR_UTIMENSAT:
    case NR_OPENAT2: case NR_NAME_TO_HANDLE_AT: case NR_INOTIFY_ADD_WATCH: case NR_CHDIR: case NR_CHROOT:
    case NR_STATFS: case NR_TRUNCATE: case NR_SETXATTR: case NR_LSETXATTR: case NR_GETXATTR: case NR_LGETXATTR:
    case NR_LISTXATTR: case NR_LLISTXATTR: case NR_REMOVEXATTR: case NR_LREMOVEXATTR: case NR_RENAMEAT:
    case NR_RENAMEAT2: case NR_LINKAT: case NR_SYMLINKAT: case NR_GETCWD: case NR_EXECVE: case NR_EXECVEAT:
    case NR_FSTAT: case NR_FCHMOD:
        return 1;
    default:
        return 0;
    }
}

__attribute__((used)) struct answer static_call(struct regs *regs, i64 asked) {
    const struct gosys_hdr *h = hdr();
    i64 nr = (i64)regs->x[8], r0 = (i64)regs->x[0];
    const u64 *from = regs->x;
    if (asked == STATIC_FORGET) {
        exec_forget(h, (u32)r0);
        return (struct answer){ r0, 1 };
    }
    if (asked == STATIC_CANCEL_MUSL || asked == STATIC_CANCEL_GLIBC) {
        nr = (i64)regs->x[1];
        from = regs->x + 2;
        int cancelled = *(volatile int *)r0;
        if (asked == STATIC_CANCEL_MUSL ? cancelled : cancelled & 8 /* CANCELED_BITMASK */) return (struct answer){ r0, 0 };
    }
    i64 a[6];
    for (int i = 0; i < 6; i++) a[i] = (i64)from[i];
    if (!served(h, nr, a)) {
        if (asked != STATIC_CALL) return (struct answer){ r0, 0 };
        return (struct answer){ sc(nr, a[0], a[1], a[2], a[3], a[4], a[5]), 1 };
    }
    if (nr == NR_MMAP) return (struct answer){ static_mmap(a), 1 };
    return (struct answer){ dispatch(h, nr, a[0], a[1], a[2], a[3], a[4], a[5]), 1 };
}
