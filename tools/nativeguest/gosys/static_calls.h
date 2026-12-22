// The parts of static.c that gosys.c calls: the memory of a call, and the program's own path

typedef u64 slot_t;  // the slot's address
#define NO_SLOT_MEMORY 0ull
#define SLOT_OWN 32768u  // the program's own path, after what gosys.c uses of a slot but its stack
#define STATIC_SLOT_SIZE (SLOT_OWN + 4096u)
#define NR_MUNMAP 215

static i64 unmap_prefix(const struct gosys_hdr *h, char *buf, i64 n, int nul);

static i64 map_memory(u64 size) {
    i64 r = sc(NR_MMAP, 0, (i64)size, 3 /* PROT_READ | PROT_WRITE */, 0x22 /* MAP_PRIVATE | MAP_ANONYMOUS */, -1, 0);
    return r < 0 && r > -4096 ? 0 : r;
}

// Mapped for each call: nothing tells a signal handler's call from the one it interrupts
static char *take_slot(const struct gosys_hdr *h, slot_t *held) {
    (void)h;
    return (char *)*held;
}

// Written by the hook after the code
struct own_path {
    u64 copy_len;
    char paths[];  // the copy's path as the kernel names it, then that of the link that holds the program's
};
extern const struct own_path own_path_data __attribute__((visibility("hidden")));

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

// Whether `path` is the exe link of this process, or of a thread of it
static int names_own_exe(const char *path) {
    const char *p = path ? after(path, "/proc/") : 0, *q;
    if (!p) return 0;
    if ((q = after(p, "self/")) || (q = after(p, "thread-self/"))) {
        p = q;
    } else {
        q = after_number(p);
        if (!q || *q != '/' || q - p > 10) return 0;
        char task[32];
        mcopy(task, "/proc/self/task/", 16);
        mcopy(task + 16, p, (u64)(q - p));
        task[16 + (q - p)] = '\0';
        if (sc(NR_FACCESSAT, AT_FDCWD, (i64)task, 0, 0, 0, 0) != 0) return 0;
        p = q + 1;
    }
    if ((q = after(p, "task/")) && (q = after_number(q)) && *q == '/') p = q + 1;
    p = after(p, "exe");
    return p && !*p;
}

static void fd_link(char *out, u32 fd) {
    char digits[12];
    int n = 0;
    do digits[n++] = (char)('0' + fd % 10); while (fd /= 10);
    mcopy(out, "/proc/self/fd/", 14);
    out += 14;
    while (n) *out++ = digits[--n];
    *out = '\0';
}

// The same for a link the kernel has answered for, however it was named
static int asks_for_own_exe(i64 dirfd, const char *path) {
    if (names_own_exe(path)) return 1;
    u64 len = slen(path);
    i64 link = dirfd;
    if (len) {
        if (len < 3 || !after(path + len - 3, "exe") || (len > 3 && path[len - 4] != '/')) return 0;
        link = sc(NR_OPENAT, dirfd, (i64)path, 010000000 | 0100000 | 02000000 /* O_PATH | O_NOFOLLOW | O_CLOEXEC */, 0, 0, 0);
    }
    if ((int)link < 0) return 0;
    char fd[32], name[128];
    fd_link(fd, (u32)link);
    i64 got = sc(NR_READLINKAT, AT_FDCWD, (i64)fd, (i64)name, sizeof(name) - 1, 0, 0);
    if (len) sc(NR_CLOSE, link, 0, 0, 0, 0, 0);
    if (got <= 0) return 0;
    name[got] = '\0';
    return names_own_exe(name);
}

static const char *own_path_link(void) { return own_path_data.paths + own_path_data.copy_len + 1; }

// The program's own path, at `out` (4096 bytes); its length, or not more than 0
static i64 own_target(char *out) {
    i64 n = sc(NR_READLINKAT, AT_FDCWD, (i64)own_path_link(), (i64)out, 4095, 0, 0);
    if (n > 0) out[n] = '\0';
    return n;
}

#define OWN_LINK_NOT (-4096)  // no call's result

// readlinkat() of the program's own link, for which the kernel's answer is the copy or libddexec.so. The call
// is made on a link that holds the program's path, so the kernel answers it (sizes, faults, errors).
static i64 own_link(const struct gosys_hdr *h, char *slot, const i64 *a) {
    const struct own_path *own = &own_path_data;
    const char *path = (const char *)a[1];
    char *answer = slot;
    i64 len = (i64)own->copy_len, n = sc(NR_READLINKAT, a[0], (i64)path, (i64)answer, 8191, 0, 0);
    if (n <= 0) return OWN_LINK_NOT;
    answer[n] = '\0';
    const char *rest = n >= len ? after(answer, own->paths) : 0;
    if (!(rest && (!*rest || same_str(rest, " (deleted)"))) && !asks_for_own_exe(a[0], path)) return OWN_LINK_NOT;
    n = sc(NR_READLINKAT, AT_FDCWD, (i64)own_path_link(), a[2], a[3], 0, 0);
    if (n == -2 /* ENOENT */) return OWN_LINK_NOT;
    if (n <= 0 || !rewriting(h)) return n;
    // as the program knows it, which is never longer
    i64 whole = own_target(slot + SLOT_OWN);
    if (whole <= 0) return n;
    whole = unmap_prefix(h, slot + SLOT_OWN, whole, 0);
    if (whole > a[3]) whole = a[3];
    mcopy((char *)a[2], slot + SLOT_OWN, (u64)whole);
    return whole;
}

// Whether the call follows a link that its path names
static int own_followed(i64 nr, const i64 *a) {
    switch (nr) {
    case NR_OPENAT: return !(a[2] & 0100000 /* O_NOFOLLOW */);
    case NR_NEWFSTATAT: case NR_FACCESSAT2: return !(a[3] & 0x100 /* AT_SYMLINK_NOFOLLOW */);
    case NR_STATX: return !(a[2] & 0x100);
    case NR_FACCESSAT: case NR_STATFS: case NR_GETXATTR: case NR_LISTXATTR: return 1;
    default: return 0;
    }
}

static i64 static_execve(const struct gosys_hdr *h, i64 dirfd, i64 path, i64 argv, i64 envp, i64 flags);
