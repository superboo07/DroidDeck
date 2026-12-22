#ifndef DDNATV_HOST_TEST
#if defined(__aarch64__)
#include <link.h>

static int loader_is_rootfs_file(const char *path) {
    const char *rest = strncmp(path, g_ddnatv_root, g_ddnatv_root_len) == 0 ? path + g_ddnatv_root_len
                                                                              : ddnatv_root_alias_suffix(path, g_ddnatv_root);
    for (int i = 0; rest && i < LOADER_PATCH_FILES; i++)
        if (strcmp(rest, g_loader_paths[i]) == 0) return 1;
    return 0;
}

// Its fork() and pthread_create() make blocked calls while every signal is blocked, SIGSYS too: Android then kills
// the process and its handler is not asked. An app may not write to code of a file (execmod), so the pages that
// change are replaced.
static int loader_patch_loaded(struct dl_phdr_info *info, size_t size, void *unused) {
    (void)size, (void)unused;
    const char *base = info->dlpi_name ? strrchr(info->dlpi_name, '/') : NULL;
    if (!base || (strcmp(base, "/libc.so.6") != 0 && strcmp(base, "/libpthread.so.0") != 0) ||
        loader_is_rootfs_file(info->dlpi_name)) return 0;
    uintptr_t page = (uintptr_t)sysconf(_SC_PAGESIZE);
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        if (ph->p_type != PT_LOAD || !(ph->p_flags & PF_X)) continue;
        uintptr_t code = info->dlpi_addr + ph->p_vaddr, from = code & ~(page - 1);
        size_t end = code + ph->p_filesz - from, len = (end + page - 1) & ~(page - 1);
        unsigned char *copy = (unsigned char *)mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (copy == MAP_FAILED) continue;
        memcpy(copy, (const void *)from, len);
        int ready = loader_patch_code(copy, (code - from + 3) & ~(size_t)3, end) > 0 && mprotect(copy, len, PROT_READ | PROT_EXEC) == 0;
        for (size_t at = 0; at < len; at += page) {
            if (ready && memcmp(copy + at, (const void *)(from + at), page) != 0 &&
                mremap(copy + at, page, page, MREMAP_MAYMOVE | MREMAP_FIXED, (void *)(from + at)) != MAP_FAILED)
                __builtin___clear_cache((char *)(from + at), (char *)(from + at + page));
            else
                munmap(copy + at, page);
        }
    }
    return 0;
}

__attribute__((constructor(104))) static void loader_patch_foreign_libc(void) {
    int saved_errno = errno;
    init_ddnatv_hook();
    if (g_ddnatv_root_len != 0) dl_iterate_phdr(loader_patch_loaded, NULL);
    errno = saved_errno;
}

#endif
#endif
