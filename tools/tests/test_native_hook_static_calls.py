import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from tools.tests.test_native_hook_cmdline import DDEXEC, DDEXEC_FLAGS
from tools.tests.test_usr2_preload import runner, starts_programs

HOOK_BUILD = Path(__file__).resolve().parents[1] / "nativeguest/build.sh"

PROGRAM = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <elf.h>
#include <sched.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static void show(const char *path) {
  char line[256] = "";
  int fd = open(path, O_RDONLY);
  if (fd < 0) { printf("errno %d\n", errno); return; }
  ssize_t n = read(fd, line, sizeof(line) - 1);
  line[n > 0 ? n : 0] = 0;
  close(fd);
  fputs(line, stdout);
}

static int maps(void) {
  FILE *f = fopen("/proc/self/maps", "r");
  int n = 0;
  size_t pages = 0;
  for (char line[512]; fgets(line, sizeof(line), f); n++) {
    unsigned long a, b;
    if (sscanf(line, "%lx-%lx", &a, &b) == 2) pages += (b - a) >> 12;
  }
  fclose(f);
  return (int)pages;
}

static int wait_for(pid_t pid) {
  int status = 0;
  while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
  return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static volatile int stop, wrong;
static void check(const char *path, char want) {
  char c = 0;
  int fd = open(path, O_RDONLY);
  if (fd < 0 || read(fd, &c, 1) != 1 || c != want) wrong++;
  if (fd >= 0) close(fd);
}
static void on_signal(int s) { int e = errno; (void)s; check("/etc/b", 'b'); errno = e; }
static void *reader(void *arg) {
  for (int i = 0; i < 3000; i++) check(arg, ((char *)arg)[5]);
  return NULL;
}

// musl's __syscall_cp_asm: __cp_begin to __cp_end is where its signal handler cancels a thread
extern long cp(volatile int *cancelled, long nr, long a, long b, long c, long d, long e, long f);
extern char cp_begin[], cp_end[];
__asm__(
  ".pushsection .text\n.globl cp\n.type cp,%function\ncp:\n.globl cp_begin\ncp_begin:\n"
  "ldr w0,[x0]\ncbnz w0,1f\nmov x8,x1\nmov x0,x2\nmov x1,x3\nmov x2,x4\nmov x3,x5\nmov x4,x6\nmov x5,x7\nsvc 0\n"
  ".globl cp_end\ncp_end:\nret\n1: mov x0,#-125\nret\n.popsection\n");
static volatile unsigned long stopped_at;
static void where(int s, siginfo_t *i, void *u) { (void)s; (void)i; stopped_at = ((ucontext_t *)u)->uc_mcontext.pc; }
static pid_t waiter_tid;
static void *waiter(void *fd) {
  char c;
  volatile int no = 0;
  waiter_tid = gettid();
  cp(&no, SYS_read, (long)fd, (long)&c, 1, 0, 0, 0);
  return NULL;
}

// Starts <ld.so> <args>... in this process, as sharun does
static void load(char **args) {
  int fd = open(args[0], O_RDONLY);
  Elf64_Ehdr eh;
  Elf64_Phdr ph[16];
  read(fd, &eh, sizeof(eh));
  pread(fd, ph, eh.e_phnum * sizeof(*ph), eh.e_phoff);
  size_t end = 0, page = sysconf(_SC_PAGESIZE);
  for (int i = 0; i < eh.e_phnum; i++)
    if (ph[i].p_type == PT_LOAD && ph[i].p_vaddr + ph[i].p_memsz > end) end = ph[i].p_vaddr + ph[i].p_memsz;
  char *base = mmap(NULL, end, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  for (int i = 0; i < eh.e_phnum; i++) {
    if (ph[i].p_type != PT_LOAD) continue;
    size_t off = ph[i].p_vaddr % page;
    int prot = PROT_READ | PROT_WRITE | (ph[i].p_flags & PF_X ? PROT_EXEC : 0);
    mmap(base + ph[i].p_vaddr - off, ph[i].p_filesz + off, prot, MAP_PRIVATE | MAP_FIXED, fd, ph[i].p_offset - off);
    if (ph[i].p_flags & PF_X) mprotect(base + ph[i].p_vaddr - off, ph[i].p_filesz + off, PROT_READ | PROT_EXEC);
    else memset(base + ph[i].p_vaddr + ph[i].p_filesz, 0, ph[i].p_memsz - ph[i].p_filesz);
  }
  unsigned long *stack = (unsigned long *)(mmap(NULL, 8 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) + (7 << 20)), *p = stack + 1;
  while (args[p - stack - 1]) { *p = (unsigned long)args[p - stack - 1]; p++; }
  stack[0] = p - stack - 1;
  *p++ = 0;
  for (char **e = environ; *e; e++) *p++ = (unsigned long)*e;
  *p++ = 0;
  unsigned long aux[] = { AT_PHDR, (unsigned long)base + eh.e_phoff, AT_PHENT, 56, AT_PHNUM, eh.e_phnum, AT_PAGESZ, page, AT_BASE, 0,
                          AT_ENTRY, (unsigned long)base + eh.e_entry, AT_RANDOM, getauxval(AT_RANDOM), AT_UID, 0, AT_EUID, 0, AT_GID, 0,
                          AT_EGID, 0, AT_SECURE, 0, AT_NULL, 0 };
  memcpy(p, aux, sizeof(aux));
  __asm__ volatile("mov sp, %0\n mov x0, #0\n br %1" : : "r"(stack), "r"(base + eh.e_entry) : "x0");
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  const char *what = argv[1];
  if (!strcmp(what, "args")) {
    for (int i = 0; i < argc; i++) printf("[%s]", argv[i]);
    printf(" %s\n", getenv("WITH") ? getenv("WITH") : "-");
    return 7;
  }
  if (!strcmp(what, "paths")) {
    struct stat st;
    char cwd[256];
    show("/etc/b");
    printf("%d\n", mkdir("/tmp/made", 0755));
    printf("%d\n", stat("/tmp/made", &st));
    printf("%d %s\n", chdir("/etc"), getcwd(cwd, sizeof(cwd)));
    show("b");
    printf("%d\n", rename("/etc/c", "/tmp/made/c"));
    show("/tmp/made/c");
    show("/no/such");
    show("/proc/self/comm");
  } else if (!strcmp(what, "unknown")) {
    char c[2] = "";
    long fd = syscall(SYS_openat, AT_FDCWD, argv[2], O_RDONLY, 0);
    syscall(SYS_read, fd, c, 1);
    printf("%s %d\n", c, syscall(SYS_getpid) == getpid());
  } else if (!strcmp(what, "itself")) {
    struct stat a, b;
    printf("%d %d\n", stat("/proc/self/exe", &a), stat(argv[2], &b));
    printf("%d\n", a.st_ino == b.st_ino && a.st_dev == b.st_dev);
    int fd = open("/proc/self/exe", O_RDONLY);
    printf("%d\n", fstat(fd, &a) == 0 && a.st_ino == b.st_ino);
  } else if (!strcmp(what, "exec")) {
    if (argv[2][0]) execve(argv[2], argv + 3, environ);
    else execve(NULL, argv + 3, environ);
    printf("errno %d\n", errno);
  } else if (!strcmp(what, "exec-clean")) {
    char *env[] = { "WITH=only", NULL };
    execve(argv[2], argv + 3, env);
    printf("errno %d\n", errno);
  } else if (!strcmp(what, "exec-many")) {
    char **many = calloc(5002, sizeof(char *));
    many[0] = "many";
    for (int i = 1; i < 5001; i++) many[i] = i == 1 ? "count" : "x";
    execve("/proc/self/exe", many, environ);
    printf("errno %d\n", errno);
  } else if (!strcmp(what, "count")) {
    printf("%d\n", argc);
  } else if (!strcmp(what, "spawns")) {
    char *args[] = { "spawned", "quiet", NULL };
    pid_t pid;
    int ok = 0, before = 0;
    for (int i = 0; i < 24; i++) {
      if (i == 4) before = maps();
      if (i % 2) {
        if (posix_spawn(&pid, argv[2], NULL, NULL, args, environ) != 0) continue;
      } else {
        pid = vfork();
        if (pid == 0) { execve(argv[2], args, environ); _exit(99); }
      }
      ok += wait_for(pid) == 3;
    }
    int after = maps();
    for (int i = 0; i < 200; i++) {
      pid = vfork();
      if (pid == 0) { execve("/no/such", args, environ); _exit(errno == ENOENT ? 5 : 6); }
      ok += wait_for(pid) == 5;
    }
    printf("%d %d %d\n", ok, after - before, maps() - after);
  } else if (!strcmp(what, "quiet")) {
    return 3;
  } else if (!strcmp(what, "threads")) {
    struct sigaction sa = { .sa_handler = on_signal, .sa_flags = SA_RESTART };
    sigaction(SIGUSR1, &sa, NULL);
    pthread_t t[6];
    char *files[] = { "/etc/a", "/etc/b", "/etc/c" };
    for (int i = 0; i < 6; i++) pthread_create(&t[i], NULL, reader, files[i % 3]);
    for (int i = 0; i < 300; i++) { pthread_kill(t[i % 6], SIGUSR1); usleep(200); }
    for (int i = 0; i < 6; i++) pthread_join(t[i], NULL);
    printf("%d\n", wrong);
  } else if (!strcmp(what, "cancel")) {
    volatile int no = 0, yes = 1;
    char c[2] = "";
    long fd = cp(&no, SYS_openat, AT_FDCWD, (long)"/etc/b", O_RDONLY, 0, 0, 0);
    cp(&no, SYS_read, fd, (long)c, 1, 0, 0, 0);
    printf("%s %ld\n", c, cp(&yes, SYS_openat, AT_FDCWD, (long)"/etc/b", O_RDONLY, 0, 0, 0));
    int p[2];
    pthread_t t;
    struct sigaction sa = { .sa_sigaction = where, .sa_flags = SA_SIGINFO | SA_RESTART };
    sigaction(SIGUSR1, &sa, NULL);
    pipe(p);
    pthread_create(&t, NULL, waiter, (void *)(long)p[0]);
    usleep(300000);
    pthread_kill(t, SIGUSR1);
    usleep(300000);
    unsigned long at = stopped_at;
    write(p[1], "x", 1);
    pthread_join(t, NULL);
    printf("%d\n", at >= (unsigned long)cp_begin && at <= (unsigned long)cp_end);
    // a handler finds the thread by these addresses from its look at `cancelled` to the end of its call
    for (unsigned *i = (unsigned *)cp_begin; i < (unsigned *)cp_end; i++) printf("%x ", *i);
    puts("");
  } else if (!strcmp(what, "link")) {
    printf("%d", linkat(AT_FDCWD, "/etc/a", AT_FDCWD, "/etc/new", 0) ? errno : 0);
    printf(" %d", linkat(AT_FDCWD, "/etc/a", AT_FDCWD, "/etc/new", 0) ? errno : 0);
    printf(" %d", linkat(AT_FDCWD, "/etc/link", AT_FDCWD, "/etc/link2", 0) ? errno : 0);
    printf(" %d\n", linkat(AT_FDCWD, "/etc", AT_FDCWD, "/tmp/etc", 0) ? errno : 0);
  } else if (!strcmp(what, "load")) {
    load(argv + 2);
  } else if (!strcmp(what, "socket")) {
    struct sockaddr_un a = { .sun_family = AF_UNIX, .sun_path = "/tmp/s" };
    int s = socket(AF_UNIX, SOCK_STREAM, 0), k = socket(AF_UNIX, SOCK_STREAM, 0);
    printf("%d %d %d\n", bind(s, (void *)&a, sizeof(a)), listen(s, 1), connect(k, (void *)&a, sizeof(a)));
  }
  return 0;
}
"""

# what bash does with: -c 'exec -a "$0" -- "$@"' <argv0> <program> <args>...
BASH = r"""
#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
  if (argc < 5 || strcmp(argv[1], "-c") || strcmp(argv[2], "exec -a \"$0\" -- \"$@\"")) return 90;
  char *program = argv[4];
  argv[4] = argv[3];
  execv(program, argv + 4);
  perror(program);
  return 126;
}
"""

DYNAMIC = r"""
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
int main(int argc, char **argv) {
  char c = '-';
  int fd = open("/etc/b", O_RDONLY);
  if (fd >= 0) read(fd, &c, 1);
  printf("%c %d %s\n", c, argc, argv[argc - 1]);
  return 4;
}
"""

LAUNCHER = r"""
#include <unistd.h>
int main(int argc, char **argv) {
  execv(argv[1], argv + 1);
  return 127;
}
"""


# Android's answer to a hard link of an app's
NO_LINKS = r"""
#include <errno.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
int main(int argc, char **argv) {
  struct sock_filter f[] = {
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_linkat, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EACCES),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
  };
  struct sock_fprog p = { 4, f };
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &p)) return 99;
  execvp(argv[1], argv + 1);
  return 98;
}
"""

OWN_LIBC = r"""
#define _GNU_SOURCE
#include <link.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
static int look(struct dl_phdr_info *info, size_t size, void *left) {
  (void)size;
  if (!strstr(info->dlpi_name, "libc.so.6")) return 0;
  for (int i = 0; i < info->dlpi_phnum; i++) {
    const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
    if (ph->p_type != PT_LOAD || !(ph->p_flags & PF_X)) continue;
    unsigned *at = (unsigned *)(info->dlpi_addr + ph->p_vaddr), *end = at + ph->p_filesz / 4;
    for (; at < end; at++) {
      if (*at != 0xd2800c68 && *at != 0xd2803668 && *at != 0xd28024a8) continue;  // set_robust_list clone3 rseq
      for (unsigned *p = at + 1; p < end && p < at + 17 && (*p & 0x1f) != 8; p++)
        if (*p == 0xd4000001) { ++*(int *)left; break; }
    }
  }
  return 0;
}
static void *thread(void *arg) { return arg; }
int main(void) {
  int left = 0, status = -1;
  dl_iterate_phdr(look, &left);
  pid_t pid = fork();
  if (pid == 0) _exit(7);
  waitpid(pid, &status, 0);
  pthread_t t;
  void *got = NULL;
  pthread_create(&t, NULL, thread, &left);
  pthread_join(t, &got);
  printf("%d %d %d\n", left, WEXITSTATUS(status), got == &left);
  return 0;
}
"""


class NativeHookStaticCallsTest(unittest.TestCase):
    """A static program's own system calls see the rootfs, as those of a program that loads the hook."""

    @classmethod
    def setUpClass(cls):
        cls.cc, cls.prefix = runner()
        if cls.cc is None:
            raise unittest.SkipTest("no aarch64 compiler and runner")
        if not starts_programs(cls.cc):
            raise unittest.SkipTest("the kernel here cannot start an aarch64 program (no binfmt_misc)")
        cls.tmp = tempfile.TemporaryDirectory(dir="/tmp")
        cls.addClassCleanup(cls.tmp.cleanup)
        tmp = Path(cls.tmp.name)
        cls.root = tmp / "root"
        for folder in ("usr/bin", "usr/lib", "lib", "etc", "tmp"):
            (cls.root / folder).mkdir(parents=True, exist_ok=True)
        cls.hook = cls.root / "usr/lib/libddnatv-hook.so"
        subprocess.run(["bash", str(HOOK_BUILD), str(cls.hook), cls.cc], check=True, capture_output=True)
        for name, source, flags in (("launcher", LAUNCHER, []), ("bash", BASH, []), ("dynamic", DYNAMIC, []), ("own_libc", OWN_LIBC, ["-pthread", "-Wl,--disable-new-dtags,-rpath,$ORIGIN"]), ("program", PROGRAM, ["-static", "-pthread"])):
            (tmp / f"{name}.c").write_text(source)
            built = subprocess.run([cls.cc, "-O1", *flags, "-o", str(tmp / name), str(tmp / f"{name}.c")], capture_output=True, text=True)
            if built.returncode != 0:
                raise unittest.SkipTest("no static aarch64 C library: " + built.stderr[-300:])
        for name in ("bash", "dynamic"):
            shutil.copy2(tmp / name, cls.root / "usr/bin" / name)
        libc = Path(subprocess.run([cls.cc, "-print-file-name=libc.so.6"], check=True, capture_output=True, text=True).stdout.strip())
        shutil.copy2(libc, cls.root / "usr/lib/libc.so.6")
        shutil.copy2(libc.with_name("ld-linux-aarch64.so.1"), cls.root / "lib/ld-linux-aarch64.so.1")
        for lib in ("libdl.so.2", "libpthread.so.0", "libgcc_s.so.1"):
            if libc.with_name(lib).exists():
                shutil.copy2(libc.with_name(lib), cls.root / "usr/lib" / lib)
        cls.loader = tmp / "app/libddexec.so"
        cls.loader.parent.mkdir()
        subprocess.run([cls.cc, *DDEXEC_FLAGS, "-o", str(cls.loader), str(DDEXEC)], check=True)
        cls.launcher = tmp / "launcher"
        cls.own_libc = cls.root / "opt/app/own_libc"
        cls.own_libc.parent.mkdir(parents=True)
        shutil.copy2(tmp / "own_libc", cls.own_libc)
        shutil.copy2(libc, cls.own_libc.with_name("libc.so.6"))
        (tmp / "no_links.c").write_text(NO_LINKS)
        cls.no_links = tmp / "no_links"
        subprocess.run(["cc", "-o", str(cls.no_links), str(tmp / "no_links.c")], check=True)
        cls.program = cls.root / "usr/bin/program"
        shutil.copy2(tmp / "program", cls.program)

    def setUp(self):
        for name in "abc":
            (self.root / "etc" / name).write_text(name + "\n")
        shutil.rmtree(self.root / "tmp")
        (self.root / "tmp").mkdir()

    def start(self, *args, loader=True, before=(), program=None):
        env = {k: v for k, v in os.environ.items() if k not in ("LD_PRELOAD", "DDNATV_ROOT", "DDNATV_EXEC")}
        hook_env = {"DDNATV_ROOT": str(self.root), "LD_PRELOAD": str(self.hook)}
        if loader:
            hook_env["DDNATV_EXEC"] = str(self.loader)
        if self.prefix:
            cmd = list(self.prefix) + [arg for key, value in hook_env.items() for arg in ("-E", f"{key}={value}")]
        else:
            cmd = []
            env.update(hook_env)
        return subprocess.run([*map(str, before), *cmd, str(self.launcher), str(program or self.program), *args], env=env, capture_output=True, text=True, timeout=100)

    def test_paths_are_those_of_the_rootfs(self):
        for loader in (True, False):
            with self.subTest(loader=loader):
                self.setUp()
                result = self.start("paths", loader=loader)
                self.assertEqual(result.stdout.splitlines()[:8], ["b", "0", "0", "0 /etc", "b", "0", "c", "errno 2"], result)
                self.assertTrue((self.root / "tmp/made/c").exists())

    def test_a_call_whose_number_is_only_known_when_it_is_made(self):
        self.assertEqual(self.start("unknown", "/etc/a").stdout, "a 1\n")

    def test_its_own_file_is_the_program_and_not_what_started_it(self):
        result = self.start("itself", str(self.program))
        self.assertEqual(result.stdout.splitlines(), ["0 0", "1", "1"], result)

    def test_it_starts_programs_of_the_rootfs(self):
        for how in ("exec", "exec-clean"):
            with self.subTest(how=how):
                result = self.start(how, "/usr/bin/program", "a name", "args", "x y", "")
                self.assertEqual((result.stdout, result.returncode), ("[a name][args][x y][] %s\n" % ("only" if how == "exec-clean" else "-"), 7), result)

    def test_it_starts_itself_and_with_many_arguments(self):
        self.assertEqual(self.start("exec", "/proc/self/exe", "me", "args").stdout, "[me][args] -\n")
        self.assertEqual(self.start("exec-many").stdout, "5001\n")

    def test_a_program_that_cannot_start_is_an_error_of_the_call(self):
        (self.root / "etc/text").write_text("not a program\n")
        (self.root / "etc/text").chmod(0o755)
        for path, error in (("/no/such", 2), ("/etc/b", 13), ("/etc", 13), ("/etc/text", 8), ("", 14)):
            with self.subTest(path=path):
                self.assertEqual(self.start("exec", path, "x").stdout, f"errno {error}\n")

    def test_programs_it_starts_leave_no_memory_behind(self):
        result = self.start("spawns", "/usr/bin/program")
        self.assertEqual(result.stdout, "224 0 0\n", result)

    def test_threads_and_signal_handlers_do_not_mix_their_paths(self):
        self.assertEqual(self.start("threads").stdout, "0\n")

    def test_a_thread_waits_where_musl_can_cancel_it(self):
        result = self.start("cancel")
        self.assertEqual(result.stdout.splitlines(), ["b -125", "1", "b9400000 35000140 aa0103e8 aa0203e0 aa0303e1 aa0403e2 aa0503e3 aa0603e4 aa0703e5 d4000001 "], result)

    def test_a_program_it_loads_in_its_own_process_sees_the_rootfs(self):
        shutil.copy2(self.root / "lib/ld-linux-aarch64.so.1", self.root / "usr/lib/ld-linux-aarch64.so.1")
        for loader in (True, False):
            with self.subTest(loader=loader):
                result = self.start("load", "/usr/lib/ld-linux-aarch64.so.1", "--library-path", "/usr/lib", "/usr/bin/dynamic", "x y", loader=loader)
                self.assertEqual((result.stdout, result.returncode), ("b 2 x y\n", 4), result)

    def test_a_program_it_loads_from_an_ld_so_that_cannot_be_started_runs_as_it_did(self):
        ld_so = self.root / "etc/ld-linux-aarch64.so.1"
        shutil.copy2(self.root / "lib/ld-linux-aarch64.so.1", ld_so)
        ld_so.chmod(0o644)
        self.addCleanup(ld_so.unlink)
        result = self.start("load", "/etc/ld-linux-aarch64.so.1", "--library-path", str(self.root / "usr/lib"), str(self.root / "usr/bin/dynamic"), "x")
        self.assertEqual((result.stdout, result.returncode), ("b 2 x\n", 4), result)

    def test_a_hard_link_android_refuses_is_a_whole_copy(self):
        etc = self.root / "etc"
        for name in ("new", "link", "link2"):
            (etc / name).unlink(missing_ok=True)
        content = bytes(range(256)) * 200
        (etc / "a").write_bytes(content)
        (etc / "a").chmod(0o751)
        os.utime(etc / "a", (1000, 2000))
        (etc / "link").symlink_to("b")
        ran = self.start("link", before=[self.no_links])
        self.assertEqual("0 17 0 1", ran.stdout.strip(), ran.stderr)
        self.assertEqual(content, (etc / "new").read_bytes())
        self.assertEqual((0o751, 2000), ((etc / "new").stat().st_mode & 0o777, (etc / "new").stat().st_mtime))
        self.assertEqual("b", os.readlink(etc / "link2"))
        self.assertEqual([], [n for n in os.listdir(etc) if n.startswith(".ddlink")])

    def test_a_c_library_of_the_programs_own_makes_no_blocked_calls(self):
        ran = self.start(program=self.own_libc)
        self.assertEqual("0 7 1", ran.stdout.strip(), ran.stderr)

    def test_unix_sockets_are_in_the_rootfs(self):
        self.assertEqual(self.start("socket").stdout, "0 0 0\n")
        self.assertTrue((self.root / "tmp/s").is_socket())


if __name__ == "__main__":
    unittest.main()
