// language: C, file: mvg_interpose.c, target: macOS 14+ (arm64 / x86_64)
// Injected via DYLD_INSERT_LIBRARIES. dyld only applies __interpose tuples
// from inserted libraries (not from the main executable), which is why the
// previous in-harness DYLD_INTERPOSE hooks never fired.
//
// Logs every exit/_exit/abort with caller module+offset and backtrace, and
// forces Security code-validation checks to succeed so the framework's own
// gate lets MvgInit continue.
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <dlfcn.h>
#include <execinfo.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static int g_fd = -2;

static int log_fd(void) {
    if (g_fd == -2) {
        g_fd = open("/tmp/mvg_interpose.log", O_CREAT | O_WRONLY | O_APPEND, 0644);
    }
    return g_fd;
}

static void ilog(const char *fmt, ...) {
    char buf[2048];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf) - 2, fmt, ap);
    va_end(ap);
    if (n < 0) n = 0;
    if (n > (int)sizeof(buf) - 2) n = (int)sizeof(buf) - 2;
    buf[n++] = '\n';
    (void)!write(2, buf, (size_t)n);
    int fd = log_fd();
    if (fd >= 0) (void)!write(fd, buf, (size_t)n);
}

static void log_addr(const char *tag, void *addr) {
    Dl_info info;
    memset(&info, 0, sizeof(info));
    if (dladdr(addr, &info) && info.dli_fbase) {
        ilog("%s addr=%p module=%s base=%p off=0x%lx sym=%s", tag, addr,
             info.dli_fname ? info.dli_fname : "?", info.dli_fbase,
             (unsigned long)((char *)addr - (char *)info.dli_fbase),
             info.dli_sname ? info.dli_sname : "?");
    } else {
        ilog("%s addr=%p dladdr_failed", tag, addr);
    }
}

static void log_bt(const char *tag) {
    void *frames[64];
    int n = backtrace(frames, 64);
    for (int i = 0; i < n; i++) {
        Dl_info info;
        memset(&info, 0, sizeof(info));
        if (dladdr(frames[i], &info) && info.dli_fbase) {
            ilog("  %s[%d] %p %s+0x%lx (%s)", tag, i, frames[i],
                 info.dli_fname ? info.dli_fname : "?",
                 (unsigned long)((char *)frames[i] - (char *)info.dli_fbase),
                 info.dli_sname ? info.dli_sname : "?");
        } else {
            ilog("  %s[%d] %p ?", tag, i, frames[i]);
        }
    }
}

static void report_and_die(const char *name, int code, void *lr) {
    fflush(NULL);
    ilog("[interpose] %s(%d) lr=%p pid=%d", name, code, lr, getpid());
    log_addr("[interpose] caller", lr);
    log_bt("[interpose] bt");
    syscall(SYS_exit, code);
    __builtin_unreachable();
}

static void hook_exit(int code) { report_and_die("exit", code, __builtin_return_address(0)); }
static void hook__exit(int code) { report_and_die("_exit", code, __builtin_return_address(0)); }
static void hook__Exit(int code) { report_and_die("_Exit", code, __builtin_return_address(0)); }

static void hook_abort(void) {
    fflush(NULL);
    ilog("[interpose] abort() lr=%p pid=%d", __builtin_return_address(0), getpid());
    log_addr("[interpose] caller", __builtin_return_address(0));
    log_bt("[interpose] bt");
    signal(SIGABRT, SIG_DFL);
    syscall(SYS_kill, getpid(), SIGABRT);
    syscall(SYS_exit, 134);
    __builtin_unreachable();
}

static OSStatus hook_SecStaticCodeCheckValidity(SecStaticCodeRef code, SecCSFlags flags,
                                                SecRequirementRef requirement) {
    ilog("[interpose] SecStaticCodeCheckValidity(code=%p flags=0x%x req=%p) -> errSecSuccess",
         (void *)code, (unsigned)flags, (void *)requirement);
    log_bt("[interpose] sec-bt");
    return errSecSuccess;
}

static OSStatus hook_SecStaticCodeCheckValidityWithErrors(SecStaticCodeRef code, SecCSFlags flags,
                                                          SecRequirementRef requirement,
                                                          CFErrorRef *errors) {
    char buf[512];
    buf[0] = 0;
    if (requirement) {
        CFStringRef rs = NULL;
        if (SecRequirementCopyString(requirement, kSecCSDefaultFlags, &rs) == errSecSuccess && rs) {
            CFStringGetCString(rs, buf, sizeof(buf), kCFStringEncodingUTF8);
            CFRelease(rs);
        }
    }
    ilog("[interpose] SecStaticCodeCheckValidityWithErrors(code=%p flags=0x%x req=%p '%s') -> errSecSuccess",
         (void *)code, (unsigned)flags, (void *)requirement, buf);
    log_bt("[interpose] sec-bt");
    return errSecSuccess;
}

static OSStatus hook_SecCodeCheckValidity(SecCodeRef code, SecCSFlags flags,
                                          SecRequirementRef requirement) {
    ilog("[interpose] SecCodeCheckValidity(code=%p flags=0x%x req=%p) -> errSecSuccess",
         (void *)code, (unsigned)flags, (void *)requirement);
    return errSecSuccess;
}

static OSStatus hook_SecCodeCheckValidityWithErrors(SecCodeRef code, SecCSFlags flags,
                                                    SecRequirementRef requirement,
                                                    CFErrorRef *errors) {
    ilog("[interpose] SecCodeCheckValidityWithErrors(code=%p flags=0x%x req=%p) -> errSecSuccess",
         (void *)code, (unsigned)flags, (void *)requirement);
    return errSecSuccess;
}

static int g_in_strlen = 0;

static size_t hook_strlen(const char *s) {
    if (!s) {
        if (!g_in_strlen) {
            g_in_strlen = 1;
            ilog("[interpose] strlen(NULL) -> 0");
            log_bt("[interpose] strlen-bt");
            g_in_strlen = 0;
        }
        return 0;
    }
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

static size_t hook_strnlen(const char *s, size_t maxlen) {
    if (!s) return 0;
    size_t n = 0;
    while (n < maxlen && s[n]) n++;
    return n;
}

#define DYLD_INTERPOSE(_replacement, _replacee) \
    __attribute__((used)) static struct { const void *replacement; const void *replacee; } \
    _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = { \
        (const void *)(unsigned long)&_replacement, (const void *)(unsigned long)&_replacee };

DYLD_INTERPOSE(hook_strlen, strlen)
DYLD_INTERPOSE(hook_strnlen, strnlen)
DYLD_INTERPOSE(hook_exit, exit)
DYLD_INTERPOSE(hook__exit, _exit)
DYLD_INTERPOSE(hook__Exit, _Exit)
DYLD_INTERPOSE(hook_abort, abort)
DYLD_INTERPOSE(hook_SecStaticCodeCheckValidity, SecStaticCodeCheckValidity)
DYLD_INTERPOSE(hook_SecStaticCodeCheckValidityWithErrors, SecStaticCodeCheckValidityWithErrors)
DYLD_INTERPOSE(hook_SecCodeCheckValidity, SecCodeCheckValidity)
DYLD_INTERPOSE(hook_SecCodeCheckValidityWithErrors, SecCodeCheckValidityWithErrors)

__attribute__((constructor))
static void interpose_ctor(void) {
    ilog("[interpose] loaded pid=%d", getpid());
}
