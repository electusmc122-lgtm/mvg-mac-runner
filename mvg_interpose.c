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
#include <sys/socket.h>
#include <netdb.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <errno.h>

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
            int saved_errno = errno;
            g_in_strlen = 1;
            ilog("[interpose] strlen(NULL) -> 0");
            log_bt("[interpose] strlen-bt");
            g_in_strlen = 0;
            errno = saved_errno;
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

/* Network egress tracer: every connect()/getaddrinfo() the framework issues. */
typedef int (*connect_fn)(int, const struct sockaddr *, socklen_t);
static connect_fn g_real_connect = NULL;

static int hook_connect(int fd, const struct sockaddr *addr, socklen_t len) {
    if (!g_real_connect) g_real_connect = (connect_fn)dlsym(RTLD_NEXT, "connect");
    int saved_errno = errno;
    char where[160];
    where[0] = 0;
    if (addr) {
        if (addr->sa_family == AF_INET) {
            const struct sockaddr_in *s = (const struct sockaddr_in *)addr;
            char ip[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &s->sin_addr, ip, sizeof(ip));
            snprintf(where, sizeof(where), "%s:%u", ip, ntohs(s->sin_port));
        } else if (addr->sa_family == AF_INET6) {
            const struct sockaddr_in6 *s = (const struct sockaddr_in6 *)addr;
            char ip[INET6_ADDRSTRLEN];
            inet_ntop(AF_INET6, &s->sin6_addr, ip, sizeof(ip));
            snprintf(where, sizeof(where), "[%s]:%u", ip, ntohs(s->sin6_port));
        } else {
            snprintf(where, sizeof(where), "af=%d", addr->sa_family);
        }
    }
    ilog("[interpose] connect ENTER fd=%d %s", fd, where);
    errno = saved_errno;
    int r = g_real_connect ? g_real_connect(fd, addr, len) : -1;
    int call_errno = errno;
    ilog("[interpose] connect(fd=%d, %s) -> %d errno=%d", fd, where, r, call_errno);
    errno = call_errno;
    return r;
}

typedef int (*getaddrinfo_fn)(const char *, const char *, const struct addrinfo *, struct addrinfo **);
static getaddrinfo_fn g_real_gai = NULL;

static int hook_getaddrinfo(const char *node, const char *service,
                            const struct addrinfo *hints, struct addrinfo **res) {
    if (!g_real_gai) g_real_gai = (getaddrinfo_fn)dlsym(RTLD_NEXT, "getaddrinfo");
    int saved_errno = errno;
    ilog("[interpose] getaddrinfo ENTER node='%s' service='%s'",
         node ? node : "(null)", service ? service : "(null)");
    int r = g_real_gai ? g_real_gai(node, service, hints, res) : EAI_FAIL;
    int call_errno = errno;
    ilog("[interpose] getaddrinfo(node='%s', service='%s') -> %d errno=%d",
         node ? node : "(null)", service ? service : "(null)", r, call_errno);
    if (r == 0 && res && *res) {
        for (struct addrinfo *ai = *res; ai; ai = ai->ai_next) {
            char ip[INET6_ADDRSTRLEN] = "?";
            if (ai->ai_family == AF_INET) {
                inet_ntop(AF_INET, &((struct sockaddr_in *)ai->ai_addr)->sin_addr, ip, sizeof(ip));
            } else if (ai->ai_family == AF_INET6) {
                inet_ntop(AF_INET6, &((struct sockaddr_in6 *)ai->ai_addr)->sin6_addr, ip, sizeof(ip));
            }
            ilog("[interpose]   gai[%d] family=%d %s", ai->ai_socktype, ai->ai_family, ip);
        }
    }
    errno = call_errno ? call_errno : saved_errno;
    return r;
}

#define DYLD_INTERPOSE(_replacement, _replacee) \
    __attribute__((used)) static struct { const void *replacement; const void *replacee; } \
    _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = { \
        (const void *)(unsigned long)&_replacement, (const void *)(unsigned long)&_replacee };

DYLD_INTERPOSE(hook_strlen, strlen)
DYLD_INTERPOSE(hook_strnlen, strnlen)
/* connect/getaddrinfo interpose disabled: adding these two tuples made the
   framework take a ud2 trap at mvg+0x5560a3 right after MvgInit returns.
   Relay.log is the egress witness now. */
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
