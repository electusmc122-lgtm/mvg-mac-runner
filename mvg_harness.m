// language: Objective-C, file: mvg_harness.m, target: macOS 14+ arm64
// Loads the Riot mVG framework (thin arm64 slice) and drives the same calls
// LeagueClient makes: MvgInit -> wait for state 7 -> MvgRegisterLogin.
#import <Foundation/Foundation.h>
#import <AppKit/AppKit.h>
#import <CoreGraphics/CoreGraphics.h>
#import <Security/Security.h>
#import <CoreFoundation/CoreFoundation.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <stdarg.h>
#import <unistd.h>
#import <fcntl.h>
#import <signal.h>
#import <execinfo.h>
#import <sys/syscall.h>

// ------------------------------------------------------------------ logging
// Raw write(2) logging so nothing is lost when the framework calls _exit()
// directly (bypassing stdio flush and atexit).
static int g_log_fd = -1;

static void log_line(const char *text, size_t len) {
    (void)!write(2, text, len);
    if (g_log_fd >= 0) (void)!write(g_log_fd, text, len);
}

__attribute__((format(printf, 1, 2)))
static void wlog(const char *fmt, ...) {
    char buf[2048];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf) - 2, fmt, ap);
    va_end(ap);
    if (n < 0) n = 0;
    if (n > (int)sizeof(buf) - 2) n = (int)sizeof(buf) - 2;
    buf[n++] = '\n';
    log_line(buf, (size_t)n);
}

static void log_addr(const char *tag, void *addr) {
    Dl_info info;
    memset(&info, 0, sizeof(info));
    if (dladdr(addr, &info) && info.dli_fbase) {
        unsigned long off = (unsigned long)((char *)addr - (char *)info.dli_fbase);
        wlog("%s addr=%p module=%s base=%p off=0x%lx sym=%s", tag, addr,
             info.dli_fname ? info.dli_fname : "?", info.dli_fbase, off,
             info.dli_sname ? info.dli_sname : "?");
    } else {
        wlog("%s addr=%p dladdr_failed", tag, addr);
    }
}

static void log_bt(const char *tag) {
    void *frames[64];
    int n = backtrace(frames, 64);
    for (int i = 0; i < n; i++) {
        Dl_info info;
        memset(&info, 0, sizeof(info));
        if (dladdr(frames[i], &info) && info.dli_fbase) {
            unsigned long off = (unsigned long)((char *)frames[i] - (char *)info.dli_fbase);
            wlog("  %s[%d] %p %s+0x%lx (%s)", tag, i, frames[i],
                 info.dli_fname ? info.dli_fname : "?", off,
                 info.dli_sname ? info.dli_sname : "?");
        } else {
            wlog("  %s[%d] %p ?", tag, i, frames[i]);
        }
    }
}

static void dump_bytes(const char *tag, const void *ptr, size_t n) {
    const unsigned char *p = (const unsigned char *)ptr;
    char line[256];
    size_t pos = (size_t)snprintf(line, sizeof(line), "%s:", tag);
    for (size_t i = 0; i < n && pos + 4 < sizeof(line); i++) {
        pos += (size_t)snprintf(line + pos, sizeof(line) - pos, " %02x", p[i]);
    }
    log_line(line, strlen(line));
    log_line("\n", 1);
}

// ------------------------------------------------------------------ hooks
// The framework's own binary is Riot Developer ID signed. When the bundle
// layout is incomplete the Security validation fails and the framework exits
// with code 45. Interpose every exit/abort entry point and the Security checks
// so we see exactly which call ends the process and can keep it alive.

static void hook_exit_log(const char *name, int code) {
    fflush(NULL);
    wlog("[hook] %s(%d) lr=%p", name, code, __builtin_return_address(0));
    log_addr("[hook] caller", __builtin_return_address(0));
    log_bt("[hook] bt");
    log_line("", 0);
    syscall(SYS_exit, code);
    __builtin_unreachable();
}

static void hook_exit(int code) { hook_exit_log("exit", code); }
static void hook__exit(int code) { hook_exit_log("_exit", code); }
static void hook__Exit(int code) { hook_exit_log("_Exit", code); }

static void hook_abort(void) {
    fflush(NULL);
    wlog("[hook] abort() lr=%p", __builtin_return_address(0));
    log_addr("[hook] caller", __builtin_return_address(0));
    log_bt("[hook] bt");
    signal(SIGABRT, SIG_DFL);
    syscall(SYS_kill, getpid(), SIGABRT);
    __builtin_unreachable();
}

static OSStatus hook_SecStaticCodeCheckValidity(SecStaticCodeRef code, SecCSFlags flags,
                                                SecRequirementRef requirement) {
    wlog("[hook] SecStaticCodeCheckValidity(code=%p flags=0x%x req=%p) -> errSecSuccess",
         (void *)code, (unsigned)flags, (void *)requirement);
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
    wlog("[hook] SecStaticCodeCheckValidityWithErrors(code=%p flags=0x%x req=%p '%s') -> errSecSuccess",
         (void *)code, (unsigned)flags, (void *)requirement, buf);
    return errSecSuccess;
}

static OSStatus hook_SecCodeCheckValidity(SecCodeRef code, SecCSFlags flags,
                                          SecRequirementRef requirement) {
    wlog("[hook] SecCodeCheckValidity(code=%p flags=0x%x req=%p) -> errSecSuccess",
         (void *)code, (unsigned)flags, (void *)requirement);
    return errSecSuccess;
}

static OSStatus hook_SecCodeCheckValidityWithErrors(SecCodeRef code, SecCSFlags flags,
                                                    SecRequirementRef requirement,
                                                    CFErrorRef *errors) {
    wlog("[hook] SecCodeCheckValidityWithErrors(code=%p flags=0x%x req=%p) -> errSecSuccess",
         (void *)code, (unsigned)flags, (void *)requirement);
    return errSecSuccess;
}

#define DYLD_INTERPOSE(_replacement, _replacee) \
    __attribute__((used)) static struct { const void *replacement; const void *replacee; } \
    _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = { \
        (const void *)(unsigned long)&_replacement, (const void *)(unsigned long)&_replacee };

DYLD_INTERPOSE(hook_exit, exit)
DYLD_INTERPOSE(hook__exit, _exit)
DYLD_INTERPOSE(hook__Exit, _Exit)
DYLD_INTERPOSE(hook_abort, abort)
DYLD_INTERPOSE(hook_SecStaticCodeCheckValidity, SecStaticCodeCheckValidity)
DYLD_INTERPOSE(hook_SecStaticCodeCheckValidityWithErrors, SecStaticCodeCheckValidityWithErrors)
DYLD_INTERPOSE(hook_SecCodeCheckValidity, SecCodeCheckValidity)
DYLD_INTERPOSE(hook_SecCodeCheckValidityWithErrors, SecCodeCheckValidityWithErrors)

static void sig_handler(int sig, siginfo_t *si, void *uctx) {
    (void)uctx;
    wlog("[signal] sig=%d addr=%p", sig, si ? si->si_addr : NULL);
    log_bt("[signal] bt");
    signal(sig, SIG_DFL);
    syscall(SYS_kill, getpid(), sig);
}

static void install_signal_handlers(void) {
    int sigs[] = { SIGABRT, SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGFPE };
    for (size_t i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++) {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_sigaction = sig_handler;
        sa.sa_flags = SA_SIGINFO;
        sigemptyset(&sa.sa_mask);
        sigaction(sigs[i], &sa, NULL);
    }
}

// ------------------------------------------------------------------ harness
typedef void (*state_cb_t)(int);

typedef struct {
    state_cb_t on_state;      // +0x00
    const char *game_id;      // +0x08
    const char *str2;         // +0x10
    unsigned int u24;         // +0x18
    state_cb_t cb1;           // +0x20
    void *tail[8];
} MvgInitCfg;

typedef struct {
    const char *game_token;    // +0x00
    const char *gateway_hosts; // +0x08
    const char *external_sid;  // +0x10
} MvgLoginInfo;

static volatile int g_state = -1;

static void on_state(int s) {
    g_state = s;
    wlog("[cb] state=%d", s);
}

static void cb1(int s) {
    wlog("[cb1] arg=%d", s);
}

static void msleep(int ms) { usleep((useconds_t)ms * 1000); }

static void on_exit_msg(void) { wlog("[harness] atexit fired"); }


static void wake_boot_sequence(const char *phase) {
    @try {
        Class ioCls = objc_getClass("IOSurface");
        wlog("[harness] wake(%s) IOSurface class=%p", phase, (__bridge void *)ioCls);
        if (ioCls) { (void)[(id)ioCls class]; }
        // Fresh IOSurface-prefixed class so the NSObject(NSPDInternal) +initialize hook
        // fires even if IOSurface was already initialized earlier in the process.
        Class probe = objc_allocateClassPair([NSObject class], "IOSurfaceMvgProbe", 0);
        if (probe) {
            objc_registerClassPair(probe);
            (void)[(id)probe class];
            wlog("[harness] wake(%s) probed IOSurfaceMvgProbe=%p", phase, (__bridge void *)probe);
        }
    } @catch (NSException *e) {
        wlog("[harness] wake(%s) exception: %s", phase, e.reason.UTF8String ?: "?");
    }
}

int main(int argc, char **argv) {
    g_log_fd = open("/tmp/mvg_harness_direct.log", O_CREAT | O_WRONLY | O_APPEND, 0644);
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    install_signal_handlers();

    @autoreleasepool {
        if (argc < 4) {
            wlog("usage: %s <path/to/mvg.framework/mvg> <gateway_hosts> <seconds>", argv[0]);
            return 2;
        }
        const char *fw_path = argv[1];
        const char *hosts = argv[2];
        int seconds = atoi(argv[3]);
        const char *token = getenv("MVG_TOKEN");
        if (!token || !*token) { wlog("MVG_TOKEN not set"); return 2; }
        wlog("[harness] pid=%d fw=%s hosts=%s seconds=%d token_len=%zu logfd=%d",
             getpid(), fw_path, hosts, seconds, strlen(token), g_log_fd);

        // Pre-fix bundle layout probing: is our reconstructed framework valid?
        wlog("[harness] pre-dlopen codesign self-test via SecStaticCodeCheckValidity with real lib");
        // NOTE: calls made from this image are NOT interposed (the interposing
        // image is exempt), so this exercises the real Security function.
        OSStatus st0 = SecStaticCodeCheckValidityWithErrors(NULL, 0, NULL, NULL);
        wlog("[harness] selftest direct Sec call returned %d", (int)st0);

        void *h = dlopen(fw_path, RTLD_NOW | RTLD_GLOBAL);
        if (!h) {
            wlog("[harness] dlopen failed: %s", dlerror());
            return 3;
        }
        wlog("[harness] dlopen ok %p", h);
        log_addr("[harness] dlopen handle", h);

        // Framework image is now loaded (its NSObject category is installed). Touch the
        // graphics stack so IOSurface gets initialized and the boot-sequence hook can fire.
        wake_boot_sequence("post-dlopen");
        @try {
            [NSApplication sharedApplication];
            (void)CGMainDisplayID();
        } @catch (NSException *e) {
            wlog("[harness] appkit wake exception: %s", e.reason.UTF8String ?: "?");
        }
        wake_boot_sequence("post-appkit");
        msleep(1500);

        int (*fn_init)(MvgInitCfg *) = (int (*)(MvgInitCfg *))dlsym(h, "MvgInit");
        int (*fn_login)(const MvgLoginInfo *) = (int (*)(const MvgLoginInfo *))dlsym(h, "MvgRegisterLogin");
        int (*fn_state)(void) = (int (*)(void))dlsym(h, "MvgGetMvgState");
        int (*fn_conn)(void) = (int (*)(void))dlsym(h, "MvgIsConnected");
        void (*fn_logout)(void) = (void (*)(void))dlsym(h, "MvgRegisterLogout");
        wlog("[harness] syms init=%p login=%p state=%p conn=%p logout=%p",
             (void *)fn_init, (void *)fn_login, (void *)fn_state, (void *)fn_conn, (void *)fn_logout);
        if (fn_init) log_addr("[harness] MvgInit", (void *)fn_init);
        if (!fn_init || !fn_login || !fn_state) return 4;

        MvgInitCfg cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.on_state = on_state;
        cfg.game_id = "com.riotgames.league";
        cfg.str2 = "";
        cfg.u24 = 1;
        cfg.cb1 = cb1;

        atexit(on_exit_msg);
        wlog("[harness] calling MvgInit at %p cfg=%p", (void *)fn_init, (void *)&cfg);
        int r = fn_init(&cfg);
        wlog("[harness] MvgInit -> %d", r);

        int last = -12345;
        int waited = 0;
        while (waited < 15000) {
            int s = fn_state();
            if (s != last) {
                wlog("[harness] state=%d (t=%.1fs) connected=%d", s, waited / 1000.0,
                     fn_conn ? fn_conn() : -1);
                last = s;
            }
            if (s == 7) break;
            msleep(100);
            waited += 100;
        }
        if (last != 7) {
            wlog("[harness] no state 7 after %d ms; proceeding to login anyway", waited);
        }

        MvgLoginInfo li;
        li.game_token = token;
        li.gateway_hosts = hosts;
        li.external_sid = NULL;
        int lr = fn_login(&li);
        wlog("[harness] MvgRegisterLogin -> %d", lr);

        int total = seconds * 10;
        for (int i = 0; i < total; i++) {
            int s = fn_state();
            if (s != last) {
                wlog("[harness] state=%d (t=%.1fs) connected=%d", s, i / 10.0,
                     fn_conn ? fn_conn() : -1);
                last = s;
            }
            if (s == 0 && (i % 100) == 0) {
                wlog("[harness] alive t=%.1fs connected=%d", i / 10.0, fn_conn ? fn_conn() : -1);
            }
            msleep(100);
        }
        wlog("[harness] final state=%d connected=%d", fn_state(), fn_conn ? fn_conn() : -1);
        if (fn_logout) {
            wlog("[harness] MvgRegisterLogout");
            fn_logout();
        }
        return 0;
    }
}
