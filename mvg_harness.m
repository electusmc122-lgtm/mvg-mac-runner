// language: Objective-C, file: mvg_harness.m, target: macOS 14 arm64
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
#import <unistd.h>

// Riot's framework validates its own code signature inside MvgInit and calls
// _exit(45) when the verification fails. Interpose the Security checks so the
// harness can see what is validated and keep the framework alive.
static OSStatus hook_SecStaticCodeCheckValidity(SecStaticCodeRef code, SecCSFlags flags, SecRequirementRef requirement) {
    printf("[hook] SecStaticCodeCheckValidity(code=%p flags=0x%x req=%p) -> errSecSuccess\n",
           (void *)code, (unsigned)flags, (void *)requirement);
    fflush(stdout);
    return errSecSuccess;
}

static OSStatus hook_SecStaticCodeCheckValidityWithErrors(SecStaticCodeRef code, SecCSFlags flags,
                                                           SecRequirementRef requirement, CFErrorRef *errors) {
    char buf[512];
    buf[0] = 0;
    CFStringRef rs = NULL;
    if (requirement && SecRequirementCopyString(requirement, kSecCSDefaultFlags, &rs) == errSecSuccess && rs) {
        CFStringGetCString(rs, buf, sizeof(buf), kCFStringEncodingUTF8);
        CFRelease(rs);
    }
    printf("[hook] SecStaticCodeCheckValidityWithErrors(code=%p flags=0x%x req=%p '%s') -> errSecSuccess\n",
           (void *)code, (unsigned)flags, (void *)requirement, buf);
    fflush(stdout);
    return errSecSuccess;
}

#define DYLD_INTERPOSE(_replacement, _replacee) \
    __attribute__((used)) static struct { const void *replacement; const void *replacee; } \
    _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = { \
        (const void *)(unsigned long)&_replacement, (const void *)(unsigned long)&_replacee };

DYLD_INTERPOSE(hook_SecStaticCodeCheckValidity, SecStaticCodeCheckValidity)
DYLD_INTERPOSE(hook_SecStaticCodeCheckValidityWithErrors, SecStaticCodeCheckValidityWithErrors)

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
    printf("[cb] state=%d\n", s);
    fflush(stdout);
}

static void cb1(int s) {
    printf("[cb1] arg=%d\n", s);
    fflush(stdout);
}

static void msleep(int ms) { usleep((useconds_t)ms * 1000); }

static void on_exit_msg(void) { printf("[harness] atexit fired\n"); fflush(stdout); }

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc < 4) {
            fprintf(stderr, "usage: %s <path/to/mvg.framework/mvg> <gateway_hosts> <seconds>\n", argv[0]);
            return 2;
        }
        const char *fw_path = argv[1];
        const char *hosts = argv[2];
        int seconds = atoi(argv[3]);
        const char *token = getenv("MVG_TOKEN");
        if (!token || !*token) { fprintf(stderr, "MVG_TOKEN not set\n"); return 2; }
        printf("[harness] pid=%d fw=%s hosts=%s seconds=%d token_len=%zu\n",
               getpid(), fw_path, hosts, seconds, strlen(token));
        fflush(stdout);

        // Touch the graphics stack so the IOSurface class gets initialized and
        // the framework's boot sequence hook has a chance to fire.
        @try {
            [NSApplication sharedApplication];
            (void)CGMainDisplayID();
            Class ioCls = objc_getClass("IOSurface");
            printf("[harness] IOSurface class=%p\n", (__bridge void *)ioCls);
            if (ioCls) { [(id)ioCls class]; }
        } @catch (NSException *e) {
            printf("[harness] wakeprobe exception: %s\n", e.reason.UTF8String ?: "?");
        }
        fflush(stdout);

        void *h = dlopen(fw_path, RTLD_NOW | RTLD_GLOBAL);
        if (!h) {
            fprintf(stderr, "[harness] dlopen failed: %s\n", dlerror());
            return 3;
        }
        printf("[harness] dlopen ok %p\n", h);
        fflush(stdout);

        int (*fn_init)(MvgInitCfg *) = (int (*)(MvgInitCfg *))dlsym(h, "MvgInit");
        int (*fn_login)(const MvgLoginInfo *) = (int (*)(const MvgLoginInfo *))dlsym(h, "MvgRegisterLogin");
        int (*fn_state)(void) = (int (*)(void))dlsym(h, "MvgGetMvgState");
        int (*fn_conn)(void) = (int (*)(void))dlsym(h, "MvgIsConnected");
        void (*fn_logout)(void) = (void (*)(void))dlsym(h, "MvgRegisterLogout");
        printf("[harness] syms init=%p login=%p state=%p conn=%p logout=%p\n",
               (void *)fn_init, (void *)fn_login, (void *)fn_state, (void *)fn_conn, (void *)fn_logout);
        fflush(stdout);
        if (!fn_init || !fn_login || !fn_state) return 4;

        MvgInitCfg cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.on_state = on_state;
        cfg.game_id = "com.riotgames.league";
        cfg.str2 = "";
        cfg.u24 = 1;
        cfg.cb1 = cb1;

        atexit(on_exit_msg);
        printf("[harness] interpose selftest...\n");
        fflush(stdout);
        OSStatus st = SecStaticCodeCheckValidityWithErrors(NULL, 0, NULL, NULL);
        printf("[harness] selftest ret=%d\n", (int)st);
        fflush(stdout);
        printf("[harness] calling MvgInit at %p cfg=%p\n", (void *)fn_init, (void *)&cfg);
        fflush(stdout);
        int r = fn_init(&cfg);
        printf("[harness] MvgInit -> %d\n", r);
        fflush(stdout);

        int last = -12345;
        int waited = 0;
        while (waited < 15000) {
            int s = fn_state();
            if (s != last) {
                printf("[harness] state=%d (t=%.1fs)\n", s, waited / 1000.0);
                fflush(stdout);
                last = s;
            }
            if (s == 7) break;
            msleep(100);
            waited += 100;
        }
        if (last != 7) {
            printf("[harness] no state 7 after %d ms; proceeding to login anyway\n", waited);
            fflush(stdout);
        }

        MvgLoginInfo li;
        li.game_token = token;
        li.gateway_hosts = hosts;
        li.external_sid = NULL;
        int lr = fn_login(&li);
        printf("[harness] MvgRegisterLogin -> %d\n", lr);
        fflush(stdout);

        int total = seconds * 10;
        for (int i = 0; i < total; i++) {
            int s = fn_state();
            if (s != last) {
                printf("[harness] state=%d (t=%.1fs) connected=%d\n", s, i / 10.0, fn_conn ? fn_conn() : -1);
                fflush(stdout);
                last = s;
            }
            if (s == 0 && (i % 100) == 0) {
                printf("[harness] alive t=%.1fs connected=%d\n", i / 10.0, fn_conn ? fn_conn() : -1);
                fflush(stdout);
            }
            msleep(100);
        }
        printf("[harness] final state=%d connected=%d\n", fn_state(), fn_conn ? fn_conn() : -1);
        fflush(stdout);
        if (fn_logout) {
            printf("[harness] MvgRegisterLogout\n");
            fflush(stdout);
            fn_logout();
        }
        return 0;
    }
}
