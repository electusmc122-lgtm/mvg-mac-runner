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
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach/vm_region.h>
#include <pthread.h>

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

// ------------------------------------------------------------------ auth plaintext scanner
// The framework serializes AuthenticationRequest into a protobuf buffer before
// sealing it. While the relay holds the HTTP response open, scan our own
// writable memory for the game_token JWT; the only hit preceded within ~120
// bytes by "idfv;" is the serialized AuthenticationRequest.
static const unsigned char *g_scan_tok = NULL;
static size_t g_scan_tok_len = 0;
static volatile int g_scan_found = 0;
static volatile int g_scan_stop = 0;

static int write_file_raw(const char *path, const void *data, size_t n) {
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0) return -1;
    const unsigned char *p = (const unsigned char *)data;
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, p + off, n - off);
        if (w <= 0) break;
        off += (size_t)w;
    }
    close(fd);
    return (int)off;
}

static size_t pb_prefix_len(const unsigned char *buf, size_t avail) {
    size_t pos = 0, last_good = 0;
    while (pos < avail) {
        uint64_t key = 0; int shift = 0, ok = 0;
        while (pos < avail && shift < 64) {
            unsigned char b = buf[pos++];
            key |= (uint64_t)(b & 0x7f) << shift;
            if (!(b & 0x80)) { ok = 1; break; }
            shift += 7;
        }
        if (!ok || (key >> 3) == 0 || (key >> 3) > 15) break;
        int wire = (int)(key & 7);
        if (wire == 0) {
            shift = 0; ok = 0;
            while (pos < avail && shift < 64) {
                unsigned char b = buf[pos++];
                if (!(b & 0x80)) { ok = 1; break; }
                shift += 7;
            }
            if (!ok) break;
        } else if (wire == 2) {
            uint64_t len = 0; shift = 0; ok = 0;
            while (pos < avail && shift < 64) {
                unsigned char b = buf[pos++];
                len |= (uint64_t)(b & 0x7f) << shift;
                if (!(b & 0x80)) { ok = 1; break; }
                shift += 7;
            }
            if (!ok || len > (uint64_t)(avail - pos)) break;
            pos += (size_t)len;
        } else if (wire == 1) {
            if (avail - pos < 8) break;
            pos += 8;
        } else if (wire == 5) {
            if (avail - pos < 4) break;
            pos += 4;
        } else {
            break;
        }
        last_good = pos;
    }
    return last_good;
}

static int try_auth_candidate(const unsigned char *buf, size_t total, size_t tok_off, uint64_t abs_base) {
    size_t lo = tok_off > 240 ? tok_off - 240 : 0;
    for (size_t j = tok_off; j > lo; ) {
        j--;
        if (j + 5 > total) continue;
        if (buf[j] == 'i' && buf[j+1] == 'd' && buf[j+2] == 'f' && buf[j+3] == 'v' && buf[j+4] == ';') {
            if (j < 2 || buf[j-2] != 0x0A) continue;
            const unsigned char *cand = buf + (j - 2);
            size_t avail = total - (j - 2);
            if (avail > 8192) avail = 8192;
            size_t plen = pb_prefix_len(cand, avail);
            if (plen < 512 || plen > 4096) continue;
            uint64_t addr = abs_base + (uint64_t)(j - 2);
            wlog("[scan] AuthenticationRequest plaintext at 0x%llx len=%zu", (unsigned long long)addr, plen);
            int w = write_file_raw("/tmp/mvg_auth_plain.bin", cand, plen);
            wlog("[scan] wrote /tmp/mvg_auth_plain.bin (%d bytes)", w);
            for (size_t o = 0; o < plen; o += 64) {
                char line[256];
                int pos = snprintf(line, sizeof(line), "[scan] %04zx ", o);
                for (size_t k = 0; k < 64 && o + k < plen; k++) {
                    pos += snprintf(line + pos, sizeof(line) - (size_t)pos, "%02x", cand[o + k]);
                }
                wlog("%s", line);
            }
            g_scan_found = 1;
            return 1;
        }
    }
    return 0;
}

static int scan_token_pass(void) {
    mach_port_t task = mach_task_self();
    vm_address_t region = 0;
    natural_t depth = 0;
    const size_t CHUNK = 1024 * 1024;
    size_t bufsz = CHUNK + g_scan_tok_len + 16;
    unsigned char *buf = (unsigned char *)malloc(bufsz);
    if (!buf) return 0;
    while (1) {
        vm_size_t size = 0;
        struct vm_region_submap_info_64 info;
        mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
        memset(&info, 0, sizeof(info));
        kern_return_t kr = vm_region_recurse_64(task, &region, &size, &depth,
                                                (vm_region_info_t)&info, &count);
        if (kr != KERN_SUCCESS) break;
        if (info.is_submap) { depth++; continue; }
        if ((info.protection & (VM_PROT_READ | VM_PROT_WRITE)) == (VM_PROT_READ | VM_PROT_WRITE)
            && size >= g_scan_tok_len && size <= (vm_size_t)1024ULL * 1024 * 1024) {
            vm_address_t a = region;
            vm_address_t end = region + size;
            size_t carry = 0;
            while (a < end && !g_scan_found) {
                size_t n = (size_t)((end - a) > CHUNK ? CHUNK : (end - a));
                mach_vm_size_t out = 0;
                kern_return_t r2 = mach_vm_read_overwrite(task, (mach_vm_address_t)a,
                                                          (mach_vm_size_t)n,
                                                          (mach_vm_address_t)(buf + carry), &out);
                size_t got = (r2 == KERN_SUCCESS) ? (size_t)out : 0;
                if (got) {
                    size_t total = carry + got;
                    uint64_t base = (uint64_t)(a - carry);
                    for (size_t i = 0; i + g_scan_tok_len <= total && !g_scan_found; ) {
                        size_t k = i;
                        int found = 0;
                        for (; k + g_scan_tok_len <= total; k++) {
                            if (buf[k] == g_scan_tok[0] && memcmp(buf + k, g_scan_tok, g_scan_tok_len) == 0) {
                                found = 1;
                                break;
                            }
                        }
                        if (!found) break;
                        try_auth_candidate(buf, total, k, base);
                        i = k + 1;
                    }
                    if (total >= g_scan_tok_len) {
                        carry = g_scan_tok_len - 1;
                        memmove(buf, buf + total - carry, carry);
                    } else {
                        carry = total;
                    }
                } else {
                    carry = 0;
                }
                a += n;
            }
        }
        region += size;
    }
    free(buf);
    return g_scan_found;
}

// ------------------------------------------------------------------ embedded-key scanner
// The framework decrypts its embedded server RSA public key at runtime (iOS
// notes: mvg_crypto_init_keys). A background thread sweeps writable memory
// from before dlopen and dumps every distinct DER SPKI / PKCS#1 / PEM key blob.
static const unsigned char k_spki_tail[17] = {
    0x30,0x0d,0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x01,0x05,0x00,0x03,0x82
};
static const unsigned char k_pkcs1_head[5] = {0x02,0x82,0x01,0x01,0x00};
static const unsigned char k_pkcs1_head4096[5] = {0x02,0x82,0x02,0x01,0x00};
static const char k_pem_head[] = "-----BEGIN ";
#define KEY_SLOTS 16
static unsigned char g_key_data[KEY_SLOTS][2048];
static size_t g_key_len[KEY_SLOTS];
static int g_key_count = 0;
static int g_pem_count = 0;

static void key_report(const unsigned char *der, size_t len, uint64_t addr, int kind) {
    if (len < 64 || len > 1200) return;
    for (int i = 0; i < g_key_count; i++) {
        if (g_key_len[i] == len && memcmp(g_key_data[i], der, len) == 0) return;
    }
    if (g_key_count >= KEY_SLOTS) return;
    int idx = g_key_count++;
    memcpy(g_key_data[idx], der, len);
    g_key_len[idx] = len;
    char path[128];
    snprintf(path, sizeof(path), "/tmp/mvg_memkey_%d.bin", idx);
    int w = write_file_raw(path, der, len);
    wlog("[keyscan] key#%d kind=%d addr=0x%llx len=%zu wrote=%d path=%s",
         idx, kind, (unsigned long long)addr, len, w, path);
    for (size_t o = 0; o < len; o += 64) {
        char line[256];
        int pos = snprintf(line, sizeof(line), "[keyscan] k%d %04zx ", idx, o);
        for (size_t k = 0; k < 64 && o + k < len; k++) {
            pos += snprintf(line + pos, sizeof(line) - (size_t)pos, "%02x", der[o + k]);
        }
        wlog("%s", line);
    }
}

static void pem_report(const unsigned char *p, size_t avail, uint64_t addr) {
    size_t len = 0;
    while (len < avail && len < 1024) {
        unsigned char c = p[len];
        if (c == 0) break;
        if (!((c >= 0x20 && c < 0x7f) || c == '\n' || c == '\r')) break;
        len++;
    }
    if (len < 64) return;
    for (size_t i = 0; i + 9 <= len; i++) {
        if (memcmp(p + i, "-----END ", 9) == 0) {
            size_t e = i + 9;
            while (e < len && p[e] != '\n' && p[e] != '\r') e++;
            while (e < len && (p[e] == '\n' || p[e] == '\r')) e++;
            len = e;
            break;
        }
    }
    if (g_pem_count >= 4) return;
    int idx = g_pem_count++;
    char path[128];
    snprintf(path, sizeof(path), "/tmp/mvg_mempem_%d.bin", idx);
    int w = write_file_raw(path, p, len);
    char preview[120];
    size_t n = len < sizeof(preview) - 1 ? len : sizeof(preview) - 1;
    memcpy(preview, p, n);
    preview[n] = 0;
    for (size_t k = 0; k < n; k++) if (preview[k] == '\n' || preview[k] == '\r') preview[k] = ' ';
    wlog("[keyscan] pem#%d addr=0x%llx len=%zu wrote=%d path=%s text=%s",
         idx, (unsigned long long)addr, len, w, path, preview);
}

static int scan_keys_pass(void) {
    mach_port_t task = mach_task_self();
    vm_address_t region = 0;
    natural_t depth = 0;
    const size_t CHUNK = 1024 * 1024;
    const size_t OVER = 2048;
    unsigned char *buf = (unsigned char *)malloc(CHUNK + OVER + 16);
    if (!buf) return 0;
    while (1) {
        vm_size_t size = 0;
        struct vm_region_submap_info_64 info;
        mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
        memset(&info, 0, sizeof(info));
        kern_return_t kr = vm_region_recurse_64(task, &region, &size, &depth,
                                                (vm_region_info_t)&info, &count);
        if (kr != KERN_SUCCESS) break;
        if (info.is_submap) { depth++; continue; }
        if ((info.protection & (VM_PROT_READ | VM_PROT_WRITE)) == (VM_PROT_READ | VM_PROT_WRITE)
            && size >= 64 && size <= (vm_size_t)1024ULL * 1024 * 1024) {
            vm_address_t a = region;
            vm_address_t end = region + size;
            size_t carry = 0;
            while (a < end) {
                size_t n = (size_t)((end - a) > CHUNK ? CHUNK : (end - a));
                mach_vm_size_t out = 0;
                kern_return_t r2 = mach_vm_read_overwrite(task, (mach_vm_address_t)a,
                                                          (mach_vm_size_t)n,
                                                          (mach_vm_address_t)(buf + carry), &out);
                size_t got = (r2 == KERN_SUCCESS) ? (size_t)out : 0;
                if (got) {
                    size_t total = carry + got;
                    uint64_t base = (uint64_t)(a - carry);
                    for (size_t i = 0; i + 32 < total; i++) {
                        unsigned char c = buf[i];
                        if (c == 0x30 && i >= 4 && buf[i + 1] == 0x0d && buf[i + 2] == 0x06 &&
                            memcmp(buf + i, k_spki_tail, 17) == 0) {
                            if (buf[i - 4] == 0x30 && buf[i - 3] == 0x82) {
                                size_t L = ((size_t)buf[i - 2] << 8) | buf[i - 1];
                                size_t tot = 4 + L;
                                if (tot >= 260 && tot <= 1200 && i - 4 + tot <= total &&
                                    buf[i + 20] == 0x30 && buf[i + 21] == 0x82 &&
                                    buf[i + 24] == 0x02 && buf[i + 25] == 0x82) {
                                    size_t inner = ((size_t)buf[i + 22] << 8) | buf[i + 23];
                                    if (tot == 28 + inner) {
                                        key_report(buf + i - 4, tot, base + i - 4, 1);
                                    }
                                }
                            }
                        } else if (c == 0x02 && i >= 4 && buf[i + 1] == 0x82 && i + 5 < total &&
                                   (memcmp(buf + i, k_pkcs1_head, 5) == 0 ||
                                    memcmp(buf + i, k_pkcs1_head4096, 5) == 0)) {
                            if (buf[i - 4] == 0x30 && buf[i - 3] == 0x82) {
                                size_t L = ((size_t)buf[i - 2] << 8) | buf[i - 1];
                                size_t tot = 4 + L;
                                if (tot >= 260 && tot <= 1200 && i - 4 + tot <= total) {
                                    key_report(buf + i - 4, tot, base + i - 4, 2);
                                }
                            }
                        } else if (c == '-' && i + 12 < total && memcmp(buf + i, k_pem_head, 11) == 0) {
                            pem_report(buf + i, total - i, base + i);
                        }
                    }
                    if (total >= OVER) {
                        carry = OVER;
                        memmove(buf, buf + total - carry, carry);
                    } else {
                        carry = total;
                    }
                } else {
                    carry = 0;
                }
                a += n;
            }
        }
        region += size;
    }
    free(buf);
    return 0;
}

static void *key_scan_thread(void *arg) {
    (void)arg;
    for (int pass = 0; pass < 6000 && !g_scan_stop; pass++) {
        scan_keys_pass();
        usleep(2000);
    }
    return NULL;
}

static void *auth_scan_thread(void *arg) {
    (void)arg;
    for (int pass = 0; pass < 1500 && !g_scan_found && !g_scan_stop; pass++) {
        scan_token_pass();
        if (g_scan_found) break;
        usleep(5000);
    }
    if (!g_scan_found) wlog("[scan] gave up after passes without finding plaintext");
    return NULL;
}

int main(int argc, char **argv) {
    g_log_fd = open("/tmp/mvg_harness_direct.log", O_CREAT | O_WRONLY | O_APPEND, 0644);
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    install_signal_handlers();
    {
        pthread_t key_th;
        if (pthread_create(&key_th, NULL, key_scan_thread, NULL) == 0) pthread_detach(key_th);
    }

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

        g_scan_tok = (const unsigned char *)token;
        g_scan_tok_len = strlen(token);
        {
            pthread_t scan_th;
            if (pthread_create(&scan_th, NULL, auth_scan_thread, NULL) == 0) pthread_detach(scan_th);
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
