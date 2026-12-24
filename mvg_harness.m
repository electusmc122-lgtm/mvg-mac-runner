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

// Direct scan for the serialized AuthenticationRequest: field 1 starts with
// 0x0A <len> "idfv;". We validate the full protobuf (fields 1 machine_id,
// 4 game_token JWT, 5 client RSA SPKI base64) and dump the exact buffer.
static size_t idfv_pb_len(const unsigned char *b, size_t avail) {
    size_t pos = 0, last = 0;
    int have1 = 0, have4 = 0, have5 = 0, first = 1;
    while (pos < avail) {
        uint64_t key = 0;
        int shift = 0, ok = 0;
        while (pos < avail && shift < 64) {
            unsigned char c = b[pos++];
            key |= (uint64_t)(c & 0x7f) << shift;
            if (!(c & 0x80)) { ok = 1; break; }
            shift += 7;
        }
        if (!ok || (key >> 3) == 0 || (key >> 3) > 31) break;
        unsigned field = (unsigned)(key >> 3);
        unsigned wire = (unsigned)(key & 7);
        if (wire == 0) {
            shift = 0; ok = 0;
            while (pos < avail && shift < 64) {
                unsigned char c = b[pos++];
                if (!(c & 0x80)) { ok = 1; break; }
                shift += 7;
            }
            if (!ok) break;
        } else if (wire == 1) {
            if (avail - pos < 8) break;
            pos += 8;
        } else if (wire == 5) {
            if (avail - pos < 4) break;
            pos += 4;
        } else if (wire == 2) {
            uint64_t len = 0;
            shift = 0; ok = 0;
            while (pos < avail && shift < 64) {
                unsigned char c = b[pos++];
                len |= (uint64_t)(c & 0x7f) << shift;
                if (!(c & 0x80)) { ok = 1; break; }
                shift += 7;
            }
            if (!ok || len > (uint64_t)(avail - pos)) break;
            const unsigned char *val = b + pos;
            if (field == 1) {
                if (first) {
                    if (!(len >= 6 && memcmp(val, "idfv;", 5) == 0)) break;
                    have1 = 1;
                } else if (len >= 6 && memcmp(val, "idfv;", 5) == 0) {
                    have1 = 1;
                }
            } else if (field == 4) {
                if (len >= 64 && val[0] == 'e' && val[1] == 'y' && val[2] == 'J') have4 = 1;
            } else if (field == 5) {
                if (len >= 200 && len <= 600 && val[0] == 'M' && val[1] == 'I' &&
                    val[2] == 'I' && val[3] == 'B') have5 = 1;
            }
            pos += (size_t)len;
        } else {
            break;
        }
        first = 0;
        last = pos;
    }
    if (!(have1 && have4 && have5)) return 0;
    if (last < 512 || last > 8192) return 0;
    return last;
}

static int scan_idfv_pass(void) {
    mach_port_t task = mach_task_self();
    vm_address_t region = 0;
    natural_t depth = 0;
    const size_t CHUNK = 1024 * 1024;
    const size_t OVER = 8192;
    unsigned char *buf = (unsigned char *)malloc(CHUNK + OVER + 64);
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
            && size >= 128 && size <= (vm_size_t)128ULL * 1024 * 1024) {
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
                    const unsigned char *p = buf;
                    const unsigned char *e = buf + total;
                    while (p + 5 <= e && !g_scan_found) {
                        const unsigned char *hit = memchr(p, 'i', (size_t)(e - p) - 4);
                        if (!hit) break;
                        if (hit[1] == 'd' && hit[2] == 'f' && hit[3] == 'v' && hit[4] == ';') {
                            size_t j = (size_t)(hit - buf);
                            if (j >= 2 && buf[j - 2] == 0x0A) {
                                size_t cand_off = j - 2;
                                size_t avail = total - cand_off;
                                if (avail > 8192) avail = 8192;
                                size_t plen = idfv_pb_len(buf + cand_off, avail);
                                if (plen) {
                                    if (__sync_bool_compare_and_swap(&g_scan_found, 0, 1)) {
                                        uint64_t addr = base + (uint64_t)cand_off;
                                        wlog("[scan] AuthenticationRequest plaintext at 0x%llx len=%zu",
                                             (unsigned long long)addr, plen);
                                        int w = write_file_raw("/tmp/mvg_auth_plain.bin", buf + cand_off, plen);
                                        wlog("[scan] wrote /tmp/mvg_auth_plain.bin (%d bytes)", w);
                                        for (size_t o = 0; o < plen; o += 64) {
                                            char line[256];
                                            int pos = snprintf(line, sizeof(line), "[scan] %04zx ", o);
                                            for (size_t k = 0; k < 64 && o + k < plen; k++) {
                                                pos += snprintf(line + pos, sizeof(line) - (size_t)pos,
                                                                "%02x", buf[cand_off + o + k]);
                                            }
                                            wlog("%s", line);
                                        }
                                    }
                                    break;
                                }
                            }
                        }
                        p = hit + 1;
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
    return g_scan_found;
}

// ------------------------------------------------------------------ embedded-key scanner
// The framework decrypts its embedded server RSA public key at runtime (iOS
// notes: mvg_crypto_init_keys). A background thread sweeps readable memory
// from before dlopen and dumps every distinct RSA modulus (PKCS#1 canonical).
static const unsigned char k_spki_tail[17] = {
    0x30,0x0d,0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x01,0x05,0x00,0x03,0x82
};
static const unsigned char k_pkcs1_head[5] = {0x02,0x82,0x01,0x01,0x00};
static const unsigned char k_pkcs1_head4096[5] = {0x02,0x82,0x02,0x01,0x00};
static const char k_pem_head[] = "-----BEGIN ";
#define KEY_SLOTS 64
static unsigned char g_key_data[KEY_SLOTS][1024];
static size_t g_key_len[KEY_SLOTS];
static unsigned char g_key_mod[KEY_SLOTS][512];
static size_t g_key_modlen[KEY_SLOTS];
static int g_key_count = 0;
static int g_pem_count = 0;

static int key_canon(const unsigned char *der, size_t len, int kind,
                     const unsigned char **canon, size_t *canon_len) {
    if (kind == 2) {
        if (len < 272 || der[0] != 0x30 || der[1] != 0x82) return 0;
        *canon = der;
        *canon_len = len;
        return 1;
    }
    if (len < 294 || der[0] != 0x30 || der[1] != 0x82) return 0;
    size_t inner = ((size_t)der[26] << 8) | der[27];
    if (len != 28 + inner || der[24] != 0x30 || der[25] != 0x82) return 0;
    *canon = der + 24;
    *canon_len = 4 + inner;
    return 1;
}

static void key_report(const unsigned char *der, size_t len, uint64_t addr, int kind,
                       const unsigned char *ctx, size_t ctxlen, uint64_t ctxaddr) {
    if (len < 64 || len > 1200) return;
    const unsigned char *canon = NULL;
    size_t clen = 0;
    if (!key_canon(der, len, kind, &canon, &clen)) return;
    if (clen < 260 || clen > 600 || canon[4] != 0x02 || canon[5] != 0x82) return;
    size_t mfield = ((size_t)canon[6] << 8) | canon[7];
    if (canon[8] != 0x00 || mfield < 257 || mfield > 513) return;
    size_t mlen = mfield - 1;
    const unsigned char *mod = canon + 9;
    int bits = (int)(mlen * 8);
    if (bits != 2048 && bits != 4096) return;
    for (int i = 0; i < g_key_count; i++) {
        if (g_key_modlen[i] == mlen && memcmp(g_key_mod[i], mod, mlen) == 0) return;
    }
    if (g_key_count >= KEY_SLOTS) {
        static int full_logged = 0;
        if (!full_logged) {
            full_logged = 1;
            wlog("[keyscan] slots full (%d), dropping further keys", KEY_SLOTS);
        }
        return;
    }
    int idx = g_key_count++;
    if (clen > sizeof(g_key_data[0])) clen = sizeof(g_key_data[0]);
    memcpy(g_key_data[idx], canon, clen);
    g_key_len[idx] = clen;
    memcpy(g_key_mod[idx], mod, mlen);
    g_key_modlen[idx] = mlen;
    char path[128];
    snprintf(path, sizeof(path), "/tmp/mvg_memkey_%d.bin", idx);
    int w = write_file_raw(path, canon, clen);
    int kw = -1;
    char kpath[128];
    kpath[0] = 0;
    if (bits == 2048 && ctx && ctxlen > 0) {
        snprintf(kpath, sizeof(kpath), "/tmp/mvg_keyctx_%d.bin", idx);
        kw = write_file_raw(kpath, ctx, ctxlen);
    }
    wlog("[keyscan] key#%d bits=%d kind=%d addr=0x%llx derlen=%zu canon=%zu mod0=%02x%02x wrote=%d path=%s ctxwrote=%d ctx=%s ctxaddr=0x%llx",
         idx, bits, kind, (unsigned long long)addr, len, clen, mod[0], mod[1], w, path, kw, kpath,
         (unsigned long long)ctxaddr);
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

static void key_report_ctx(const unsigned char *buf, size_t total, size_t koff,
                           uint64_t base, size_t tot, int kind) {
    const unsigned char *ctx = NULL;
    size_t ctxlen = 0;
    uint64_t ctxaddr = 0;
    if (tot >= 270 && tot <= 294 && koff >= 256 && koff + tot + 256 <= total) {
        ctx = buf + koff - 256;
        ctxlen = 512 + tot;
        ctxaddr = base + (uint64_t)(koff - 256);
    }
    key_report(buf + koff, tot, base + (uint64_t)koff, kind, ctx, ctxlen, ctxaddr);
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
        int wr = (info.protection & (VM_PROT_READ | VM_PROT_WRITE)) == (VM_PROT_READ | VM_PROT_WRITE);
        int ro_data = (info.protection & VM_PROT_READ) && !(info.protection & VM_PROT_EXECUTE)
                      && size <= (vm_size_t)8ULL * 1024 * 1024;
        if ((wr || ro_data) && size >= 64 && size <= (vm_size_t)128ULL * 1024 * 1024) {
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
                                        key_report_ctx(buf, total, i - 4, base, tot, 1);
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
                                    key_report_ctx(buf, total, i - 4, base, tot, 2);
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

// ------------------------------------------------------------------ OpenSSL 1.1.1i RSA struct scanner
// mvg statically links OpenSSL 1.1.1i (symbols stripped). Fixed layouts:
//   bignum_st { BN_ULONG *d; int top; int dmax; int neg; int flags; }  (24 B)
//   rsa_st    { int pad; int32 version; const RSA_METHOD *meth; ENGINE *engine;
//               BIGNUM *n; BIGNUM *e; BIGNUM *d; BIGNUM *p; ... }
// The RSA_METHOD pointer at rsa+0x08 points into the mvg image's static data.
// Scanning readable memory for image-internal qwords and validating the
// candidate struct yields every live RSA key (client keypair has d != NULL,
// embedded server key is public-only).
static uint64_t g_img_base = 0, g_img_end = 0;
static int g_rsa_count = 0;
static unsigned char g_rsa_mods[64][512];
static size_t g_rsa_modlens[64];

static int safe_read_mem(uint64_t addr, void *out, size_t len) {
    mach_vm_size_t got = 0;
    kern_return_t kr = mach_vm_read_overwrite(mach_task_self(), (mach_vm_address_t)addr,
                                              (mach_vm_size_t)len, (mach_vm_address_t)out, &got);
    return kr == KERN_SUCCESS && got == len;
}

static void rsa_candidate(uint64_t a, uint64_t meth, int tag) {
    unsigned char raw[0x80];
    if (!safe_read_mem(a, raw, sizeof(raw))) return;
    uint32_t pad = 0, ver = 0;
    memcpy(&pad, raw, 4);
    memcpy(&ver, raw + 4, 4);
    if (pad != 0 || ver != 0) return;
    uint64_t engine = 0, n_ptr = 0, e_ptr = 0, d_ptr = 0, p_ptr = 0;
    memcpy(&engine, raw + 0x10, 8);
    memcpy(&n_ptr, raw + 0x18, 8);
    memcpy(&e_ptr, raw + 0x20, 8);
    memcpy(&d_ptr, raw + 0x28, 8);
    memcpy(&p_ptr, raw + 0x30, 8);
    if (!n_ptr || !e_ptr) return;
    unsigned char nb[24], eb[24];
    if (!safe_read_mem(n_ptr, nb, sizeof(nb)) || !safe_read_mem(e_ptr, eb, sizeof(eb))) return;
    uint64_t nd = 0, ed = 0;
    int32_t ntop = 0, ndmax = 0, nneg = 0, nflags = 0;
    int32_t etop = 0, edmax = 0, eneg = 0, eflags = 0;
    memcpy(&nd, nb, 8);
    memcpy(&ntop, nb + 8, 4); memcpy(&ndmax, nb + 12, 4);
    memcpy(&nneg, nb + 16, 4); memcpy(&nflags, nb + 20, 4);
    memcpy(&ed, eb, 8);
    memcpy(&etop, eb + 8, 4); memcpy(&edmax, eb + 12, 4);
    memcpy(&eneg, eb + 16, 4); memcpy(&eflags, eb + 20, 4);
    (void)eflags;
    if (ntop < 16 || ntop > 64 || nneg != 0 || nd == 0 || ndmax < ntop) return;
    if (etop != 1 || eneg != 0 || ed == 0 || edmax < 1) return;
    uint64_t eval = 0;
    if (!safe_read_mem(ed, &eval, 8)) return;
    if (eval != 65537 && eval != 17 && eval != 3) return;
    size_t nbytes = (size_t)ntop * 8;
    if (nbytes > sizeof(g_rsa_mods[0])) return;
    unsigned char words[512];
    if (!safe_read_mem(nd, words, nbytes)) return;
    unsigned char mod[512];
    for (int k = 0; k < ntop; k++) {
        uint64_t w = 0;
        memcpy(&w, words + (size_t)(ntop - 1 - k) * 8, 8);
        for (int b = 0; b < 8; b++) mod[k * 8 + b] = (unsigned char)(w >> (56 - 8 * b));
    }
    if (mod[0] == 0) return;
    if ((mod[nbytes - 1] & 1) == 0) return;
    for (int i = 0; i < g_rsa_count; i++) {
        if (g_rsa_modlens[i] == nbytes && memcmp(g_rsa_mods[i], mod, nbytes) == 0) return;
    }
    if (g_rsa_count >= 64) return;
    int idx = g_rsa_count++;
    memcpy(g_rsa_mods[idx], mod, nbytes);
    g_rsa_modlens[idx] = nbytes;
    char p[160];
    snprintf(p, sizeof(p), "/tmp/mvg_rsa_%d.mod", idx);
    write_file_raw(p, mod, nbytes);
    snprintf(p, sizeof(p), "/tmp/mvg_rsa_%d.struct", idx);
    write_file_raw(p, raw, sizeof(raw));
    snprintf(p, sizeof(p), "/tmp/mvg_rsa_%d.n.bin", idx);
    unsigned char tmp[536];
    memcpy(tmp, nb, 24);
    memcpy(tmp + 24, words, nbytes);
    write_file_raw(p, tmp, 24 + nbytes);
    wlog("[rsa] tag=%d #%d rsa=0x%llx meth=0x%llx(moff=0x%llx) e=%llu top=%d dmax=%d nflags=%d priv=%d hasp=%d engine=0x%llx nptr=0x%llx mod0=%02x%02x%02x%02x",
         tag, idx, (unsigned long long)a, (unsigned long long)meth,
         (unsigned long long)(meth - g_img_base), (unsigned long long)eval,
         ntop, ndmax, nflags, d_ptr != 0 ? 1 : 0, p_ptr != 0 ? 1 : 0,
         (unsigned long long)engine, (unsigned long long)n_ptr, mod[0], mod[1], mod[2], mod[3]);
}

static void scan_rsa_pass(int tag) {
    if (!g_img_base) { wlog("[rsa] no image base"); return; }
    mach_port_t task = mach_task_self();
    vm_address_t region = 0;
    natural_t depth = 0;
    const size_t CHUNK = 1024 * 1024;
    const size_t OVER = 256;
    unsigned char *buf = (unsigned char *)malloc(CHUNK + OVER + 32);
    if (!buf) return;
    uint64_t lo = g_img_base + 0x1000, hi = g_img_end;
    int regions = 0;
    size_t scanned = 0;
    while (1) {
        vm_size_t size = 0;
        struct vm_region_submap_info_64 info;
        memset(&info, 0, sizeof(info));
        mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
        kern_return_t kr = vm_region_recurse_64(task, &region, &size, &depth,
                                                (vm_region_info_t)&info, &count);
        if (kr != KERN_SUCCESS) break;
        if (info.is_submap) { depth++; continue; }
        int wr = (info.protection & (VM_PROT_READ | VM_PROT_WRITE)) == (VM_PROT_READ | VM_PROT_WRITE);
        int ro = (info.protection & VM_PROT_READ) && !(info.protection & VM_PROT_EXECUTE)
                 && size <= (vm_size_t)8ULL * 1024 * 1024;
        if ((wr || ro) && size >= 48 && size <= (vm_size_t)128ULL * 1024 * 1024) {
            regions++;
            vm_address_t a = region, end = region + size;
            size_t carry = 0;
            while (a < end) {
                size_t n = (size_t)((end - a) > CHUNK ? CHUNK : (end - a));
                mach_vm_size_t out = 0;
                kern_return_t r2 = mach_vm_read_overwrite(task, (mach_vm_address_t)a, (mach_vm_size_t)n,
                                                          (mach_vm_address_t)(buf + carry), &out);
                size_t got = (r2 == KERN_SUCCESS) ? (size_t)out : 0;
                if (got) {
                    scanned += got;
                    size_t total = carry + got;
                    uint64_t abase = (uint64_t)(a - carry);
                    for (size_t i = 0; i + 8 <= total; i += 8) {
                        uint64_t v = 0;
                        memcpy(&v, buf + i, 8);
                        if (v >= lo && v < hi && i >= 8) {
                            uint64_t cand = abase + (uint64_t)i - 8;
                            if ((cand & 7) == 0) rsa_candidate(cand, v, tag);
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
    wlog("[rsa] scan tag=%d done regions=%d scanned=%zuMB found_total=%d", tag, regions, scanned / (1024 * 1024), g_rsa_count);
}

// ------------------------------------------------------------------ BIGNUM scanner (2048-bit RSA moduli)
// Finds OpenSSL bignum_st structures with top==32 (2048-bit) whose limbs form
// an odd 2048-bit number with the top bit set (valid RSA modulus shape).
// Independent of rsa_st/EVP_PKEY layout and of where the RSA_METHOD lives.
static int g_bn_count = 0;
static unsigned char g_bn_mods[128][256];
static unsigned char g_bn_buf[1024 * 1024];

static void bn_candidate(uint64_t a, uint64_t dptr, int32_t top, int32_t dmax, int32_t flags, int tag) {
    if (top != 32 || dmax < 32 || dmax > 128 || !dptr || (dptr & 7)) return;
    uint64_t words[32];
    if (!safe_read_mem(dptr, words, sizeof(words))) return;
    if (!(words[31] & 0x8000000000000000ULL)) return;
    if ((words[0] & 1) == 0) return;
    unsigned char mod[256];
    for (int k = 0; k < 32; k++) {
        uint64_t w = words[31 - k];
        for (int b = 0; b < 8; b++) mod[k * 8 + b] = (unsigned char)(w >> (56 - 8 * b));
    }
    for (int i = 0; i < g_bn_count; i++) {
        if (memcmp(g_bn_mods[i], mod, 256) == 0) return;
    }
    if (g_bn_count >= 128) return;
    int idx = g_bn_count++;
    memcpy(g_bn_mods[idx], mod, 256);
    char p[128];
    snprintf(p, sizeof(p), "/tmp/mvg_bn_%d.mod", idx);
    write_file_raw(p, mod, 256);
    wlog("[bn] tag=%d #%d bignum=0x%llx d=0x%llx top=%d dmax=%d flags=%d mod0=%02x%02x%02x%02x%02x%02x%02x%02x",
         tag, idx, (unsigned long long)a, (unsigned long long)dptr, top, dmax, flags,
         mod[0], mod[1], mod[2], mod[3], mod[4], mod[5], mod[6], mod[7]);
}

static void scan_bn_pass(int tag) {
    mach_port_t task = mach_task_self();
    vm_address_t region = 0;
    natural_t depth = 0;
    const size_t CHUNK = sizeof(g_bn_buf);
    int regions = 0;
    size_t scanned = 0;
    while (1) {
        vm_size_t size = 0;
        struct vm_region_submap_info_64 info;
        memset(&info, 0, sizeof(info));
        mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
        kern_return_t kr = vm_region_recurse_64(task, &region, &size, &depth,
                                                (vm_region_info_t)&info, &count);
        if (kr != KERN_SUCCESS) break;
        if (info.is_submap) { depth++; continue; }
        int wr = (info.protection & (VM_PROT_READ | VM_PROT_WRITE)) == (VM_PROT_READ | VM_PROT_WRITE);
        int ro = (info.protection & VM_PROT_READ) && !(info.protection & VM_PROT_EXECUTE)
                 && size >= 4096 && size <= (vm_size_t)8ULL * 1024 * 1024;
        if ((wr || ro) && size >= 48 && size <= (vm_size_t)128ULL * 1024 * 1024) {
            regions++;
            vm_address_t a = region, end = region + size;
            while (a < end) {
                size_t n = (size_t)((end - a) > CHUNK ? CHUNK : (end - a));
                mach_vm_size_t out = 0;
                kern_return_t r2 = mach_vm_read_overwrite(task, (mach_vm_address_t)a, (mach_vm_size_t)n,
                                                          (mach_vm_address_t)g_bn_buf, &out);
                size_t got = (r2 == KERN_SUCCESS) ? (size_t)out : 0;
                if (got) {
                    scanned += got;
                    for (size_t i = 0; i + 24 <= got; i += 8) {
                        int32_t top = 0, dmax = 0, neg = 0, flags = 0;
                        memcpy(&top, g_bn_buf + i + 8, 4);
                        if (top != 32) continue;
                        memcpy(&dmax, g_bn_buf + i + 12, 4);
                        if (dmax < 32 || dmax > 128) continue;
                        memcpy(&neg, g_bn_buf + i + 16, 4);
                        if (neg != 0) continue;
                        memcpy(&flags, g_bn_buf + i + 20, 4);
                        if (flags & ~0x0f) continue;
                        uint64_t dptr = 0;
                        memcpy(&dptr, g_bn_buf + i, 8);
                        uint64_t cand = (uint64_t)(a + i);
                        if ((cand & 7) == 0) bn_candidate(cand, dptr, top, dmax, flags, tag);
                    }
                }
                a += n;
            }
        }
        region += size;
    }
    wlog("[bn] scan tag=%d done regions=%d scanned=%zuMB found_total=%d", tag, regions, scanned >> 20, g_bn_count);
}

static void *key_scan_thread(void *arg) {
    (void)arg;
    for (int pass = 0; pass < 1 && !g_scan_stop; pass++) {
        scan_keys_pass();
        usleep(2000);
    }
    return NULL;
}

static void *auth_scan_thread(void *arg) {
    (void)arg;
    for (int pass = 0; pass < 20000 && !g_scan_found && !g_scan_stop; pass++) {
        scan_idfv_pass();
        if (g_scan_found) break;
        usleep(500);
    }
    if (!g_scan_found) wlog("[scan] gave up without finding plaintext");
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
        wlog("[phase] post-dlopen");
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
        {
            Dl_info di;
            memset(&di, 0, sizeof(di));
            if (dladdr((void *)fn_init, &di) && di.dli_fbase) {
                g_img_base = (uint64_t)(uintptr_t)di.dli_fbase;
                g_img_end = g_img_base + 0x12c5800ULL;
            }
            wlog("[harness] image base=0x%llx end=0x%llx", (unsigned long long)g_img_base, (unsigned long long)g_img_end);
        }

        MvgInitCfg cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.on_state = on_state;
        cfg.game_id = "com.riotgames.league";
        cfg.str2 = "";
        cfg.u24 = 1;
        cfg.cb1 = cb1;

        atexit(on_exit_msg);
        wlog("[phase] pre-init");
        wlog("[harness] calling MvgInit at %p cfg=%p", (void *)fn_init, (void *)&cfg);
        int r = fn_init(&cfg);
        wlog("[harness] MvgInit -> %d", r);
        wlog("[phase] post-init");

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
        } else {
            scan_rsa_pass(7);
            scan_bn_pass(7);
        }

        g_scan_tok = (const unsigned char *)token;
        g_scan_tok_len = strlen(token);
        for (int st = 0; st < 3; st++) {
            pthread_t scan_th;
            if (pthread_create(&scan_th, NULL, auth_scan_thread, NULL) == 0) pthread_detach(scan_th);
        }
        wlog("[phase] pre-login");
        void (*fn_set_limbs)(int) = (void (*)(int))dlsym(RTLD_DEFAULT, "mvg_interpose_set_limbs");
        wlog("[harness] mvg_interpose_set_limbs=%p", (void *)fn_set_limbs);
        if (fn_set_limbs) fn_set_limbs(1);
        MvgLoginInfo li;
        li.game_token = token;
        li.gateway_hosts = hosts;
        li.external_sid = NULL;
        int lr = fn_login(&li);
        wlog("[harness] MvgRegisterLogin -> %d", lr);
        wlog("[phase] post-login-call");
        scan_bn_pass(50);

        int total = seconds * 10;
        int rsa5_done = 0;
        for (int i = 0; i < total; i++) {
            int s = fn_state();
            if (s != last) {
                wlog("[harness] state=%d (t=%.1fs) connected=%d", s, i / 10.0,
                     fn_conn ? fn_conn() : -1);
                last = s;
            }
            if (s == 5 && !rsa5_done) {
                rsa5_done = 1;
                if (fn_set_limbs) fn_set_limbs(0);
                scan_rsa_pass(5);
                scan_bn_pass(5);
            }
            if (s == 0 && !rsa5_done) {
                rsa5_done = 1;
                scan_rsa_pass(0);
                scan_bn_pass(0);
            }
            if (i < 80 && (i % 3) == 0) scan_bn_pass(100 + i);
            if (s == 0 && (i % 100) == 0) {
                wlog("[harness] alive t=%.1fs connected=%d", i / 10.0, fn_conn ? fn_conn() : -1);
            }
            msleep(100);
        }
        wlog("[harness] final state=%d connected=%d", fn_state(), fn_conn ? fn_conn() : -1);
        if (fn_set_limbs) fn_set_limbs(0);
        if (fn_logout) {
            wlog("[harness] MvgRegisterLogout");
            fn_logout();
        }
        return 0;
    }
}
