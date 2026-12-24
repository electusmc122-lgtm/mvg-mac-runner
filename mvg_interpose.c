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
#include <stdint.h>
#include <malloc/malloc.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach/vm_region.h>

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

/* ------------------------------------------------------------------ auth plaintext capture on free
 * The framework serializes AuthenticationRequest (1827 B real) into a heap
 * block, seals it, then frees the block. Interposing free() lets us inspect
 * every 128..65536-byte block right before release:
 *   field 4 game_token -> JWT starting "eyJ..."
 *   field 5 client_rsa_public_key -> base64 SPKI starting "MIIBIjAN..."
 *   field 1 machine_id -> observed format (iOS: "idfv;<IDFV>||kcidfv;<HMAC>")
 * No timing race. Backtrace of the freeing call reveals the mvg seal path. */
static volatile int g_capture_limbs = 0;
static volatile int g_auth_found = 0;
static int g_cap_seq = 0;

/* Called by the harness to bracket the MvgRegisterLogin .. state=5 window. */
__attribute__((visibility("default"))) void mvg_interpose_set_limbs(int on) {
    g_capture_limbs = on;
    ilog("[interpose] capture_limbs=%d", on);
}

static int mem_has(const unsigned char *b, size_t n, const char *needle, size_t *off_out) {
    size_t nl = strlen(needle);
    if (n < nl) return 0;
    const unsigned char *p = b;
    const unsigned char *end = b + n - nl + 1;
    while (p < end) {
        const unsigned char *h = memchr(p, needle[0], (size_t)(end - p));
        if (!h) return 0;
        if (memcmp(h, needle, nl) == 0) {
            if (off_out) *off_out = (size_t)(h - b);
            return 1;
        }
        p = h + 1;
    }
    return 0;
}

static int pb_varint(const unsigned char *b, size_t avail, size_t *pos, uint64_t *v) {
    uint64_t r = 0;
    int sh = 0;
    while (*pos < avail && sh < 64) {
        unsigned char c = b[(*pos)++];
        r |= (uint64_t)(c & 0x7f) << sh;
        if (!(c & 0x80)) {
            if (v) *v = r;
            return 1;
        }
        sh += 7;
    }
    return 0;
}

/* Exact serialized length if b starts with a protobuf whose first field is a
 * length-delimited machine id (len 4..300) and which contains the JWT in
 * field 4 and the base64 RSA SPKI in field 5. */
static size_t pb_auth_len(const unsigned char *b, size_t avail) {
    size_t pos = 0, last = 0;
    int have4 = 0, have5 = 0, first = 1;
    while (pos < avail) {
        uint64_t key = 0, len = 0;
        if (!pb_varint(b, avail, &pos, &key)) break;
        if (key == 0 || (key >> 3) > 31) break;
        unsigned field = (unsigned)(key >> 3);
        unsigned wire = (unsigned)(key & 7);
        if (first && !(field == 1 && wire == 2)) break;
        if (wire == 0) {
            if (!pb_varint(b, avail, &pos, NULL)) break;
        } else if (wire == 1) {
            if (avail - pos < 8) break;
            pos += 8;
        } else if (wire == 5) {
            if (avail - pos < 4) break;
            pos += 4;
        } else if (wire == 2) {
            if (!pb_varint(b, avail, &pos, &len)) break;
            if (len > (uint64_t)(avail - pos)) break;
            const unsigned char *val = b + pos;
            if (field == 1) {
                if (len < 4 || len > 300) break;
            } else if (field == 4) {
                if (len >= 64 && len <= 4096 && val[0] == 'e' && val[1] == 'y' && val[2] == 'J') have4 = 1;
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
    if (!(have4 && have5)) return 0;
    if (last < 512 || last > 8192) return 0;
    return last;
}

static void log_hexdump(const char *tag, const unsigned char *b, size_t n) {
    size_t lim = n < 256 ? n : 256;
    for (size_t o = 0; o < lim; o += 32) {
        char line[400];
        int p = snprintf(line, sizeof(line), "[interpose] %s %04zx ", tag, o);
        size_t c = lim - o;
        if (c > 32) c = 32;
        for (size_t k = 0; k < c; k++) p += snprintf(line + p, sizeof(line) - (size_t)p, "%02x", b[o + k]);
        p += snprintf(line + p, sizeof(line) - (size_t)p, " |");
        for (size_t k = 0; k < c; k++) {
            unsigned char ch = b[o + k];
            line[p++] = (ch >= 0x20 && ch < 0x7f) ? (char)ch : '.';
        }
        line[p++] = '|';
        line[p] = 0;
        ilog("%s", line);
    }
}

static int write_all_raw(const char *path, const void *data, size_t len) {
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0) return -1;
    const unsigned char *p = (const unsigned char *)data;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w <= 0) break;
        off += (size_t)w;
    }
    close(fd);
    return (int)off;
}

static int safe_read_mem_i(uint64_t addr, void *out, size_t len) {
    mach_vm_size_t got = 0;
    kern_return_t kr = mach_vm_read_overwrite(mach_task_self(), (mach_vm_address_t)addr,
                                              (mach_vm_size_t)len, (mach_vm_address_t)out, &got);
    return kr == KERN_SUCCESS && got == len;
}

static unsigned char g_hbn_mods[64][256];
static int g_hbn_count = 0;
static unsigned char g_hbn_buf[1024 * 1024];

static void hbn_candidate(uint64_t a, uint64_t dptr, int32_t top, int32_t dmax, int32_t flags, int tag) {
    if (top != 32 || dmax < 32 || dmax > 128 || !dptr || (dptr & 7)) return;
    uint64_t words[32];
    if (!safe_read_mem_i(dptr, words, sizeof(words))) return;
    if (!(words[31] & 0x8000000000000000ULL)) return;
    if ((words[0] & 1) == 0) return;
    unsigned char mod[256];
    for (int k = 0; k < 32; k++) {
        uint64_t w = words[31 - k];
        for (int b = 0; b < 8; b++) mod[k * 8 + b] = (unsigned char)(w >> (56 - 8 * b));
    }
    for (int i = 0; i < g_hbn_count; i++) {
        if (memcmp(g_hbn_mods[i], mod, 256) == 0) return;
    }
    if (g_hbn_count >= 64) return;
    int idx = g_hbn_count++;
    memcpy(g_hbn_mods[idx], mod, 256);
    char p[128];
    snprintf(p, sizeof(p), "/tmp/mvg_hbn_%d.mod", idx);
    write_all_raw(p, mod, 256);
    ilog("[interpose] hbn tag=%d #%d bignum=0x%llx d=0x%llx top=%d dmax=%d flags=%d mod0=%02x%02x%02x%02x%02x%02x%02x%02x",
         tag, idx, (unsigned long long)a, (unsigned long long)dptr, top, dmax, flags,
         mod[0], mod[1], mod[2], mod[3], mod[4], mod[5], mod[6], mod[7]);
}

/* Scan all readable RW (and small RO non-exec) mappings for OpenSSL
 * bignum_st { BN_ULONG *d; int top; int dmax; int neg; int flags; } with a
 * 2048-bit odd modulus. This finds the live RSA modulus regardless of which
 * struct holds it. */
static void hbn_scan(int tag) {
    mach_port_t task = mach_task_self();
    vm_address_t region = 0;
    natural_t depth = 0;
    const size_t CHUNK = sizeof(g_hbn_buf);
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
                                                          (mach_vm_address_t)g_hbn_buf, &out);
                size_t got = (r2 == KERN_SUCCESS) ? (size_t)out : 0;
                if (got) {
                    scanned += got;
                    for (size_t i = 0; i + 24 <= got; i += 8) {
                        int32_t top = 0, dmax = 0, neg = 0, flags = 0;
                        memcpy(&top, g_hbn_buf + i + 8, 4);
                        if (top != 32) continue;
                        memcpy(&dmax, g_hbn_buf + i + 12, 4);
                        if (dmax < 32 || dmax > 128) continue;
                        memcpy(&neg, g_hbn_buf + i + 16, 4);
                        if (neg != 0) continue;
                        memcpy(&flags, g_hbn_buf + i + 20, 4);
                        if (flags & ~0x0f) continue;
                        uint64_t dptr = 0;
                        memcpy(&dptr, g_hbn_buf + i, 8);
                        uint64_t cand = (uint64_t)(a + i);
                        if ((cand & 7) == 0) hbn_candidate(cand, dptr, top, dmax, flags, tag);
                    }
                }
                a += n;
            }
        }
        region += size;
    }
    ilog("[interpose] hbn-scan tag=%d done regions=%d scanned=%zuMB found_total=%d", tag, regions, scanned >> 20, g_hbn_count);
}

/* ---- RSA modulus limb-buffer capture while the auth window is open.
 * If OpenSSL parses the embedded server pubkey per request, its BIGNUM limb
 * array (32 x BN_ULONG = 256 B, little-endian words) is malloc'd and freed
 * around the RSA operation. Inspect freed blocks >=256 B whose first 32
 * words look like an odd 2048-bit modulus (top bit set). The client keypair
 * modulus is known from the plaintext f5, the server modulus is persistent. */
static unsigned char g_lmods[1024][256];
static int g_lmod_count = 0;

static void check_rsa_limbs(const void *ptr, size_t sz) {
    if (sz < 256 || sz > 640) return;
    uint64_t w[32];
    memcpy(w, ptr, 256);
    if (!(w[31] & 0x8000000000000000ULL)) return;
    if ((w[0] & 1) == 0) return;
    unsigned char mod[256];
    for (int k = 0; k < 32; k++) {
        uint64_t x = w[31 - k];
        for (int b = 0; b < 8; b++) mod[k * 8 + b] = (unsigned char)(x >> (56 - 8 * b));
    }
    for (int i = 0; i < g_lmod_count; i++) {
        if (memcmp(g_lmods[i], mod, 256) == 0) return;
    }
    if (g_lmod_count >= 1024) return;
    int idx = g_lmod_count++;
    memcpy(g_lmods[idx], mod, 256);
    char p[128];
    snprintf(p, sizeof(p), "/tmp/mvg_lmod_%d.mod", idx);
    write_all_raw(p, mod, 256);
    void *ret = __builtin_return_address(0);
    Dl_info di;
    memset(&di, 0, sizeof(di));
    unsigned long roff = 0;
    const char *fn = "?";
    if (dladdr(ret, &di) && di.dli_fbase) {
        roff = (unsigned long)((char *)ret - (char *)di.dli_fbase);
        fn = di.dli_fname ? di.dli_fname : "?";
    }
    ilog("[interpose] limb #%d freesz=%zu addr=%p caller=%p(%s+0x%lx) mod0=%02x%02x%02x%02x%02x%02x%02x%02x",
         idx, sz, ptr, ret, fn, roff,
         mod[0], mod[1], mod[2], mod[3], mod[4], mod[5], mod[6], mod[7]);
    if (idx == 0) log_bt("[interpose] limb-bt");
}

static void check_auth_buffer(const void *ptr, size_t alloc_size) {
    if (!ptr || alloc_size < 128) return;
    const unsigned char *b = (const unsigned char *)ptr;
    size_t lim = alloc_size < 65536 ? alloc_size : 65536;
    size_t off_eyj = 0, off_pub = 0, off_idfv = 0, off_kc = 0;
    int has_eyj = mem_has(b, lim, "eyJ", &off_eyj);
    int has_pub = mem_has(b, lim, "MIIBIjAN", &off_pub);
    int has_idfv = mem_has(b, lim, "idfv;", &off_idfv);
    int has_kc = mem_has(b, lim, "kcidfv;", &off_kc);
    if (has_eyj && has_pub) {
        if (g_auth_found) return;
        if (!__sync_bool_compare_and_swap(&g_auth_found, 0, 1)) return;
        size_t plen = pb_auth_len(b, lim);
        int seq = g_cap_seq++;
        char path[128];
        snprintf(path, sizeof(path), "/tmp/mvg_freeraw_%d.bin", seq);
        int wr = write_all_raw(path, b, lim);
        int pa = -1;
        if (plen) pa = write_all_raw("/tmp/mvg_auth_plain.bin", b, plen);
        ilog("[interpose] auth-cand #%d alloc=%zu addr=%p off_eyJ=%zu off_pub=%zu off_idfv=%zu off_kcidfv=%zu pb_len=%zu raw=%s(%d) plain_wrote=%d",
             seq, alloc_size, ptr, off_eyj, off_pub, has_idfv ? off_idfv : 0, has_kc ? off_kc : 0,
             plen, path, wr, pa);
        log_hexdump("auth", b, lim);
        log_bt("[interpose] cap-bt");
        hbn_scan(1);
        return;
    }
    if (has_idfv || has_kc) {
        if (g_cap_seq >= 12) return;
        int seq = g_cap_seq++;
        char path[128];
        snprintf(path, sizeof(path), "/tmp/mvg_idfv_%d.bin", seq);
        int wr = write_all_raw(path, b, lim);
        ilog("[interpose] idfv-cand #%d alloc=%zu addr=%p off_idfv=%zu off_kcidfv=%zu raw=%s(%d)",
             seq, alloc_size, ptr, has_idfv ? off_idfv : 0, has_kc ? off_kc : 0, path, wr);
        log_hexdump("idfv", b, lim);
    }
}

static __thread int t_in_free_hook = 0;

static void hook_free(void *ptr) {
    if (!ptr) return;
    /* dlsym(RTLD_NEXT, "free") returns hook_free itself under DYLD_INTERPOSE,
       so release memory through the malloc zone API instead (no recursion). */
    if (!t_in_free_hook) {
        t_in_free_hook = 1;
        malloc_zone_t *zone = malloc_zone_from_ptr(ptr);
        if (zone) {
            size_t sz = malloc_size(ptr);
            if (g_capture_limbs && sz >= 256 && sz <= 640) check_rsa_limbs(ptr, sz);
            if (sz >= 128 && sz <= 65536) check_auth_buffer(ptr, sz);
        }
        t_in_free_hook = 0;
    }
    malloc_zone_t *zone = malloc_zone_from_ptr(ptr);
    if (zone) malloc_zone_free(zone, ptr);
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
DYLD_INTERPOSE(hook_free, free)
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
    void *sym = dlsym(RTLD_NEXT, "free");
    ilog("[interpose] loaded pid=%d dlsym_free=%p hook_free=%p free_via_malloc_zone_free=1", getpid(), sym, (void *)&hook_free);
}
