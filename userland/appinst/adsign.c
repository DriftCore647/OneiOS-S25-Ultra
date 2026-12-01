// SPDX-License-Identifier: MIT
// adsign: ad-hoc code signing in the guest (adsign.h). Every step follows tools/oneios-tool/crates/oneios-ios/src/sign.rs,
// whose output is byte for byte `codesign --force --sign - --pagesize 4096` (Xcode 27.2, 2026-11-12); test.sh checks
// this file against codesign the same way.
#include "adsign.h"

#include <CommonCrypto/CommonDigest.h>
#include <CoreFoundation/CoreFoundation.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define PAGE_SHIFT 12
#define PAGE ((size_t)1 << PAGE_SHIFT)
#define MH_MAGIC_64 0xFEEDFACFu
#define MH_EXECUTE 2u
#define LC_SEGMENT_64 0x19u
#define LC_CODE_SIGNATURE 0x1Du
#define CS_ADHOC 0x2u
#define CS_EXECSEG_MAIN_BINARY 0x1u
#define LINKEDIT_ALIGN 0x4000u          // the guest's VM page: __LINKEDIT's vmsize is a multiple of it
#define MAX_FILE ((size_t)2 << 30)      // the largest Mach-O read whole (the .ipa reader's own cap)

typedef struct {
  uint8_t *p;
  size_t n, cap;
  int oom;
} buf;

static void put(buf *b, const void *d, size_t n) {
  if (b->oom) return;
  if (b->n + n > b->cap) {
    size_t cap = b->cap ? b->cap : 256;
    while (cap < b->n + n) cap *= 2;
    uint8_t *p = realloc(b->p, cap);
    if (!p) { b->oom = 1; return; }
    b->p = p;
    b->cap = cap;
  }
  if (n) memcpy(b->p + b->n, d, n);
  b->n += n;
}
static void put8(buf *b, uint8_t v) { put(b, &v, 1); }
static void put_be32(buf *b, uint32_t v) {
  uint8_t x[4] = {v >> 24, v >> 16, v >> 8, v};
  put(b, x, 4);
}
static void put_be64(buf *b, uint64_t v) {
  put_be32(b, (uint32_t)(v >> 32));
  put_be32(b, (uint32_t)v);
}
static void drop(buf *b) { free(b->p); memset(b, 0, sizeof *b); }

static int fail(char *err, size_t errsz, const char *fmt, ...) {
  if (err && errsz) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errsz, fmt, ap);
    va_end(ap);
  }
  return -1;
}

static uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t rd64(const uint8_t *p) { return (uint64_t)rd32(p) | (uint64_t)rd32(p + 4) << 32; }
static void wr32(uint8_t *p, uint32_t v) { p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24; }
static void wr64(uint8_t *p, uint64_t v) { wr32(p, (uint32_t)v); wr32(p + 4, (uint32_t)(v >> 32)); }

// ---- blobs and DER ----

static void blob(buf *out, uint32_t magic, const void *body, size_t n) {
  put_be32(out, magic);
  put_be32(out, (uint32_t)(8 + n));
  put(out, body, n);
}

static void der_len(buf *b, size_t n) {
  if (n < 0x80) { put8(b, (uint8_t)n); return; }
  uint8_t raw[sizeof(size_t)];
  int k = 0;
  for (size_t v = n; v; v >>= 8) raw[k++] = (uint8_t)v;
  put8(b, (uint8_t)(0x80 | k));
  while (k--) put8(b, raw[k]);
}

static void der(buf *out, uint8_t tag, const void *body, size_t n) {
  put8(out, tag);
  der_len(out, n);
  put(out, body, n);
}

// The fewest big-endian two's complement bytes that hold v (DER's INTEGER), as codesign writes it. sign.rs's int_bytes
// (Python's bit_length() // 8 + 1) gives the same for every value but a negative power of two: -128 is 80 here and in
// codesign's output (test.sh), ff 80 there.
static void int_bytes(buf *out, int64_t v) {
  int n = 1;
  while (n < 8 && !(v >= -((int64_t)1 << (8 * n - 1)) && v < ((int64_t)1 << (8 * n - 1)))) n++;
  uint8_t be[8];
  for (int i = 0; i < 8; i++) be[i] = (uint8_t)((uint64_t)v >> (56 - 8 * i));
  put(out, be + 8 - n, (size_t)n);
}

static int utf8_of(CFStringRef s, buf *out) {
  CFDataRef d = CFStringCreateExternalRepresentation(NULL, s, kCFStringEncodingUTF8, 0);
  if (!d) return -1;
  put(out, CFDataGetBytePtr(d), (size_t)CFDataGetLength(d));
  CFRelease(d);
  return 0;
}

typedef struct {
  buf key;
  CFTypeRef value;
} pair;

static int key_order(const void *a, const void *b) {
  const buf *x = &((const pair *)a)->key, *y = &((const pair *)b)->key;
  size_t n = x->n < y->n ? x->n : y->n;
  int c = n ? memcmp(x->p, y->p, n) : 0;
  return c ? c : (x->n > y->n) - (x->n < y->n);
}

// CoreEntitlements' DER of a property list value: a dictionary is [CONTEXT 16] of SEQUENCE { UTF8String key, value },
// the keys sorted by their bytes (sign.rs der_value).
static int der_value(CFTypeRef v, buf *out, char *err, size_t errsz) {
  CFTypeID t = CFGetTypeID(v);
  if (t == CFBooleanGetTypeID()) {
    uint8_t b = CFBooleanGetValue(v) ? 0xFF : 0x00;
    der(out, 0x01, &b, 1);
    return 0;
  }
  if (t == CFNumberGetTypeID()) {
    int64_t i = 0;
    if (CFNumberIsFloatType(v) || !CFNumberGetValue(v, kCFNumberSInt64Type, &i))
      return fail(err, errsz, "an entitlement is a float or out of range");
    buf body = {0};
    int_bytes(&body, i);
    der(out, 0x02, body.p, body.n);
    drop(&body);
    return 0;
  }
  if (t == CFStringGetTypeID()) {
    buf body = {0};
    if (utf8_of(v, &body)) { drop(&body); return fail(err, errsz, "an entitlement string is not UTF-8"); }
    der(out, 0x0C, body.p, body.n);
    drop(&body);
    return 0;
  }
  if (t == CFArrayGetTypeID()) {
    buf body = {0};
    for (CFIndex i = 0, n = CFArrayGetCount(v); i < n; i++)
      if (der_value(CFArrayGetValueAtIndex(v, i), &body, err, errsz)) { drop(&body); return -1; }
    der(out, 0x30, body.p, body.n);
    drop(&body);
    return 0;
  }
  if (t == CFDictionaryGetTypeID()) {
    CFIndex n = CFDictionaryGetCount(v);
    const void **keys = calloc((size_t)n + 1, sizeof *keys), **vals = calloc((size_t)n + 1, sizeof *vals);
    pair *pairs = calloc((size_t)n + 1, sizeof *pairs);
    int rc = (keys && vals && pairs) ? 0 : fail(err, errsz, "out of memory");
    if (!rc) CFDictionaryGetKeysAndValues(v, keys, vals);
    for (CFIndex i = 0; !rc && i < n; i++) {
      if (CFGetTypeID(keys[i]) != CFStringGetTypeID() || utf8_of(keys[i], &pairs[i].key))
        rc = fail(err, errsz, "an entitlement key is not a string");
      pairs[i].value = vals[i];
    }
    buf body = {0};
    if (!rc) {
      qsort(pairs, (size_t)n, sizeof *pairs, key_order);
      for (CFIndex i = 0; !rc && i < n; i++) {
        buf one = {0};
        der(&one, 0x0C, pairs[i].key.p, pairs[i].key.n);
        rc = der_value(pairs[i].value, &one, err, errsz);
        if (!rc) der(&body, 0x30, one.p, one.n);
        drop(&one);
      }
    }
    if (!rc) der(out, 0xB0, body.p, body.n);
    drop(&body);
    for (CFIndex i = 0; pairs && i < n; i++) drop(&pairs[i].key);
    free(keys);
    free(vals);
    free(pairs);
    return rc;
  }
  return fail(err, errsz, "an entitlement value of a type DER does not take (data, date or float)");
}

// ---- the Mach-O ----

typedef struct {
  uint32_t filetype;
  size_t sig_cmd;                 // file offset of LC_CODE_SIGNATURE
  uint32_t sig_off, sig_size;
  size_t linkedit_cmd;            // file offset of __LINKEDIT's LC_SEGMENT_64 (0: none)
  uint64_t text_off, text_size;
} image;

static int parse(const uint8_t *d, size_t len, image *m, char *err, size_t errsz) {
  memset(m, 0, sizeof *m);
  if (len < 32 || rd32(d) != MH_MAGIC_64) return fail(err, errsz, "not a thin 64-bit Mach-O");
  m->filetype = rd32(d + 12);
  uint32_t ncmds = rd32(d + 16), sizeofcmds = rd32(d + 20);
  if ((size_t)sizeofcmds > len - 32) return fail(err, errsz, "load commands past the end");
  size_t at = 32, end = 32 + (size_t)sizeofcmds;
  int text = 0;
  for (uint32_t i = 0; i < ncmds; i++) {
    if (at + 8 > end) return fail(err, errsz, "a load command past the end");
    uint32_t cmd = rd32(d + at), size = rd32(d + at + 4);
    if (size < 8 || at + size > end) return fail(err, errsz, "a load command of a bad size");
    if (cmd == LC_CODE_SIGNATURE && size >= 16) {
      m->sig_cmd = at;
      m->sig_off = rd32(d + at + 8);
      m->sig_size = rd32(d + at + 12);
    } else if (cmd == LC_SEGMENT_64 && size >= 72) {
      char name[17] = {0};
      memcpy(name, d + at + 8, 16);
      if (!strcmp(name, "__TEXT") && !text) {
        m->text_off = rd64(d + at + 40);
        m->text_size = rd64(d + at + 48);
        text = 1;
      } else if (!strcmp(name, "__LINKEDIT")) {
        m->linkedit_cmd = at;
      }
    }
    at += size;
  }
  if (!m->sig_cmd) return fail(err, errsz, "no LC_CODE_SIGNATURE (an unsigned file: not from an .ipa)");
  if (!text) return fail(err, errsz, "no __TEXT segment");
  if ((size_t)m->sig_off > len) return fail(err, errsz, "the signature's offset is past the end");
  return 0;
}

// The code directory's exec segment flags that entitlements set when true, as codesign sets them (cs_blobs.h; test.sh
// compares get-task-allow and dynamic-codesigning with codesign). sign.rs sets none of these.
static uint64_t execseg_flags(CFTypeRef ent) {
  static const struct {
    const char *key;
    uint64_t flag;
  } map[] = {
      {"get-task-allow", 0x10},                             // CS_EXECSEG_ALLOW_UNSIGNED
      {"run-unsigned-code", 0x10},                          // CS_EXECSEG_ALLOW_UNSIGNED
      {"com.apple.private.cs.debugger", 0x20},              // CS_EXECSEG_DEBUGGER
      {"dynamic-codesigning", 0x40},                        // CS_EXECSEG_JIT
      {"com.apple.private.skip-library-validation", 0x80},  // CS_EXECSEG_SKIP_LV
      {"com.apple.private.amfi.can-load-cdhash", 0x100},    // CS_EXECSEG_CAN_LOAD_CDHASH
      {"com.apple.private.amfi.can-execute-cdhash", 0x200}, // CS_EXECSEG_CAN_EXEC_CDHASH
  };
  uint64_t flags = 0;
  if (!ent || CFGetTypeID(ent) != CFDictionaryGetTypeID()) return 0;
  for (size_t i = 0; i < sizeof map / sizeof map[0]; i++) {
    CFStringRef key = CFStringCreateWithCString(NULL, map[i].key, kCFStringEncodingUTF8);
    CFTypeRef v = key ? CFDictionaryGetValue(ent, key) : NULL;
    if (v && v == kCFBooleanTrue) flags |= map[i].flag;
    if (key) CFRelease(key);
  }
  return flags;
}

// The signature for data[0..m->sig_off) (sign.rs signature()), its CDHash into cdhash.
static int signature(const uint8_t *d, const image *m, const char *ident, const uint8_t *ent, size_t ent_len,
                     CFTypeRef ent_value, buf *sig, uint8_t cdhash[ADSIGN_CDHASH_LEN], char *err, size_t errsz) {
  size_t limit = m->sig_off;
  // special slots: 2 requirements, 5 entitlements (XML), 7 entitlements (DER)
  buf req = {0}, xml = {0}, derb = {0};
  uint8_t zero4[4] = {0};
  blob(&req, 0xFADE0C01u, zero4, 4);
  uint32_t n_special = 2;
  if (ent) {
    blob(&xml, 0xFADE7171u, ent, ent_len);
    buf body = {0}, wrapped = {0};
    uint8_t one = 1;
    der(&body, 0x02, &one, 1);
    if (der_value(ent_value, &body, err, errsz)) { drop(&body); drop(&req); drop(&xml); return -1; }
    der(&wrapped, 0x70, body.p, body.n);
    blob(&derb, 0xFADE7172u, wrapped.p, wrapped.n);
    drop(&body);
    drop(&wrapped);
    n_special = 7;
  }
  const buf *special[8] = {0};
  special[2] = &req;
  if (ent) { special[5] = &xml; special[7] = &derb; }

  size_t ident_len = strlen(ident) + 1, n_code = (limit + PAGE - 1) / PAGE, header = 88;
  size_t hash_offset = header + ident_len + 32 * (size_t)n_special, length = hash_offset + 32 * n_code;
  buf cd = {0};
  uint32_t words[9] = {0xFADE0C02u, (uint32_t)length, 0x20400u, CS_ADHOC, (uint32_t)hash_offset, (uint32_t)header,
                       n_special, (uint32_t)n_code, (uint32_t)limit};
  for (int i = 0; i < 9; i++) put_be32(&cd, words[i]);
  uint8_t tail[4] = {32, 2, 0, PAGE_SHIFT};
  put(&cd, tail, 4);
  for (int i = 0; i < 4; i++) put_be32(&cd, 0);
  put_be64(&cd, 0);
  put_be64(&cd, m->text_off);
  put_be64(&cd, m->text_size);
  put_be64(&cd, (m->filetype == MH_EXECUTE ? CS_EXECSEG_MAIN_BINARY : 0) | execseg_flags(ent_value));
  put(&cd, ident, ident_len);
  for (uint32_t n = n_special; n >= 1; n--) {
    uint8_t h[32] = {0};
    if (special[n]) CC_SHA256(special[n]->p, (CC_LONG)special[n]->n, h);
    put(&cd, h, 32);
  }
  for (size_t at = 0; at < limit; at += PAGE) {
    uint8_t h[32];
    size_t n = limit - at < PAGE ? limit - at : PAGE;
    CC_SHA256(d + at, (CC_LONG)n, h);
    put(&cd, h, 32);
  }
  int rc = 0;
  if (cd.oom || req.oom || xml.oom || derb.oom) rc = fail(err, errsz, "out of memory");
  else if (cd.n != length) rc = fail(err, errsz, "code directory of %zu bytes, %zu meant", cd.n, length);
  if (!rc) {
    uint8_t full[32];
    CC_SHA256(cd.p, (CC_LONG)cd.n, full);
    memcpy(cdhash, full, ADSIGN_CDHASH_LEN);
    buf cms = {0};
    blob(&cms, 0xFADE0B01u, NULL, 0);
    const buf *parts[5];
    uint32_t kinds[5];
    int np = 0;
    parts[np] = &cd; kinds[np++] = 0;
    parts[np] = &req; kinds[np++] = 2;
    if (ent) { parts[np] = &xml; kinds[np++] = 5; parts[np] = &derb; kinds[np++] = 7; }
    parts[np] = &cms; kinds[np++] = 0x10000;
    size_t at = 12 + 8 * (size_t)np, total = at;
    for (int i = 0; i < np; i++) total += parts[i]->n;
    put_be32(sig, 0xFADE0CC0u);
    put_be32(sig, (uint32_t)total);
    put_be32(sig, (uint32_t)np);
    for (int i = 0; i < np; i++) {
      put_be32(sig, kinds[i]);
      put_be32(sig, (uint32_t)at);
      at += parts[i]->n;
    }
    for (int i = 0; i < np; i++) put(sig, parts[i]->p, parts[i]->n);
    drop(&cms);
    if (sig->oom) rc = fail(err, errsz, "out of memory");
  }
  drop(&cd);
  drop(&req);
  drop(&xml);
  drop(&derb);
  return rc;
}

static uint8_t *slurp(const char *path, size_t *len, mode_t *mode) {
  int fd = open(path, O_RDONLY);
  if (fd < 0) return NULL;
  struct stat st;
  if (fstat(fd, &st) != 0 || st.st_size <= 0 || (size_t)st.st_size > MAX_FILE) { close(fd); return NULL; }
  *len = (size_t)st.st_size;
  *mode = st.st_mode & 0777;
  uint8_t *d = malloc(*len);
  size_t got = 0;
  while (d && got < *len) {
    ssize_t n = read(fd, d + got, *len - got);
    if (n <= 0) { free(d); d = NULL; break; }
    got += (size_t)n;
  }
  close(fd);
  return d;
}

int adsign_file(const char *path, const char *identifier, const uint8_t *ent, size_t ent_len,
                uint8_t cdhash[ADSIGN_CDHASH_LEN], char *err, size_t errsz) {
  CFTypeRef ent_value = NULL;
  if (ent) {
    CFDataRef raw = CFDataCreate(NULL, ent, (CFIndex)ent_len);
    if (raw) ent_value = CFPropertyListCreateWithData(NULL, raw, kCFPropertyListImmutable, NULL, NULL);
    if (raw) CFRelease(raw);
    if (!ent_value) return fail(err, errsz, "the entitlements are not a property list");
  }
  size_t len = 0;
  mode_t mode = 0755;
  uint8_t *d = slurp(path, &len, &mode);
  int rc = d ? 0 : fail(err, errsz, "cannot read the file");
  image m;
  buf sig = {0};
  if (!rc) rc = parse(d, len, &m, err, errsz);
  // First pass: the signature's length, which does not depend on the room it goes in.
  if (!rc) rc = signature(d, &m, identifier, ent, ent_len, ent_value, &sig, cdhash, err, errsz);
  size_t room = m.sig_size;
  if (!rc && (sig.n > room || (size_t)m.sig_off + room != len)) {
    // Grow (or trim) the room at the end, as codesign_allocate does: the length plus 8, rounded up to 16. The
    // signature must be the end of __LINKEDIT, which then grows with it.
    room = (sig.n + 8 + 15) & ~(size_t)15;
    if (sig.n <= m.sig_size && (size_t)m.sig_off + m.sig_size <= len) room = m.sig_size;  // only trailing bytes
    if (!m.linkedit_cmd) rc = fail(err, errsz, "no __LINKEDIT segment to grow");
    uint64_t le_off = rc ? 0 : rd64(d + m.linkedit_cmd + 40), le_size = rc ? 0 : rd64(d + m.linkedit_cmd + 48);
    if (!rc && le_off + le_size != (uint64_t)m.sig_off + m.sig_size && le_off + le_size != len)
      rc = fail(err, errsz, "the signature is not at the end of __LINKEDIT");
    if (!rc) {
      size_t new_len = (size_t)m.sig_off + room;
      uint8_t *nd = realloc(d, new_len);
      if (!nd) rc = fail(err, errsz, "out of memory");
      else {
        d = nd;
        if (new_len > len) memset(d + len, 0, new_len - len);
        len = new_len;
        uint64_t filesize = (uint64_t)new_len - le_off;
        uint64_t vmsize = rd64(d + m.linkedit_cmd + 32);
        uint64_t need = (filesize + LINKEDIT_ALIGN - 1) & ~(uint64_t)(LINKEDIT_ALIGN - 1);
        wr64(d + m.linkedit_cmd + 48, filesize);
        if (need > vmsize) wr64(d + m.linkedit_cmd + 32, need);
        wr32(d + m.sig_cmd + 12, (uint32_t)room);
        m.sig_size = (uint32_t)room;
        drop(&sig);
        // Second pass: the header the pages hash has changed.
        rc = signature(d, &m, identifier, ent, ent_len, ent_value, &sig, cdhash, err, errsz);
        if (!rc && sig.n > room) rc = fail(err, errsz, "a signature of %zu bytes for %zu of room", sig.n, room);
      }
    }
  }
  if (!rc) {
    memcpy(d + m.sig_off, sig.p, sig.n);
    memset(d + m.sig_off + sig.n, 0, room - sig.n);
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof tmp, "%s.adsign-%d", path, (int)getpid());
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (fd < 0) rc = fail(err, errsz, "cannot write beside the file");
    size_t w = 0;
    while (!rc && w < len) {
      ssize_t n = write(fd, d + w, len - w);
      if (n <= 0) rc = fail(err, errsz, "write failed");
      else w += (size_t)n;
    }
    if (fd >= 0 && close(fd) != 0 && !rc) rc = fail(err, errsz, "write failed");
    if (!rc && (chmod(tmp, mode) != 0 || rename(tmp, path) != 0)) rc = fail(err, errsz, "cannot replace the file");
    if (rc) unlink(tmp);
  }
  drop(&sig);
  free(d);
  if (ent_value) CFRelease(ent_value);
  return rc;
}

#ifdef ADSIGN_MAIN
// The host test's command line (test.sh): adsign FILE IDENTIFIER [ENTITLEMENTS.plist]; prints the CDHash.
int main(int argc, char **argv) {
  if (argc != 3 && argc != 4) { fprintf(stderr, "usage: adsign FILE IDENTIFIER [ENTITLEMENTS]\n"); return 2; }
  uint8_t *ent = NULL;
  size_t ent_len = 0;
  mode_t mode;
  if (argc == 4 && !(ent = slurp(argv[3], &ent_len, &mode))) { fprintf(stderr, "adsign: %s: unreadable\n", argv[3]); return 1; }
  uint8_t h[ADSIGN_CDHASH_LEN];
  char err[256] = {0};
  int rc = adsign_file(argv[1], argv[2], ent, ent_len, h, err, sizeof err);
  free(ent);
  if (rc) { fprintf(stderr, "adsign: %s: %s\n", argv[1], err); return 1; }
  for (int i = 0; i < ADSIGN_CDHASH_LEN; i++) printf("%02x", h[i]);
  printf("\n");
  return 0;
}
#endif
