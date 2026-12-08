/*
 * Fuzz harness (LLVMFuzzerTestOneInput; afl-cc links libAFLDriver).
 *
 * Goal: memory errors and leaks (ASAN / LSAN / UBSAN). There are no
 * functional oracles - results are not compared or checked, only every byte
 * the library hands back is read, so a bad pointer or a missing terminator
 * reaches the sanitizer.
 *
 * Input: a FLAG_BYTES-byte flag seed, then the data for the target. The seed
 * drives a PRNG (rnd()) that picks the inih configuration, the handler call
 * that returns 0, the reader behaviour and the allocation that fails, so one
 * input both chooses *how* the target is driven and *what* it is fed.
 * FLAG_BYTES must match FLAG_PREFIX_BYTES in fuzzer/project.toml.
 *
 * Allocation failure (fuzz_alloc_fail.h): flags_t.alloc_fail_nth, picked once
 * per input in setup_flags(), is armed by T() before every test case, so each
 * test case counts its allocations from zero. FUZZ_ALLOC_FAIL_NTH=<n>
 * overrides the seed's choice (0: off).
 *
 * Test cases are grouped; the TC environment variable selects a group or one
 * test case (unset: everything runs). VERBOSE=1 names each test case, the
 * variant it picked and whether the injected failure fired.
 *
 * C++, for INIReader. ini.c is compiled once per line of variants.def
 * (variant.c), each copy with its own INI_* settings and symbol prefix; the
 * plain ini.c (defaults) backs INIReader, the inireader_alt copy backs
 * INIReaderAlt (inireader_alt.cpp).
 *
 * Groups:
 *   test_main   test_parse_string  ini_parse_string_length on an exactly
 *                                  sized heap copy (no terminator, NULs
 *                                  kept), or ini_parse_string on a
 *                                  terminated one
 *               test_parse_stream  ini_parse_stream with an fgets-like reader
 *                                  or one that returns short chunks
 *               test_parse_file    ini_parse_file over fmemopen (real fgets)
 *               test_inireader     INIReader over the data, then every
 *                                  getter on every section / key it holds
 *               test_inireader_alt the same on INIReaderAlt, which parses
 *                                  with the inireader_alt variant
 *
 * Reproducer (fuzz2, -DREPRODUCER): `fuzz2 <file>...` replays inputs;
 * `fuzz2 vc<n>` / `fuzz2 tc<n>` runs an RA() / RF() case at the end of this
 * file (the RA/RF approach from libfyaml).
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>

#include <string>
#include <vector>

#include "INIReader.h"
/* INIReaderAlt (inireader_alt.cpp): the same class on the inireader_alt
 * variant of ini.c */
#undef INIREADER_H
#define INIReader INIReaderAlt
#include "INIReader.h"
#undef INIReader
#include "variant.h"
#include "fuzz_alloc_fail.h"

#define EXTERN_C extern "C"

#define FLAG_BYTES 4

/* ── variants ──────────────────────────────────────────────────────────── */

#define V(name, ...) EXTERN_C const struct variant name##_variant;
#include "variants.def"
#undef V

static const struct variant *const variants[] = {
#define V(name, ...) &name##_variant,
#include "variants.def"
#undef V
};
#define NVARIANTS (sizeof(variants) / sizeof(variants[0]))

/* ── flags ─────────────────────────────────────────────────────────────── */

struct flags_t {
  uint32_t seed;
  uint64_t rng;
  unsigned int alloc_fail_nth;   /* 1-based allocation that fails; 0: none */
};

static uint32_t rnd(struct flags_t *fl)
{
  /* splitmix64 */
  uint64_t z = (fl->rng += 0x9e3779b97f4a7c15ULL);
  z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
  z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
  return (uint32_t)(z ^ (z >> 31));
}

/* ini.c allocates once per parse, plus one realloc per doubling of a long
 * line: a small index reaches every one of them. */
#define ALLOC_FAIL_PERCENT 2
#define ALLOC_FAIL_NTH_MAX 1024

static const char *alloc_fail_env;

static void setup_flags(uint32_t seed, struct flags_t *flags)
{
  flags->seed = seed;
  flags->rng = 0x9e3779b97f4a7c15ULL ^ seed;

  uint32_t r = rnd(flags);
  flags->alloc_fail_nth = (r & 0xffff) % 100 >= ALLOC_FAIL_PERCENT
                              ? 0
                              : 1 + (r >> 16) % ALLOC_FAIL_NTH_MAX;
  if (alloc_fail_env)
    flags->alloc_fail_nth = (unsigned int)strtoul(alloc_fail_env, NULL, 0);
}

/* ── TC selection, VERBOSE ─────────────────────────────────────────────── */

static const char *tc_filter;
static bool tc_filter_matched;
static bool tc_group_all = true;
static bool verbose;

__attribute__((constructor)) static void init_common(void)
{
  verbose = getenv("VERBOSE") != NULL;
  tc_filter = getenv("TC");
  if (tc_filter && !*tc_filter)
    tc_filter = NULL;
  alloc_fail_env = getenv("FUZZ_ALLOC_FAIL_NTH");
  if (alloc_fail_env && !*alloc_fail_env)
    alloc_fail_env = NULL;
}

static bool tc_selected(const char *name, signed char *cache, bool group)
{
  if (__builtin_expect(tc_filter == NULL, 1))
    return true;
  if (*cache < 0) {
    *cache = strcmp(tc_filter, name) == 0;
    tc_filter_matched |= (bool)*cache;
  }
  if (group) {
    tc_group_all = (bool)*cache;
    return true;   /* entered anyway: TC may name a member */
  }
  return *cache || tc_group_all;
}

#if defined REPRODUCER
/* vc<n> (RA()) prints an RF() for every test case it runs */
static int rf_print_nr = -1;
static void print_rf(int nr, const char *func, const struct flags_t *fl,
                     const char *data, size_t n);
#define RF_PRINT(func) do { \
  if (rf_print_nr >= 0) print_rf(rf_print_nr, #func, flags, data, size); \
} while (0)
#else
#define RF_PRINT(func) do { } while (0)
#endif

/* T(): one test case, allocation failure armed around it. G(): a group. */
#define T(func) do { \
  static signed char _sel = -1; \
  if (!tc_selected(#func, &_sel, false)) break; \
  if (verbose) fprintf(stderr, "=== Running %s ===\n", #func); \
  RF_PRINT(func); \
  alloc_fail_arm(flags->alloc_fail_nth); \
  func(flags, data, size); \
  bool _fired = alloc_fail_disarm(); \
  if (verbose && _fired) \
    fprintf(stderr, "=== %s: allocation %u failed (injected) ===\n", #func, \
            flags->alloc_fail_nth); \
} while (0)

#define G(func) do { \
  static signed char _sel = -1; \
  tc_selected(#func, &_sel, true); \
  func(flags, data, size); \
} while (0)

/* ── helpers ───────────────────────────────────────────────────────────── */

static const struct variant *pick_variant(struct flags_t *flags)
{
  const struct variant *v = variants[rnd(flags) % NVARIANTS];
  if (verbose)
    fprintf(stderr, "variant %s\n", v->name);
  return v;
}

/* 1-based handler call that returns 0; 0: never (3/4 of the time) */
static unsigned pick_fail_at(struct flags_t *flags)
{
  uint32_t r = rnd(flags);
  return (r & 3) ? 0 : (r >> 2) % 16 + 1;
}

/* Exactly-sized heap copy, optionally NUL-terminated; not counted. */
static char *heap_copy(const char *data, size_t n, bool terminate)
{
  size_t want = n + (terminate ? 1 : 0);
  char *buf;
  ALLOC_FAIL_EXEMPT(buf = (char *)malloc(want ? want : 1));
  memcpy(buf, data, n);
  if (terminate)
    buf[n] = '\0';
  return buf;
}

/* Read every byte of s, terminator included: ASAN reports a field that is
 * not terminated inside its buffer, or one that points at freed memory. */
static volatile unsigned sink;

static void touch(const char *s)
{
  if (!s)
    return;
  size_t n = strlen(s);
  sink += n + (unsigned char)s[0] + (n ? (unsigned char)s[n - 1] : 0);
}

/* ── the handler ───────────────────────────────────────────────────────── */

struct ctx {
  unsigned fail_at;   /* 1-based call that returns 0; 0: never */
  unsigned calls;
};

EXTERN_C int variant_cb(void *user, const char *section, const char *name,
                        const char *value, int lineno)
{
  struct ctx *c = (struct ctx *)user;

  touch(section);
  touch(name);
  touch(value);
  sink += (unsigned)lineno;
  return ++c->calls != c->fail_at;
}

/* ── test cases ────────────────────────────────────────────────────────── */

static void test_parse_string(struct flags_t *flags, const char *data,
                              size_t size)
{
  const struct variant *v = pick_variant(flags);
  struct ctx c = { pick_fail_at(flags), 0 };

  if (rnd(flags) & 1) {
    char *buf = heap_copy(data, size, false);
    v->parse_string_length(buf, size, &c);
    free(buf);
  } else {
    char *buf = heap_copy(data, size, true);
    v->parse_string(buf, &c);
    free(buf);
  }
}

/*
 * A memory reader. chunk 0: fgets semantics. chunk k > 0: at most k bytes per
 * call, so lines arrive in pieces with no '\n' - what a socket or decompressor
 * reader may legitimately return. Always NUL-terminated within num.
 */
struct mem_stream {
  const char *p;
  size_t left;
  unsigned chunk;
};

static char *mem_reader(char *str, int num, void *stream)
{
  struct mem_stream *m = (struct mem_stream *)stream;
  int max = num - 1, i = 0;

  if (m->left == 0 || num < 2)
    return NULL;
  if (m->chunk && (int)m->chunk < max)
    max = (int)m->chunk;
  while (i < max && m->left) {
    char ch = *m->p++;
    m->left--;
    str[i++] = ch;
    if (ch == '\n')
      break;
  }
  str[i] = '\0';
  return str;
}

static void test_parse_stream(struct flags_t *flags, const char *data,
                              size_t size)
{
  const struct variant *v = pick_variant(flags);
  struct ctx c = { pick_fail_at(flags), 0 };
  uint32_t r = rnd(flags);
  char *buf = heap_copy(data, size, false);
  struct mem_stream m = { buf, size, (r & 1) ? 0 : 1 + (r >> 1) % 8 };

  v->parse_stream(mem_reader, &m, &c);
  free(buf);
}

static void test_parse_file(struct flags_t *flags, const char *data,
                            size_t size)
{
  const struct variant *v = pick_variant(flags);
  struct ctx c = { pick_fail_at(flags), 0 };
  char *buf;
  FILE *f;

  if (!size)
    return;
  buf = heap_copy(data, size, false);
  ALLOC_FAIL_EXEMPT(f = fmemopen(buf, size, "r"));
  if (f) {
    v->parse_file(f, &c);
    fclose(f);
  }
  free(buf);
}

template <class Reader>
static void run_inireader(struct flags_t *flags, const char *data,
                          size_t size)
{
  char *buf = heap_copy(data, size, false);
  Reader reader(buf, size);
  free(buf);

  sink += (unsigned)reader.ParseError();
  touch(reader.ParseErrorMessage().c_str());

  /* plus a lookup of a name nobody defined */
  std::string probe = "probe" + std::to_string(rnd(flags) % 4);
  std::vector<std::string> sections = reader.Sections();
  sections.push_back(probe);
  for (const std::string &s : sections) {
    sink += reader.HasSection(s);
    std::vector<std::string> keys = reader.Keys(s);
    keys.push_back(probe);
    for (const std::string &k : keys) {
      touch(reader.Get(s, k, "d").c_str());
      touch(reader.GetString(s, k, "d").c_str());
      sink += reader.HasValue(s, k);
      sink += (unsigned)reader.GetInteger(s, k, 0);
      sink += (unsigned)reader.GetInteger64(s, k, 0);
      sink += (unsigned)reader.GetUnsigned(s, k, 0);
      sink += (unsigned)reader.GetUnsigned64(s, k, 0);
      double d = reader.GetReal(s, k, 0.0);
      sink += d == d && d > 0 && d < 1e9;   /* no UB cast of any double */
      sink += reader.GetBoolean(s, k, rnd(flags) & 1);
    }
  }
}

static void test_inireader(struct flags_t *flags, const char *data,
                           size_t size)
{
  run_inireader<INIReader>(flags, data, size);
}

static void test_inireader_alt(struct flags_t *flags, const char *data,
                               size_t size)
{
  run_inireader<INIReaderAlt>(flags, data, size);
}

/* ── groups ────────────────────────────────────────────────────────────── */

static void test_main(struct flags_t *flags, const char *data, size_t size)
{
  T(test_parse_string);
  T(test_parse_stream);
  T(test_parse_file);
  T(test_inireader);
  T(test_inireader_alt);
}

/* ── entry points ──────────────────────────────────────────────────────── */

EXTERN_C int LLVMFuzzerTestOneInput(const uint8_t *in, size_t insize);

EXTERN_C int LLVMFuzzerInitialize(int *argc, char ***argv)
{
  static const uint8_t warm[] = "\0\0\0\0[sec]\nkey = value ; c\n  cont\n";

  (void)argc;
  (void)argv;
  /* first-time paths (stdio, locale, lazy tables) belong to no exec */
  LLVMFuzzerTestOneInput(warm, sizeof(warm) - 1);
  return 0;
}

EXTERN_C int LLVMFuzzerTestOneInput(const uint8_t *in, size_t insize)
{
  struct flags_t _flags;
  struct flags_t *flags = &_flags;
  uint32_t seed = 0;

  if (insize <= FLAG_BYTES)
    return 0;
  memcpy(&seed, in, FLAG_BYTES < sizeof(seed) ? FLAG_BYTES : sizeof(seed));
  setup_flags(seed, flags);
  const char *data = (const char *)in + FLAG_BYTES;
  size_t size = insize - FLAG_BYTES;

  if (verbose)
    fprintf(stderr, "flag seed 0x%08x, alloc_fail_nth %u, %zu data bytes\n",
            seed, flags->alloc_fail_nth, size);

  G(test_main);

  if (__builtin_expect(tc_filter != NULL, 0) && !tc_filter_matched) {
    fprintf(stderr, "TC=%s does not name any test case\n", tc_filter);
    exit(1);
  }

#ifdef __AFL_LEAK_CHECK
  __AFL_LEAK_CHECK();
#endif
  return 0;
}

#if defined REPRODUCER

#include <dlfcn.h>

/* ── reproducer: RA() / RF() ───────────────────────────────────────────── */
/*
 *   RA(nr, "/path/to/crash")   defines vc<nr>(): reads the artifact and
 *                              replays it through LLVMFuzzerTestOneInput,
 *                              printing an RF() for every test case just
 *                              before it runs (flags as that test case got
 *                              them, data as a C string) - the last one
 *                              printed before the crash is the one to keep.
 *   RF(nr, func, flags, data, n)
 *                              defines tc<nr>(): one test case, called
 *                              directly with those flags and n bytes of data,
 *                              allocation failure armed as T() does. Paste
 *                              the text vc<nr> printed, then trim the data.
 *
 *   ./fuzz2 vc0     ./fuzz2 tc0     (dlsym on the executable: -rdynamic)
 */

static std::vector<uint8_t> read_whole_file(const char *path)
{
  std::vector<uint8_t> v;
  FILE *f = fopen(path, "rb");
  if (!f) {
    perror(path);
    exit(1);
  }
  uint8_t chunk[4096];
  size_t n;
  while ((n = fread(chunk, 1, sizeof(chunk), f)) > 0)
    v.insert(v.end(), chunk, chunk + n);
  fclose(f);
  return v;
}

static void print_rf(int nr, const char *func, const struct flags_t *fl,
                     const char *data, size_t n)
{
  printf("RF(%d,\n%s,\n((struct flags_t){\n"
         "  .seed = 0x%08x,\n  .rng = 0x%016llxULL,\n"
         "  .alloc_fail_nth = %u,\n}),\n\"",
         nr, func, fl->seed, (unsigned long long)fl->rng, fl->alloc_fail_nth);
  for (size_t i = 0; i < n; i++)
    printf("\\x%02x", (unsigned char)data[i]);
  printf("\",\n%zu\n)\n\n", n);
  fflush(stdout);
}

#define RA(nr, artifact_path) \
EXTERN_C int vc##nr(void) { \
  std::vector<uint8_t> in = read_whole_file(artifact_path); \
  if (in.size() <= FLAG_BYTES) \
    return 0; \
  /* an exactly sized heap copy, as the fuzzer hands it over */ \
  uint8_t *_copy = (uint8_t *)malloc(in.size()); \
  memcpy(_copy, in.data(), in.size()); \
  rf_print_nr = (nr); \
  LLVMFuzzerTestOneInput(_copy, in.size()); \
  rf_print_nr = -1; \
  free(_copy); \
  return 1; \
}

#define RF(nr, func, flags_init, data_lit, n) \
EXTERN_C int tc##nr(void) { \
  struct flags_t _fl = flags_init; \
  char *_buf = (char *)malloc((n) ? (n) : 1); \
  memcpy(_buf, data_lit, (n)); \
  alloc_fail_arm(_fl.alloc_fail_nth); \
  func(&_fl, _buf, (n)); \
  alloc_fail_disarm(); \
  free(_buf); \
  return 0; \
}

/* ── harvested cases ── */
/*
RA(0, "/path/to/crash-xxxx")

RF(0,
test_parse_stream,
((struct flags_t){
  .seed = 0x00000000,
  .rng = 0x0000000000000000ULL,
  .alloc_fail_nth = 0,
}),
"\x5b\x61\x5d",
3
)
*/

/* ── replay main (fuzz2, fuzz_cov) ─────────────────────────────────────── */

/* Replay one file through the harness from an exactly sized heap copy;
 * -1 when path is not a regular file (then it is a test case name). */
static int run_input_file(const char *path)
{
  struct stat st;
  if (stat(path, &st) != 0 || !S_ISREG(st.st_mode))
    return -1;
  std::vector<uint8_t> in = read_whole_file(path);
  uint8_t *copy = (uint8_t *)malloc(in.size() ? in.size() : 1);
  memcpy(copy, in.data(), in.size());
  LLVMFuzzerTestOneInput(copy, in.size());
  free(copy);
  return 0;
}

static int run_test_case(const char *name)
{
  void *handle = dlopen(NULL, RTLD_NOW);
  if (!handle) {
    printf("dlopen failed: %s\n", dlerror());
    return 1;
  }
  void *sym = dlsym(handle, name);
  if (!sym) {
    printf("no input file or test case '%s' (%s)\n", name, dlerror());
    dlclose(handle);
    return 1;
  }
  dlclose(handle);
  return ((int (*)(void))sym)();
}

int main(int argc, char **argv)
{
  int n = 0;

  if (argc < 2) {
    printf("Usage: %s <input-file>... | vc<n> | tc<n>\n", argv[0]);
    return 1;
  }
  LLVMFuzzerInitialize(&argc, &argv);
  for (int i = 1; i < argc; i++) {
    if (run_input_file(argv[i]) == 0) {
      n++;
      continue;
    }
    return run_test_case(argv[i]);
  }
  fprintf(stderr, "%s: ran %d input(s)\n", argv[0], n);
  return 0;
}
#endif /* REPRODUCER */
