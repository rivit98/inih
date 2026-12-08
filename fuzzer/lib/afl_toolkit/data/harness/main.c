/*
 * Fuzz harness (LLVMFuzzerTestOneInput; afl-cc links libAFLDriver).
 *
 * Input: a FLAG_BYTES-byte flag seed, then the data for the target. The seed
 * drives a PRNG (rnd()) that test cases use to pick options, buffer sizes and
 * operations, so one input both chooses *how* the target is driven and *what*
 * it is fed. FLAG_BYTES must match FLAG_PREFIX_BYTES in fuzzer/project.toml.
 *
 * Test cases are grouped; the TC environment variable selects a group or one
 * test case (unset: everything runs). VERBOSE=1 names each test case as it
 * runs - what ./fuzz triage relies on to place a hang.
 *
 * Compiles as C or C++ (rename to main.cpp and fix CMakeLists.txt).
 *
 * Groups:
 *   test_main   test_parse  TODO: describe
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

/* TODO: the target's headers */

#ifdef __cplusplus
#define EXTERN_C extern "C"
#else
#define EXTERN_C
#endif

#define FLAG_BYTES 4

/* ── flags ─────────────────────────────────────────────────────────────── */

struct flags_t {
  uint32_t seed;
  uint64_t rng;
};

static void setup_flags(uint32_t seed, struct flags_t *flags)
{
  flags->seed = seed;
  flags->rng = 0x9e3779b97f4a7c15ULL ^ seed;
}

static uint32_t rnd(struct flags_t *fl)
{
  /* splitmix64 */
  uint64_t z = (fl->rng += 0x9e3779b97f4a7c15ULL);
  z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
  z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
  return (uint32_t)(z ^ (z >> 31));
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

/* T(): one test case. G(): a group of them. */
#define T(func) do { \
  static signed char _sel = -1; \
  if (!tc_selected(#func, &_sel, false)) break; \
  if (verbose) fprintf(stderr, "=== Running %s ===\n", #func); \
  func(flags, data, size); \
} while (0)

#define G(func) do { \
  static signed char _sel = -1; \
  tc_selected(#func, &_sel, true); \
  func(flags, data, size); \
} while (0)

/* ── test cases ────────────────────────────────────────────────────────── */

static void test_parse(struct flags_t *flags, const char *data, size_t size)
{
  /*
   * TODO: drive the target. Copy data into an exactly-sized heap buffer when
   * the target reads it, so ASAN sees a one-byte overread; abort() on any
   * result that breaks a documented invariant - that is an oracle.
   */
  char *buf = (char *)malloc(size ? size : 1);
  memcpy(buf, data, size);
  (void)rnd(flags);
  /* target_parse(buf, size); */
  free(buf);
}

/* ── groups ────────────────────────────────────────────────────────────── */

static void test_main(struct flags_t *flags, const char *data, size_t size)
{
  T(test_parse);
}

/* ── entry points ──────────────────────────────────────────────────────── */

EXTERN_C int LLVMFuzzerTestOneInput(const uint8_t *in, size_t insize);

EXTERN_C int LLVMFuzzerInitialize(int *argc, char ***argv)
{
  /* TODO: a small valid input after the flag bytes */
  static const uint8_t warm[] = "\0\0\0\0warm-up";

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
    fprintf(stderr, "flag seed 0x%08x, %zu data bytes\n", seed, size);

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
/* fuzz2 / fuzz_cov: replay files, no engine. A heap copy, exactly sized. */
static int run_input_file(const char *path)
{
  struct stat st;
  if (stat(path, &st) != 0 || !S_ISREG(st.st_mode))
    return -1;
  int fd = open(path, O_RDONLY);
  if (fd < 0) { perror(path); exit(1); }
  size_t n = (size_t)st.st_size;
  uint8_t *copy = (uint8_t *)malloc(n ? n : 1);
  if (n) {
    void *m = mmap(NULL, n, PROT_READ, MAP_PRIVATE, fd, 0);
    if (m == MAP_FAILED) { perror("mmap"); exit(1); }
    memcpy(copy, m, n);
    munmap(m, n);
  }
  close(fd);
  LLVMFuzzerTestOneInput(copy, n);
  free(copy);
  return 0;
}

int main(int argc, char **argv)
{
  int n = 0;

  if (argc < 2) {
    printf("Usage: %s <input-file>...\n", argv[0]);
    return 1;
  }
  LLVMFuzzerInitialize(&argc, &argv);
  for (int i = 1; i < argc; i++) {
    if (run_input_file(argv[i]) != 0) {
      printf("no input file '%s'\n", argv[i]);
      return 1;
    }
    n++;
  }
  fprintf(stderr, "%s: ran %d input(s)\n", argv[0], n);
  return 0;
}
#endif /* REPRODUCER */
