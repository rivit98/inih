/*
 * Allocation failure injection: make the nth malloc()/calloc()/realloc() of a
 * test case return NULL, so inih's out-of-memory paths (-2, the free of the
 * line buffer on a failed realloc) get fuzzed and LSAN sees what they leak.
 * The seeded index is flags_t.alloc_fail_nth (main.cpp).
 *
 * Every harness links with -Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc
 * (CMakeLists.txt). The linker points each undefined reference to them in a
 * *statically linked* object - the harness, ini.c and every variant.c copy -
 * at the __wrap_* functions below, and __real_* at the real one, which under a
 * sanitizer is its interceptor. So:
 *
 *   - ASAN/LSAN still see every allocation; nothing overrides their malloc.
 *   - Allocations made inside a shared object are never counted or failed:
 *     libstdc++'s operator new (INIReader's std::map / std::string) and libc's
 *     own (fmemopen, stdio buffers). Only ini.c's line buffer is counted -
 *     the INI_USE_STACK=0 variants, INI_CUSTOM_ALLOCATOR ones included, since
 *     their ini_malloc() is plain malloc() (variant.c).
 *
 * The count is armed per test case - T() and RF() in main.cpp - restarts from
 * zero each time, and fires exactly once: with nth = 2 the second allocation
 * fails and every one after it succeeds. nth = 0 is off, and costs a TLS load
 * and a never-taken branch per allocation.
 *
 * Harness-owned buffers go through ALLOC_FAIL_EXEMPT(): they have no failure
 * path worth testing, and counting them would shift "the nth".
 */
#ifndef FUZZ_ALLOC_FAIL_H
#define FUZZ_ALLOC_FAIL_H

#include <stdbool.h>
#include <stddef.h>

extern "C" {
void *__real_malloc(size_t size);
void *__real_calloc(size_t nmemb, size_t size);
void *__real_realloc(void *ptr, size_t size);
}

static __thread unsigned int alloc_fail_nth;     /* 0 = off */
static __thread unsigned int alloc_fail_count;
/*
 * volatile, and written through barriers in ALLOC_FAIL_EXEMPT(): the only
 * reader is __wrap_malloc(), which the compiler cannot see is the callee of a
 * plain malloc() - --wrap is a link-time rewrite - so a plain increment/
 * decrement pair around it is a dead store pair, deleted at -O2.
 */
static __thread volatile unsigned int alloc_fail_exempt;

static inline void alloc_fail_arm(unsigned int nth)
{
  alloc_fail_nth = nth;
  alloc_fail_count = 0;
}

/* Returns true when the armed allocation was reached, and so failed. */
static inline bool alloc_fail_disarm(void)
{
  bool fired = alloc_fail_nth && alloc_fail_count >= alloc_fail_nth;

  alloc_fail_nth = 0;
  return fired;
}

static inline bool alloc_fail_now(void)
{
  if (__builtin_expect(alloc_fail_nth == 0, 1) || alloc_fail_exempt ||
      alloc_fail_count >= alloc_fail_nth)
    return false;
  return ++alloc_fail_count == alloc_fail_nth;
}

#define ALLOC_FAIL_EXEMPT(stmt) do { \
  alloc_fail_exempt++; \
  __asm__ __volatile__("" ::: "memory"); \
  stmt; \
  __asm__ __volatile__("" ::: "memory"); \
  alloc_fail_exempt--; \
} while (0)

extern "C" void *__wrap_malloc(size_t size)
{
  if (alloc_fail_now())
    return NULL;
  return __real_malloc(size);
}

extern "C" void *__wrap_calloc(size_t nmemb, size_t size)
{
  if (alloc_fail_now())
    return NULL;
  return __real_calloc(nmemb, size);
}

/* realloc(p, 0) frees p; a NULL from it looks like success, so failing it
 * would only leak p - passed through and not counted. */
extern "C" void *__wrap_realloc(void *ptr, size_t size)
{
  if ((!ptr || size) && alloc_fail_now())
    return NULL;
  return __real_realloc(ptr, size);
}

#endif /* FUZZ_ALLOC_FAIL_H */
