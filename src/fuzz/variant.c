/* One inih configuration. CMakeLists.txt compiles this file once per line of
 * variants.def, with -DVARIANT=<name> and that line's INI_* defines: each is
 * a separate copy of ini.c whose public symbols carry the name as a prefix,
 * exported to main.cpp as <name>_variant. */
#ifndef VARIANT
#error "VARIANT must be defined (variants.def)"
#endif

/* V_ALT_PREFIXES=<n>: another comment prefix set (variants.def lists them;
 * rf_data.py's ALT_PREFIXES must match) */
#if defined(V_ALT_PREFIXES) && V_ALT_PREFIXES == 1
#define INI_START_COMMENT_PREFIXES ";#!"
#define INI_INLINE_COMMENT_PREFIXES ";#"
#elif defined(V_ALT_PREFIXES) && V_ALT_PREFIXES == 2
#define INI_START_COMMENT_PREFIXES ""
#define INI_INLINE_COMMENT_PREFIXES ""
#elif defined(V_ALT_PREFIXES) && V_ALT_PREFIXES == 3
#define INI_START_COMMENT_PREFIXES "[=;"
#define INI_INLINE_COMMENT_PREFIXES "=:]"
#elif defined(V_ALT_PREFIXES) && V_ALT_PREFIXES == 4
#define INI_START_COMMENT_PREFIXES ";"
#define INI_INLINE_COMMENT_PREFIXES " \t;"
#elif defined(V_ALT_PREFIXES)
#error "V_ALT_PREFIXES: unknown prefix set"
#endif

#define V_CAT_(a, b) a##_##b
#define V_CAT(a, b) V_CAT_(a, b)
#define V_STR_(a) #a
#define V_STR(a) V_STR_(a)

#define ini_parse               V_CAT(VARIANT, ini_parse)
#define ini_parse_file          V_CAT(VARIANT, ini_parse_file)
#define ini_parse_stream        V_CAT(VARIANT, ini_parse_stream)
#define ini_parse_string        V_CAT(VARIANT, ini_parse_string)
#define ini_parse_string_length V_CAT(VARIANT, ini_parse_string_length)
#if defined(INI_CUSTOM_ALLOCATOR) && INI_CUSTOM_ALLOCATOR
#define ini_malloc  V_CAT(VARIANT, ini_malloc)
#define ini_free    V_CAT(VARIANT, ini_free)
#define ini_realloc V_CAT(VARIANT, ini_realloc)
#endif

#include "ini.c"
#include "variant.h"

#include <stdlib.h>

/* plain malloc(): --wrap=malloc (fuzz_alloc_fail.h) counts and fails it */
#if !INI_USE_STACK && INI_CUSTOM_ALLOCATOR
void *ini_malloc(size_t size) { return malloc(size); }
void ini_free(void *ptr) { free(ptr); }
void *ini_realloc(void *ptr, size_t size) { return realloc(ptr, size); }
#endif

#if INI_USE_STACK
#define V_EFF_MAX_LINE INI_MAX_LINE
#elif INI_ALLOW_REALLOC
#define V_EFF_MAX_LINE \
  (INI_INITIAL_ALLOC > INI_MAX_LINE ? INI_INITIAL_ALLOC : INI_MAX_LINE)
#else
#define V_EFF_MAX_LINE INI_INITIAL_ALLOC
#endif

#if INI_HANDLER_LINENO
static int v_handler(void *u, const char *s, const char *n, const char *v,
                     int lineno)
{
  return variant_cb(u, s, n, v, lineno);
}
#else
static int v_handler(void *u, const char *s, const char *n, const char *v)
{
  return variant_cb(u, s, n, v, -1);
}
#endif

static int v_parse_string(const char *s, void *u)
{
  return ini_parse_string(s, v_handler, u);
}

static int v_parse_string_length(const char *s, size_t len, void *u)
{
  return ini_parse_string_length(s, len, v_handler, u);
}

static int v_parse_stream(v_reader r, void *stream, void *u)
{
  return ini_parse_stream(r, stream, v_handler, u);
}

static int v_parse_file(FILE *f, void *u)
{
  return ini_parse_file(f, v_handler, u);
}

const struct variant V_CAT(VARIANT, variant) = {
  V_STR(VARIANT),
  INI_ALLOW_MULTILINE, INI_ALLOW_BOM, INI_ALLOW_INLINE_COMMENTS,
  INI_USE_STACK, INI_ALLOW_REALLOC, INI_STOP_ON_FIRST_ERROR,
  INI_CALL_HANDLER_ON_NEW_SECTION, INI_ALLOW_NO_VALUE, INI_HANDLER_LINENO,
  INI_CUSTOM_ALLOCATOR,
  INI_MAX_LINE, INI_MAX_SECTION, INI_MAX_NAME, INI_INITIAL_ALLOC,
  V_EFF_MAX_LINE,
  INI_START_COMMENT_PREFIXES, INI_INLINE_COMMENT_PREFIXES,
  v_parse_string, v_parse_string_length, v_parse_stream, v_parse_file,
};
