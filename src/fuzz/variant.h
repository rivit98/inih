/* One compiled inih configuration, as main.cpp sees it (see variant.c). */
#ifndef FUZZ_VARIANT_H
#define FUZZ_VARIANT_H

#include <stddef.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef char *(*v_reader)(char *str, int num, void *stream);

struct variant {
  const char *name;
  /* the INI_* settings this copy was compiled with */
  int multiline, bom, inline_comments, use_stack, allow_realloc,
      stop_on_first_error, call_handler_on_new_section, allow_no_value,
      handler_lineno, custom_allocator;
  size_t max_line, max_section, max_name, initial_alloc;
  size_t eff_max_line;   /* size of the line buffer the parser ends up with */
  const char *start_comment_prefixes, *inline_comment_prefixes;
  /* the parse entry points; every callback goes to variant_cb(user, ...) */
  int (*parse_string)(const char *s, void *user);
  int (*parse_string_length)(const char *s, size_t len, void *user);
  int (*parse_stream)(v_reader reader, void *stream, void *user);
  int (*parse_file)(FILE *f, void *user);
};

/* Every variant's handler. lineno is -1 without INI_HANDLER_LINENO. */
int variant_cb(void *user, const char *section, const char *name,
               const char *value, int lineno);

#ifdef __cplusplus
}
#endif

#endif
