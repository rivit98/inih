# Standalone program and report

## 7. The standalone program

Start from the failing test case, not from scratch. Work in the scratchpad.
The reproducer is a **modification of the original `test_*` function**: copy it
and cut it down until only the calls the crash needs remain. Do not read
`ini.c` to decide what to keep; remove a call, rebuild, and keep the removal if
the `SUMMARY` line is unchanged.

1. **Copy** the test case function from `src/fuzz/main.cpp`, plus the static
   helpers it calls (`mem_reader`, `heap_copy`, the handler), into `main()` of
   `repro.c` (`repro.cpp` for `test_inireader`).
2. **Inline the harness away.**
   - Every `rnd(flags)` choice becomes the value it took. The helper below
     with `--choices` replays the PRNG from the `RF()`'s `.rng` and prints
     them: the variant and its `-D` flags, the handler call that returns 0,
     `parse_string` vs `_length`, the reader chunk size.
   - `v->parse_stream(...)` becomes `ini_parse_stream(...)`; the variant
     table goes away and its `INI_*` settings become `-D` flags on the
     compile line. `variant_cb` becomes a plain handler; drop `touch()` unless
     the crash is in it (it is how a missing terminator becomes a read).
   - `ALLOC_FAIL_EXEMPT(x)` becomes `x`.
   - The data becomes a declaration from the helper:
     ```
     uv run --no-project python -I .claude/skills/triage-crash/scripts/rf_data.py src/fuzz/main.cpp <n> --choices
     ```
     and `--variant <name>` in place of `<n>` prints only the `-D` flags of
     that `variants.def` line. The decoder mirrors `rnd()`, `pick_variant()`
     and `pick_fail_at()`: if you change those in `main.cpp`, change it too.
3. **Minimize a little, the code and the defines only.** Drop one call, or
   one `-D` back to its default, rebuild, rerun; keep the change only if the
   `SUMMARY` line is unchanged. Never change the input bytes: minimizers
   drift to other bugs. A large input goes in a `static unsigned char buf[N]`
   filled with `memcpy()` for literal stretches and `memset()` for runs.
4. **Allocation failure** (`alloc_fail_nth` mattered, SKILL.md §6): link with
   `-Wl,--wrap=malloc` (and `realloc` if the count lands on one) and fail one
   counted call. `ini.c` is compiled into the program, so the wrap reaches it:
   ```c
   void *__real_malloc(size_t size);
   static long fail_at = -1;   /* armed: the fail_at-th malloc() fails */

   void *__wrap_malloc(size_t size)
   {
   	if (fail_at > 0 && --fail_at == 0)
   		return NULL;
   	return __real_malloc(size);
   }
   ```
   Set `fail_at` to `alloc_fail_nth` right before the parse call.

Public API only in the result: `#include "ini.h"` (`"INIReader.h"`), no
harness headers, no `flags_t`, no `variant`.

Build and run it from the repository root with the same flags as `fuzz2`:

```
clang -g -O0 -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer \
      <INI_* defines> -I . -o repro repro.c ini.c
# test_inireader (INIReader uses the default settings, no defines):
clang -g -O0 -fsanitize=address,undefined -fno-omit-frame-pointer -I . -c ini.c -o ini.o
clang++ -g -O0 -fsanitize=address,undefined -fno-omit-frame-pointer \
      -I . -I cpp -o repro repro.cpp cpp/INIReader.cpp ini.o
# test_inireader_alt: the same, with ini.c compiled with the inireader_alt
# line's defines (rf_data.py --variant inireader_alt); repro.cpp uses INIReader
```

String-valued defines need shell quoting:
`'-DINI_START_COMMENT_PREFIXES=";#!"'`. Run UBSAN findings with
`UBSAN_OPTIONS=print_stacktrace=1` and put that in the report's run line too.

## 8. The report

`report/reportN.md`, next free N: check `report/README.md`, the files in
`report/` and the `reportN.md` comments in `src/fuzz/main.cpp`. One issue per
file. Add its row to the table in `report/README.md`.

It contains exactly these parts and nothing else. No description, no analysis,
no suggested fix:

````markdown
Hi, I found the following problem while fuzzing inih.

## Code version
`<full upstream commit hash>`

## Configuration
`<the minimal INI_* defines, e.g. INI_USE_STACK=0 INI_ALLOW_REALLOC=1>`
(the default configuration is <affected | not affected>)

## How to reproduce
```c
<standalone program>
```

Compile with <AddressSanitizer | UndefinedBehaviorSanitizer> and run, from the
root of the inih source tree:
```
<compile command>
./repro
```

## Output
```
<sanitizer output>
```
````

The code version is `git merge-base HEAD origin/master` - the upstream commit
this checkout is built from (SKILL.md §3). "Default configuration affected"
is checked, not assumed: rebuild the standalone with no `-D` flags and say
what it does.

The compile command is the one from §7, with the minimal defines. For
allocation failure, add `-Wl,--wrap=malloc`.

Trimming the output:

- Drop `BuildId`, the `0x...` addresses in frames, the shadow-byte block, and
  the `__libc_start_*` / `_start` frames.
- Make paths relative to the inih source root.
- Keep the frames that name `ini.c` / `INIReader.cpp` and `repro.c`.

## Title and the gh command

The issue title does not go in the file. Suggest one in your reply, in the form
`<area>: <what breaks> <when>`, and put the command that files the issue above
the `RF()` in `main.cpp`, as a comment - always, for every report:

```c
// gh issue create --repo benhoyt/inih --body-file report/reportN.md --title "<area>: <what breaks> <when>"
```

Do not run it. Once the user files the issue, the comment is replaced by the
issue URL.
