"""Check that everything the commands run is installed, and print what is
missing together with the commands it breaks. The one place that looks for all
of them: the commands themselves check nothing up front.

Host tools are looked up here; backend tools where the commands run them -
through the backend, so on docker inside $FUZZ_IMAGE, with the same versioned
llvm lookup the build and coverage commands use.
"""

import shutil
import sys

from .. import log
from ..backend import LLVM_TOOL_FN
from ..log import palette

NAME = "deps"
HELP = "check that every tool the commands need is installed"
DESCRIPTION = """\
Checks every tool the ./fuzz commands need - on the host, then in the backend
(FUZZ_BACKEND) - and prints what is missing and which commands it breaks.
Nothing is installed or pulled: on the docker backend the image has to be
there already. Exit status 1 when a required tool is missing; optional ones
only warn."""

# The symbolizer is tested, not looked up: a tiny ASAN program is built and
# made to report. Under timeout, because before it starts the symbolizer the
# runtime closes every fd below ulimit -n - minutes with docker's default.
BACKEND_PROBE = r"""
for t in afl-fuzz afl-cc afl-clang-fast afl-clang-lto afl-showmap afl-cmin afl-tmin afl-whatsup \
         cmake make clang bash timeout cov-analysis gawk; do
  printf '%s|%s\n' "$t" "$(command -v "$t" 2>/dev/null || true)"
done
for t in llvm-ar llvm-ranlib llvm-profdata llvm-cov; do
  printf '%s|%s\n' "$t" "$(find_llvm_tool "$t" 2>/dev/null || true)"
done
alt="$(compgen -c llvm-symbolizer- 2>/dev/null | sort -uV | tail -n 1)"
d="$(mktemp -d)"
printf 'int main(void){volatile int*p=(int*)__builtin_malloc(4);__builtin_free((void*)p);return p[0];}\n' >"$d/t.c"
if clang -g -fsanitize=address -o "$d/t" "$d/t.c" >/dev/null 2>&1; then
  rc=0; out="$(ASAN_OPTIONS=verbosity=2:detect_leaks=0 timeout 10 "$d/t" 2>&1)" || rc=$?
  used="$(printf '%s\n' "$out" | grep -o 'Using llvm-symbolizer [a-z -]*: .*' | head -n 1 | sed 's/.*: //')"
  if [ "$rc" -eq 124 ]; then ok=hang
  elif printf '%s\n' "$out" | grep -q ' in main .*t\.c:1'; then ok=yes
  else ok=no
  fi
else
  ok=nocompile; used=""
fi
rm -rf "$d"
printf 'symbolizer|%s|%s|%s|%s\n' "$ok" "$used" "$alt" "$(ulimit -n)"
"""  # noqa: E501

# name, needed by, optional
BACKEND_TOOLS = (
    ("afl-fuzz", "run", False),
    ("afl-cc", "build", False),
    ("afl-clang-fast", "build", False),
    ("afl-clang-lto", "build: LTO mode", True),
    ("afl-showmap", "seeds, cmin, coverage --edges", False),
    ("afl-cmin", "seeds, cmin", False),
    ("afl-tmin", "cmin --tmin", False),
    ("afl-whatsup", "status: summary at the bottom", True),
    ("cmake", "build", False),
    ("make", "build", False),
    ("clang", "build", False),
    ("bash", "triage, build", False),
    ("llvm-ar", "build: LTO mode", True),
    ("llvm-ranlib", "build: LTO mode", True),
    ("timeout", "triage", False),
    ("cov-analysis", "coverage", False),
    ("llvm-profdata", "coverage", False),
    ("llvm-cov", "coverage", False),
    ("gawk", "coverage --stability", True),
)


def configure(p) -> None:
    pass


class Table:
    def __init__(self):
        self.p = palette()
        self.missing: list[str] = []
        self.optional: list[str] = []

    def row(self, state: str, name: str, detail: str, by: str) -> None:
        p = self.p
        if state == "ok":
            mark, colour = "[+]", p.grn
        elif state == "optional":
            mark, colour = "[!]", p.yel
            self.optional.append(f"{name} ({by})")
            detail = "not found - optional"
        else:
            mark, colour = "[-]", p.red
            self.missing.append(f"{name} ({by})")
        print(f"  {colour}{mark}{p.off} {name:<16} {detail:<44} {p.dim}{by}{p.off}")

    def found(self, name: str, path: str | None, by: str, optional: bool = False) -> None:
        if path:
            self.row("ok", name, path, by)
        else:
            self.row("optional" if optional else "missing", name, "not found", by)

    def note(self, text: str) -> None:
        print(f"      {self.p.dim}{text}{self.p.off}")


def parse_probe(text: str) -> tuple[dict[str, str], list[str]]:
    tools: dict[str, str] = {}
    sym: list[str] = []
    for line in text.splitlines():
        parts = line.split("|")
        if parts[0] == "symbolizer":
            sym = (parts[1:] + ["", "", "", ""])[:4]
        elif len(parts) == 2:
            tools[parts[0]] = parts[1]
    return tools, sym


def run(args, ctx) -> int:
    backend = ctx.backend
    t = Table()

    log.step("host - what the toolkit runs itself")
    v = sys.version_info
    ver = f"{v.major}.{v.minor}.{v.micro}"
    t.row("ok" if v >= (3, 14) else "missing", "python", ver + ("" if v >= (3, 14) else
          " - 3.14 or newer needed"), "every command")  # fmt: skip
    t.found("tmux", shutil.which("tmux"), "run, stop")
    t.found("ssh", shutil.which("ssh"), "grab, status IP...", optional=True)
    t.found("rsync", shutil.which("rsync"), "grab", optional=True)
    for tool in backend.host_tools():
        t.found(tool.name, shutil.which(tool.name), tool.needed_by, tool.optional)

    log.step(f"backend: {backend.describe()}")
    probe_ok, checks = backend.readiness()
    for c in checks:
        t.row(c.state, c.name, c.detail, c.needed_by)
    if not probe_ok:
        log.warn("the backend's tools cannot be checked until it is ready")

    if probe_ok:
        text = backend.output(["bash", "-c", LLVM_TOOL_FN + "\n" + BACKEND_PROBE])
        tools, sym = parse_probe(text)
        for name, by, optional in BACKEND_TOOLS:
            t.found(name, tools.get(name), by, optional)
        by = "triage: symbolized frames"
        ok, used, alt, nofile = sym or ["", "", "", ""]
        if ok == "yes":
            t.row("ok", "llvm-symbolizer", used or "symbolizes", by)
        elif ok == "hang":
            t.row("missing", "llvm-symbolizer", f"starting it hangs: ulimit -n is {nofile}", by)
            t.note("the runtime closes every fd below ulimit -n before it starts the symbolizer;")
            t.note("lower it (docker: --ulimit nofile=65536).")
        elif ok == "no":
            if backend.symbolizer_override:
                t.row("missing", "llvm-symbolizer", "ASAN_SYMBOLIZER_PATH does not symbolize", by)
                t.note(f"ASAN_SYMBOLIZER_PATH={backend.symbolizer_override}")
            elif alt:
                t.row("missing", "llvm-symbolizer", f"not found - only {alt}", by)
                t.note(f"symlink {alt} as llvm-symbolizer on PATH, or set ASAN_SYMBOLIZER_PATH")
            else:
                t.row("missing", "llvm-symbolizer", "not found - raw addresses in every log", by)
        else:
            t.row("missing", "llvm-symbolizer", "untested: clang -fsanitize=address fails", by)

    print()
    if t.optional:
        log.warn(f"{len(t.optional)} optional tool(s) missing - everything works without them:")
        for m in t.optional:
            print(f"      {m}", file=sys.stderr)
    if t.missing:
        log.err(f"{len(t.missing)} missing:")
        for m in t.missing:
            print(f"      {m}", file=sys.stderr)
        return 1
    log.ok("everything required is installed")
    return 0
