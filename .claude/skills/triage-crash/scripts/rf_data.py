r"""Print the data of an RF() entry in src/fuzz/main.cpp as C, and its choices.

Usage (from the repository root):

    uv run --no-project python -I \
        .claude/skills/triage-crash/scripts/rf_data.py src/fuzz/main.cpp <n> [--choices]
    uv run --no-project python -I \
        .claude/skills/triage-crash/scripts/rf_data.py src/fuzz/main.cpp --variant <name>

Default: one `static const unsigned char data[N]` array.
--choices: also replay the harness PRNG from the RF()'s .rng and print what the
test case picked - the variant (and its -D flags), the handler call that
returns 0, and the parse mode or reader chunk. Mirrors rnd(), pick_variant()
and pick_fail_at() in main.cpp: keep them in step.
--variant NAME: only the clang -D flags of that variants.def line.
"""

import re
import shlex
import sys
from pathlib import Path

BYTES_PER_LINE = 12
MASK64 = (1 << 64) - 1
# V_ALT_PREFIXES=<n> -> the prefix sets variant.c defines for it
ALT_PREFIXES = {
    "1": (";#!", ";#"),
    "2": ("", ""),
    "3": ("[=;", "=:]"),
    "4": (";", r" \t;"),
}


def rf_entry(src: str, n: str) -> tuple[str, int, bytes]:
    """Return the test function, .rng and input bytes of RF(n)."""
    pattern = r"\nRF\(" + re.escape(n) + r',\n(\w+),\n(.*?)\n("(?:\\x[0-9a-f]{2})*"),\n(\d+)\n\)'
    m = re.search(pattern, src, re.S)
    if not m:
        sys.exit(f"RF({n}) not found")
    rng = re.search(r"\.rng\s*=\s*(0x[0-9a-fA-F]+)", m.group(2))
    if not rng:
        sys.exit(f"RF({n}): no .rng")
    data = bytes(int(h, 16) for h in re.findall(r"\\x([0-9a-f]{2})", m.group(3)))
    if len(data) != int(m.group(4)):
        sys.exit(f"RF({n}): size {m.group(4)} does not match {len(data)} bytes")
    return m.group(1), int(rng.group(1), 16), data


def variants(harness: Path) -> list[tuple[str, list[str]]]:
    """The lines of variants.def next to the harness, in table order."""
    out = []
    for line in (harness.parent / "variants.def").read_text().splitlines():
        m = re.match(r"V\((\w+), *([^)]*)\)", line)
        if m:
            out.append((m.group(1), m.group(2).split()))
    return out


def dflags(defs: list[str]) -> str:
    """variants.def defines as clang flags, V_ALT_PREFIXES spelled out."""
    flags = []
    for d in defs:
        if d.startswith("V_ALT_PREFIXES="):
            start, inline = ALT_PREFIXES[d.split("=", 1)[1]]
            flags += [f'-DINI_START_COMMENT_PREFIXES="{start}"',
                      f'-DINI_INLINE_COMMENT_PREFIXES="{inline}"']
        else:
            flags.append("-D" + d)
    return " ".join(shlex.quote(f) for f in flags) or "(none: the defaults)"


class Rng:
    """splitmix64, as rnd() in main.cpp."""

    def __init__(self, state: int) -> None:
        """Start from a flags_t.rng value."""
        self.state = state

    def __call__(self) -> int:
        """Advance and return the next 32-bit value."""
        self.state = (self.state + 0x9E3779B97F4A7C15) & MASK64
        z = self.state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK64
        return (z ^ (z >> 31)) & 0xFFFFFFFF


def choices(func: str, rng: int, table: list[tuple[str, list[str]]]) -> None:
    """Print what func picked from a PRNG in state rng."""
    rnd = Rng(rng)
    if func == "test_inireader":
        print(f"// probe key/section: probe{rnd() % 4} (INIReader: default settings)")
        return
    if func == "test_inireader_alt":
        defs = dict(table).get("inireader_alt", [])
        print(f"// probe key/section: probe{rnd() % 4} (INIReaderAlt: variant inireader_alt: {dflags(defs)})")
        return
    name, defs = table[rnd() % len(table)]
    print(f"// variant {name}: {dflags(defs)}")
    r = rnd()
    print(f"// handler returns 0 on call: {0 if r & 3 else (r >> 2) % 16 + 1} (0: never)")
    if func == "test_parse_string":
        mode = (
            "ini_parse_string_length, unterminated copy"
            if rnd() & 1
            else "ini_parse_string, terminated copy"
        )
        print(f"// {mode}")
    elif func == "test_parse_stream":
        r = rnd()
        print(f"// mem_reader chunk: {0 if r & 1 else 1 + (r >> 1) % 8} (0: fgets semantics)")
    elif func != "test_parse_file":
        print(f"// {func}: unknown test case, only the variant and handler are decoded")


def c_array(name: str, b: bytes) -> str:
    """Format bytes as a sized C array."""
    out = [f"static const unsigned char {name}[{len(b)}] = {{"]
    for i in range(0, len(b), BYTES_PER_LINE):
        out.append("\t" + " ".join(f"0x{c:02x}," for c in b[i : i + BYTES_PER_LINE]))
    out.append("};")
    return "\n".join(out)


def main() -> None:
    """Print the declarations for RF(argv[2]) of the file argv[1]."""
    if len(sys.argv) < 3:  # noqa: PLR2004
        sys.exit(__doc__)
    harness = Path(sys.argv[1])
    table = variants(harness)
    if sys.argv[2] == "--variant":
        found = dict(table).get(sys.argv[3] if len(sys.argv) > 3 else "")  # noqa: PLR2004
        if found is None:
            sys.exit(f"no such variant; variants.def has: {' '.join(n for n, _ in table)}")
        print(dflags(found))
        return
    func, rng, data = rf_entry(harness.read_text(), sys.argv[2])
    if "--choices" in sys.argv[3:]:
        print(f"// {func}")
        choices(func, rng, table)
    print(c_array("data", data))


if __name__ == "__main__":
    main()
