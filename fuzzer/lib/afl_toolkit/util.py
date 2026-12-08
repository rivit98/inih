"""Small helpers shared by the commands."""

import os
import re
from pathlib import Path


def human_age(seconds: int) -> str:
    """Seconds -> "45s" / "12m" / "3h20m" / "2d4h"; negative means never."""
    s = int(seconds)
    if s < 0:
        return "never"
    if s < 60:
        return f"{s}s"
    if s < 3600:
        return f"{s // 60}m"
    if s < 86400:
        return f"{s // 3600}h{(s % 3600) // 60}m"
    return f"{s // 86400}d{(s % 86400) // 3600}h"


def human_size(n: int | None) -> str:
    """Bytes the way df -h / du -h print them: 512, 4.0K, 1.2G."""
    if n is None or n < 0:
        return "?"
    value = float(n)
    for unit in ("", "K", "M", "G", "T", "P"):
        if value < 1024 or unit == "P":
            if not unit:
                return str(int(value))
            return f"{value:.1f}{unit}" if value < 10 else f"{value:.0f}{unit}"
        value /= 1024
    raise AssertionError("unreachable")


def count_files(directory: Path) -> int:
    """Regular files directly in `directory` (0 when it does not exist)."""
    try:
        return sum(1 for e in os.scandir(directory) if e.is_file(follow_symlinks=False))
    except OSError:
        return 0


def has_entries(directory: Path) -> bool:
    try:
        with os.scandir(directory) as it:
            return any(True for _ in it)
    except OSError:
        return False


_UNSAFE = re.compile(rb"[^A-Za-z0-9_.]")


def flat_name(name: str) -> str:
    """A file name with everything but [A-Za-z0-9_.] turned into "_" (tr -c).

    Byte-wise, the way tr works, so a multi-byte character becomes one "_" per
    byte and names match what v1 wrote.
    """
    return _UNSAFE.sub(b"_", os.fsencode(name)).decode("ascii")


def physical_cores() -> list[int]:
    """One CPU number per *physical* core this process may run on.

    Two AFL instances sharing a core through SMT run at roughly half speed each,
    so hyperthreads buy almost nothing; the first CPU of every core is used.
    """
    try:
        allowed = sorted(os.sched_getaffinity(0))
    except AttributeError, OSError:
        allowed = list(range(os.cpu_count() or 1))
    seen: set[tuple[str, str]] = set()
    cores: list[int] = []
    for cpu in allowed:
        topo = Path(f"/sys/devices/system/cpu/cpu{cpu}/topology")
        try:
            key = (
                (topo / "physical_package_id").read_text().strip(),
                (topo / "core_id").read_text().strip(),
            )
        except OSError:
            key = ("cpu", str(cpu))
        if key not in seen:
            seen.add(key)
            cores.append(cpu)
    return cores or [0]


def atomic_write(path: Path, data: str) -> None:
    """Write to <path>.tmp and rename: a reader never sees half a file."""
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(data)
    tmp.replace(path)


def sorted_files(directory: Path) -> list[Path]:
    """Regular files directly in `directory`, sorted; AFL's README.txt left out."""
    try:
        entries = [
            Path(e.path)
            for e in os.scandir(directory)
            if e.is_file(follow_symlinks=False) and e.name != "README.txt"
        ]
    except OSError:
        return []
    return sorted(entries)


def version_key(name: str) -> list[int | str]:
    """Natural sort key (sort -V): "8.plan" before "16.plan"."""
    return [int(part) if part.isdigit() else part for part in re.split(r"(\d+)", name)]
