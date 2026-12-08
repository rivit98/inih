"""What `status` knows about a machine: its campaigns, their lanes, the box.

Self-contained on purpose: `status` runs it in-process here, and feeds this
very file to `python3 - <state root> [<group>]` over ssh on a remote host, so a
remote lane is judged exactly like a local one - against the remote clock,
which is the one its fuzzer_stats was written by. Hence the rules for this
file: standard library only, no imports from the package, and nothing newer
than Python 3.6, which is what a fuzzing box may have.

The result is one JSON object:

  {"host": {"load", "cores", "shm_free", "state_free"},
   "nostate": true|false,
   "campaigns": [{"group", "running", "lanes": [{lane record}, ...]}]}

A lane record: name, execs (-1 while still calibrating - AFL reports a
nonsense execs_per_sec until the first second of real fuzzing), coverage
(bitmap_cvg, a float), corpus, crashes, hangs, stability, cycles, pending,
last_find (age in s, -1 never), last_update (age in s).

`running` counts the afl-fuzz processes whose -o is that campaign's state dir,
found by process NAME in /proc - never the tmux tab's shell or a docker
client, whose argv also mention afl-fuzz. Docker lanes count too: a
container's processes are visible from the host.
"""

import json
import os
import re
import sys
import time

_NUM = re.compile(r"[^0-9-]")


def num(value):
    """AFL's "97.15%" or "12836.01" as an int: integer part, digits only."""
    v = str(value).split(".", 1)[0]
    v = _NUM.sub("", v)
    try:
        return int(v)
    except ValueError:
        return 0


def read_stats(path):
    """fuzzer_stats as a dict; the first occurrence of a key wins."""
    stats = {}
    try:
        with open(path, errors="replace") as fh:
            for line in fh:
                if ":" not in line:
                    continue
                key, value = line.split(":", 1)
                key = key.strip()
                if key not in stats:
                    stats[key] = value.strip()
    except OSError:
        pass
    return stats


def lane_record(name, stats, now):
    execs = num(stats.get("execs_ps_last_min", 0))
    if execs <= 0:
        started = num(stats.get("start_time", 0))
        execs = -1 if now - started < 90 else num(stats.get("execs_per_sec", 0))
    cov = stats.get("bitmap_cvg", "0").replace("%", "").strip() or "0"
    try:
        coverage = float(cov)
    except ValueError:
        coverage = 0.0
    last_find = num(stats.get("last_find", 0))
    return {
        "name": name,
        "execs": execs,
        "coverage": coverage,
        "corpus": num(stats.get("corpus_count", 0)),
        "crashes": num(stats.get("saved_crashes", 0)),
        "hangs": num(stats.get("saved_hangs", 0)),
        "stability": num(stats.get("stability", 0)),
        "cycles": num(stats.get("cycles_done", 0)),
        "pending": num(stats.get("pending_total", 0)),
        "last_find": now - last_find if last_find > 0 else -1,
        "last_update": now - num(stats.get("last_update", 0)),
    }


def afl_processes(proc="/proc"):
    """(pid, argv) of every process named afl-fuzz."""
    found = []
    try:
        pids = [p for p in os.listdir(proc) if p.isdigit()]
    except OSError:
        return found
    for pid in pids:
        try:
            with open(os.path.join(proc, pid, "comm")) as fh:
                if fh.read().strip() != "afl-fuzz":
                    continue
            with open(os.path.join(proc, pid, "cmdline"), "rb") as fh:
                raw = fh.read()
        except OSError:
            continue
        argv = [a.decode("utf-8", "replace") for a in raw.split(b"\0") if a]
        # A relative -o is relative to the process's own directory.
        for i, arg in enumerate(argv[:-1]):
            if arg == "-o" and not os.path.isabs(argv[i + 1]):
                try:
                    cwd = os.readlink(os.path.join(proc, pid, "cwd"))
                except OSError:
                    break
                argv[i + 1] = os.path.join(cwd, argv[i + 1])
                break
        found.append((int(pid), argv))
    return found


def _tail(path, n=2):
    parts = [p for p in str(path).split("/") if p]
    return parts[-n:]


def out_dir_of(argv):
    for i, arg in enumerate(argv[:-1]):
        if arg == "-o":
            return argv[i + 1]
    return None


def matches_out_dir(argv, out_dir):
    """Is this afl-fuzz writing to out_dir?

    A -o that exists here is a host lane's, compared exactly - two projects
    can both have a state/all, and `stop` must not touch the other one's
    lanes. One that does not is a docker lane's /fuzz/state/<group>, which can
    only be compared on its last two components.
    """
    o = out_dir_of(argv)
    if o is None:
        return False
    if os.path.isabs(o) and os.path.exists(o):
        return os.path.realpath(o) == os.path.realpath(str(out_dir))
    return _tail(o) == _tail(out_dir)


def physical_core_count():
    keys = set()
    base = "/sys/devices/system/cpu"
    try:
        names = os.listdir(base)
    except OSError:
        names = []
    for name in names:
        if not re.match(r"cpu\d+$", name):
            continue
        topo = os.path.join(base, name, "topology")
        try:
            with open(os.path.join(topo, "physical_package_id")) as fh:
                pkg = fh.read().strip()
            with open(os.path.join(topo, "core_id")) as fh:
                core = fh.read().strip()
        except OSError:
            continue
        keys.add((pkg, core))
    return len(keys) or (os.cpu_count() or 0)


def free_bytes(path):
    try:
        st = os.statvfs(path)
    except OSError:
        return None
    return st.f_bavail * st.f_frsize


def host_info(root):
    try:
        with open("/proc/loadavg") as fh:
            load = fh.read().split()[0]
    except (OSError, IndexError):
        load = "?"
    return {
        "load": load,
        "cores": physical_core_count(),
        "shm_free": free_bytes("/dev/shm"),
        "state_free": free_bytes(root if os.path.isdir(root) else os.path.dirname(root) or "/"),
    }


def collect(root, only=None, proc="/proc", now=None):
    now = int(time.time()) if now is None else now
    result = {"host": host_info(root), "nostate": False, "campaigns": []}
    if not os.path.isdir(root):
        result["nostate"] = True
        return result
    procs = afl_processes(proc)
    for group in sorted(os.listdir(root)):
        if only and group != only:
            continue
        gdir = os.path.join(root, group)
        if not os.path.isdir(gdir):
            continue
        lanes = []
        for lane in sorted(os.listdir(gdir)):
            stats_path = os.path.join(gdir, lane, "fuzzer_stats")
            if os.path.isfile(stats_path):
                lanes.append(lane_record(lane, read_stats(stats_path), now))
        if not lanes:
            continue
        running = sum(1 for _pid, argv in procs if matches_out_dir(argv, gdir))
        result["campaigns"].append({"group": group, "running": running, "lanes": lanes})
    return result


if __name__ == "__main__":
    _root = sys.argv[1]
    _only = sys.argv[2] if len(sys.argv) > 2 and sys.argv[2] else None
    print(json.dumps(collect(_root, _only)))
