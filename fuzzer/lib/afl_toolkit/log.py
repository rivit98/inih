"""Every message the toolkit prints: timestamp, an AFL-style marker, the text.

Colour only when the stream is a terminal and NO_COLOR is unset, so a tee'd
build.log or a CI capture stays plain text.
"""

import os
import sys
import time
from typing import TextIO


class Die(Exception):
    """A fatal, expected error: printed as one [-] line, exit status 1."""


def _colour_on(stream: TextIO) -> bool:
    return not os.environ.get("NO_COLOR") and hasattr(stream, "isatty") and stream.isatty()


class Palette:
    def __init__(self, on: bool):
        esc = (lambda code: f"\033[{code}m") if on else (lambda code: "")
        self.red = esc(31)
        self.grn = esc(32)
        self.yel = esc(33)
        self.blu = esc(34)
        self.dim = esc(2)
        self.bld = esc(1)
        self.off = esc(0)


def palette(stream: TextIO | None = None) -> Palette:
    return Palette(_colour_on(stream or sys.stdout))


def _log(colour: str, marker: str, stream: TextIO, msg: str) -> None:
    p = palette(stream)
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    print(
        f"{p.dim}{stamp}{p.off} {getattr(p, colour)}{marker}{p.off} {msg}",
        file=stream,
        flush=True,
    )


def info(msg: str) -> None:
    """What is happening."""
    _log("blu", "[*]", sys.stdout, msg)


def ok(msg: str) -> None:
    """It worked / here is the result."""
    _log("grn", "[+]", sys.stdout, msg)


def warn(msg: str) -> None:
    """Keeps going, but read this."""
    _log("yel", "[!]", sys.stderr, msg)


def err(msg: str) -> None:
    """It failed."""
    _log("red", "[-]", sys.stderr, msg)


def step(msg: str) -> None:
    """A section header - the one line worth finding when scrolling a long log."""
    p = palette()
    print(f"\n{p.bld}{p.blu}=== {msg}{p.off}", flush=True)
