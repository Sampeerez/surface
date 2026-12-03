"""Minimal ANSI color helper, same spirit as Exhume's."""
from __future__ import annotations

import sys


class Colors:
    R = Y = G = CY = M = GR = B = W = BOLD = DIM = END = ""

    @classmethod
    def auto(cls, no_color: bool) -> None:
        if no_color or not sys.stdout.isatty():
            return
        cls.R, cls.Y, cls.G = "\033[31m", "\033[33m", "\033[32m"
        cls.CY, cls.M, cls.GR = "\033[36m", "\033[35m", "\033[90m"
        cls.B, cls.W = "\033[34m", "\033[97m"
        cls.BOLD, cls.DIM, cls.END = "\033[1m", "\033[2m", "\033[0m"


def eprint(*args, **kwargs) -> None:
    print(*args, file=sys.stderr, **kwargs)
