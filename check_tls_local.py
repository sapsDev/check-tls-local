#!/usr/bin/env python3
"""Command-line entry point for check-tls-local."""

import sys

if sys.version_info < (3, 9):
    sys.exit("check-tls-local requires Python 3.9 or newer.")

from checktls.cli import entrypoint

if __name__ == "__main__":
    raise SystemExit(entrypoint())
