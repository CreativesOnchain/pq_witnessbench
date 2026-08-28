"""
Executable entry point when running `python3 -m pq_witnessbench`.
"""

from __future__ import annotations

import sys
from pq_witnessbench.cli import main

if __name__ == "__main__":
    sys.exit(main())
