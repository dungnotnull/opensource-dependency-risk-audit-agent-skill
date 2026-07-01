"""Pytest bootstrap: ensure the project root is importable when tests run
from anywhere (e.g. CI clones into a temp dir)."""
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
