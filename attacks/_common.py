"""Shared setup for attack scripts: run from the project root, import project modules."""
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
os.chdir(ROOT)

SCRATCH = os.path.join(ROOT, "attacks", "_scratch")
os.makedirs(SCRATCH, exist_ok=True)


def banner(title):
    print("\n" + "=" * 72 + f"\n{title}\n" + "=" * 72)


def outcome(label, reply):
    status = reply.get("status") if isinstance(reply, dict) else reply
    reason = reply.get("reason", "") if isinstance(reply, dict) else ""
    print(f"  {label:<46} -> {status}{': ' + reason if reason else ''}")
