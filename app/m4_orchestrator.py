"""Automated M1 poll -> M4 cross-source M2 extension -> M3 Groq assessment.

Requires existing secure SSH port forward and valid .env credentials on Windows.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from datetime import timedelta
from pathlib import Path

from m4_engine import ROOT, now

LOCKFILE=ROOT/"data"/"m4_orchestrator.lock"


_LOCK_HANDLE=None


def lock():
    """OS file lock: automatically released after process exit, including crashes."""
    global _LOCK_HANDLE
    LOCKFILE.parent.mkdir(parents=True,exist_ok=True)
    handle=open(LOCKFILE,"a+b")
    try:
        if os.name=="nt":
            import msvcrt
            handle.seek(0)
            if handle.read(1)==b"":
                handle.seek(0);handle.write(b"0");handle.flush()
            handle.seek(0)
            msvcrt.locking(handle.fileno(),msvcrt.LK_NBLCK,1)
        else:
            import fcntl
            fcntl.flock(handle.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
    except (OSError,BlockingIOError) as exc:
        handle.close()
        raise RuntimeError("Orchestrator already running (lock held)") from exc
    _LOCK_HANDLE=handle


def unlock():
    global _LOCK_HANDLE
    if _LOCK_HANDLE is None:return
    if os.name=="nt":
        import msvcrt
        _LOCK_HANDLE.seek(0)
        msvcrt.locking(_LOCK_HANDLE.fileno(),msvcrt.LK_UNLCK,1)
    else:
        import fcntl
        fcntl.flock(_LOCK_HANDLE.fileno(),fcntl.LOCK_UN)
    _LOCK_HANDLE.close()
    _LOCK_HANDLE=None


def call(label,args):
    print(f"[{now().isoformat()}] START {label}",flush=True)
    # argv list; no shell interpolation, no secrets printed.
    result=subprocess.run([sys.executable,*args],cwd=ROOT,capture_output=True,text=True,errors="replace",timeout=180)
    if result.stdout:print(result.stdout[-12000:].strip(),flush=True)
    if result.stderr:print(result.stderr[-5000:].strip(),file=sys.stderr,flush=True)
    if result.returncode:
        print(f"M4_STAGE_ERROR STAGE={label} EXIT={result.returncode}",file=sys.stderr,flush=True)
    return result.returncode==0


def cycle(no_collect,no_ai):
    healthy=True
    if not no_collect:
        healthy=call("M1_COLLECTOR",["app/collector.py","poll","--once"])
        if not healthy:
            print("M4_DEFERRED: M1 failed; no AI assessment this cycle",flush=True)
            return False
    if not call("M4_CROSS_SOURCE_CORRELATION",["app/m4_engine.py","run"]):
        return False
    if not no_ai:
        return call("M4_GROQ",["app/m4_ai.py","pending","--send"])
    return True


def main():
    p=argparse.ArgumentParser(description="SOC V3 automatic pipeline (no background task required for run mode)")
    p.add_argument("mode",choices=("run",))
    p.add_argument("--once",action="store_true")
    p.add_argument("--no-collect",action="store_true",help="Use existing M1 SQLite; useful for historical CASE04 first test")
    p.add_argument("--no-ai",action="store_true",help="Dry-run safe: do not call Groq")
    p.add_argument("--interval",type=int,default=60)
    args=p.parse_args()
    if args.interval<30:raise ValueError("Minimum interval is 30 seconds")
    lock()
    try:
        while True:
            try:
                result=cycle(args.no_collect,args.no_ai)
                print(f"M4_CYCLE={'OK' if result else 'DEGRADED'} UTC={now().isoformat()}",flush=True)
            except (OSError,subprocess.TimeoutExpired,ValueError) as exc:
                print(f"M4_CYCLE_FAILED TYPE={type(exc).__name__} DETAILS={exc}",file=sys.stderr,flush=True)
                if args.once:return 2
            if args.once:return 0 if result else 1
            time.sleep(args.interval)
    finally:unlock()

if __name__=="__main__":
    try:sys.exit(main())
    except (RuntimeError,ValueError) as exc:
        print(f"M4_ORCHESTRATOR_ERROR: {exc}",file=sys.stderr)
        sys.exit(2)
