"""Compatibility entry point: the real implementation is app/collector.py."""
from collector import main

if __name__ == "__main__":
    raise SystemExit(main())
