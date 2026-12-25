"""Allow `python -m heimdall`."""

from heimdall.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
