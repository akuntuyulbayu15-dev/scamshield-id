"""Allow ``python -m scamshield``."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
