"""Harmless sample. The install checker may run a copy; it does not install this file."""
from pathlib import Path


def main() -> None:
    Path("note.txt").write_text("hello from the sample\n", encoding="utf-8")
    print("hello")


if __name__ == "__main__":
    main()
