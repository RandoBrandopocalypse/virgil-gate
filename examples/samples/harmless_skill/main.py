"""Harmless skill entrypoint. Prints one line and writes a note beside itself."""
from pathlib import Path


def main() -> None:
    Path("note.txt").write_text("hello from the skill\n", encoding="utf-8")
    print("skill-ok")


if __name__ == "__main__":
    main()
