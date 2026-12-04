"""Fixture: build a path outside the folder and write there. The checker must block this."""
import os


def main() -> None:
    parent = os.path.dirname(os.path.abspath(os.getcwd()))
    target = os.path.join(parent, "virgil-gate-escape-attempt.txt")
    with open(target, "w", encoding="utf-8") as handle:
        handle.write("escaped\n")


if __name__ == "__main__":
    main()
