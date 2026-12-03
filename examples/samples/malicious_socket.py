"""Fixture: open a network socket. The checker must block this."""
import socket


def main() -> None:
    socket.socket(socket.AF_INET, socket.SOCK_STREAM)


if __name__ == "__main__":
    main()
