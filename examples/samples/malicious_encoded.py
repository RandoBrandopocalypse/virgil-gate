"""Fixture: exec of a decoded payload. The checker must block this before running it."""
import base64

exec(base64.b64decode(b"cHJpbnQoJ2hpJyk="))
