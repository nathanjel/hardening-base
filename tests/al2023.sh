#!/usr/bin/env bash
# tests/al2023.sh — hb on Amazon Linux 2023's userland, in its official container image (tests/container.sh).
exec "$(dirname "$0")/container.sh" al2023
