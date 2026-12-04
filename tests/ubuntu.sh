#!/usr/bin/env bash
# tests/ubuntu.sh — hb on Ubuntu 26.04's userland, in its official container image (tests/container.sh).
exec "$(dirname "$0")/container.sh" ubuntu
