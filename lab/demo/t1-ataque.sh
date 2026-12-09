#!/usr/bin/env bash
# SYSOP-AI — TERMINAL 1 (ATACANTE). Roda na placa (via SSH do notebook).
# Prepara o laboratorio (idempotente) e abre o menu de ataques.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
bash "$HERE/setup.sh" || exit 1
exec bash "$HERE/control.sh"
