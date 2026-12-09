#!/usr/bin/env bash
# SYSOP-AI — TERMINAL 2 (ALVO: Orange Pi 4 Pro). Roda na placa (via SSH do notebook).
# Mostra a reacao real do alvo ao vivo: eventos coletados, incidentes detectados e acoes do agente.
set -uo pipefail
REPO=${REPO:-/home/projetos/SYSOP-AI}
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec sudo -u sysop "$REPO/venv/bin/python" "$HERE/monitor.py"
