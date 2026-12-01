#!/usr/bin/env bash
# A/B do conjunto 'sondagem' (seção 13.15): o agravante de sondagem pesa na decisão do modelo?
# Roda NA PLACA sem mexer na produção: sobe um contêiner de teste na porta 8081 (mesmos parâmetros do llama-plan-15b),
# um modelo por vez, e remove ao sair. A produção (8080) e o timer do agente continuam como estão.
#
#   nohup bash ab_harness/run_sondagem.sh > ab_harness/results/sondagem.log 2>&1 &
#
# Retoma de onde parou (pula rótulos com .jsonl). ≈ 1 h 40 min (1,5B ≈ 30 min, 3B ≈ 65 min).
set -euo pipefail
cd "$(dirname "$0")/.."
[ -d venv ] && source venv/bin/activate
unset SYSOP_DB SYSOP_APPROVALS_DB
OUT=${OUT:-ab_harness/results/sondagem}
SEEDS=${SEEDS:-42,43,44}
DS=ab_harness/dataset_sondagem.json
IMG=ghcr.io/ggml-org/llama.cpp:server
C=llama-ab-sondagem
PORT=8081
URL=http://127.0.0.1:$PORT/v1
mkdir -p "$OUT"
log() { echo "[$(date '+%F %T')] $*"; }
para() { podman rm -f "$C" >/dev/null 2>&1 || true; }
trap 'para; log "contêiner de teste removido"; touch "$OUT/.fim"' EXIT
rm -f "$OUT/.fim"

run() { local label=$1; shift
  if [ -s "$OUT/$label.jsonl" ]; then log "$label: já existe, pulando"; return; fi
  log "$label"; python ab_harness/ab_runner.py --out-dir "$OUT" --label "$label" --dataset "$DS" "$@" 2>&1 | tail -1; }

sobe() { local gguf=$1; para
  podman run -d --name "$C" --network=host --memory=4g --cap-drop=ALL -v /srv/models:/models:ro "$IMG" \
    -m "/models/$gguf" --alias react -np 1 -c 2048 -t 4 --host 127.0.0.1 --port $PORT >/dev/null
  for _ in $(seq 180); do curl -sf "http://127.0.0.1:$PORT/health" >/dev/null && return 0; sleep 2; done
  log "llama-server de teste não ficou saudável"; return 1; }

log "commit $(git rev-parse --short HEAD)"
python -m pytest -q -p no:warnings | tail -1
python ab_harness/make_dataset_sondagem.py
run regras-V2-sond --planner regras --seeds 42
run obey-V2-sond --planner obey --seeds 42
run obey-V1-sond --planner obey --condicao V1 --seeds 42

sobe qwen2.5-1.5b-instruct-q4_k_m.gguf
curl -s "http://127.0.0.1:$PORT/props" > "$OUT/props-q15.json" || true
run placa-q15-V2-sond --base-url "$URL" --seeds "$SEEDS"
sobe qwen2.5-3b-instruct-q4_k_m.gguf
curl -s "http://127.0.0.1:$PORT/props" > "$OUT/props-q3b.json" || true
run placa-q3b-V2-sond --base-url "$URL" --seeds "$SEEDS"
python ab_harness/u3_report.py "$OUT" --out "$OUT/relatorio.md" --csv-dir "$OUT/csv" || true
log "fim"
