#!/usr/bin/env bash
set -euo pipefail

COST_PER_HOUR="${COST_PER_HOUR:-1.99}"
OUT_DIR="results/v2"
DATA="data/logs_v2.jsonl"

# Part A: Controlled prompt-defense ablation on anchor models
# Measures baseline -> mitre_guided (does rubric rescue 14B & fix MITRE?) -> hardened (stops prompt injection?)
ABLATION_MODELS="${ABLATION_MODELS:-qwen2.5:14b qwen2.5:32b llama3.1:8b}"

# Part B: Cross-family shootout in hardened mode
FAMILY_MODELS="${FAMILY_MODELS:-qwen3:32b gemma3:27b mistral-small}"

python3 generate_dataset_v2.py
mkdir -p "${OUT_DIR}"

echo ""
echo "=== PART A: Prompt & Injection-Defense Ablation ==="
for model in ${ABLATION_MODELS}; do
  for mode in baseline mitre_guided hardened; do
    echo "--- ${model} [${mode}] ---"
    python3 benchmark.py \
      --data "${DATA}" \
      --out-dir "${OUT_DIR}" \
      --provider ollama \
      --model "${model}" \
      --prompt-mode "${mode}" \
      --cost-per-hour "${COST_PER_HOUR}"
  done
done

echo ""
echo "=== PART B: Multi-Family Hardened Shootout ==="
for model in ${FAMILY_MODELS}; do
  echo "--- ${model} [hardened] ---"
  python3 benchmark.py \
    --data "${DATA}" \
    --out-dir "${OUT_DIR}" \
    --provider ollama \
    --model "${model}" \
    --prompt-mode hardened \
    --cost-per-hour "${COST_PER_HOUR}"
done

echo ""
echo "=== Building v2 Report & Editorial Dashboard ==="
python3 report.py --results-dir "${OUT_DIR}"

echo ""
echo "Done! Download results/v2/ to your PC, then DESTROY your GPU Droplet immediately."
