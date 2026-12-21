#!/usr/bin/env bash
set -euo pipefail

# Match the models pulled in setup_droplet.sh (override if needed)
MODELS="${MODELS:-qwen2.5:7b qwen2.5:14b qwen2.5:32b}"
# Optional: set COST_PER_HOUR to your Droplet's hourly price shown in the billing dashboard
COST_PER_HOUR="${COST_PER_HOUR:-1.99}"

python3 generate_dataset.py

for model in ${MODELS}; do
  echo ""
  echo "========================================"
  echo "Benchmarking: ${model}"
  echo "========================================"
  python3 benchmark.py \
    --provider ollama \
    --base-url http://127.0.0.1:11434 \
    --model "${model}" \
    --cost-per-hour "${COST_PER_HOUR}"
done

echo ""
echo "=== Generating Comparison Report & HTML Dashboard ==="
python3 report.py

echo ""
echo "Done! Download the 'results/' folder to your PC, then DESTROY your GPU Droplet immediately."
