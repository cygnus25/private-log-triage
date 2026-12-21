#!/usr/bin/env bash
set -euo pipefail

# Diverse v2 model lineup (override with env var MODELS="..." if desired)
MODELS="${MODELS:-qwen2.5:14b qwen2.5:32b llama3.1:8b qwen3:32b gemma3:27b mistral-small}"

echo "=== 1. Checking AMD GPU / ROCm ==="
if command -v rocm-smi >/dev/null 2>&1; then
  rocm-smi --showproductname || rocm-smi
else
  echo "WARNING: rocm-smi not found."
fi

echo ""
echo "=== 2. Installing / verifying Ollama ==="
if ! command -v ollama >/dev/null 2>&1; then
  curl -fsSL https://ollama.com/install.sh | sh
else
  echo "Ollama already installed: $(ollama --version)"
fi

echo ""
echo "=== 3. Ensuring Ollama listens on 127.0.0.1:11434 ONLY ==="
if ! curl -sf http://127.0.0.1:11434/api/tags >/dev/null 2>&1; then
  OLLAMA_HOST=127.0.0.1:11434 nohup ollama serve > /tmp/ollama.log 2>&1 &
  sleep 4
fi

echo ""
echo "=== 4. Pulling v2 models: ${MODELS} ==="
for model in ${MODELS}; do
  echo "--- Pulling ${model} ---"
  ollama pull "${model}"
done

ollama list
echo ""
echo "v2 setup complete! Run: COST_PER_HOUR=1.99 ./scripts/run_v2_benchmark.sh"
