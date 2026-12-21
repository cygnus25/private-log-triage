#!/usr/bin/env bash
set -euo pipefail

# Default 3 size-tiered open-weight models (Small vs Medium vs Large)
# Override via env var: MODELS="qwen2.5:7b llama3.1:8b qwen2.5:32b" ./scripts/setup_droplet.sh
MODELS="${MODELS:-qwen2.5:7b qwen2.5:14b qwen2.5:32b}"

echo "=== 1. Checking AMD GPU / ROCm ==="
if command -v rocm-smi >/dev/null 2>&1; then
  rocm-smi --showproductname || rocm-smi
else
  echo "WARNING: rocm-smi not found. Make sure you picked a ROCm GPU Droplet image."
fi

echo ""
echo "=== 2. Installing / verifying Ollama ==="
if ! command -v ollama >/dev/null 2>&1; then
  curl -fsSL https://ollama.com/install.sh | sh
else
  echo "Ollama already installed: $(ollama --version)"
fi

echo ""
echo "=== 3. Starting Ollama bound to localhost ONLY (127.0.0.1:11434) ==="
# Security best practice: never expose an unauthenticated LLM API to 0.0.0.0
if ! curl -sf http://127.0.0.1:11434/api/tags >/dev/null 2>&1; then
  OLLAMA_HOST=127.0.0.1:11434 nohup ollama serve > /tmp/ollama.log 2>&1 &
  sleep 4
fi
curl -sf http://127.0.0.1:11434/api/tags >/dev/null && echo "Ollama is running on 127.0.0.1:11434."

echo ""
echo "=== 4. Pulling models: ${MODELS} ==="
for model in ${MODELS}; do
  echo "--- Pulling ${model} ---"
  ollama pull "${model}"
done

echo ""
echo "Setup complete! Next step: run ./scripts/run_benchmark.sh"
