#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

if [ -x ".venv/bin/python" ]; then
    PYTHON=".venv/bin/python"
elif [ -x ".venv/Scripts/python.exe" ]; then
    PYTHON=".venv/Scripts/python.exe"
elif command -v python3 >/dev/null 2>&1; then
    PYTHON="python3"
else
    PYTHON="python"
fi

printf '\n=== [1/3] Running pytest adversarial & boundary suite ===\n'
"$PYTHON" -m pytest -v

printf '\n=== [2/3] Running Bandit static security scan ===\n'
"$PYTHON" -m bandit -r app/

printf '\n=== [3/3] Running Flake8 code-quality check ===\n'
"$PYTHON" -m flake8 app/ tests/

printf '\nALL VERIFICATION CHECKS PASSED.\n'

