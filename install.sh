#!/usr/bin/env bash
# ==============================================================================
# PipelineGuard AI - Automated Linux & macOS Bash Installer
# ==============================================================================

set -e

echo ""
echo "🛡️  ================================================="
echo "   PIPELINEGUARD AI — AUTOMATED INSTALLER"
echo "   Secure Every Commit. Protect Every Pipeline."
echo "================================================="
echo ""

# 1. Check Python
echo "🔍 [1/3] Checking Python 3..."
if command -v python3 >/dev/null 2>&1; then
    PY_BIN="python3"
elif command -v python >/dev/null 2>&1; then
    PY_BIN="python"
else
    echo "❌ Python 3.8+ is required. Please install python3 first."
    exit 1
fi
echo "  ✅ Detected: $($PY_BIN --version)"

# 2. Check Git
echo "🔍 [2/3] Checking Git..."
if command -v git >/dev/null 2>&1; then
    echo "  ✅ Detected: $(git --version)"
else
    echo "  ⚠️  Git not found. Please install git for pre-commit hooks."
fi

# 3. Install Package
echo "📦 [3/3] Installing PipelineGuard..."
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ -f "$SCRIPT_DIR/dist/"*.whl ]; then
    $PY_BIN -m pip install --upgrade "$SCRIPT_DIR"/dist/*.whl
elif [ -f "$SCRIPT_DIR/pyproject.toml" ]; then
    $PY_BIN -m pip install -e "$SCRIPT_DIR"
else
    $PY_BIN -m pip install --upgrade pipelineguard
fi

echo ""
echo "🎉 SUCCESS! PipelineGuard AI is installed."
echo ""
echo "Next Steps:"
echo "  1. Navigate to your repository: cd /path/to/repo"
echo "  2. Initialize protection:       pipelineguard init"
echo "  3. Scan entire repository:      pipelineguard scan --all"
echo "  4. Start web dashboard:         pipelineguard serve --port 8765"
echo ""
