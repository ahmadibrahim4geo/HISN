#!/usr/bin/env bash
# Universal multi-agent installer for HISN (macOS / Linux / WSL).
# Supports: auto, all, agents (~/.agents/skills), claude (~/.claude/skills),
# codex (~/.codex/skills), gemini (~/.gemini/config/skills), gemini-cli (~/.gemini/skills),
# opencode (~/.config/opencode/skills), cursor (~/.cursor/skills), copilot (~/.copilot/skills),
# windsurf (~/.codeium/windsurf/skills), or --custom-path <dir> for ANY other AI agent.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCE_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
SKILL_SLUG="hisn"

TARGETS="auto"
CUSTOM_PATH=""
MODE="copy"
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: ./scripts/install.sh [options]
  --targets <list>       Comma-separated: auto, all, agents, claude, codex, gemini,
                         gemini-cli, opencode, cursor, copilot, windsurf (default: auto)
  --custom-path <dir>    Install directly into any custom AI agent skill directory
  --mode <copy|symlink>  Installation mode (default: copy)
  --dry-run              Show planned actions without writing files
  -h, --help             Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --targets) TARGETS="$2"; shift 2 ;;
    --custom-path) CUSTOM_PATH="$2"; shift 2 ;;
    --mode) MODE="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

if [[ "$MODE" != "copy" && "$MODE" != "symlink" ]]; then
  echo "Invalid --mode '$MODE'. Use 'copy' or 'symlink'." >&2
  exit 1
fi

target_path() {
  case "$1" in
    agents)     echo "${HOME}/.agents/skills/${SKILL_SLUG}" ;;
    claude)     echo "${HOME}/.claude/skills/${SKILL_SLUG}" ;;
    codex)      echo "${HOME}/.codex/skills/${SKILL_SLUG}" ;;
    gemini)     echo "${HOME}/.gemini/config/skills/${SKILL_SLUG}" ;;
    gemini-cli) echo "${HOME}/.gemini/skills/${SKILL_SLUG}" ;;
    opencode)   echo "${HOME}/.config/opencode/skills/${SKILL_SLUG}" ;;
    cursor)     echo "${HOME}/.cursor/skills/${SKILL_SLUG}" ;;
    copilot)    echo "${HOME}/.copilot/skills/${SKILL_SLUG}" ;;
    windsurf)   echo "${HOME}/.codeium/windsurf/skills/${SKILL_SLUG}" ;;
    *) return 1 ;;
  esac
}

detect_root() {
  case "$1" in
    agents)     echo "${HOME}/.agents" ;;
    claude)     echo "${HOME}/.claude" ;;
    codex)      echo "${HOME}/.codex" ;;
    gemini)     echo "${HOME}/.gemini/config" ;;
    gemini-cli) echo "${HOME}/.gemini" ;;
    opencode)   echo "${HOME}/.config/opencode" ;;
    cursor)     echo "${HOME}/.cursor" ;;
    copilot)    echo "${HOME}/.copilot" ;;
    windsurf)   echo "${HOME}/.codeium/windsurf" ;;
  esac
}

ALL_KNOWN=(agents claude codex gemini gemini-cli opencode cursor copilot windsurf)
INCLUDE_ITEMS=(SKILL.md AGENTS.md CLAUDE.md README.md THREAT_MODEL.md SECURITY.md VERSION LICENSE CHANGELOG.md references schemas rules scripts templates test-vectors evals docs)

install_one() {
  local name="$1"
  local dest="$2"
  echo "=== Target: ${name} -> ${dest} (${MODE}) ==="
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "  [DRY-RUN] Would install HISN (${MODE}) from '${SOURCE_ROOT}' to '${dest}'"
    return
  fi

  mkdir -p "$(dirname "$dest")"
  rm -rf "$dest"

  if [[ "$MODE" == "symlink" ]]; then
    ln -s "$SOURCE_ROOT" "$dest"
    echo "  [OK] Created symlink -> ${SOURCE_ROOT}"
  else
    mkdir -p "$dest"
    for item in "${INCLUDE_ITEMS[@]}"; do
      if [[ -e "${SOURCE_ROOT}/${item}" ]]; then
        cp -R "${SOURCE_ROOT}/${item}" "${dest}/${item}"
      fi
    done
    find "$dest" -type d \( -name bin -o -name obj -o -name __pycache__ \) -prune -exec rm -rf {} + 2>/dev/null || true
    echo "  [OK] Copied clean HISN skill package to ${dest}"
  fi
}

if [[ -n "$CUSTOM_PATH" ]]; then
  install_one "custom" "$CUSTOM_PATH"
  exit 0
fi

RESOLVED=()
IFS=',' read -ra REQ_LIST <<< "$TARGETS"
for raw in "${REQ_LIST[@]}"; do
  req="$(echo "$raw" | tr '[:upper:]' '[:lower:]' | xargs)"
  [[ -z "$req" ]] && continue
  if [[ "$req" == "all" ]]; then
    for k in "${ALL_KNOWN[@]}"; do RESOLVED+=("$k"); done
  elif [[ "$req" == "auto" ]]; then
    found=0
    for k in "${ALL_KNOWN[@]}"; do
      if [[ -d "$(detect_root "$k")" ]]; then
        RESOLVED+=("$k")
        found=1
      fi
    done
    if [[ "$found" -eq 0 ]]; then
      RESOLVED+=("agents")
    fi
  else
    if ! target_path "$req" >/dev/null 2>&1; then
      echo "Invalid target '${req}'. Allowed: auto, all, ${ALL_KNOWN[*]} — or use --custom-path." >&2
      exit 1
    fi
    RESOLVED+=("$req")
  fi
done

# Deduplicate while preserving order
SEEN=""
for t in "${RESOLVED[@]}"; do
  if [[ ",${SEEN}," != *",${t},"* ]]; then
    SEEN="${SEEN},${t}"
    install_one "$t" "$(target_path "$t")"
  fi
done
