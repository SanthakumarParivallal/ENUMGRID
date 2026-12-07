#!/usr/bin/env bash
#
# ollama_offline.sh: move an Ollama model to an air-gapped machine.
#
# EnumGrid's AI copilot talks to a local Ollama server, which needs no internet
# once the model's files are present. Ollama stores models as content-addressed
# blobs that are portable across operating systems, so the move is a plain copy.
#
#   On a machine WITH internet:
#     ollama pull llama3.1                    # or llama3.2 (lighter) / qwen2.5
#     ./ollama_offline.sh export              # -> ollama-models.tar.gz (all models)
#
#   On the air-gapped machine (Ollama installed, server not required):
#     ./ollama_offline.sh import ollama-models.tar.gz
#     ollama serve                            # then the copilot just works
#
# Options:
#   export [--out FILE]    Pack the whole local model store (default
#                          ollama-models.tar.gz in the current directory).
#   import FILE            Unpack a store archive into this machine's model dir.
#   --dir DIR             Use DIR as the Ollama model directory (overrides
#                          $OLLAMA_MODELS and the default ~/.ollama/models).
#
# Windows equivalent (PowerShell), no script needed:
#   online : Compress-Archive $env:USERPROFILE\.ollama\models models.zip
#   offline: Expand-Archive models.zip -DestinationPath $env:USERPROFILE\.ollama\
#
# Authorized use only.

set -euo pipefail

if [[ -t 1 ]]; then
  BOLD=$'\033[1m'; RED=$'\033[31m'; GRN=$'\033[32m'; YEL=$'\033[33m'; CYN=$'\033[36m'; RST=$'\033[0m'
else
  BOLD=""; RED=""; GRN=""; YEL=""; CYN=""; RST=""
fi
say()  { printf '%s>%s %s\n' "$CYN" "$RST" "$*"; }
ok()   { printf '%s+%s %s\n' "$GRN" "$RST" "$*"; }
warn() { printf '%s!%s %s\n' "$YEL" "$RST" "$*"; }
die()  { printf '%sx %s%s\n' "$RED" "$*" "$RST" >&2; exit 1; }

# Resolve the Ollama model directory: explicit --dir, then $OLLAMA_MODELS, then
# the per-user default, then the Linux system-service location.
MODELS_DIR=""
CMD=""
OUT="ollama-models.tar.gz"
ARCHIVE=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    export|import) CMD="$1"; shift ;;
    --out)  OUT="${2:?--out needs a path}"; shift 2 ;;
    --dir)  MODELS_DIR="${2:?--dir needs a path}"; shift 2 ;;
    -h|--help) sed -n '3,33p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) if [[ "$CMD" == "import" && -z "$ARCHIVE" ]]; then ARCHIVE="$1"; shift; else die "Unexpected argument: $1"; fi ;;
  esac
done
[[ -n "$CMD" ]] || die "Say what to do: 'export' or 'import FILE' (try --help)."

default_models_dir() {
  if [[ -n "${OLLAMA_MODELS:-}" ]]; then echo "$OLLAMA_MODELS"; return; fi
  if [[ -d "$HOME/.ollama/models" ]]; then echo "$HOME/.ollama/models"; return; fi
  if [[ -d "/usr/share/ollama/.ollama/models" ]]; then echo "/usr/share/ollama/.ollama/models"; return; fi
  echo "$HOME/.ollama/models"
}
[[ -n "$MODELS_DIR" ]] || MODELS_DIR="$(default_models_dir)"

if [[ "$CMD" == "export" ]]; then
  [[ -d "$MODELS_DIR" ]] || die "No model store at $MODELS_DIR. Pull a model first: ollama pull llama3.1"
  find "$MODELS_DIR" -type f -name '*' -path '*manifests*' -print -quit >/dev/null 2>&1 || true
  if [[ -z "$(ls -A "$MODELS_DIR" 2>/dev/null)" ]]; then
    die "The model store at $MODELS_DIR is empty. Pull a model first: ollama pull llama3.1"
  fi
  say "Packing the Ollama model store from $MODELS_DIR ..."
  tar -C "$MODELS_DIR" -czf "$OUT" .
  SIZE="$(du -h "$OUT" | cut -f1 | tr -d ' ')"
  ok "Wrote ${BOLD}${OUT}${RST} (${SIZE}). Copy it to the offline machine, then: ./ollama_offline.sh import $OUT"
else
  [[ -n "$ARCHIVE" ]] || die "import needs an archive: ./ollama_offline.sh import ollama-models.tar.gz"
  [[ -f "$ARCHIVE" ]] || die "No such file: $ARCHIVE"
  say "Unpacking into $MODELS_DIR ..."
  mkdir -p "$MODELS_DIR" || die "Could not create $MODELS_DIR (a system-service store may need sudo)."
  tar -C "$MODELS_DIR" -xzf "$ARCHIVE" \
    || die "Unpack failed. If this is a system-service install, retry with: sudo ./ollama_offline.sh import $ARCHIVE --dir $MODELS_DIR"
  ok "Models restored. Start the server with 'ollama serve', then check: ollama list"
fi
