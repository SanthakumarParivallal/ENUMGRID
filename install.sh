#!/usr/bin/env bash
#
# install.sh: one-command global install of EnumGrid for macOS and Linux.
#
#   ./install.sh            Install the complete tool (CLI + web cockpit).
#   ./install.sh --all      Also install the optional integrations (AWS, AD,
#                           SMB, passive capture, AI copilot providers).
#   ./install.sh --help     Show options.
#
# What it does: creates a private, isolated Python environment, installs
# EnumGrid and ALL of its dependencies into it (the web UI is prebuilt and
# bundled, so no Node.js is needed), and puts a single `enumgrid` command on
# your PATH. After this you can run `enumgrid` from anywhere; you never need to
# come back to this folder.
#
# The only thing EnumGrid uses from outside is the optional `nmap` binary (for
# full scan fidelity). Without it EnumGrid falls back to a built-in scanner, so
# installation never fails on its account.
#
# Authorized use only. Scan networks you own or are explicitly permitted to test.

set -euo pipefail

# --------------------------------------------------------------------------- #
# Pretty output (plain if not a terminal)
# --------------------------------------------------------------------------- #
if [[ -t 1 ]]; then
  BOLD=$'\033[1m'; DIM=$'\033[2m'; RED=$'\033[31m'; GRN=$'\033[32m'; YEL=$'\033[33m'; CYN=$'\033[36m'; RST=$'\033[0m'
else
  BOLD=""; DIM=""; RED=""; GRN=""; YEL=""; CYN=""; RST=""
fi
say()  { printf '%s>%s %s\n' "$CYN" "$RST" "$*"; }
ok()   { printf '%s+%s %s\n' "$GRN" "$RST" "$*"; }
warn() { printf '%s!%s %s\n' "$YEL" "$RST" "$*"; }
die()  { printf '%sx %s%s\n' "$RED" "$*" "$RST" >&2; exit 1; }

# --------------------------------------------------------------------------- #
# Args
# --------------------------------------------------------------------------- #
EXTRA="web"
INSTALL_DIR="${ENUMGRID_INSTALL_DIR:-$HOME/.enumgrid}"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --all)        EXTRA="all"; shift ;;
    --dir)        INSTALL_DIR="${2:?--dir needs a path}"; shift 2 ;;
    -h|--help)
      sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
      exit 0 ;;
    *) die "Unknown option: $1 (try ./install.sh --help)" ;;
  esac
done

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"
VENV="$INSTALL_DIR/venv"

# --------------------------------------------------------------------------- #
# 1) A suitable Python (3.10+)
# --------------------------------------------------------------------------- #
say "Looking for Python 3.10 or newer..."
PYBIN=""
for cand in python3 python; do
  if command -v "$cand" >/dev/null 2>&1 && "$cand" -c 'import sys; raise SystemExit(0 if sys.version_info[:2] >= (3,10) else 1)' >/dev/null 2>&1; then
    PYBIN="$(command -v "$cand")"; break
  fi
done
[[ -n "$PYBIN" ]] || die "Python 3.10+ is required. Install it from https://www.python.org/downloads/ and re-run."
ok "Python: $("$PYBIN" -c 'import platform;print(platform.python_version())') ($PYBIN)"

# --------------------------------------------------------------------------- #
# 2) Isolated environment + install (dependencies bundled; no Node needed)
# --------------------------------------------------------------------------- #
if [[ ! -x "$VENV/bin/python" ]]; then
  say "Creating an isolated environment at $INSTALL_DIR ..."
  mkdir -p "$INSTALL_DIR"
  "$PYBIN" -m venv "$VENV" || die "Could not create the environment (is the python3-venv package installed?)."
fi
say "Installing EnumGrid and all dependencies (this can take a minute)..."
"$VENV/bin/python" -m pip install --upgrade pip >/dev/null 2>&1 || warn "Could not upgrade pip; continuing."
"$VENV/bin/python" -m pip install --upgrade --force-reinstall ".[${EXTRA}]" \
  || die "Installation failed. See the pip output above."
ok "EnumGrid installed into $VENV"

# --------------------------------------------------------------------------- #
# 3) Put `enumgrid` on PATH via a shim in ~/.local/bin
# --------------------------------------------------------------------------- #
BINDIR="$HOME/.local/bin"
mkdir -p "$BINDIR"
ln -sf "$VENV/bin/enumgrid" "$BINDIR/enumgrid"
ok "Linked command: $BINDIR/enumgrid"

if ! command -v enumgrid >/dev/null 2>&1 || [[ "$(command -v enumgrid)" != "$BINDIR/enumgrid" ]]; then
  case ":$PATH:" in
    *":$BINDIR:"*) : ;;  # already on PATH, just needs a fresh shell
    *)
      # Add ~/.local/bin to PATH in the right shell startup file, once.
      case "${SHELL:-}" in
        */zsh)  RC="$HOME/.zshrc" ;;
        */bash) RC="$HOME/.bashrc" ;;
        *)      RC="$HOME/.profile" ;;
      esac
      MARK="# added by EnumGrid installer"
      if [[ ! -f "$RC" ]] || ! grep -qF "$MARK" "$RC" 2>/dev/null; then
        {
          printf '\n%s\n' "$MARK"
          printf '%s\n' 'export PATH="$HOME/.local/bin:$PATH"'
        } >> "$RC"
        ok "Added ~/.local/bin to your PATH in $RC"
      fi
      warn "Open a NEW terminal (or run: source \"$RC\") so the 'enumgrid' command is found."
      ;;
  esac
fi

# --------------------------------------------------------------------------- #
# 4) Optional: nmap (full scan fidelity; EnumGrid works without it)
# --------------------------------------------------------------------------- #
if ! command -v nmap >/dev/null 2>&1; then
  warn "nmap is not installed (optional). EnumGrid uses a built-in scanner without it."
  printf '   %sFull fidelity:  macOS: brew install nmap   Debian/Ubuntu: sudo apt install nmap%s\n' "$DIM" "$RST"
fi

# --------------------------------------------------------------------------- #
# Done
# --------------------------------------------------------------------------- #
printf '\n%s====================================================%s\n' "$GRN" "$RST"
ok "${BOLD}EnumGrid is installed.${RST}"
printf '   Launch the web cockpit:   %senumgrid%s\n' "$BOLD" "$RST"
printf '   Run a terminal scan:      %senumgrid 192.168.1.0/24%s\n' "$BOLD" "$RST"
printf '   All options:              %senumgrid --help%s\n' "$BOLD" "$RST"
printf '%s====================================================%s\n\n' "$GRN" "$RST"
