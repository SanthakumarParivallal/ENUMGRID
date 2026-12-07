#!/usr/bin/env bash
#
# install_offline.sh: install EnumGrid on a Linux or macOS machine with NO
# internet.
#
# Shipped inside the offline bundle produced by make_offline_bundle.sh. It
# installs EnumGrid and every dependency from the bundled wheelhouse using
# pip --no-index, so PyPI is never contacted. It also side-steps the two things
# that normally need the network on a fresh Linux box:
#   * PEP 668 (system pip is blocked): it installs into a private venv.
#   * python3-venv missing (no ensurepip): it creates the venv with --without-pip
#     and bootstraps pip straight from the bundled pip wheel.
#
#   ./install_offline.sh            Install into ~/.enumgrid and link `enumgrid`.
#   ./install_offline.sh --dir DIR  Install into DIR instead.
#   ./install_offline.sh --help     Show options.
#
# Requirement on the offline machine: a Python 3.10+ interpreter (Ubuntu 24.04
# ships 3.12; macOS 14+ ships 3.x, or use python.org). Nothing else. The web UI
# is prebuilt and bundled, so Node.js is never needed. nmap is optional (EnumGrid
# falls back to a built-in scanner without it).
#
# Authorized use only. Scan networks you own or are explicitly permitted to test.

set -euo pipefail

if [[ -t 1 ]]; then
  BOLD=$'\033[1m'; DIM=$'\033[2m'; RED=$'\033[31m'; GRN=$'\033[32m'; YEL=$'\033[33m'; CYN=$'\033[36m'; RST=$'\033[0m'
else
  BOLD=""; DIM=""; RED=""; GRN=""; YEL=""; CYN=""; RST=""
fi
say()  { printf '%s>%s %s\n' "$CYN" "$RST" "$*"; }
ok()   { printf '%s+%s %s\n' "$GRN" "$RST" "$*"; }
warn() { printf '%s!%s %s\n' "$YEL" "$RST" "$*"; }
die()  { printf '%sx %s%s\n' "$RED" "$*" "$RST" >&2; exit 1; }

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WHEELHOUSE="$HERE/wheelhouse"
INSTALL_DIR="${ENUMGRID_INSTALL_DIR:-$HOME/.enumgrid}"
EXTRA="$( [[ -f "$HERE/EXTRA" ]] && tr -d '[:space:]' < "$HERE/EXTRA" || echo all )"
[[ -n "$EXTRA" ]] || EXTRA="all"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dir)  INSTALL_DIR="${2:?--dir needs a path}"; shift 2 ;;
    -h|--help) sed -n '3,22p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "Unknown option: $1 (try ./install_offline.sh --help)" ;;
  esac
done

[[ -d "$WHEELHOUSE" ]] || die "wheelhouse/ not found next to this script. Unpack the whole bundle and run it from inside."
VENV="$INSTALL_DIR/venv"

# --------------------------------------------------------------------------- #
# 1) A suitable Python (3.10+)
# --------------------------------------------------------------------------- #
say "Looking for Python 3.10 or newer ..."
PYBIN=""
for cand in python3 python python3.13 python3.12 python3.11 python3.10; do
  if command -v "$cand" >/dev/null 2>&1 && "$cand" -c 'import sys; raise SystemExit(0 if sys.version_info[:2] >= (3,10) else 1)' >/dev/null 2>&1; then
    PYBIN="$(command -v "$cand")"; break
  fi
done
[[ -n "$PYBIN" ]] || die "Python 3.10+ is required but was not found. Install it (offline: your OS install media), then re-run."
PYVER="$("$PYBIN" -c 'import sys;print("%d.%d"%sys.version_info[:2])')"
ok "Python: $("$PYBIN" -c 'import platform;print(platform.python_version())') ($PYBIN)"

# Warn (do not fail) if this Python version was not among the bundle's targets.
if [[ -f "$HERE/PYVERS" ]] && ! grep -qxF "$PYVER" "$HERE/PYVERS"; then
  warn "This machine has Python $PYVER, but the bundle was built for: $(tr '\n' ' ' < "$HERE/PYVERS")."
  warn "If the install fails with 'not a supported wheel', rebuild the bundle with --python $PYVER."
fi

# --------------------------------------------------------------------------- #
# 2) Isolated environment (no internet, no python3-venv needed)
# --------------------------------------------------------------------------- #
if [[ ! -x "$VENV/bin/python" ]]; then
  say "Creating an isolated environment at $INSTALL_DIR ..."
  mkdir -p "$INSTALL_DIR"
  # --without-pip works even when the python3-venv apt package is absent,
  # because it does not invoke ensurepip. Pip is added in step 3.
  if ! "$PYBIN" -m venv --without-pip "$VENV" 2>/dev/null; then
    warn "venv --without-pip failed; trying a standard venv ..."
    "$PYBIN" -m venv "$VENV" \
      || die "Could not create a virtual environment. On Debian/Ubuntu install python3-venv (offline: the python3-venv .deb from your install media)."
  fi
fi

# --------------------------------------------------------------------------- #
# 3) Bootstrap pip straight from the bundled wheel (no network, no ensurepip)
# --------------------------------------------------------------------------- #
if ! "$VENV/bin/python" -m pip --version >/dev/null 2>&1; then
  say "Bootstrapping pip from the bundled wheel ..."
  PIP_WHL="$(find "$WHEELHOUSE" -maxdepth 1 -name 'pip-*.whl' | sort | tail -1)"
  [[ -n "$PIP_WHL" ]] || die "No pip wheel found in the bundle; it was not built correctly."
  # A wheel is a zip; Python can run the 'pip' package straight from inside it.
  "$VENV/bin/python" "$PIP_WHL/pip" install --no-index --find-links "$WHEELHOUSE" pip setuptools wheel \
    || die "Could not bootstrap pip from the bundle."
fi

# --------------------------------------------------------------------------- #
# 4) Install EnumGrid and all dependencies, entirely from the wheelhouse
# --------------------------------------------------------------------------- #
say "Installing EnumGrid [$EXTRA] from the bundled wheels (no internet) ..."
"$VENV/bin/python" -m pip install --no-index --find-links "$WHEELHOUSE" "enumgrid[${EXTRA}]" \
  || die "Offline install failed. See the pip output above."
ok "EnumGrid installed into $VENV"

# --------------------------------------------------------------------------- #
# 5) Put `enumgrid` on PATH via a shim in ~/.local/bin
# --------------------------------------------------------------------------- #
BINDIR="$HOME/.local/bin"
mkdir -p "$BINDIR"
ln -sf "$VENV/bin/enumgrid" "$BINDIR/enumgrid"
ok "Linked command: $BINDIR/enumgrid"

if ! command -v enumgrid >/dev/null 2>&1 || [[ "$(command -v enumgrid)" != "$BINDIR/enumgrid" ]]; then
  case ":$PATH:" in
    *":$BINDIR:"*) : ;;
    *)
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
# 6) Optional bits: nmap (scan fidelity) and Ollama (the offline AI copilot)
# --------------------------------------------------------------------------- #
if ! command -v nmap >/dev/null 2>&1; then
  warn "nmap is not installed (optional). EnumGrid uses its built-in scanner without it."
  printf '   %sFor full fidelity offline, install the nmap package from your OS media.%s\n' "$DIM" "$RST"
fi
if [[ "$EXTRA" == "all" ]]; then
  if command -v ollama >/dev/null 2>&1; then
    ok "Ollama found: the AI copilot works offline once a model is present (see README.md)."
  else
    warn "Ollama not found. The AI copilot is optional; install Ollama and copy a model across to use it offline (see README.md)."
  fi
fi

printf '\n%s====================================================%s\n' "$GRN" "$RST"
ok "${BOLD}EnumGrid is installed, fully offline.${RST}"
printf '   Launch the web cockpit:   %senumgrid%s\n' "$BOLD" "$RST"
printf '   Run a terminal scan:      %senumgrid 192.168.1.0/24%s\n' "$BOLD" "$RST"
printf '   All options:              %senumgrid --help%s\n' "$BOLD" "$RST"
printf '%s====================================================%s\n\n' "$GRN" "$RST"
