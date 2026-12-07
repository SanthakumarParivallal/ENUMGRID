#!/usr/bin/env bash
#
# make_offline_bundle.sh: build a self-contained, internet-free install bundle
# of EnumGrid for air-gapped machines.
#
# Run this ONCE on a machine that HAS internet (macOS or Linux; on Windows use
# WSL or Git Bash). It collects EnumGrid and every one of its dependencies as
# ready-made wheels, for every target operating system, into a single archive.
# Carry that archive to the offline machine on a USB stick and run the matching
# installer there (install_offline.sh on Linux/macOS, install_offline.ps1 on
# Windows). No internet is ever needed on the offline machine.
#
#   ./scripts/make_offline_bundle.sh                    One universal bundle for
#                                                       Linux, macOS and Windows.
#   ./scripts/make_offline_bundle.sh --web              Leaner bundle, web cockpit
#                                                       only (no AI copilot).
#   ./scripts/make_offline_bundle.sh --python 3.12      Build for one Python only.
#   ./scripts/make_offline_bundle.sh --platform linux/amd64
#                                                       Build for one target only.
#   ./scripts/make_offline_bundle.sh --native          Build for THIS machine only
#                                                       (compiles missing wheels).
#   ./scripts/make_offline_bundle.sh --help             Show options.
#
# How it works. The EnumGrid wheel itself is pure Python, so one build serves
# every operating system. Only nine dependencies carry compiled code
# (cryptography, bcrypt, pynacl, pydantic-core, pillow, zeroconf, cffi, jiter,
# charset-normalizer); each publishes a prebuilt wheel per operating system and
# Python version, so `pip download` collects the correct ones for every target
# from a single build machine. No Docker and no target machine are needed.
#
# Scope note. The universal bundle covers Linux (x86_64 and arm64), Windows
# (x86_64) and Apple-Silicon macOS (arm64). Intel macs (x86_64) are not included:
# cryptography and bcrypt stopped shipping Intel-mac wheels at the versions
# EnumGrid's security floor requires. To install on an Intel mac, run this script
# with --native on that mac (it builds those two wheels locally, which needs the
# Xcode command-line tools and a Rust toolchain).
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

usage() {
  sed -n '3,46p' "$0" | sed 's/^# \{0,1\}//'
}

# --------------------------------------------------------------------------- #
# Args
# --------------------------------------------------------------------------- #
PROFILE="all"                 # all (everything, incl. the AI copilot) or web (lean)
NATIVE=0                      # 1 = build for this machine only (pip wheel)
OUT_DIR=""
PLATFORMS_IN=()               # empty -> the default four targets below
PYVERS_IN=()                  # empty -> the default Python set below
while [[ $# -gt 0 ]]; do
  case "$1" in
    --all)      PROFILE="all"; shift ;;
    --web)      PROFILE="web"; shift ;;
    --native)   NATIVE=1; shift ;;
    --platform) PLATFORMS_IN+=("${2:?--platform needs a value like linux/amd64}"); shift 2 ;;
    --python)   PYVERS_IN+=("${2:?--python needs a version like 3.12}"); shift 2 ;;
    --out)      OUT_DIR="${2:?--out needs a path}"; shift 2 ;;
    -h|--help)  usage; exit 0 ;;
    *) die "Unknown option: $1 (try ./scripts/make_offline_bundle.sh --help)" ;;
  esac
done

# Default target matrix (override with repeated --platform / --python). The
# explicit length check keeps this safe under `set -u` on old bash (macOS 3.2),
# where expanding an empty array errors.
DEFAULT_PLATFORMS=("linux/amd64" "linux/arm64" "macos/arm64" "windows/amd64")
DEFAULT_PYVERS=("3.10" "3.11" "3.12" "3.13")
if [[ ${#PLATFORMS_IN[@]} -gt 0 ]]; then PLATFORMS=("${PLATFORMS_IN[@]}"); else PLATFORMS=("${DEFAULT_PLATFORMS[@]}"); fi
if [[ ${#PYVERS_IN[@]} -gt 0 ]];    then PYVERS=("${PYVERS_IN[@]}");       else PYVERS=("${DEFAULT_PYVERS[@]}");    fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
[[ -f pyproject.toml && -f setup.py ]] || die "Run this from the EnumGrid checkout (pyproject.toml not found)."

# A Python with pip, to drive the build. Any 3.10+ works; it need not match the
# targets (the wheels are selected by tag, not built against this interpreter).
PYBIN=""
for cand in python3 python; do
  if command -v "$cand" >/dev/null 2>&1 && "$cand" -c 'import sys,pip' >/dev/null 2>&1; then
    PYBIN="$(command -v "$cand")"; break
  fi
done
[[ -n "$PYBIN" ]] || die "Python 3 with pip is required on this build machine."

VERSION="$("$PYBIN" - <<'PY'
import re,sys
m=re.search(r'^version\s*=\s*"([^"]+)"', open("pyproject.toml").read(), re.M)
print(m.group(1) if m else "0.0.0")
PY
)"
OUT_DIR="${OUT_DIR:-$ROOT/dist-offline}"

if [[ "$NATIVE" -eq 1 ]]; then
  BUNDLE_NAME="enumgrid-offline-${VERSION}-native-$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)"
else
  BUNDLE_NAME="enumgrid-offline-${VERSION}-universal"
fi
PAYLOAD="$(mktemp -d "${TMPDIR:-/tmp}/enumgrid-bundle.XXXXXX")/${BUNDLE_NAME}"
WHEELHOUSE="$PAYLOAD/wheelhouse"
SRC_TMP="$(mktemp -d "${TMPDIR:-/tmp}/enumgrid-src.XXXXXX")"
mkdir -p "$WHEELHOUSE" "$OUT_DIR"
trap 'rm -rf "$(dirname "$PAYLOAD")" "$SRC_TMP"' EXIT

if [[ "$NATIVE" -eq 1 ]]; then
  say "Building a NATIVE bundle for this machine: $(uname -s)/$(uname -m), EnumGrid ${VERSION}, profile [${PROFILE}]"
else
  say "Building a UNIVERSAL bundle: EnumGrid ${VERSION}, profile [${PROFILE}]"
  say "Targets:  ${PLATFORMS[*]}"
  say "Python:   ${PYVERS[*]}"
fi

# The requirement set. The AI copilot (Ollama and the cloud providers) rides the
# `openai` SDK, so the default [all] profile makes the copilot work offline. The
# lean [web] profile drops it; warn, because the offline + Ollama setup needs it.
REQS=("enumgrid[${PROFILE}]")
if [[ "$PROFILE" == "web" ]]; then
  warn "Profile [web] omits the AI copilot (Ollama). Use --all if you want the copilot offline."
fi

[[ -f "$ROOT/frontend/dist/index.html" ]] \
  || warn "frontend/dist/index.html is missing; the web UI may not be bundled. Build it first: npm --prefix frontend run build"

# --------------------------------------------------------------------------- #
# 1) Build the EnumGrid wheel (pure Python, one wheel for every OS)
# --------------------------------------------------------------------------- #
say "Building the EnumGrid wheel ..."
"$PYBIN" -m pip wheel --no-deps --wheel-dir "$WHEELHOUSE" "$ROOT" >/dev/null \
  || die "Could not build the EnumGrid wheel."
ls "$WHEELHOUSE"/enumgrid-*-py3-none-any.whl >/dev/null 2>&1 \
  || die "The EnumGrid wheel is not pure-Python as expected; aborting."

# --------------------------------------------------------------------------- #
# 2) Universalise any pure-Python dependency that PyPI ships only as a source
#    archive (today just python-nmap). We resolve the closure once, find the
#    sdists, and build each into a platform-independent wheel so the cross-
#    platform download in step 3 can satisfy it from the wheelhouse.
# --------------------------------------------------------------------------- #
# Only needed for the universal path: a native build (pip wheel, below) turns
# any source-only package into a wheel by itself.
if [[ "$NATIVE" -eq 0 ]]; then
  say "Resolving the dependency closure ..."
  "$PYBIN" -m pip download --no-input --find-links "$WHEELHOUSE" --dest "$SRC_TMP" "${REQS[@]}" >/dev/null \
    || die "Could not resolve the dependency closure (needs internet on this build machine)."
  shopt -s nullglob
  for sdist in "$SRC_TMP"/*.tar.gz "$SRC_TMP"/*.zip; do
    name="$(basename "$sdist")"
    say "Building a universal wheel for source-only package: ${name}"
    "$PYBIN" -m pip wheel --no-deps --wheel-dir "$WHEELHOUSE" "$sdist" >/dev/null \
      || die "Could not build a wheel for ${name}."
  done
  shopt -u nullglob
fi

# Bootstrap wheels: pip, setuptools and wheel let the offline installer create a
# working environment even on a Debian/Ubuntu box without the python3-venv
# package. All three are pure Python (py3-none-any), so one fetch serves every OS.
say "Adding pip bootstrap wheels ..."
"$PYBIN" -m pip download --no-input --dest "$WHEELHOUSE" pip setuptools wheel >/dev/null \
  || warn "Could not fetch pip/setuptools/wheel; the offline installer may need python3-venv on the target."

# --------------------------------------------------------------------------- #
# 3) Collect every dependency wheel
# --------------------------------------------------------------------------- #
# Map a platform key to the set of wheel platform tags pip should accept. More
# than one tag per key lets pip take whichever a package actually publishes
# (for example a universal2 mac wheel, or an older manylinux baseline).
platform_tags() {
  case "$1" in
    linux/amd64)   echo "manylinux_2_28_x86_64 manylinux_2_17_x86_64 manylinux2014_x86_64 manylinux1_x86_64 linux_x86_64" ;;
    linux/arm64)   echo "manylinux_2_28_aarch64 manylinux_2_17_aarch64 manylinux2014_aarch64 linux_aarch64" ;;
    macos/arm64)   echo "macosx_11_0_arm64 macosx_12_0_arm64 macosx_13_0_arm64 macosx_14_0_arm64 macosx_15_0_arm64 macosx_11_0_universal2 macosx_10_9_universal2" ;;
    windows/amd64) echo "win_amd64" ;;
    *) return 1 ;;
  esac
}

if [[ "$NATIVE" -eq 1 ]]; then
  # Build wheels for this machine (compiles anything without a prebuilt wheel).
  say "Collecting wheels for this machine (building compiled ones as needed) ..."
  "$PYBIN" -m pip wheel --wheel-dir "$WHEELHOUSE" --find-links "$WHEELHOUSE" "${REQS[@]}" \
    || die "Native wheel build failed; see the output above."
else
  for plat in "${PLATFORMS[@]}"; do
    tags="$(platform_tags "$plat")" \
      || die "Unknown --platform '$plat' (use linux/amd64, linux/arm64, macos/arm64 or windows/amd64)."
    plat_args=()
    for t in $tags; do plat_args+=(--platform "$t"); done
    for pyv in "${PYVERS[@]}"; do
      abi="cp${pyv//./}"   # 3.12 -> cp312
      say "Downloading wheels: ${plat}, Python ${pyv} ..."
      "$PYBIN" -m pip download --only-binary=:all: --no-input \
        --implementation cp --python-version "$pyv" \
        --abi "$abi" --abi abi3 --abi none \
        "${plat_args[@]}" \
        --find-links "$WHEELHOUSE" --dest "$WHEELHOUSE" "${REQS[@]}" >/dev/null \
        || die "Download failed for ${plat} Python ${pyv}. That OS/Python may lack a prebuilt wheel for one dependency; narrow with --platform/--python, or build on that machine with --native."
    done
  done
fi

WHEEL_COUNT="$(find "$WHEELHOUSE" -maxdepth 1 -name '*.whl' | wc -l | tr -d ' ')"
[[ "$WHEEL_COUNT" -gt 0 ]] || die "No wheels were collected; see the output above."
ok "Collected ${WHEEL_COUNT} wheels."

# --------------------------------------------------------------------------- #
# 4) Add the installers, the Ollama helper, the docs and a manifest
# --------------------------------------------------------------------------- #
cp "$ROOT/scripts/install_offline.sh"  "$PAYLOAD/install_offline.sh";  chmod +x "$PAYLOAD/install_offline.sh"
cp "$ROOT/scripts/install_offline.ps1" "$PAYLOAD/install_offline.ps1"
[[ -f "$ROOT/scripts/ollama_offline.sh" ]] && { cp "$ROOT/scripts/ollama_offline.sh" "$PAYLOAD/ollama_offline.sh"; chmod +x "$PAYLOAD/ollama_offline.sh"; }
[[ -f "$ROOT/docs/OFFLINE_INSTALL.md" ]] && cp "$ROOT/docs/OFFLINE_INSTALL.md" "$PAYLOAD/README.md"
printf '%s\n' "$PROFILE" > "$PAYLOAD/EXTRA"
printf '%s\n' "${PYVERS[@]}" > "$PAYLOAD/PYVERS"

{
  echo "EnumGrid offline bundle"
  echo "  version    : ${VERSION}"
  echo "  profile    : [${PROFILE}]"
  if [[ "$NATIVE" -eq 1 ]]; then
    echo "  target     : native ($(uname -s)/$(uname -m), Python $("$PYBIN" -c 'import platform;print(platform.python_version())'))"
  else
    echo "  targets    : ${PLATFORMS[*]}"
    echo "  python     : ${PYVERS[*]}"
  fi
  echo "  built      : $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "  wheels     : ${WHEEL_COUNT}"
  echo
  echo "Install:"
  echo "  Linux / macOS : ./install_offline.sh"
  echo "  Windows       : powershell -ExecutionPolicy Bypass -File .\\install_offline.ps1"
  echo
  echo "Wheel list:"
  find "$WHEELHOUSE" -maxdepth 1 -name '*.whl' -exec basename {} \; | sort
} > "$PAYLOAD/MANIFEST.txt"

# --------------------------------------------------------------------------- #
# 5) Pack the archive
# --------------------------------------------------------------------------- #
say "Packing the archive ..."
TARBALL="$OUT_DIR/${BUNDLE_NAME}.tar.gz"
tar -C "$(dirname "$PAYLOAD")" -czf "$TARBALL" "$BUNDLE_NAME"
SIZE="$(du -h "$TARBALL" | cut -f1 | tr -d ' ')"

printf '\n%s====================================================%s\n' "$GRN" "$RST"
ok "${BOLD}Offline bundle ready.${RST}"
printf '   File:   %s%s%s  (%s, %s wheels)\n' "$BOLD" "$TARBALL" "$RST" "$SIZE" "$WHEEL_COUNT"
printf '   Copy it to the offline machine, unpack it, then:\n'
printf '     Linux / macOS : %scd %s && ./install_offline.sh%s\n' "$BOLD" "$BUNDLE_NAME" "$RST"
printf '     Windows       : %spowershell -ExecutionPolicy Bypass -File .\\install_offline.ps1%s\n' "$BOLD" "$RST"
printf '%s====================================================%s\n\n' "$GRN" "$RST"
