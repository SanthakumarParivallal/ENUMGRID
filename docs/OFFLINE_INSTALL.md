# Offline install (air-gapped machines)

Use this when the machine that will run EnumGrid has no internet access, for
example a locked-down lab. One archive carries EnumGrid, the web cockpit and
every dependency, so nothing is fetched on the offline machine. The AI copilot
also runs fully offline against a local Ollama server.

The idea is simple:

1. On a machine that **has** internet, build one bundle that contains EnumGrid
   and every dependency as ready-made wheels, for Linux, macOS and Windows.
2. Copy that single archive to the offline machine (USB stick, internal share).
3. Install from the bundle with no network access.

## What the offline machine needs

- **Python 3.10 or newer.** Ubuntu 24.04 ships 3.12; macOS and Windows use the
  python.org installer. Nothing else: the web UI is prebuilt and bundled, so
  Node.js is never needed.
- **Ollama (optional)**, only for the AI copilot. See
  [The AI copilot offline](#the-ai-copilot-offline) below.
- **nmap (optional)** for full scan fidelity. EnumGrid falls back to a built-in
  socket scanner without it.

## Step 1: build the bundle (on a machine with internet)

Build on macOS or Linux (on Windows, use WSL or Git Bash). The default produces
one universal bundle that installs on Linux, macOS and Windows:

```bash
./scripts/make_offline_bundle.sh
```

You get a single file:

```
dist-offline/enumgrid-offline-2.1.0-universal.tar.gz
```

The EnumGrid wheel is pure Python, so one build serves every operating system.
Only nine dependencies carry compiled code, and each publishes a prebuilt wheel
per operating system and Python version, so the build collects the right ones
for every target from this one machine. No Docker and no target machine are
needed.

Useful options:

```bash
./scripts/make_offline_bundle.sh --web            # leaner: web cockpit, no AI copilot
./scripts/make_offline_bundle.sh --python 3.12    # one Python version only (smaller)
./scripts/make_offline_bundle.sh --platform linux/amd64   # one target only
./scripts/make_offline_bundle.sh --native         # build for THIS machine only
```

Narrow the matrix with `--python` and `--platform` when you know exactly what
the offline machine runs; the bundle is smaller and faster to build.

### What the universal bundle covers

| Operating system | Architecture | Covered |
|---|---|---|
| Linux | x86_64 (amd64) | yes |
| Linux | arm64 (aarch64) | yes |
| Windows | x86_64 (amd64) | yes |
| macOS | Apple Silicon (arm64) | yes |
| macOS | Intel (x86_64) | no, see below |

Python 3.10, 3.11, 3.12 and 3.13 are covered by default. Add another with
`--python 3.14`.

Intel macs are not in the universal bundle: `cryptography` and `bcrypt` stopped
publishing Intel-mac wheels at the versions EnumGrid's security floor requires.
To install on an Intel mac, build the bundle on that mac with `--native` (it
compiles those two wheels locally, which needs the Xcode command-line tools and
a Rust toolchain).

## Step 2: copy it across

Move the single `.tar.gz` to the offline machine by whatever means your site
allows (USB stick, internal file share, approved media).

## Step 3: install on the offline machine (no internet)

Unpack the archive, then run the installer for the operating system.

**Linux and macOS**

```bash
tar -xzf enumgrid-offline-2.1.0-universal.tar.gz
cd enumgrid-offline-2.1.0-universal
./install_offline.sh
```

**Windows (PowerShell)**

```powershell
tar -xzf enumgrid-offline-2.1.0-universal.tar.gz
cd enumgrid-offline-2.1.0-universal
powershell -ExecutionPolicy Bypass -File .\install_offline.ps1
```

Either installer creates a private environment (in `~/.enumgrid` on Linux and
macOS, in `%LOCALAPPDATA%\EnumGrid` on Windows), installs everything from the
bundled wheels with `pip --no-index` so PyPI is never contacted, and puts an
`enumgrid` command on your PATH. Open a new terminal, then:

```bash
enumgrid                    # launch the web cockpit
enumgrid 192.168.1.0/24     # run a terminal scan
enumgrid --help             # all options
```

Install somewhere else with `./install_offline.sh --dir /opt/enumgrid` (Linux
and macOS) or `install_offline.ps1 -Dir D:\enumgrid` (Windows).

## The AI copilot offline

The copilot defaults to a local Ollama server, so it needs no key and no cloud.
Its cloud providers (Anthropic, OpenAI, Gemini) cannot work on an air-gapped box;
Ollama is the offline option. Build the bundle with the default profile (not
`--web`) so the `openai` SDK that drives Ollama is included.

Ollama itself is a separate install (https://ollama.com), and a model's files
must be present on the offline machine. The dashboard's one-click model download
needs internet, so move a model across instead. Ollama stores models as
content-addressed files that are portable between operating systems, so this is
a plain copy:

```bash
# On a machine WITH internet and Ollama:
ollama pull llama3.1                 # or llama3.2 (lighter) / qwen2.5
./ollama_offline.sh export           # writes ollama-models.tar.gz

# On the air-gapped machine (Ollama installed):
./ollama_offline.sh import ollama-models.tar.gz
ollama serve                         # then the copilot just works
```

On Windows, copy the model store directly, no script needed:

```powershell
# online:
Compress-Archive $env:USERPROFILE\.ollama\models models.zip
# offline:
Expand-Archive models.zip -DestinationPath $env:USERPROFILE\.ollama\
```

The copilot talks to `http://localhost:11434` and defaults to the `llama3.1`
model. Override either with the `ENUMGRID_OLLAMA_URL` and `ENUMGRID_OLLAMA_MODEL`
environment variables, or pick an installed model in the dashboard.

## nmap offline (optional)

EnumGrid works without nmap (it falls back to a built-in socket scanner). For
full scan fidelity, fetch the nmap package and its dependencies on an
internet-connected machine of the same operating system, carry them over, and
install them. On Debian and Ubuntu:

```bash
# on an internet box of the SAME release as the offline machine:
apt-get install --download-only -o Dir::Cache::archives="$PWD/nmap-debs" nmap
# copy the .deb files across, then:
sudo apt install ./nmap-debs/*.deb
```

On Windows, carry the nmap installer from https://nmap.org/download and run it.
On macOS, `brew` needs internet; carry a prebuilt nmap or use the built-in
scanner.

## Troubleshooting

- **"ensurepip is not available" or venv fails (Linux).** The installer already
  handles this by creating the environment with `--without-pip` and bootstrapping
  pip from the bundled wheel. If it still fails, install the `python3-venv`
  package from your OS install media, then re-run.
- **"is not a supported wheel on this platform".** The offline machine's Python
  minor version or architecture was not in the bundle. Check it (`python3
  --version`, `uname -m`), then rebuild with the matching `--python` and
  `--platform`. The installer prints a warning up front when the Python version
  does not match the bundle.
- **Intel mac.** Build on that mac with `--native` (see
  [What the universal bundle covers](#what-the-universal-bundle-covers)).
- **Copilot says it cannot reach Ollama.** Start the server (`ollama serve`) and
  confirm a model is present (`ollama list`). On an air-gapped box the model must
  have been copied across first.
- **Copilot cloud providers do not respond.** They need internet and cannot work
  air-gapped. Use Ollama.

## What the bundle contains

- `wheelhouse/` every wheel: EnumGrid plus all dependencies for each target
  operating system and Python version, plus `pip`, `setuptools` and `wheel` so
  pip can be bootstrapped with no network.
- `install_offline.sh` the offline installer for Linux and macOS.
- `install_offline.ps1` the offline installer for Windows.
- `ollama_offline.sh` move an Ollama model to the air-gapped machine.
- `EXTRA` which profile was bundled (`all` or `web`).
- `PYVERS` the Python versions the bundle was built for.
- `MANIFEST.txt` build details and the full wheel list.
