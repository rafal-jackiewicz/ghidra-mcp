# ghidra-mcp

**Give your AI assistant a disassembler.** `ghidra-mcp` is a small server that exposes
[Ghidra](https://github.com/NationalSecurityAgency/ghidra), the free reverse-engineering suite
from the NSA, as an [MCP](https://modelcontextprotocol.io) (Model Context Protocol) server. Any
AI harness that speaks MCP (Claude Code, Gemini CLI, Qwen Code, Kimi Code, Codex CLI,
opencode, Cursor and others) can then import a binary, decompile it, follow references, and
write names, types and comments back into Ghidra by itself.

You stop pasting decompiled code into a chat window. You ask a question; the assistant uses
the tools; you check the answer.

## Written for a book

This project was written for the book
**[The Ferryman's Ledger: Raising dead software with Ghidra, ghidra-mcp and an AI assistant](https://www.amazon.com/dp/B0HSHYK6S2)**
by Rafał Jackiewicz.

The book shows how to read programs whose source code is gone, and how to rebuild them with
proof that nothing changed. It covers:

- installing Ghidra and `ghidra-mcp`, and connecting the AI assistant of your choice;
- a Windows machine under QEMU for the day you need to analyse a Windows binary;
- all 33 tools, each with a real call and its real output;
- three short cases: a Linux program with a secret, a Windows billing tool, raw firmware;
- the main case: an executable and its library, for Linux and Windows, taken apart, specified,
  rebuilt in Rust and tested against the originals on hundreds of inputs;
- the clean-room technique, with a complete protocol, for when the software is not yours;
- prompts, rules for AI agents, security, operations and troubleshooting.

[Get the book on Amazon.](https://www.amazon.com/dp/B0HSHYK6S2) Every example in it can be followed with this repository; the programs it analyses are
in [`examples/`](examples/).

## How it works

```
AI harness ──MCP over HTTP or stdio──> ghidra-mcp ──local socket──> Ghidra (headless, JVM)
```

`ghidra-mcp` is one C++ binary. At start-up it launches a single headless Ghidra and keeps it
running, so tool calls answer in milliseconds instead of paying for a JVM start each time.
The Ghidra-side script is built into the binary; nothing is installed into Ghidra itself.

All work is kept in an ordinary Ghidra project (`~/ghidra-projects/` by default). Names,
comments and types written by the assistant survive restarts, and you can open the same
project in the Ghidra window to see them (stop the server first: a Ghidra project can be
open in only one process at a time).

## Prerequisites

| What | Version | Notes |
|---|---|---|
| Linux | x86-64 | Developed and tested on Debian 11. |
| Ghidra | 12.1.x | See [Installing Ghidra](#installing-ghidra) below. Ghidra 12.2 and later need JDK 25. |
| JDK | 21 | For Ghidra 12.1, e.g. [Eclipse Temurin 21](https://adoptium.net). Only Ghidra uses it. |
| CMake | 3.16 or newer | To build the server. |
| C++ compiler | C++17 | GCC or Clang. |
| nlohmann/json | 3.9 or newer | Header-only; on Debian/Ubuntu `nlohmann-json3-dev`. |
| An MCP harness | any | Claude Code, Gemini CLI, Qwen Code, … |

On Debian or Ubuntu, the build tools in one line (as root):

```bash
apt install build-essential cmake git nlohmann-json3-dev
```

Ghidra is found automatically if it is unpacked under `~/ghidra-install/ghidra_*` or
`/opt/ghidra*` (the highest version wins); otherwise pass `--ghidra-home` or set
`GHIDRA_INSTALL_DIR`. JDK 21 is taken from `$JAVA_HOME`, else from `/usr/lib/jvm`; otherwise
pass `--java-home`.

## Installing Ghidra

Ghidra needs no installer: it is a zip file that you unpack. It runs on Java, so install the
JDK first.

**1. JDK 21.** If your distribution packages OpenJDK 21 (Ubuntu 24.04, for example), install
that: `apt install openjdk-21-jdk`. Otherwise take Eclipse Temurin from the Adoptium
repository. As root on Debian or Ubuntu:

```bash
mkdir -p /etc/apt/keyrings
wget -qO- https://packages.adoptium.net/artifactory/api/gpg/key/public \
    | gpg --dearmor -o /etc/apt/keyrings/adoptium.gpg
echo "deb [signed-by=/etc/apt/keyrings/adoptium.gpg] https://packages.adoptium.net/artifactory/deb \
    $(. /etc/os-release; echo $VERSION_CODENAME) main" > /etc/apt/sources.list.d/adoptium.list
apt update && apt install -y temurin-21-jdk
/usr/lib/jvm/temurin-21-jdk-amd64/bin/java -version      # openjdk version "21..."
```

**2. Ghidra 12.1.** On the [releases page](https://github.com/NationalSecurityAgency/ghidra/releases)
take the newest release of the **12.1** series, which is not the one at the top: 12.2 and later
need JDK 25. At the time of writing that is 12.1.4. As your normal user:

```bash
cd ~/Downloads
wget https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.1.4_build/ghidra_12.1.4_PUBLIC_20260921.zip
sha256sum ghidra_12.1.4_PUBLIC_20260921.zip
#   must match the SHA-256 on the release page:
#   ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db
mkdir -p ~/ghidra-install
unzip -q ghidra_12.1.4_PUBLIC_20260921.zip -d ~/ghidra-install
```

That is all `ghidra-mcp` needs: it finds Ghidra in `~/ghidra-install` and JDK 21 in
`/usr/lib/jvm` by itself. To use Ghidra's own window as well, start
`~/ghidra-install/ghidra_12.1.4_PUBLIC/ghidraRun`; if it asks for a JDK, give it
`/usr/lib/jvm/temurin-21-jdk-amd64` (or set `JAVA_HOME` to that before starting it).

Ghidra uses up to 2 GB of memory by default. For large binaries raise it with
`GHIDRA_HEADLESS_MAXMEM=8G` in the environment of `ghidra-mcp`.

## Install

```bash
git clone https://github.com/rafal-jackiewicz/ghidra-mcp.git
cd ghidra-mcp
cmake -S . -B build
cmake --build build -j
cmake --install build --prefix ~/.local     # installs ~/.local/bin/ghidra-mcp
ghidra-mcp --version
```

The binary is self-contained, so after the last step `ghidra-mcp` runs from any directory
(provided `~/.local/bin` is on your `PATH`). Run the install line again after every rebuild.

## First start

```bash
ghidra-mcp
```

The server listens on `http://127.0.0.1:8765/ghidra-mcp`, and Ghidra is ready a few seconds
later. Check it without any AI:

```bash
curl -s http://127.0.0.1:8765/health        # ok
curl -s http://127.0.0.1:8765/ghidra-mcp -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"import_binary","arguments":{"path":"/bin/true"}}}'
```

Stop it with Ctrl+C; it closes the programs and stops Ghidra before exiting.

## Connect your AI assistant

The server can register itself in the configuration of the harnesses it finds:

```bash
ghidra-mcp --harnesses            # which harnesses are installed and registered
ghidra-mcp --register             # register in every harness found
ghidra-mcp --register claude,qwen # only these
ghidra-mcp --register --dry-run   # show what would change, write nothing
ghidra-mcp --unregister           # remove the entry again
```

Supported: Claude Code, Kimi Code, Qwen Code, Gemini CLI, Codex CLI, opencode, Hermes Agent,
Pi and Cursor. Registration only adds one entry named `ghidra`, and keeps a backup of each file
it changes. It does not start the server: start `ghidra-mcp`, then restart the harness.

Any other MCP client can use the Streamable HTTP endpoint above, the legacy SSE endpoint
`/ghidra-mcp/sse`, or launch `ghidra-mcp --stdio`.

Then just ask, for example: *“Import `/usr/bin/xyz`, find where it checks its licence key and
explain the algorithm.”*

## Tools

| Group | Tools |
|---|---|
| Project | `list_programs`, `import_binary`, `open_program`, `close_program`, `delete_program`, `analyze_program`, `program_info`, `list_languages` |
| Code | `list_functions`, `function_info`, `decompile_function`, `disassemble`, `create_function` |
| Data and symbols | `list_strings`, `search_symbols`, `list_imports`, `list_exports`, `list_segments` |
| References and memory | `xrefs_to`, `xrefs_from`, `read_memory`, `search_bytes` |
| Annotation | `rename_function`, `rename_variable`, `set_function_signature`, `create_label`, `set_comment`, `define_type`, `set_variable_type`, `set_data_type`, `export_annotations` |
| Files from elsewhere | `prepare_upload`, `upload_binary` |

Ghidra recognises ELF, PE (Windows `.exe`, `.dll`, `.sys`), Mach-O, DEX and more by itself;
raw firmware is imported with a processor `language` and a `base_address`.

## Common options

| Option | Default | Meaning |
|---|---|---|
| `-p, --port PORT` | `8765` | TCP port |
| `-H, --host ADDR` | `127.0.0.1` | Address to listen on; `0.0.0.0` for other machines |
| `--token-file FILE` | | Require a token: lines of `NAME:TOKEN`, one per person |
| `-t, --token TOKEN` | `$GHIDRA_MCP_TOKEN` | A single token |
| `-d, --project-dir DIR` | `~/ghidra-projects` | Where Ghidra projects are kept |
| `-n, --project-name NAME` | `ghidra-mcp` | Project to work in; one per investigation keeps work apart |
| `--audit-log FILE` | | Record every tool call in a hash-chained log |
| `--stdio` | | Speak MCP over stdin/stdout instead of HTTP |

`ghidra-mcp --help` lists them all.

## Using it from other machines

By default the server answers only on its own machine. To use it from your network, listen on
all interfaces **and** require a token, kept in a file only you can read:

```bash
mkdir -p ~/.config/ghidra-mcp && chmod 700 ~/.config/ghidra-mcp
(umask 077; echo "$USER:$(openssl rand -hex 24)" > ~/.config/ghidra-mcp/tokens)
ghidra-mcp --host 0.0.0.0 --token-file ~/.config/ghidra-mcp/tokens --project-name my-work
```

Clients then use `http://<server address>:8765/ghidra-mcp` with the header
`Authorization: Bearer <token>`. The traffic is plain HTTP: fine on a network you trust, but
never expose the port to the internet; use an SSH tunnel or a VPN instead. A binary that is
not on the server reaches it through the `prepare_upload` tool, which returns a one-time
`curl` command for the machine that has the file.

## Examples

| Path | What it is |
|---|---|
| `examples/crackme.c` | A small Linux program with a secret key |
| `examples/invoicer.c` | A Windows billing tool with undocumented rules |
| `examples/make_firmware.py` | 64 bytes of raw firmware |
| `examples/styx/` | The book's main case: `ferryman` and its library `libobol` in C, their Rust reconstruction, and the differential tests that prove them equivalent on Linux and Windows |
| `examples/vm/` | Helpers for a Windows guest under QEMU |

`./examples/build.sh` builds the first three; `examples/styx/build.sh` builds the main case.

## A word on the law

Reverse engineering is legal for many purposes and restricted for others, depending on your
country, the licence and the facts. Analyse only software you are entitled to analyse, and
take legal advice before working on software that belongs to someone else. The book explains
the background and a clean-room procedure; neither the book nor this project is legal advice.

## Contact

Questions, bug reports and ideas are welcome: open an
[issue](https://github.com/rafal-jackiewicz/ghidra-mcp/issues), or write to
[jackiewicz.raf@gmail.com](mailto:jackiewicz.raf@gmail.com).

## License

Apache License 2.0, see [LICENSE](LICENSE). Copyright 2026 Rafał Jackiewicz.

Ghidra is developed by the U.S. National Security Agency and is not part of this project.
Product names are the property of their owners.
