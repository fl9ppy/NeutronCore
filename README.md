# NeutronCore

**AI-assisted, evidence-checked request filtering for selected legacy HTTP services.**

NeutronCore is a research prototype that runs a legacy service in a Docker container, analyzes its executable, uses a local AI model to help plan a small set of HTTP probes, and creates a request-filter profile only when the probe results support it. A reverse proxy then blocks requests matching the validated profile and forwards other requests to the service.

The original executable is not patched. The current prototype supports a narrow class of **plaintext HTTP services** and is intended for controlled labs and hackathon demonstrations. It is not a general-purpose vulnerability scanner, a production security boundary, or a guarantee that an arbitrary binary is protected.

## How it works

```mermaid
flowchart LR
    Binary[Service executable] --> Triage[Static binary triage]
    Triage --> Plan[Local Ollama proposes bounded probes]
    Plan --> Container[Docker runs service in isolation]
    Container --> Probe[Loopback test harness]
    Probe --> Evidence[Nonce or canary evidence]
    Evidence --> Validate[Validate AI-proposed profile]
    Validate -->|Rule validated| Proxy[Neutron HTTP proxy]
    Validate -->|No rule validated| Stop[Do not expose service]
    Client --> Proxy
    Proxy -->|Allowed request| Container
    Proxy -->|Rule match| Deny[HTTP 403]
```

1. **Inventory the executable.** Neutron records a SHA-256 fingerprint and gathers static clues such as binary metadata, imports, strings, route-like text, and limited disassembly hints.
2. **Plan bounded probes.** A local Ollama-compatible model proposes a small HTTP test plan. The harness limits destinations, methods, request sizes, and test values.
3. **Run and probe in Docker.** The service runs as an unprivileged user. Neutron sends tests to its loopback backend and looks for a unique canary or harmless echo marker in the response.
4. **Validate a request profile.** The model reviews the results and may suggest filters. Neutron checks the evidence references, requires confirmed probe evidence and controls, and exercises safe mutations against candidate rules.
5. **Proxy only after validation.** If at least one rule passes validation, Neutron opens the HTTP proxy. A matched request gets HTTP 403; other supported requests are forwarded. If no rule validates, Neutron stops without exposing the service.

The model does not directly install rules. There are no built-in LFI or command-injection block rules in managed mode; rules are generated from each binary's analysis and probe evidence. This evidence-based workflow is still bounded: it only covers the tested behavior and mutations.

## Current demonstration

The `demo/` directory contains intentionally vulnerable lab services:

| Service | Binary | Demonstrated behavior |
|---|---|---|
| Windows HTTP command-injection service | `vulnerable_http.exe` | Harmless command marker is blocked through the proxy |
| Windows file traversal service | `vulnerable_lfi.exe` | Tested traversal is blocked; normal file and health requests work |
| Linux file traversal service | `vulnerable_lfi_linux` | Tested traversal is blocked; normal file and health requests work |

These demonstrations show the workflow on these specific examples. They do not establish coverage for all related payloads, other services, or arbitrary vulnerability classes.

## Requirements

- Linux host with Python 3.10 or later.
- Docker Engine, running and accessible to the current user.
- Ollama running on the host with the `llama3.1` model available by default.
- Network access to build the runtime image the first time, unless the required image is already cached.
- To build the Windows lab binaries: a MinGW-w64 cross-compiler. To build the Linux lab binary: GCC or Clang.

The Docker container calls Ollama through `host.docker.internal:11434`. On Linux, configure Ollama to accept connections on the Docker host-gateway address and restrict access to the Docker bridge with a host firewall. Avoid exposing the Ollama API to untrusted networks. Set `NEUTRON_AI_MODEL` or `NEUTRON_OLLAMA_URL` to use a different local model or endpoint.

## Install

From the repository root:

```bash
python3 -m pip install -e .
```

The install provides the `neutron` command. Alternatively, run the checked-in launcher with `./neutron`.

Fetch the default model if it is not already installed:

```bash
ollama pull llama3.1
```

Build the lab binaries:

```bash
make -C demo
```

The Windows builds require MinGW-w64. If you only want the Linux LFI example, build it with:

```bash
make -C demo vulnerable_lfi_linux
```

## Run a protected demo

Start the Windows command-injection example:

```bash
neutron wine ./demo/vulnerable_http.exe
```

Start either LFI example:

```bash
neutron wine ./demo/vulnerable_lfi.exe
neutron ./demo/vulnerable_lfi_linux
```

Neutron builds or refreshes its Docker image, analyzes the binary, runs its bounded probe workflow, and starts the proxy only if a blocking profile validates. By default, the proxy is at `http://127.0.0.1:8080`. Keep the terminal running while you test; press `Ctrl+C` to stop the wrapped service.

Neutron also starts a read-only live dashboard at `http://127.0.0.1:8765`. It shows lifecycle progress, the active profile, probe evidence counts, and recent forwarded, blocked, rejected, and failed requests. It refreshes once per second. Query parameter values and request bodies are not recorded. Set `NEUTRON_DASHBOARD_PORT` to change the port, or `NEUTRON_DASHBOARD=0` to disable the dashboard.

For an LFI demo, use another terminal:

```bash
curl -i http://127.0.0.1:8080/health
curl -i 'http://127.0.0.1:8080/view?file=welcome.txt'
curl --path-as-is -i 'http://127.0.0.1:8080/view?file=../private.txt'
```

Expected results for the tested demo profile are HTTP 200 for health and normal file access, and HTTP 403 for the traversal request. To exercise the command-injection example:

```bash
python3 demo/attack.py --url http://127.0.0.1:8080
```

The attack script uses a harmless `echo` marker and reports whether it was blocked. These lab programs are intentionally vulnerable; run them only in a controlled environment.

## Configuration

| Environment variable | Default | Description |
|---|---:|---|
| `NEUTRON_AI_MODEL` | `llama3.1` | Local Ollama model name |
| `NEUTRON_OLLAMA_URL` | `http://host.docker.internal:11434` in Docker | Ollama API base URL as seen by the runtime |
| `NEUTRON_BACKEND_HOST` | `127.0.0.1` | Managed backend host; managed mode requires loopback |
| `NEUTRON_BACKEND_PORT` | `18080` | HTTP port used by the wrapped service |
| `NEUTRON_LISTEN_HOST` | `127.0.0.1` on host | Proxy bind address; the container binds internally to all interfaces |
| `NEUTRON_LISTEN_PORT` | `8080` | Published proxy port |
| `NEUTRON_DASHBOARD_PORT` | `8765` | Local read-only telemetry dashboard port |
| `NEUTRON_DASHBOARD` | `1` | Set to `0` to disable the dashboard |
| `NEUTRON_ARTIFACTS` | `.neutron` | Local directory for generated analysis and profile artifacts |
| `NEUTRON_DOCKER_IMAGE` | `neutroncore-prototype:local` | Docker image name |

Change the proxy port if another process already uses `8080`, for example `NEUTRON_LISTEN_PORT=8081 neutron ...`. Managed mode publishes only the proxy port; the service's backend port is kept inside the container.

## Generated artifacts

For each executable SHA-256, Neutron writes files under `.neutron/<sha256>/`, including:

- `analysis.json` — binary inventory and static clues.
- `probe-plan-*.json` — cached AI plan; cache keys include model and endpoint.
- `probe-report.json` — bounded requests and observed responses/evidence.
- `ai-review.json` — model review of the probe evidence.
- `profile.json` — accepted and rejected rules plus validation results.

These are local generated files and are excluded from Git by default. Review `profile.json` before relying on a generated rule.

## Project layout

```text
.
├── src/neutroncore/            # Installable Python package
│   ├── neutron.py              # CLI, managed runtime orchestration, HTTP proxy
│   ├── analyze.py              # Static binary triage
│   ├── binary_inspect.py       # PE/ELF metadata inspection
│   ├── ai_engine.py            # Local model planning and evidence review
│   ├── probe_http.py           # Bounded loopback probe harness
│   ├── profile_builder.py      # Evidence checks and profile construction
│   ├── telemetry.py            # Redacted event tracking and read-only dashboard
│   ├── propose_rules.py        # Optional candidate generation utility
│   └── activate_rules.py       # Explicit candidate approval utility
├── neutron                     # Source-checkout command launcher
├── container-entrypoint.sh    # Container setup and target launch
├── Dockerfile                 # Runtime image (Wine + Python + inspection tools)
├── Dockerfile.offline         # Cached-image refresh fallback
├── demo/                      # Intentionally vulnerable lab services and test client
└── docs/                      # Marketing, plain-language, and technical overviews
```

## Documentation

- [Plain-language overview](docs/overview-for-everyone.md)
- [Technical overview](docs/technical-overview.md)
- [Marketing overview and pitch-safe claims](docs/marketing-overview.md)

## Scope and security limitations

- This is bounded, AI-assisted black-box testing, not general-purpose reverse engineering or autonomous discovery of every vulnerability.
- A negative probe result does not mean the service is safe. The model can miss routes, tests, or vulnerable behaviors.
- A generated profile only covers what the probes and validation mutations demonstrated. It may miss alternate encodings or exploit variants.
- Current managed mode is for plaintext HTTP. It does not provide TLS termination, HTTP/2, WebSockets, UDP, or proprietary-protocol support.
- The proxy is bypassable if clients can reach the backend through another route. Production use would require independently enforcing that traffic passes through Neutron.
- Docker provides separation for this prototype, but this container configuration is not an audited sandbox. The container can have outbound network access, and host Docker/firewall configuration matters.
- Profiles use regular-expression matching on a normalized request representation; parser differences between proxy and backend need further hardening and testing.

Use only with software and systems you own or are authorized to test. Do not rely on this prototype as the sole protection for production or safety-critical systems.

## License

NeutronCore is distributed under the [MIT License](LICENSE).
