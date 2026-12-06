# NeutronCore — Technical Overview

This document describes the current implementation for engineers and technically oriented reviewers. It is specific to this NeutronCore prototype; it is not a production deployment guide. See [the plain-language overview](overview-for-everyone.md) for a non-technical explanation and [the marketing overview](marketing-overview.md) for pitch-safe product language.

## Scope and design goal

NeutronCore is an AI-assisted wrapper for a narrow class of legacy **plaintext HTTP services** launched from PE (`.exe`) or ELF executables. Its goal is to create an evidence-backed request filter without patching the executable:

1. Extract static triage clues from the executable.
2. Use a local language model to propose a bounded HTTP test plan.
3. Execute the service and probes in Docker.
4. Require a unique canary or echo nonce in a response before treating a behavior as confirmed.
5. Validate a candidate request rule against the evidence and safe mutations.
6. Expose a reverse proxy only if at least one rule passes validation.

The engine does not perform general decompilation, dynamic taint analysis, or broad autonomous vulnerability discovery. Static analysis is triage; runtime probes are limited to the generated plan.

## Architecture and data flow

```mermaid
flowchart LR
    Op[Operator: neutron binary] --> Cli[Neutron CLI / supervisor]
    Cli --> Analyze[Static binary triage + SHA-256]
    Analyze --> Plan[Ollama: bounded probe plan]
    Plan --> Run[Docker runtime: target as unprivileged user]
    Run --> Probe[Loopback probe harness]
    Probe --> Review[Ollama: evidence review]
    Review --> Validate[Profile builder: evidence, controls, mutations]
    Validate -->|validated rule exists| Proxy[HTTP reverse proxy :8080]
    Validate -->|no validated rule| Stop[Stop; do not expose service]
    Client --> Proxy
    Proxy -->|allowed| Backend[HTTP service :18080 inside container]
    Proxy -->|matched rule| Block[HTTP 403]
```

### Launch and isolation

The public entry point is `neutron <binary>` for Linux or `neutron wine <binary.exe>` for a Windows executable run under Wine. The CLI builds or reuses the Neutron runtime image, mounts the executable’s source directory read-only, and the container entrypoint copies it to a temporary `/work` directory. The working copy is owned by an unprivileged account. The supervisor uses `setpriv` to drop the target’s capabilities, set `no-new-privs`, and run it as that account.

Within the container, the default backend is `127.0.0.1:18080`. The entrypoint installs container firewall rules that permit loopback traffic and drop inbound connections to the backend port from the container network interface. Docker publishes only the proxy port, default `127.0.0.1:8080`. This is a demo containment arrangement, not a fully validated sandbox; the container may have outbound network access, and host firewall/Docker configuration matter.

The default AI endpoint is a local Ollama-compatible API using model `llama3.1`. Inside Docker, Neutron reaches the host through `host.docker.internal:11434`; Linux setups may need a host-gateway listener and a narrowly scoped firewall rule. No hosted model API is used by this workflow.

### Static analysis

`src/neutroncore/analyze.py` fingerprints the binary and gathers a bounded set of clues:

- Binary format, architecture, imports, and PE metadata where available.
- Selected imported API groups, including network and process/shell APIs.
- Printable strings that look relevant to HTTP routes, query parameters, paths, or traversal tokens.
- Route-like signatures such as a path plus query parameter.
- Limited `objdump` disassembly call-site hints when the tool is available.

These are hints only. Imports do not prove data flow, and strings do not prove a vulnerability. Packed or dynamically resolved behavior may be missed.

### AI probe planning

`src/neutroncore/ai_engine.py` sends the triage evidence to the local model using Ollama’s chat API. The prompt requests a small JSON plan with controls and probes; the prompt budget is bounded, the number of proposed requests is limited, and plans are cached by binary hash, model, Ollama URL, and plan version.

The harness owns the only interpolated test values:

- `{{MARKER}}`: a unique nonce for harmless reflection checks.
- `{{CANARY_RELATIVE}}`: the name of a temporary file containing the run nonce.
- `{{ECHO_COMMAND}}`: a harmless `echo+<nonce>` command value.

`src/neutroncore/probe_http.py` permits only loopback targets and the methods GET, HEAD, and OPTIONS. It checks request shape, headers, body limits, and placeholder use; rejects model-authored shell syntax; and restricts traversal probes to the generated canary. When static analysis identifies a file/path query route and traversal tokens, validation requires a GET canary request against that route and parameter with a complete value of one traversal token followed by the canary placeholder. If the AI cannot form that probe after bounded repair attempts, Neutron can complete the plan from the analyzed route and token clues. This completion is generated from each binary’s analysis; it is not a built-in `/view` or `file` rule.

Each probe report records the request, response status/preview, error, proof type, and whether the unique nonce was returned. For canary proof, a plain canary request is insufficient: the request must demonstrate the analyzed traversal form and the response must contain the nonce. For echo proof, the nonce must be present in both the safe command probe and response.

### Profile proposal and validation

After probing, the local model reviews the results and may propose findings and Python regular expressions over Neutron’s normalized request string:

```text
METHOD + space + decoded path + newline + decoded body
```

`src/neutroncore/profile_builder.py` accepts a candidate only when:

- The analysis and probe report have the same executable SHA-256.
- The rule cites one or more probe requests that returned the run nonce, plus at least one control request.
- The regex compiles, matches the cited attack request(s), and misses the cited controls.
- The pattern generalizes across safe mutations. Canary rules are checked with other filenames and a corresponding non-traversal path. Echo rules are checked after replacing the nonce and the complete observed command-input value.

If the model’s regex is overfitted, the builder can synthesize a variable-span pattern from the validated mutations. It still checks that pattern against the observed attack, controls, and benign file variant. This is profile construction from confirmed evidence, not an assurance that untested variants are safe.

Profiles contain the binary hash, probe results, findings, accepted rules, rejected proposals, and validation mutations. If no rule remains after validation, the managed supervisor stops the target and does not start the proxy.

### Runtime proxy

The managed proxy is implemented in `src/neutroncore/neutron.py` using Python’s `ThreadingHTTPServer` and `http.client`. It inspects the request method, percent-decoded request target, and decoded body against the active profile’s case-insensitive regex rules. A match receives HTTP 403 before the request is sent to the backend. Otherwise, the proxy forwards the request and returns the backend response.

Current size/time limits include an 8 KiB request-target cap, a 16 KiB request-body cap, a 5-second backend timeout, and a 4 MiB backend-response cap. Chunked transfer encoding and absolute-form proxy targets are rejected. The default listener is loopback-only at `127.0.0.1:8080`; only common HTTP methods are wired through the handler. This is plaintext HTTP, without TLS termination.

### Live dashboard and telemetry

`src/neutroncore/telemetry.py` maintains lifecycle state and a bounded ring of the latest 300 events. The proxy emits forwarded, blocked, rejected, and backend-error events, with counters and status codes. Query parameter values are replaced with `[redacted]`; request bodies are not recorded. The dashboard is a read-only, dependency-free page hosted by the host-side Neutron process at `127.0.0.1:8765` and refreshed by the browser once per second. The Docker runtime writes telemetry to `.neutron/live-telemetry.json`, which the local dashboard reads. No dashboard port is exposed by the service container.

## Artifacts and configuration

For each executable SHA-256, Neutron writes artifacts under `.neutron/<binary-sha256>/` by default:

- `analysis.json`: binary inventory and static triage.
- `probe-plan-<model-key>.json`: model-specific cached plan.
- `probe-plan-active.json`: plan used by the current run.
- `probe-report.json`: bounded probe results and nonce evidence.
- `ai-review.json`: model’s review of the observed evidence.
- `profile.json`: accepted/rejected rules and validation results.

Relevant environment overrides include:

| Variable | Default | Purpose |
|---|---|---|
| `NEUTRON_BACKEND_HOST` | `127.0.0.1` | Backend address; managed mode requires loopback. |
| `NEUTRON_BACKEND_PORT` | `18080` | Backend HTTP listener inside the container. |
| `NEUTRON_LISTEN_HOST` | `127.0.0.1` | Proxy listener address. |
| `NEUTRON_LISTEN_PORT` | `8080` | Proxy listener port. |
| `NEUTRON_DASHBOARD_PORT` | `8765` | Local read-only telemetry dashboard port. |
| `NEUTRON_DASHBOARD` | `1` | Set to `0` to disable the dashboard. |
| `NEUTRON_AI_MODEL` | `llama3.1` | Local Ollama model. |
| `NEUTRON_OLLAMA_URL` | `http://127.0.0.1:11434` | Ollama URL as seen by the supervisor. |
| `NEUTRON_ARTIFACTS` | `.neutron` | Artifact root directory. |

## Reproducing the demo checks

Run the protected Windows command-injection service:

```bash
cd demo
neutron wine ./vulnerable_http.exe
python3 attack.py --url http://127.0.0.1:8080
```

The expected proof result is HTTP 403; `/health` should return HTTP 200. For either LFI service, send a normal request and then a traversal request through port `8080`:

```bash
curl -i http://127.0.0.1:8080/health
curl -i 'http://127.0.0.1:8080/view?file=welcome.txt'
curl --path-as-is -i 'http://127.0.0.1:8080/view?file=../private.txt'
```

The expected responses are 200, 200, and 403 respectively. The same tests have been exercised for `vulnerable_lfi.exe` under Wine and the native Linux `vulnerable_lfi_linux` ELF.

## Engineering limits and risks

- Supported scope is a bounded HTTP service, not arbitrary binaries or protocols. HTTPS termination, TLS upgrades, WebSockets, HTTP/2, UDP, and proprietary binary protocols are out of scope.
- Probe planning and review are model-dependent. Invalid, weak, or irrelevant plans can be rejected; a negative probe result does not mean the service is safe.
- The validator proves that a candidate matches the tested evidence and selected mutations, not every exploit variant. Review profiles before relying on them.
- Request matching is regex-based over the proxy’s normalized request representation. Encoding differences or parser mismatches between proxy and backend remain important test cases.
- The proxy is a bypassable control unless clients are required to use it and direct backend access is separately restricted.
- The container is experimental and not a substitute for an audited sandbox. The demo has no fleet manager, dashboard, authenticated control API, TLS front end, compliance report, or production update service.
