# NeutronCore

**NeutronCore is a hackathon prototype exploring how to add a protective gateway and runtime controls around legacy services.** The project takes inspiration from the compatibility idea behind Proton: keep an old program intact while providing a more modern environment around it.

This repository is a small demonstrator, not a finished security product. It does not automatically make arbitrary Windows executables safe, and its detection is not a general AI vulnerability scanner. The current end-to-end path supports newline-delimited UTF-8 commands over TCP and requires an operator to exercise the service, review the results, and approve generated rules.

## The project idea

Hospitals, factories, and other organizations may still depend on old software that cannot easily be changed. NeutronCore explores two ways to place controls around that software:

1. A **runtime shim** can launch a Linux program or a Windows program through Wine while interposing on a selected set of Linux system-library calls.
2. A **Defense Engine** can sit in front of a text-based TCP service, accept TLS 1.3 connections, inspect each command, and forward allowed commands to the legacy service.

These are separate prototype components. There is no single installer or orchestrator that automatically combines them for an arbitrary `.exe`.

## What works today

- `neutron-run --inspect` hashes a file and reports basic PE metadata such as architecture, subsystem, and imported DLLs/APIs. It recognizes ELF files but does not inspect their imports. This is static inventory, not vulnerability analysis.
- `neutron-run --learn` runs a program with the shim’s learning hooks and writes a review-only runtime profile candidate from selected observed bind, connect, and file operations.
- The C shim interposes on selected Linux libc calls for socket binding, outbound TCP connections, selected file paths, `execve`, and `posix_spawn`. It can rewrite configured wildcard IPv4 binds to loopback, restrict selected outbound connections, deny configured paths, and map selected legacy paths to a directory under `/tmp`.
- The Defense Engine accepts TLS 1.3 connections and handles one newline-delimited UTF-8 command per connection. It applies virtual-patch rules, then an optional per-service behavior profile, and forwards allowed commands to a configured plaintext TCP backend.
- The profile builder learns request shapes and an IsolationForest model from at least 20 captured requests that an operator has reviewed as normal. It creates a candidate; an operator must review and explicitly activate it.
- The black-box probe can send bounded generic mutations and operator-authored service-specific probes to private, loopback, or link-local targets. A configured response marker can provide evidence for proposing a candidate rule.
- Three intentionally vulnerable demo services are included: medical telemetry, industrial PLC, and parts inventory. We verified the inventory service end to end: the probe observed its command-execution marker, a candidate rule blocked its `MAINT:` route, normal requests passed through the proxy, and the maintenance probe was blocked.

## How the Defense Engine handles a request

```text
Client
  │ TLS 1.3, one UTF-8 command + newline
  ▼
Defense Engine proxy
  ├─ 1. Match configured virtual-patch rules
  ├─ 2. Check learned request shapes and anomaly score, if enabled
  ├─ 3. If blocked: return a BLOCKED response
  └─ 4. If allowed: forward the same command over plaintext TCP
       ▼
     Legacy service
       │ response until the backend closes
       └──────────────────────────────► proxy returns response to client
```

The engine does not rewrite a binary or patch its code. The proxy protects requests that pass through it. A client that can connect directly to the backend can bypass proxy rules, so backend reachability must be controlled separately.

## How learning and probe-based rules work

1. The operator starts the proxy with `PROFILE_LEARN_LOG` enabled and routes synthetic or approved test traffic through it.
2. The proxy records successfully forwarded request text in a user-only JSONL file. Captures contain raw request payloads, so do not use production or sensitive data.
3. The profile builder requires at least 20 samples. It separates a deterministic holdout set, generalizes decimal runs in observed request shapes, and trains an IsolationForest using payload length, entropy, non-alphanumeric ratio, digit ratio, and uppercase ratio.
4. The resulting candidate rejects requests outside the learned shapes even if the IsolationForest score looks normal. This is deliberately strict and can reject valid workflows that were not captured.
5. An optional probe plan supplies target-specific requests, a health check, expected response markers, and a proposed rule. The probe tool sends the request to the backend; the rule is proposed only when the configured marker is seen (or an explicitly configured health-failure trigger occurs).
6. The builder checks proposed rules against the same captured normal-request log. Activation requires an explicit `--approve` and refuses candidates with rejected training/holdout samples, false-positive virtual rules, or failed synthetic mutation checks.
7. The operator starts the proxy with the active model, its expected executable hash, and the generated rules file. The operator must ensure the configured hash belongs to the actual backend executable; the proxy cannot independently identify the process behind its TCP connection.

The AI component is a scikit-learn IsolationForest, not a generative AI model or code-analysis engine. Probe plans are human-authored test instructions, not AI-generated tests. Findings depend on the chosen input and markers. The inventory demonstration uses a harmless `echo` marker to prove that an intentionally unsafe maintenance route runs a command; the proposed rule is then checked against the captured normal requests.

## Repository map

```text
demo-target/       Intentional lab services, Windows build rules, and demo clients
defense-engine/    TLS proxy, management API, behavior profile builder, probe tool
runtime-shim/      neutron-run launcher, PE inventory, libc shim, runtime profiles
```

There is currently no dashboard directory or dashboard integration. Dashboard work is deferred until the engine behavior is more mature.

## Quick setup

The tested development path is Linux with MinGW, Wine, Python, and the repository virtual environment. Build the Windows demo targets and install the engine dependencies:

```bash
make -C demo-target
python3 -m venv .venv
.venv/bin/pip install -r defense-engine/requirements.txt
```

For a complete second-executable walkthrough—including normal-traffic capture, the probe plan, candidate review, activation, and a protected request check—follow [the Defense Engine guide](defense-engine/README.md#try-a-second-different-windows-executable). The runtime shim has a separate [usage guide](runtime-shim/README.md).

## Prototype limits

- The Defense Engine only supports newline-delimited UTF-8 text over TCP, with one request per client connection and a backend that closes after responding. It is not an HTTP reverse proxy, binary-protocol parser, UDP proxy, or general network gateway.
- The model detects deviation from observed request behavior. It does not inspect machine code, prove a vulnerability, or independently identify zero-days.
- Specific vulnerability rules currently depend on a human-authored probe plan or existing rule. Probe markers are evidence for review, not proof of complete coverage.
- There is no transparent interception of every service. Traffic must be routed through the proxy; direct backend access bypasses it.
- The runtime shim uses `LD_PRELOAD` and covers selected Linux libc calls. It is not a complete Windows API compatibility layer or a complete process sandbox. Testing showed that it did not stop the demo Windows service’s `_popen` command execution under Wine.
- The Docker Compose file and seccomp profile are experimental and have not been verified as a security boundary. The seccomp profile denies a short syscall list and allows other syscalls by default.
- The development TLS certificate is self-signed. The management API has no authentication; bind it to localhost in demonstrations.
- Profile labels mentioning NIS2, MDR, or IEC 62443 are demo metadata only. NeutronCore has not been assessed or certified against those standards.
- This project has not been tested with real medical or industrial equipment. The demo services are intentionally vulnerable and are for isolated lab use only.

## License

See [LICENSE](LICENSE). The repository uses the MIT License.
