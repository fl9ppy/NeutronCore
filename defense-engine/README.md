# Defense Engine

The Defense Engine is the network-facing part of the NeutronCore hackathon prototype. It is an asynchronous TLS 1.3 proxy and a small management API for newline-delimited UTF-8 TCP services.

It can learn a service's observed request patterns and enforce reviewed virtual-patch rules. It does **not** scan arbitrary executable code, independently discover general vulnerabilities, or protect traffic that bypasses the proxy.

## Supported traffic

The current proxy handles this exchange:

1. A client opens a TLS 1.3 connection to the proxy.
2. The client sends one UTF-8 command terminated by a newline.
3. The proxy checks the command against enabled virtual-patch rules and the enabled behavior detector.
4. If allowed, the proxy opens a plaintext TCP connection to the configured backend, sends the same line, and reads the backend response until the backend closes its connection.
5. The proxy returns the response and closes the client connection. A blocked request gets a `BLOCKED` response and is not forwarded.

This is not a generic reverse proxy. It expects one request per connection and a backend that replies and closes. It does not parse HTTP, binary protocols, UDP, or multi-step session state.

```text
TLS 1.3 client
     │ one line per connection
     ▼
Defense Engine ── rules ── behavior profile
     │ allowed request: plaintext TCP
     ▼
Legacy backend
```

TLS protects the client-to-proxy leg. The proxy-to-backend leg is plaintext. Run the backend on a private interface and ensure clients cannot bypass the proxy; this application does not enforce backend firewall rules.

## Components and request decisions

### TLS proxy

`proxy.py` hosts the TLS 1.3 listener and forwards allowed commands. Defaults are `PROXY_HOST=0.0.0.0`, `PROXY_PORT=8443`, `TARGET_HOST=127.0.0.1`, and `TARGET_PORT=9000`. For local demonstrations, set `PROXY_HOST=127.0.0.1` explicitly.

The proxy generates a self-signed development certificate if the configured certificate/key files do not exist. Set `TLS_CERT` and `TLS_KEY` to choose their paths. The included demo clients disable certificate verification; that is only suitable for a local lab.

### Virtual patcher

`virtual_patcher.py` checks each command against JSON rules. A rule can impose a UTF-8 byte limit, match a regular expression, or exempt configured prefixes. The default `rules.json` contains medical-demo rules. For a service-specific profile, set `VIRTUAL_PATCH_RULES` to the `.rules.json` file produced at activation. Rules reload when the file's modification time changes.

The `/api/patches/push` endpoint can add or replace a rule while the process runs. The API has no authentication; bind it to localhost and do not expose it to an untrusted network.

### Behavior detector and profile builder

Without `ANOMALY_PROFILE`, `anomaly_ai.py` uses a synthetic medical-command baseline (`PING` and `GET_SCAN:<digits>`). That default is for the medical demo, not arbitrary services.

The AI component is a scikit-learn IsolationForest. It is not generative AI and does not analyze executable code. For a learned service profile, the builder:

1. Requires at least 20 requests from an opt-in proxy capture. An operator must decide that the captured traffic is normal before using it as training data; the program cannot make that determination.
2. Creates a deterministic 80/20 train/holdout split.
3. Learns exact request shapes from training requests, generalizing decimal digit runs to `\d+` while keeping other syntax literal.
4. Trains an IsolationForest on five payload features: byte length, Shannon entropy, non-alphanumeric ratio, digit ratio, and uppercase ratio.
5. Sets a score threshold from the training scores and writes a candidate JSON profile plus a local `.joblib` model artifact.

At runtime, a request is anomalous if it matches no learned shape **or** its model score is above the threshold. In practice, the learned shapes act as a strict allowlist. A valid feature omitted from the training traffic can be blocked. The model detects deviation from captured behavior; it does not identify a vulnerability in machine code.

The active model checks the configured `ANOMALY_BINARY_SHA256` against the hash in the profile and checks the local model-artifact hash. The proxy cannot independently determine which executable is listening behind `TARGET_HOST:TARGET_PORT`; the operator must confirm that the configured hash belongs to that backend.

### Black-box probe and service plans

`blackbox_probe.py` sends requests directly to the backend, not through the TLS proxy. It requires `--confirm-isolated-lab` and refuses targets that resolve outside loopback, private, or link-local addresses. The generic campaign sends bounded length and malformed-input probes. It sends delimiter variants for the medical command format when the normal sample log includes a `GET_SCAN:` command.

Different services need different commands. A JSON probe plan defines:

- a health-check command and expected response substring;
- up to 64 single-line probe requests, each no longer than 4096 bytes;
- one or more response markers that count as positive evidence;
- an optional candidate virtual-patch rule, proposed only if its marker is observed (or if `trigger_on_health_failure` is explicitly enabled).

The probe checks health before and after each request and stops when the service becomes unhealthy. It can still crash or alter the backend; use it only against an isolated test instance. The report stores payload hashes, lengths, marker matches, target details, and binary/sample hashes, not raw request or response content. Findings depend on the marker and plan supplied by the operator. They are evidence for review, not a proof of complete vulnerability coverage.

For example, the PLC and inventory plans send a lab `echo` command to an intentionally vulnerable demo route. The response marker confirms command execution in those test programs. The plan supplies the candidate route rule; the AI does not invent the vulnerability or the rule.

## Install and start

From the repository root, create a Python environment and install the listed dependencies:

```bash
python3 -m venv .venv
.venv/bin/pip install -r defense-engine/requirements.txt
make -C demo-target
```

The demo executables are Windows PE files built with MinGW. Run them on Linux with Wine. Wine is not installed or managed by the Defense Engine.

### Quick medical-demo smoke check

Terminal 1, start the medical backend on loopback:

```bash
cd demo-target
LEGACY_BIND_HOST=127.0.0.1 LEGACY_PORT=9000 \
WINEPREFIX=/tmp/neutroncore-med wine ./legacy_med_server.exe
```

Terminal 2, start the proxy and API on loopback. Certificate files go under `/tmp` for this example:

```bash
cd defense-engine
PROXY_HOST=127.0.0.1 TARGET_HOST=127.0.0.1 TARGET_PORT=9000 \
TLS_CERT=/tmp/neutroncore-med-cert.pem TLS_KEY=/tmp/neutroncore-med-key.pem \
../.venv/bin/python -m uvicorn main:app --host 127.0.0.1 --port 8000
```

From a third terminal at the repository root, send normal requests and the demo's fixed exploit checks through TLS:

```bash
python3 demo-target/normal_client.py --port 8443
python3 demo-target/exploit.py --port 8443 --mode overflow
python3 demo-target/exploit.py --port 8443 --mode rce
```

The default detector and `rules.json` are tuned for this medical demo. This quick check does not create a service-specific learned profile.

## Learn, probe, review, and activate a service profile

The inventory demo is the complete, repeatable example. It uses a distinct Windows executable and command protocol. The same flow applies to another newline-delimited service when the operator supplies appropriate normal traffic and a probe plan.

### 1. Build and start the backend

```bash
make -C demo-target legacy_inventory_server.exe
```

Terminal 1:

```bash
cd demo-target
INVENTORY_BIND_IP=127.0.0.1 INVENTORY_PORT=19604 \
WINEPREFIX=/tmp/neutroncore-inventory wine ./legacy_inventory_server.exe
```

The service's ordinary commands are `HEALTH`, `LIST_BINS`, and `GET_BIN:<id>`. Its intentionally unsafe `MAINT:<cmd>` route passes unauthenticated input to the command shell. This binary is a lab target, not a real inventory product.

### 2. Capture ordinary traffic through the proxy

Terminal 2:

```bash
cd defense-engine
PROFILE_LEARN_LOG=/tmp/inventory-normal.jsonl \
PROXY_HOST=127.0.0.1 TARGET_HOST=127.0.0.1 TARGET_PORT=19604 \
TLS_CERT=/tmp/neutroncore-inventory-cert.pem \
TLS_KEY=/tmp/neutroncore-inventory-key.pem \
../.venv/bin/python -m uvicorn main:app --host 127.0.0.1 --port 8000
```

From a third terminal, enter `defense-engine`, disable the demo detector only while capturing this isolated baseline, then send at least 20 ordinary requests:

```bash
cd defense-engine
curl -s -X POST http://127.0.0.1:8000/api/shield/toggle \
  -H 'Content-Type: application/json' -d '{"layer":"all","enabled":false}'
python3 ../demo-target/inventory_client.py --port 8443 --count 32
```

`PROFILE_LEARN_LOG` is opt-in. The proxy records each successfully forwarded request's raw text in JSONL with user-only file permissions. Do not capture real medical, customer, or production data. Stop the proxy after capture and restore inspection by restarting it with the active profile later.

### 3. Run the target-specific probe

Run the probe against the isolated plaintext backend. The example sends `echo NEUTRON_INVENTORY_RCE`, which executes if the vulnerable route works:

```bash
cd defense-engine
../.venv/bin/python blackbox_probe.py --confirm-isolated-lab \
  --host 127.0.0.1 --port 19604 \
  --binary ../demo-target/legacy_inventory_server.exe \
  --samples /tmp/inventory-normal.jsonl \
  --probe-plan probe_plans/inventory_maintenance.example.json \
  --output /tmp/inventory-probe-report.json
```

Only run this plan against the local demo. The plan proposes `^MAINT:` only if the expected marker is returned. A different executable needs a plan appropriate to its protocol and a harmless test appropriate to the isolated target.

### 4. Build and review the candidate

```bash
../.venv/bin/python profile_builder.py \
  --binary ../demo-target/legacy_inventory_server.exe \
  --samples /tmp/inventory-normal.jsonl --profile-id inventory_test \
  --probe-report /tmp/inventory-probe-report.json \
  --output profiles/candidates/inventory_test.candidate.json
```

The probe report must match both the executable hash and the sample-log hash. Review the candidate's `binary`, `behavior.allowed_patterns`, `proposed_virtual_patch_rules`, `probe_evidence`, and `validation` fields. The builder checks that captured training and held-out examples pass, checks proposed rules against the normal sample log, and checks four synthetic mutations. These checks are a smoke test, not a penetration test. The candidate stays inactive.

Activation requires an explicit operator approval and refuses candidates with rejected training/holdout requests, virtual-rule false positives, a missing or changed model artifact, or failed mutation checks:

```bash
../.venv/bin/python profile_builder.py \
  --activate profiles/candidates/inventory_test.candidate.json --approve
```

Activation creates `inventory_test.candidate.active.json` and its sibling `inventory_test.candidate.active.rules.json`. The model artifact built with the candidate is named `inventory_test.candidate.joblib`; keep all three files together.

### 5. Start with the active profile and verify

Stop the learning-mode proxy and start it again with the matching executable hash and rules file:

```bash
ANOMALY_PROFILE=profiles/candidates/inventory_test.candidate.active.json \
ANOMALY_BINARY_SHA256="$(sha256sum ../demo-target/legacy_inventory_server.exe | cut -d' ' -f1)" \
VIRTUAL_PATCH_RULES=profiles/candidates/inventory_test.candidate.active.rules.json \
PROXY_HOST=127.0.0.1 TARGET_HOST=127.0.0.1 TARGET_PORT=19604 \
TLS_CERT=/tmp/neutroncore-inventory-cert.pem \
TLS_KEY=/tmp/neutroncore-inventory-key.pem \
../.venv/bin/python -m uvicorn main:app --host 127.0.0.1 --port 8000
```

Then send ordinary traffic and the fixed lab probe through the TLS proxy:

```bash
python3 ../demo-target/inventory_client.py --port 8443 --count 8
python3 ../demo-target/inventory_exploit.py --port 8443
```

Expected result: the learned commands reach the backend; the `MAINT:` request receives `BLOCKED: virtual patch rule` before the backend executes it. During development, this exact flow was verified with 32 normal samples, zero candidate false positives, and the active rule. It demonstrates this service/protocol and this plan, not automatic detection for arbitrary executables.

## API

The management API and TLS proxy run in the same process:

- `GET /api/status`: current toggles, selected anomaly profile ID, rule count, traffic counters, and uptime. Its `sandbox` field is a static demo value; it does not prove process or container isolation.
- `POST /api/shield/toggle` with `{"layer":"virtual_patch","enabled":false}`, `{"layer":"ai_anomaly","enabled":false}`, or `{"layer":"all","enabled":false}`.
- `POST /api/patches/push` with `cve_id`, `description`, and optional `max_length`, `blocked_regex`, and `allowed_prefixes`.
- `WS /ws/events`: allowed, blocked, and control events.

The API has no authentication. Keep it bound to `127.0.0.1` in development. CORS settings are not authentication or access control.

## Configuration reference

| Variable | Default | Purpose |
|---|---|---|
| `PROXY_HOST` | `0.0.0.0` | TLS listener address; use `127.0.0.1` for local tests |
| `PROXY_PORT` | `8443` | TLS proxy port |
| `TARGET_HOST` | `127.0.0.1` | Plaintext TCP backend host |
| `TARGET_PORT` | `9000` | Plaintext TCP backend port |
| `TLS_CERT`, `TLS_KEY` | `defense-engine/dev-cert.pem`, `dev-key.pem` | TLS certificate and private key paths |
| `PROFILE_LEARN_LOG` | unset | Opt-in raw request capture path |
| `ANOMALY_PROFILE` | unset | Active per-service profile JSON |
| `ANOMALY_BINARY_SHA256` | unset | Operator-supplied hash required by an active profile |
| `VIRTUAL_PATCH_RULES` | `rules.json` | Rules JSON to load and hot-reload |

## Known limitations and safe-use notes

- The proxy is not transparent. Configure clients to use it and restrict backend access separately; direct backend connections bypass it.
- The management API and `/api/patches/push` have no authentication. Do not bind the API to a public or untrusted interface.
- The default development certificate is self-signed. Demo clients disable verification; this is not a production certificate setup.
- The backend leg is plaintext. The proxy does not encrypt or authenticate that connection.
- Learning records raw command text. Use synthetic or approved lab traffic only.
- The behavior detector can block valid commands that were not captured and may generalize decimal fields too broadly. Replay real workflows and inspect false positives before use.
- Probe plans may execute commands, crash a process, or alter state. The private-address check and confirmation flag reduce accidental exposure but do not make an unsafe plan harmless.
- Rules can be bypassed if their regex or route scope is incomplete. A marker from one probe is not proof of full vulnerability coverage.
- The runtime shim, Docker configuration, and Defense Engine are not an evaluated security boundary. Do not use this prototype to protect real medical or industrial systems.
- There is no dashboard implementation in this repository. Dashboard integration is deferred.

## Existing workflow checks

Run the included local profile workflow checks from the repository root:

```bash
PYTHONPATH=defense-engine .venv/bin/python -m unittest discover -s defense-engine/tests -v
```

The demo-target source files intentionally contain vulnerabilities. Use them only on an isolated local test system.
