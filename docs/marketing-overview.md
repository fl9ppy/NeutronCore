# NeutronCore — Marketing Overview

## Purpose

This brief describes the current NeutronCore hackathon prototype and gives the marketing team pitch-safe language. Keep demonstrated capabilities separate from the longer-term product idea. Market need, customer demand, pricing, and regulatory fit are hypotheses to research, not validated claims.

## One-sentence description

**NeutronCore is an AI-assisted HTTP protection prototype that analyzes a legacy service binary, tests it in an isolated lab, and builds an evidence-checked request profile for a reverse proxy—without patching the executable.**

## The problem we are exploring

Some organizations depend on older software that is difficult to replace or modify. If that software exposes a network service, teams may want a way to test suspected weaknesses and put request-level controls in front of it while they evaluate longer-term remediation.

NeutronCore demonstrates one possible workflow: inspect a binary for clues, probe its HTTP service with bounded tests, confirm a behavior using a unique canary or echo marker, then place a proxy in front of the service with a profile generated from that evidence.

## What the prototype does today

The operator launches a service through one command:

```bash
neutron ./service
neutron wine ./service.exe
```

NeutronCore then:

1. **Inventories the executable.** It records a SHA-256 hash and extracts static clues such as imports, strings, route-like text, and limited disassembly hints. This is triage, not full reverse engineering.
2. **Plans bounded HTTP probes.** A local Ollama model proposes a small plan using unique markers, a temporary canary file, or a harmless echo command. Static route clues constrain file probes. Neutron validates and, when needed, repairs or completes the plan from those clues.
3. **Runs the service in Docker.** The target runs as an unprivileged user in a container. Its backend port is internal; the host reaches the service through Neutron’s proxy.
4. **Checks observed evidence.** The probe harness sends requests only to the loopback backend. A vulnerability is considered confirmed only when a probe returns the unique canary or echo nonce.
5. **Builds and validates a profile.** The AI proposes request-matching rules. Neutron checks the cited probe and control requests and tests safe mutations to catch rules that only match a random probe name or nonce. If it cannot validate a blocking rule, it refuses to expose the service.
6. **Proxies traffic.** The proxy blocks requests matching the active profile and forwards other tested HTTP requests to the container service. Profiles are associated with the executable hash and saved under `.neutron/<binary-sha256>/`.

The local model is accessed through Ollama. The demo currently uses plaintext HTTP, with a default proxy at `127.0.0.1:8080` and an internal backend at `127.0.0.1:18080` inside the container.

## What we have demonstrated

The repository includes three intentionally vulnerable HTTP lab services:

- **Windows command-injection service (`vulnerable_http.exe`):** launched under Wine. The harmless command proof is blocked through Neutron with HTTP 403; the health request returns HTTP 200.
- **Windows LFI service (`vulnerable_lfi.exe`):** launched under Wine. Health and normal file access return HTTP 200; the tested `../private.txt` traversal returns HTTP 403.
- **Linux LFI service (`vulnerable_lfi_linux`):** launched as an ELF binary. Health and normal file access return HTTP 200; the tested traversal returns HTTP 403.

These are controlled demonstrations against deliberately vulnerable examples. They show that the workflow can produce a validated profile and block the specific tested behavior for these services. They do not prove coverage of arbitrary binaries or vulnerability classes.

## Suggested live demo

Use the Windows command-injection service for the shortest story:

1. Start it through Neutron: `neutron wine ./vulnerable_http.exe`.
2. Wait for `protected endpoint http://0.0.0.0:8080`.
3. Send the harmless proof request: `python3 attack.py --url http://127.0.0.1:8080`.
4. Show the result: the health check works, while the proof request receives HTTP 403.
5. Point to the generated profile and probe report under `.neutron/<binary-sha256>/` to show that the rule came from observed evidence.

The optional live dashboard at `http://127.0.0.1:8765` can show the profile state and live allow/block decisions during the demo. Query values and request bodies are not shown.

For an LFI demo, use `curl --path-as-is -i 'http://127.0.0.1:8080/view?file=../private.txt'`; the expected protected response is HTTP 403.

## Positioning and pitch-safe language

### Supported statements

- “NeutronCore explores evidence-backed virtual patching for selected legacy HTTP services.”
- “The prototype uses local AI to help plan probes and review candidate request filters; deterministic validation checks that a confirmed probe is blocked and cited controls are spared.”
- “In our three lab demos, NeutronCore confirmed the tested behavior, kept health or normal file requests working, and blocked the matching proof request.”
- “The wrapper does not patch the executable; it runs the service in a container and places a reverse proxy in front of it.”
- “The longer-term goal is to make it easier to apply and verify compensating controls around software that is hard to change.”

### Claims the demo does not support

- Protection for any arbitrary `.exe`, Linux binary, protocol, or vulnerability.
- Autonomous deep reverse engineering, data-flow analysis, or zero-day discovery.
- Guaranteed protection whenever AI identifies a possible vulnerability.
- A complete or independently validated security sandbox.
- TLS termination or protocol translation in the current HTTP demo.
- A dashboard, centralized fleet management, hot updates, or production operations.
- Regulatory compliance, preserved medical certification, customer pilots, or proven market demand.
- “Zero downtime,” guaranteed compatibility, or a quantified reduction in risk.

## Current boundaries

- Current managed mode targets plaintext HTTP services on loopback. It is not a general TCP, UDP, HTTPS, WebSocket, HTTP/2, or proprietary-protocol proxy.
- Probe planning is bounded and AI-assisted. Static analysis provides clues; it does not establish a vulnerability by itself. A plan can miss a flaw or fail validation.
- A profile only covers behavior supported by the probes and checks that ran. A successful demo does not guarantee that related exploit variants are blocked.
- If no blocking rule passes evidence validation, Neutron fails closed and does not expose the service.
- Docker provides process and network separation for this prototype, but the setup is not presented as a complete sandbox. Outbound container access and host configuration require further hardening.
- The local Ollama model and Docker are prerequisites. Model quality, hardware, and probe quality affect results.
- The original service is not patched, but clients must use the proxy and direct backend access must be prevented separately to avoid bypass.

## Market questions to research

1. Which organizations actually operate exposed legacy HTTP services that are difficult to replace?
2. Who owns the security decision and budget: IT, OT, clinical engineering, a vendor, or a systems integrator?
3. What deployment form would fit real environments: per-service proxy, VM, appliance, or integration into existing controls?
4. Which protocols, operating systems, and service types should be supported first?
5. How does this compare with segmentation, firewalls, reverse proxies, vendor support, and replacement projects?
6. What false-positive testing, audit trail, approval process, rollback, and independent validation would buyers require?
7. What evidence would be needed before making sector-specific or compliance-related claims?

Do not include market-size, pricing, regulatory, or competitor claims in a pitch until they have been independently researched and sourced.

## Project reference

See the [repository README](../README.md) for setup, demo commands, generated artifacts, and technical limitations.
