# NeutronCore — Project Overview for Marketing

## Purpose of this brief

This document gives the marketing team a technically accurate starting point for a pitch and market research. It separates the product idea from the prototype that exists today. Treat market segments and use cases below as hypotheses to investigate, not as validated demand or product commitments.

## One-sentence description

**NeutronCore is a hackathon prototype exploring how a modern security gateway and lightweight runtime controls could add protections around legacy services without changing the legacy executable.**

The longer-term idea is to help organizations keep necessary older software operating while placing newer controls around its network exposure. The current prototype demonstrates only a narrow part of that idea.

## The problem hypothesis

Some organizations continue to operate software tied to older equipment or workflows. Replacing or modifying that software may be difficult, disruptive, or outside the organization's direct control. A security team may therefore want compensating controls around a service while it evaluates replacement, isolation, or other remediation options.

NeutronCore explores one possible approach: observe the service's ordinary network requests, test a small set of suspected unsafe behaviors, and put an inspectable proxy in front of the service to block selected requests while forwarding normal ones.

Whether this problem is urgent enough to support a product, which organizations own the budget, and how NeutronCore compares with existing controls remain market-research questions.

## What the prototype contains

The repository has three relevant components:

### 1. Defense Engine

An asynchronous TLS 1.3 proxy and a local management API for newline-delimited UTF-8 commands over TCP. It checks each request against configured virtual-patch rules and, when configured, a learned per-service behavior profile. Allowed requests are forwarded over plaintext TCP to the backend. Blocked requests receive a response from the proxy and are not forwarded.

### 2. Behavior profile and probe workflow

An operator can capture ordinary requests through the proxy, build a candidate behavior profile, and run bounded probes against an isolated backend. A service-specific probe plan can define a harmless health check, a test request, response markers, and a candidate rule. The operator reviews and activates the candidate.

The model is a scikit-learn IsolationForest combined with learned request-shape patterns. It is not generative AI, static code analysis, or autonomous vulnerability discovery. Probe plans and proposed rule patterns are supplied by people; the tool checks whether configured response evidence appears and whether a proposed rule conflicts with the captured normal requests.

### 3. Runtime Shim

A Linux `LD_PRELOAD` library used by the `neutron-run` launcher to interpose on selected Linux libc calls. For a Windows executable, the launcher uses the host's Wine installation. The shim can apply selected bind, connect, file-path, and child-process policies when calls pass through the wrapped functions.

The runtime shim and Defense Engine are separate prototype components. They are not currently joined by an installer or a universal orchestration layer.

## How the demonstrated workflow works

1. **Inventory:** The operator computes a binary hash and, for PE files, inspects architecture, subsystem, and imported APIs. This describes the file; it does not identify vulnerabilities.
2. **Capture:** The operator sends ordinary test commands through the proxy with request logging enabled. The capture contains raw request text and should use synthetic or approved lab traffic.
3. **Learn:** The profile builder requires at least 20 captured requests. It learns request shapes and trains an IsolationForest from a small set of payload features. Requests outside the observed shapes can be blocked even if they are legitimate but were not captured.
4. **Probe:** The operator runs a bounded probe plan directly against a private or loopback backend. The report records hashes and lengths rather than raw probe/response bodies. A configured marker can provide evidence that a specific test condition occurred.
5. **Review:** The tool proposes a rule from the probe plan when its evidence condition is met. It checks the rule against captured normal requests and reports training, holdout, and mutation results. These checks are a smoke test, not proof of security.
6. **Activate:** The operator explicitly approves the candidate and starts the proxy with its model, expected executable hash, and generated rules file.
7. **Verify:** The operator replays normal requests through the proxy and confirms that the tested request is blocked before reaching the backend.

The proxy cannot independently identify the executable behind a TCP port. The operator supplies the expected binary hash and must confirm it matches the backend actually being used. Traffic sent directly to the backend bypasses the proxy.

## What has been demonstrated

The repository contains intentionally vulnerable medical telemetry, PLC, and inventory demo services. Two distinct non-medical services, each with its own command set but using the same newline-delimited TCP wire format, have been exercised through the service-specific probe workflow:

- **PLC demo:** Captured `STATUS` and `SET_VALVE` requests; a lab `echo` probe confirmed the `EXEC_DIAG:` command route; the candidate proposed a rule for that route. Normal requests passed and the diagnostic route was blocked through the active proxy.
- **Inventory demo:** Confirmed the deliberately vulnerable `MAINT:` route with a fixed `echo` marker; captured 32 normal requests across `HEALTH`, `LIST_BINS`, and `GET_BIN:<id>`; built a candidate with zero rejected training/holdout requests and zero false positives against that capture; normal requests passed and `MAINT:` was blocked through the active proxy.

These demonstrations show that the workflow can be configured for more than one newline-delimited text service. They do not establish that the tool can discover unknown vulnerabilities or protect arbitrary programs.

## Intended direction

The project idea is to make legacy services easier to surround with modern network controls, learn their observed behavior, and provide a practical way to test and apply narrow protective rules without editing the legacy executable.

For a hackathon pitch, the strongest current story is a **guided workflow for a narrow class of legacy TCP service**:

- keep the demo executable unchanged;
- capture ordinary requests;
- test a suspected issue in an isolated lab;
- propose a request-level rule;
- preserve the captured normal workflows while blocking the tested route at the proxy.

Position this as an early prototype and a direction for further development, not as an out-of-the-box platform for arbitrary Windows software.

## Current boundaries to disclose

- The Defense Engine supports newline-delimited UTF-8 TCP commands, one request per client connection, and a backend that closes after responding. It is not a generic HTTP, binary-protocol, UDP, or session-aware proxy.
- Vulnerability-specific probing requires an operator-authored plan. The AI component learns deviations from observed traffic; it does not inspect executable code or independently discover vulnerabilities.
- The learned request shapes are strict. Uncaptured legitimate workflows may be blocked.
- The proxy is not transparent. Clients must use it, and backend access must be controlled separately to prevent bypass.
- TLS is provided only on the client-to-proxy leg. The backend connection is plaintext. The development certificate is self-signed, and the management API has no authentication.
- The runtime shim covers selected Linux libc functions. It is not a full Windows compatibility runtime or proven isolation boundary. Testing found that its child-process rules did not stop the demo Windows `_popen` path under Wine.
- The Docker Compose/seccomp setup is experimental and has not been validated as a complete sandbox.
- The dashboard is not present in the repository. No production deployment, customer pilot, certification, or market validation is claimed here.

## Pitch-safe language

### Supported statements

- “NeutronCore is a hackathon prototype for placing a TLS proxy and reviewed request rules in front of selected legacy TCP services.”
- “The prototype can learn request shapes from captured normal traffic and test operator-defined probes against isolated demo services.”
- “In our inventory demo, a probe confirmed the deliberately vulnerable maintenance route, the candidate rule had zero false positives against the captured normal commands, and the proxy blocked the test request.”
- “The longer-term goal is to explore practical compensating controls for legacy software that is difficult to change.”

### Statements not supported by current evidence

- “Protects any `.exe` automatically.”
- “AI scans legacy binaries and finds zero-days.”
- “Provides a complete sandbox or prevents all command execution.”
- “Modernizes every service or protocol without integration work.”
- “Meets NIS2, MDR, IEC 62443, or other compliance requirements.”
- “Production-ready,” “zero downtime,” or “guaranteed protection.”

## Market-analysis questions to investigate

Use interviews and independent research to test these hypotheses:

1. **Who feels the problem most?** Investigate operators of specialized equipment, systems integrators, hospitals, manufacturers, and other organizations with long-lived software. Determine which segments actually have exposed legacy services and urgent constraints.
2. **Who owns the decision and budget?** Identify whether responsibility sits with IT security, OT security, clinical engineering, plant engineering, a vendor, or a systems integrator. Learn who can approve network changes and pilots.
3. **What is the real deployment unit?** Determine whether customers need a per-service proxy, a small appliance, a VM, a container, or integration into an existing network-security product.
4. **What protocols and environments matter first?** Interview users about TCP protocols, HTTP, proprietary binary protocols, Windows versions, Wine versus native Windows, and required latency/availability.
5. **What alternatives are already used?** Compare the problem with network segmentation, firewalls, jump hosts, reverse proxies, vendor support, application replacement, and existing OT/medical security offerings. Research capabilities and costs rather than assuming a gap.
6. **What evidence earns trust?** Ask what false-positive rate, recovery behavior, audit trail, rule review, change-control process, and independent testing would be required before a pilot.
7. **What claims require legal or compliance review?** Research applicable sectors, purchasing rules, and standards for each target geography. Do not infer compliance from the labels in demo profile files.
8. **What does a pilot need to prove?** Define success measures such as setup time, percentage of valid workflows preserved, tested issue coverage, blocked requests, direct-backend exposure, latency, and operator effort.

Market size, customer demand, pricing, regulatory applicability, and competitive positioning have not been established by this prototype. Validate them before using them in a pitch or business case.

## Project links

- [Repository overview and technical boundaries](README.md)
- [Defense Engine: detailed flow and demo instructions](defense-engine/README.md)
- [Runtime Shim: launcher and interposition details](runtime-shim/README.md)
- [Inventory service probe plan](defense-engine/probe_plans/inventory_maintenance.example.json)
