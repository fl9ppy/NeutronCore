# NeutronCore — How It Works (Plain-Language Overview)

This document explains the current NeutronCore demo for people who do not work in software or cybersecurity. For implementation details, see [the technical overview](technical-overview.md). For pitch positioning, see [the marketing overview](marketing-overview.md).

## The short version

Think of NeutronCore as a security checkpoint placed in front of an older web service. The service stays unmodified. NeutronCore looks for clues about how the service works, safely tests a few suspected problems, and builds a rule for the checkpoint only when a test provides convincing evidence. The checkpoint then blocks requests matching that rule and passes other requests through.

## What happens when we start a demo

1. **NeutronCore looks at the program.** It records a fingerprint of the executable and looks for clues such as network functions, file paths, and web routes. This is like reading labels and signs on a machine; it is not a complete understanding of the program.
2. **A local AI suggests test requests.** The AI runs on the team’s computer through Ollama. It can suggest a small number of harmless checks based on the clues NeutronCore found.
3. **The service starts in a container.** Docker runs a working copy of the demo service with limited privileges. The service’s private port is kept inside the container.
4. **NeutronCore tries the checks.** It uses a unique temporary marker. For a file-reading test, it creates a temporary “canary” file. For a command test, it uses a harmless command that prints a unique phrase. The test only counts as proof if the unique phrase comes back in the response.
5. **NeutronCore checks a proposed rule.** The AI suggests which requests to block. NeutronCore checks that the rule matches the proven test, does not match the ordinary control requests, and still works with safe variations such as a different filename. If it cannot validate a rule, it does not open the protected service.
6. **The proxy handles requests.** The demo listens at `http://127.0.0.1:8080`. It blocks requests matched by the active profile and forwards other requests to the service inside the container.

The live dashboard at `http://127.0.0.1:8765` shows analysis progress, profile status, and recent request decisions. It is read-only and masks query values.

## What the audience sees

The demo has three deliberately vulnerable services:

- A Windows command-injection example, run with Wine.
- A Windows file-traversal example, run with Wine.
- A Linux file-traversal example.

For each, the tested normal request works and returns HTTP 200. The matching test exploit sent through NeutronCore is blocked with HTTP 403. That shows the whole loop: inspect, test, build a profile, then block the proven request.

## What this does not mean

NeutronCore does not understand every program or find every weakness. The AI can miss a route, suggest an unhelpful test, or fail to prove a suspected issue. The demo supports a narrow kind of plaintext HTTP service; it is not a universal shield for arbitrary applications or network protocols. Passing one exploit test proves only that the tested request was blocked.

Docker limits how the demo service is run, but this prototype is not a fully validated security sandbox. Clients also have to use the proxy; a client that can contact a backend directly could bypass it. The team must prevent that in a real deployment.

## One-sentence explanation for a presentation

**“NeutronCore tests a legacy web service in a contained demo, builds a request-blocking rule only from a confirmed test, and places a proxy in front without changing the service executable.”**
