# NeutronCore

**Zero-modification runtime security for legacy medical & industrial systems.**

> *Valve built **Proton** so legacy Windows games run safely on modern Linux. **NeutronCore** is a commercial compatibility runtime that lets obsolete medical and industrial control software run safely on modern networks—without touching a single byte of the certified binary.*

---

## The Problem
Critical infrastructure—especially hospitals and factories across Romania and the EU—relies on €300k–€2M+ equipment running End-of-Life OS stacks (Windows XP/7 Embedded, legacy Linux) that **cannot be patched** without breaking hardware drivers or voiding CE/EU MDR medical certifications, yet face strict **NIS2** compliance deadlines and ransomware threats.

## How NeutronCore Works (4-Layer Defense)
NeutronCore encapsulates unmodified legacy binaries inside a hardened, continuously updated runtime:

```text
[ Modern Network / Threats ]
        │  (TLS 1.3 + Attacks / Zero-Days)
        ▼
┌──────────────────────────────────────────────────────────┐
│  NeutronCore Runtime Compatibility Layer                 │
│  ├─ Layer 1 (Digital) : TLS 1.3 & Protocol Translation   │
│  ├─ Layer 2 (Digital) : Hot-Reloadable Virtual CVE Patch │
│  ├─ Layer 3 (AI)      : IsolationForest Anomaly Engine   │
│  └─ Layer 4 (Physical): Wine/seccomp Kernel Sandbox      │
└──────────────────────────────────────────────────────────┘
        │  (Sanitized Legacy Protocol ONLY)
        ▼
[ Untouched Legacy App (.exe) ]  ← 0 bytes modified
```

- **Digital Surface:** Upgrades legacy plaintext/TLS 1.0 traffic to modern TLS 1.3 and neutralizes known CVE payloads at runtime without restarts.
- **AI Surface:** Behavioral anomaly detection (`IsolationForest`) flags abnormal payload patterns and unknown zero-days in real time.
- **Physical Surface:** `seccomp-bpf` container isolation + API shimming protect physical clinical workflows and industrial machinery uptime.

---

## Repository Structure

```text
├── demo-target/       # Legacy Win32 medical & industrial servers + demo clients
├── runtime-shim/      # neutron-run translation engine, profiles, C shim & seccomp
├── defense-engine/    # FastAPI TLS 1.3 proxy, virtual CVE patcher & AI anomaly engine
└── dashboard/         # Enterprise React/Tailwind control plane & live threat feed
```

---

## Quick Start (Hackathon Demo)

### 1. Build & Start the Legacy Runtime + Defense Engine
```bash
# Terminal 1 - Build & launch legacy target inside NeutronCore Translation Engine
make -C demo-target && make -C runtime-shim
./runtime-shim/neutron-run --profile med_telemetry demo-target/legacy_med_server.exe
# (Or Docker: cd runtime-shim && docker compose up --build)

# Terminal 2 - Start Multi-Layer Defense Engine (Proxy :8443 + API :8000)
cd defense-engine
pip install -r requirements.txt
uvicorn main:app --host 0.0.0.0 --port 8000
```

### 2. Start the Control Plane Dashboard
```bash
# Terminal 3 - Launch Enterprise UI (:5173)
cd dashboard
npm install
npm run dev
```

### 3. Run the Live Demo
1. Toggle **Master Shield OFF** in the dashboard and run `python3 demo-target/exploit.py` -> exploit succeeds.
2. Toggle **Master Shield ON** -> normal medical requests (`normal_client.py`) pass over TLS 1.3; `exploit.py` is blocked in real time with **0 downtime** and **0 bytes modified** on the legacy binary.

The defense engine's management API is available at `http://localhost:8000`:

- `GET /api/status` reports layer states and traffic counters.
- `POST /api/shield/toggle` accepts `{"layer":"all","enabled":false}` to turn inspection off for the exploit comparison, and `{"layer":"all","enabled":true}` to restore it.
- `POST /api/patches/push` adds or replaces a rule and persists it in `defense-engine/rules.json` without restarting the proxy.
- `WS /ws/events` streams allowed, blocked, and patch update events to the dashboard.

The TLS proxy expects one newline-delimited command per connection and forwards it to the legacy service on port `9000`. For the local `neutron-run` flow above, defaults work as written. If the legacy service runs in Docker, set `TARGET_HOST` to its reachable service name and connect both containers to the same network; the runtime compose file keeps port `9000` private.

---

## License
**Proprietary — All Rights Reserved.**  
Built as a commercial B2B cybersecurity MVP for the *Multi-Layer Cyber Defense (Digital, AI & Physical Surfaces)* hackathon track. Unauthorized commercial distribution or open-source redistribution is prohibited.
