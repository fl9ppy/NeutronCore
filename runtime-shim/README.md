# NeutronCore Translation Engine (`neutron-run` + `libneutron_shim.so`)

**NeutronCore's Layer 4 Runtime Engine** is an automatic, Proton-style compatibility and containment runtime for unmodified legacy Win32 and Linux binaries.

## 3 Ways to Run Any Legacy Binary

### 1. Zero-Config Universal Mode (No Profile Needed)
Drop in **any** unknown `.exe` or Linux binary with zero hand-written JSON:
```bash
./runtime-shim/neutron-run ./any_legacy_app.exe
```
Automatically isolates all wildcard binds (`0.0.0.0` -> `127.0.0.1`), blocks outbound connections, blocks subshell spawning, denies sensitive host paths, and auto-virtualizes legacy `/opt`, `/srv`, `/data`, and `/var/log` writes into `/tmp/neutron_vfs/`.

### 2. Auto-Profiler Mode (`--learn`)
Let the engine watch an unknown binary during normal usage and **automatically generate its least-privilege profile**:
```bash
./runtime-shim/neutron-run --learn demo-target/legacy_plc_server.exe
# Use the app normally (e.g. run python3 demo-target/test_plc.py), then Ctrl+C.
# -> Automatically writes runtime-shim/profiles/legacy_plc_server.json
```
On the next run, `./runtime-shim/neutron-run demo-target/legacy_plc_server.exe` automatically discovers and applies that generated profile.

### 3. Explicit Profile Mode (`--profile`)
```bash
./runtime-shim/neutron-run --list-profiles
./runtime-shim/neutron-run --profile med_telemetry demo-target/legacy_med_server.exe
./runtime-shim/neutron-run --profile industrial_plc demo-target/legacy_plc_server.exe
```

## Unshielded Baseline (For Demo Comparison)
```bash
./runtime-shim/neutron-run --unshielded demo-target/legacy_med_server.exe
```

## Medical Target Demo

Build with MinGW so `legacy_med_server.exe` is a real Windows PE executable. A
`winegcc` wrapper is not a substitute for this artifact.

```bash
sudo apt-get update
sudo apt-get install -y mingw-w64 wine
make -C demo-target clean all
file demo-target/legacy_med_server.exe
```

In separate terminals, start the target and send ordinary or hostile traffic:

```bash
# Terminal 1: profile applies the runtime shim and binds the service to loopback.
./runtime-shim/neutron-run --profile med_telemetry demo-target/legacy_med_server.exe

# Terminal 2: valid requests should receive PONG and a scan result.
python3 demo-target/normal_client.py --host 127.0.0.1 --port 9000

# Terminal 3: directly exercise the intentionally vulnerable target.
python3 demo-target/exploit.py --host 127.0.0.1 --port 9000
```

For the shielded public-path demo, the defense proxy must forward TLS `:8443` to
this internal plaintext service on `127.0.0.1:9000`. From the host, use the
normal/exploit clients with `--port 8443`; the proxy and its Shield ON/OFF toggle
are Dev 2 components. This runtime compose file intentionally does not publish
port 9000 to the host.
