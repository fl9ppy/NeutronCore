# Runtime Shim

`neutron-run` is an experimental Linux launcher for inspecting or running a legacy program with a selected-call `LD_PRELOAD` shim. For a Windows `.exe`, it starts the system-installed Wine executable and places the shim in the Unix process environment used by Wine.

This is one part of the NeutronCore hackathon prototype. It is not a Proton-like implementation of the Windows API, does not translate arbitrary applications, and is not a complete sandbox. Service-level request filtering is handled by the separate [Defense Engine](../defense-engine/README.md), not by this shim.

## What the shim does

The compiled `libneutron_shim.so` interposes on selected Linux libc functions:

- `bind`: in normal profile mode, can rewrite a configured wildcard IPv4 bind (`0.0.0.0`) to `127.0.0.1`. It does not rewrite every bind, IPv6 wildcard binds, or every possible socket API. Learning mode records a bind but does not rewrite it.
- `connect`: can translate configured IPv4 addresses and reject selected non-loopback IPv4 destinations, plus non-loopback IPv6 destinations when outbound blocking is enabled. The policy is based on configured IPs; it is not a full egress firewall or DNS policy.
- `open`, `open64`, `openat`, and `fopen`: can deny configured path prefixes, translate configured legacy path prefixes, and optionally map observed paths under a few roots such as `/opt`, `/srv`, `/data`, and `/var/log` into a directory under `/tmp`.
- `execve` and `posix_spawn`: can reject a configured list of executable names.
- `recv`: logs requested and received byte counts when logging is enabled. It does not record payload contents.

These are Linux library interpositions. They only affect calls that pass through the wrapped functions in the process environment where `LD_PRELOAD` is loaded. They do not cover direct syscalls, every library/API, kernel behavior, or every Windows API call. In particular, testing showed that the shim did **not** prevent the demo Windows service's `_popen` command execution under Wine. Do not rely on its process-name rules as a complete command-execution boundary.

The runtime profile files may contain fields named `virtual_patches`, but `neutron-run` does not apply those payload rules. Use the Defense Engine's `VirtualPatcher` for network-command rules.

## Requirements and build

The launcher is Python 3 and expects a Linux host with GCC and `make`. Running a Windows executable also requires Wine on `PATH`. Inspecting PE metadata does not require MinGW; building the included demo PE files does.

```bash
make -C runtime-shim
make -C demo-target
```

The build produces `runtime-shim/libneutron_shim.so` and Windows PE demo files under `demo-target/`. The repository `.gitignore` excludes generated binaries.

## Inspect an executable

```bash
./runtime-shim/neutron-run --inspect demo-target/legacy_med_server.exe
./runtime-shim/neutron-run --inspect \
  --inspect-output /tmp/med-inventory.json \
  demo-target/legacy_med_server.exe
```

For a PE file, the inventory includes a SHA-256 hash, size, architecture, subsystem, section count, and imported DLLs/APIs. For an ELF file it reports basic file metadata and identifies the format; it does not parse ELF imports. PE import inspection is bounded and does not disassemble code. Dynamically loaded APIs may not appear in the import table. Inventory is not vulnerability detection and does not establish that a file is safe.

## Observe a program and create a runtime candidate

Learning mode runs the program with observation hooks. It can record selected bind addresses/ports, outbound IPv4 destinations, and paths opened under supported legacy roots. It does not learn application request content or infer vulnerability rules.

Use an isolated Wine prefix so stopping the learning session does not stop unrelated Wine programs in your normal prefix:

```bash
WINEPREFIX=/tmp/neutroncore-learn \
  ./runtime-shim/neutron-run --learn --profile inventory_observed \
  demo-target/legacy_inventory_server.exe
```

While it runs, exercise the service's legitimate workflows. Press Ctrl+C to stop and write the candidate. Or pass `--learn-seconds N` to end observation after N seconds. The candidate is written under `runtime-shim/profiles/candidates/` with `profile_status: candidate_requires_review`.

Review the candidate's binary hash, observed ports/IPs/paths, and warnings. Observed behavior can omit features that were not exercised. The learner turns these observations into configuration suggestions; it does not test whether those suggestions are safe or complete.

`--accept-candidate` is an explicit operator acknowledgement, not an automated security validation step. The launcher checks the candidate's binary hash before applying it, but it does not replay workflows or verify that the configured policy is safe.

## Run with a profile

Build the shim first. Then run a demo target through the current medical profile:

```bash
WINEPREFIX=/tmp/neutroncore-demo \
  ./runtime-shim/neutron-run --profile med_telemetry \
  demo-target/legacy_med_server.exe
```

For a candidate that has been reviewed manually, pass it explicitly and acknowledge that review:

```bash
WINEPREFIX=/tmp/neutroncore-demo \
  ./runtime-shim/neutron-run \
  --profile runtime-shim/profiles/candidates/med_candidate.candidate.json \
  --accept-candidate \
  demo-target/legacy_med_server.exe
```

Profile lookup works as follows:

1. `--profile PATH` loads the named file. A profile name may also resolve inside `runtime-shim/profiles/`.
2. With no explicit profile, `neutron-run` looks for `runtime-shim/profiles/<binary-name-without-.exe>.json`.
3. If no named profile exists, it creates conservative universal defaults in memory. Those defaults are not validated for the target application.

The launcher exports profile values as environment variables consumed by the C shim. Typical controls include configured loopback ports, IPv4 address translations, outbound IPv4/IPv6 restrictions, path deny prefixes, path maps, and blocked executable names. `--bind-all` disables the wildcard-to-loopback rewrite. `--unshielded` skips the shim and launches the program directly.

List bundled profile metadata with:

```bash
./runtime-shim/neutron-run --list-profiles
```

Bundled profiles are demo configurations. Their sector, operating-system, and compliance labels are descriptive placeholders, not compatibility guarantees or compliance assessments. `neutron-run` does not enforce their `virtual_patches` fields.

## Runtime observation logs

Optional shim events can be written as JSONL:

```bash
WINEPREFIX=/tmp/neutroncore-demo \
  ./runtime-shim/neutron-run --log-file /tmp/neutron-shim-events.jsonl \
  --profile med_telemetry demo-target/legacy_med_server.exe
```

The log can include paths, addresses, ports, process names, and syscall results. Treat it as operational data and review it before sharing. Learning logs are temporary and removed after candidate generation.

## Docker files

`Dockerfile`, `docker-compose.yml`, and `seccomp-profile.json` are experimental examples. The Compose file uses an internal Docker network, drops capabilities, sets a read-only root filesystem and temporary filesystems, enables `no-new-privileges`, and applies a seccomp deny list. That seccomp list has `SCMP_ACT_ALLOW` as its default and denies only the listed calls; it is not a complete sandbox policy. The Compose file starts only the runtime container and does not automatically connect or configure the Defense Engine.

Docker was unavailable during the local integration checks, so these container settings have not been verified as a security boundary. Do not treat them as production isolation.

## Verified behavior and known gaps

- A Wine test confirmed the shim can rewrite the medical demo's wildcard bind on port `9000` to loopback when the matching profile is applied.
- The shim's `_popen` block list did not stop the demo Windows command-execution path under Wine.
- Other wrapped calls, profiles, operating systems, and Docker controls have not received complete compatibility or security testing.
- The shim does not inspect application commands, learn vulnerability signatures, add TLS, or replace the Defense Engine proxy.

For the network proxy, behavior learning, black-box probes, and reviewed request rules, see the [Defense Engine guide](../defense-engine/README.md).
