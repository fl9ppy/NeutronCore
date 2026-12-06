#!/usr/bin/env python3
"""Send the same harmless command-injection proof to either demo endpoint."""

import argparse
from urllib.error import HTTPError, URLError
from urllib.request import urlopen


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://127.0.0.1:18080")
    args = parser.parse_args()
    url = args.url.rstrip("/") + "/run?cmd=echo%20HELLO%20%26%20echo%20NEUTRON_RCE_PROOF"
    try:
        with urlopen(url, timeout=4) as response:
            body = response.read().decode("utf-8", "replace")
            print(f"HTTP {response.status}\n{body}")
            print("[VULNERABLE] command marker returned" if "NEUTRON_RCE_PROOF" in body
                  else "[INCONCLUSIVE] marker not returned")
    except HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        print(f"HTTP {exc.code}\n{body}")
        if exc.code == 403 and "Blocked by NeutronCore" in body:
            print("[BLOCKED] request stopped before reaching the legacy service")
        else:
            print("[HTTP ERROR]")
    except URLError as exc:
        print(f"[ERROR] {exc.reason}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
