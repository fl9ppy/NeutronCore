"""Async TLS 1.3 to plaintext TCP compatibility proxy.

The legacy protocol is treated as newline-delimited UTF-8 commands, matching
the PING / GET_SCAN commands used by the demo backend.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import ssl
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Awaitable, Callable

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

logger = logging.getLogger(__name__)
EventSink = Callable[[dict], Awaitable[None]]


def ensure_dev_certificate(cert_path: Path, key_path: Path) -> None:
    if cert_path.exists() and key_path.exists():
        return
    cert_path.parent.mkdir(parents=True, exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName([
                x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                x509.IPAddress(ipaddress.ip_address("::1")),
            ]), critical=False).add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


class DefenseProxy:
    def __init__(self, patcher, detector, emit_event: EventSink, state: dict) -> None:
        self.patcher = patcher
        self.detector = detector
        self.emit_event = emit_event
        self.state = state
        self.host = os.getenv("PROXY_HOST", "0.0.0.0")
        self.port = int(os.getenv("PROXY_PORT", "8443"))
        self.target_host = os.getenv("TARGET_HOST", "127.0.0.1")
        self.target_port = int(os.getenv("TARGET_PORT", "9000"))
        base = Path(__file__).parent
        self.cert_path = Path(os.getenv("TLS_CERT", str(base / "dev-cert.pem")))
        self.key_path = Path(os.getenv("TLS_KEY", str(base / "dev-key.pem")))
        self.server: asyncio.AbstractServer | None = None

    async def start(self) -> None:
        ensure_dev_certificate(self.cert_path, self.key_path)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(str(self.cert_path), str(self.key_path))
        self.server = await asyncio.start_server(self._handle, self.host, self.port, ssl=context)
        logger.info("TLS 1.3 proxy listening on %s:%s -> %s:%s", self.host, self.port,
                    self.target_host, self.target_port)

    async def close(self) -> None:
        if self.server:
            self.server.close()
            await self.server.wait_closed()

    async def _event(self, payload: str, action: str, layer: str, severity: str,
                     cve_id: str | None, ai_score: float, details: str) -> None:
        self.state["blocked_count" if action == "BLOCKED" else "allowed_count"] += 1
        if layer == "ai_anomaly" and action == "BLOCKED":
            self.state["ai_flagged_count"] += 1
        await self.emit_event({
            "timestamp": datetime.now(timezone.utc).isoformat(), "layer": layer,
            "severity": severity, "cve_id": cve_id, "ai_score": round(ai_score, 4),
            "action": action, "payload_preview": payload[:160], "details": details,
        })

    def _record_learning_sample(self, payload: str) -> None:
        """Append explicitly opted-in, allowed traffic for offline profile training."""
        sample_path = os.getenv("PROFILE_LEARN_LOG")
        if not sample_path:
            return
        path = Path(sample_path)
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "payload": payload,
        }
        flags = os.O_APPEND | os.O_CREAT | os.O_WRONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(path, flags, 0o600)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as stream:
            stream.write(json.dumps(record, ensure_ascii=False) + "\n")

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while line := await reader.readline():
                raw = line.rstrip(b"\r\n")
                try:
                    payload = raw.decode("utf-8", errors="replace")
                except Exception:
                    payload = repr(raw)
                rule = self.patcher.inspect(payload) if self.state["virtual_patch"] else None
                score = self.detector.score(payload) if self.state["ai_anomaly"] else 0.0
                anomalous = self.detector.is_anomalous(payload, score) if self.state["ai_anomaly"] else False
                if rule:
                    await self._event(payload, "BLOCKED", "virtual_patch", "high", rule.get("cve_id"),
                                      score, str(rule.get("description", "Blocked by virtual patch rule")))
                    writer.write(b"BLOCKED: virtual patch rule\n")
                    await writer.drain()
                    break
                if anomalous:
                    await self._event(payload, "BLOCKED", "ai_anomaly", "high", None, score,
                                      "Payload deviates from the learned medical command baseline")
                    writer.write(b"BLOCKED: anomalous payload\n")
                    await writer.drain()
                    break
                try:
                    upstream_reader, upstream_writer = await asyncio.wait_for(
                        asyncio.open_connection(self.target_host, self.target_port), timeout=3.0)
                    upstream_writer.write(line)
                    await upstream_writer.drain()
                    # The bundled legacy target closes after one command. Read
                    # through EOF so multi-line command output is preserved.
                    response = await asyncio.wait_for(upstream_reader.read(65536), timeout=5.0)
                    writer.write(response or b"\n")
                    await writer.drain()
                    upstream_writer.close()
                    await upstream_writer.wait_closed()
                    self._record_learning_sample(payload)
                    await self._event(payload, "ALLOWED", "proxy", "info", None, score,
                                      "Forwarded to legacy service")
                    break
                except (OSError, asyncio.TimeoutError) as exc:
                    writer.write(b"ERROR: legacy service unavailable\n")
                    await writer.drain()
                    await self._event(payload, "BLOCKED", "proxy", "warning", None, score,
                                      f"Legacy service unavailable: {exc}")
                    break
        except (ConnectionError, asyncio.IncompleteReadError, ssl.SSLError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, ssl.SSLError):
                pass
