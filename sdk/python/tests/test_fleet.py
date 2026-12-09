from __future__ import annotations

import base64
import json
import threading
import urllib.parse
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from pumice import (
    AsyncFleetClient,
    FleetClient,
    PreconditionError,
    SandboxNotFoundError,
    UnauthorizedError,
    WarmSpec,
)


class _MockState:
    def __init__(self, host_url: str) -> None:
        self.host_url = host_url
        self.calls: list[tuple[str, str, str]] = []
        self.release_count = 0
        self.files: dict[str, bytes] = {}


def _make_handler(state: _MockState) -> type[BaseHTTPRequestHandler]:
    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return None

        def _send_json(self, code: int, payload: Any) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_body(self) -> bytes:
            length = int(self.headers.get("Content-Length", "0") or "0")
            return self.rfile.read(length) if length > 0 else b""

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            auth = self.headers.get("Authorization", "")
            state.calls.append(("GET", parsed.path, auth))

            if parsed.path == "/v1/healthz":
                self._send_json(200, {"status": "ok", "service": "pumice-hub", "version": "0.5.0"})
                return
            if parsed.path == "/v1/fleet/status":
                if auth != "Bearer hub-secret":
                    self._send_json(
                        401, {"error": {"code": "UNAUTHENTICATED", "message": "bad token"}}
                    )
                    return
                self._send_json(
                    200,
                    {
                        "org_id": "default",
                        "total_hosts": 1,
                        "ready_hosts": 1,
                        "mem_total_mib": 32768,
                        "mem_available_mib": 28000,
                        "active_sandboxes": 1,
                        "active_leases": 1,
                        "warm_c0_count": 1,
                        "cache_key_count": 1,
                    },
                )
                return
            if parsed.path == "/v1/fleet/hosts":
                self._send_json(
                    200,
                    {
                        "hosts": [
                            {
                                "host_id": "host-a",
                                "org_id": "default",
                                "endpoint_url": state.host_url,
                                "state": "READY",
                                "arch": "x86_64",
                                "labels": {"tier": "trusted"},
                                "mem_total_mib": 32768,
                                "mem_available_mib": 28000,
                                "mem_reserve_mib": 1024,
                                "active_sandboxes": 0,
                                "max_sandboxes": 32,
                                "spare_pool_warm": 1,
                                "ficlone_supported": True,
                                "last_heartbeat_ms": 1733000000000,
                                "created_at_ms": 1733000000000,
                                "warm_c0_hashes": ["sha256:warm1"],
                                "cache_keys": ["cargo-main"],
                            }
                        ]
                    },
                )
                return
            if parsed.path == "/v1/fleet/hosts/missing":
                self._send_json(404, {"error": {"code": "NOT_FOUND", "message": "host missing"}})
                return
            if parsed.path in (
                "/v1/fleet/leases/lease-1/proxy/v1/sandboxes/sb-1/files",
                "/v1/sandboxes/sb-1/files",
            ):
                qs = urllib.parse.parse_qs(parsed.query)
                gpath = qs.get("path", [""])[0]
                raw = state.files.get(gpath, b"")
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            if parsed.path in (
                "/v1/fleet/leases/lease-1/proxy/v1/sandboxes/sb-1",
                "/v1/sandboxes/sb-1",
            ):
                self._send_json(200, {"sandbox": {"id": "sb-1", "state": "RUNNING"}})
                return
            if parsed.path == "/v1/fleet/oidc-policies":
                self._send_json(200, {"policies": []})
                return
            if parsed.path == "/v1/fleet/api-tokens":
                self._send_json(200, {"tokens": []})
                return
            self._send_json(404, {"error": {"code": "NOT_FOUND", "message": parsed.path}})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            auth = self.headers.get("Authorization", "")
            raw_body = self._read_body()
            state.calls.append(("POST", parsed.path, auth))

            if parsed.path == "/v1/fleet/hosts/host-a/drain":
                self._send_json(200, {"host_id": "host-a", "state": "DRAINING"})
                return
            if parsed.path == "/v1/fleet/hosts/host-a/undrain":
                self._send_json(200, {"host_id": "host-a", "state": "READY"})
                return
            if parsed.path == "/v1/fleet/warm":
                self._send_json(
                    200,
                    {
                        "warm_spec_hash": "sha256:spec",
                        "setup_script_sha256": "sha256:script",
                        "matched_hosts": 1,
                        "warmed_hosts": 1,
                        "skipped_hosts": 0,
                        "failed_hosts": 0,
                        "results": [
                            {
                                "host_id": "host-a",
                                "c0_status": "warmed",
                                "checkpoint_id": "cp-1",
                                "cache_status": None,
                                "error": None,
                            }
                        ],
                    },
                )
                return
            if parsed.path == "/v1/fleet/leases":
                body = json.loads(raw_body.decode("utf-8"))
                mode = body.get("access_mode", "HYBRID")
                direct = (
                    {
                        "endpoint_url": state.host_url,
                        "sandbox_id": "sb-1",
                        "lease_token": "pm_lease_direct",
                    }
                    if mode != "PROXY"
                    else None
                )
                self._send_json(
                    201,
                    {
                        "lease": {
                            "lease_id": "lease-1",
                            "org_id": "default",
                            "idempotency_key": body["idempotency_key"],
                            "state": "RUNNING",
                            "principal_kind": "api_token",
                            "repo": body.get("repo"),
                            "pr_number": body.get("pr_number"),
                            "host_id": "host-a",
                            "sandbox_id": "sb-1",
                            "workspace_branch": None,
                            "access_mode": mode,
                            "cache_mode": "RO",
                            "mem_mib": body.get("mem_mib", 512),
                            "vcpu": body.get("vcpu", 2),
                            "ttl_secs": body.get("ttl_secs", 900),
                            "expires_at_ms": 1733000900000,
                            "created_at_ms": 1733000000000,
                            "updated_at_ms": 1733000000000,
                        },
                        "proxy_url": "/v1/fleet/leases/lease-1/proxy" if mode != "DIRECT" else None,
                        "direct": direct,
                    },
                )
                return
            if parsed.path in (
                "/v1/fleet/leases/lease-1/proxy/v1/sandboxes/sb-1/run",
                "/v1/sandboxes/sb-1/run",
            ):
                route_kind = "proxy" if "/proxy/" in parsed.path else "direct"
                out = f"{route_kind}-ok\n".encode()
                self._send_json(
                    200,
                    {
                        "exit_code": 0,
                        "signal": 0,
                        "status": "EXITED",
                        "stdout": "",
                        "stderr": "",
                        "stdout_b64": base64.b64encode(out).decode("ascii"),
                        "stderr_b64": "",
                        "timed_out": False,
                        "cancelled": False,
                        "error_message": "",
                        "duration_ms": 3,
                    },
                )
                return
            if parsed.path in (
                "/v1/fleet/leases/lease-1/proxy/v1/sandboxes/sb-1/rollback",
                "/v1/sandboxes/sb-1/rollback",
            ):
                self._send_json(200, {"epoch_id": 2, "rollback_us": 650})
                return
            if parsed.path == "/v1/fleet/api-tokens":
                self._send_json(
                    201,
                    {
                        "token_id": "tok-1",
                        "token": "pm_hub_minted",
                        "org_id": "default",
                        "name": "ci",
                        "role": "CI_RUNNER",
                        "allowed_tiers": ["trusted"],
                        "expires_at_ms": None,
                        "created_at_ms": 1733000000000,
                    },
                )
                return
            self._send_json(404, {"error": {"code": "NOT_FOUND", "message": parsed.path}})

        def do_PUT(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            auth = self.headers.get("Authorization", "")
            raw_body = self._read_body()
            state.calls.append(("PUT", parsed.path, auth))
            qs = urllib.parse.parse_qs(parsed.query)
            gpath = qs.get("path", [""])[0]
            state.files[gpath] = raw_body
            self._send_json(200, {"bytes_written": len(raw_body), "files_transferred": 1})

        def do_DELETE(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            auth = self.headers.get("Authorization", "")
            state.calls.append(("DELETE", parsed.path, auth))
            if parsed.path == "/v1/fleet/hosts/busy":
                self._send_json(
                    409, {"error": {"code": "FAILED_PRECONDITION", "message": "active leases"}}
                )
                return
            if parsed.path == "/v1/fleet/leases/lease-1":
                state.release_count += 1
                self._send_json(200, {"released": True, "state": "COMPLETED"})
                return
            if parsed.path == "/v1/fleet/api-tokens/tok-1":
                self._send_json(200, {"deleted": True})
                return
            self._send_json(404, {"error": {"code": "NOT_FOUND", "message": parsed.path}})

    return _Handler


@pytest.fixture()
def mock_hub() -> Iterator[tuple[str, _MockState]]:
    state = _MockState(host_url="")
    server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(state))
    base_url = f"http://127.0.0.1:{server.server_port}"
    state.host_url = base_url
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield base_url, state
    finally:
        server.shutdown()
        server.server_close()


def test_sync_fleet_client_direct_proxy_and_errors(mock_hub: tuple[str, _MockState]) -> None:
    base_url, state = mock_hub
    with FleetClient(base_url, auth_token="hub-secret") as fleet:
        assert fleet.healthz().service == "pumice-hub"
        assert fleet.status().ready_hosts == 1
        hosts = fleet.list_hosts()
        assert hosts[0].host_id == "host-a"
        assert fleet.drain_host("host-a") == "DRAINING"
        assert fleet.undrain_host("host-a") == "READY"

        warm = fleet.warm_fleet(WarmSpec(oci_image_digest="ghcr.io/pumice-sh/base@sha256:0000"))
        assert warm.warmed_hosts == 1

        minted = fleet.mint_api_token("ci", "CI_RUNNER", allowed_tiers=["trusted"])
        assert minted.token == "pm_hub_minted"
        assert fleet.revoke_api_token("tok-1") is True

        with fleet.create_lease(repo="pumice-sh/pumice", pr_number=7) as lease:
            assert lease.is_direct is True
            assert lease.run(["/bin/echo", "hi"]).stdout == "direct-ok\n"
            lease.use_mode(prefer_direct=False)
            assert lease.is_direct is False
            assert lease.run(["/bin/echo", "hi"]).stdout == "proxy-ok\n"
            lease.upload_file("/tmp/a.txt", b"payload", mode=0o644)
            assert lease.download_file("/tmp/a.txt") == b"payload"
            assert lease.rollback()["rollback_us"] == 650

        assert state.release_count == 1
        with pytest.raises(SandboxNotFoundError):
            fleet.get_host("missing")
        with pytest.raises(PreconditionError):
            fleet.delete_host("busy")

    with FleetClient(base_url, auth_token="wrong") as bad_fleet:
        with pytest.raises(UnauthorizedError):
            bad_fleet.status()


async def test_async_fleet_client_proxy_mode(mock_hub: tuple[str, _MockState]) -> None:
    base_url, state = mock_hub
    async with AsyncFleetClient(base_url, auth_token="hub-secret") as fleet:
        st = await fleet.status()
        assert st.total_hosts == 1
        async with await fleet.create_lease(access_mode="PROXY") as lease:
            assert lease.is_direct is False
            sb = await lease.get_sandbox()
            assert sb["id"] == "sb-1"
            res = await lease.run(["/bin/true"])
            assert res.ok and res.stdout == "proxy-ok\n"
        assert state.release_count == 1
