"""Policy addon for Hypershell's shared mitmdump proxy backend."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import re
import shutil
import socket
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from mitmproxy import http


LOGGER = logging.getLogger("hypershell.policy")
SCENARIO = "hypershell"
JOB_ID = re.compile(r"^[A-Za-z0-9._-]+$")
MAX_TRACKED_CONNECTS = 4096
DEFAULT_HTTP_PORT = 80
DEFAULT_HTTPS_PORT = 443
METADATA_IPS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("fd00:ec2::254"),
}
FINISH_POLL_INTERVAL = 0.02


class JobContext:
    __slots__ = ("job_id", "policy", "audit_path")

    def __init__(self, job_id: str, policy: dict[str, Any], audit_path: Path) -> None:
        self.job_id = job_id
        self.policy = policy
        self.audit_path = audit_path


def _is_private(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return not ip.is_global or ip.is_multicast or ip.is_unspecified


def _normalize_ip(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    return getattr(address, "ipv4_mapped", None) or address


def _matches(value: str, patterns: list[str], *, ignore_case: bool = False) -> bool:
    if ignore_case:
        value = value.rstrip(".").lower()
    for pattern in patterns:
        if ignore_case:
            pattern = pattern.rstrip(".").lower()
        expression = re.escape(pattern).replace(r"\*", ".*")
        if re.fullmatch(expression, value):
            return True
    return False


def _format_ips(addresses: list[str]) -> str | None:
    return ",".join(addresses) if addresses else None


def _as_text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.decode("latin1")
    return str(value)


def _header_values(headers: Any, name: str) -> list[str]:
    try:
        items = headers.items(multi=True)
    except TypeError:
        items = headers.items()
    target = name.lower()
    values: list[str] = []
    for key, value in items:
        key_text = _as_text(key)
        value_text = _as_text(value)
        if key_text is not None and key_text.lower() == target and value_text is not None:
            values.append(value_text)
    return values


def _normalize_host(host: str | None) -> str | None:
    if host is None:
        return None
    value = host.strip()
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    value = value.rstrip(".")
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return value.lower()


def _parse_authority(value: str, default_port: int) -> tuple[str, int] | None:
    value = value.strip()
    if (
        not value
        or "@" in value
        or any(
            character.isspace() or ord(character) < 0x20 or ord(character) == 0x7F
            for character in value
        )
    ):
        return None
    try:
        parsed = urlsplit("//" + value)
        port = parsed.port if parsed.port is not None else default_port
    except ValueError:
        return None
    if (
        parsed.hostname is None
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path
        or parsed.query
        or parsed.fragment
    ):
        return None
    host = _normalize_host(parsed.hostname)
    if host is None or not 1 <= port <= 65535:
        return None
    return host, port


def _request_target(flow: http.HTTPFlow) -> tuple[str, int] | None:
    host = _normalize_host(_as_text(getattr(flow.request, "host", None)))
    try:
        port = int(flow.request.port)
    except (TypeError, ValueError):
        return None
    if host is None or not 1 <= port <= 65535:
        return None
    return host, port


def _is_tls_flow(flow: http.HTTPFlow) -> bool:
    return bool(
        getattr(flow.client_conn, "tls_established", False)
        or _as_text(getattr(flow.client_conn, "sni", None))
        or _as_text(getattr(flow.server_conn, "sni", None))
    )


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _validated_request_target(
    flow: http.HTTPFlow,
    connect: tuple[str, int] | None,
) -> tuple[str, int] | None:
    request_target = _request_target(flow)
    if request_target is None:
        return None
    host_values = _header_values(flow.request.headers, "host")
    if len(host_values) != 1:
        return None
    default_port = DEFAULT_HTTPS_PORT if connect is not None else DEFAULT_HTTP_PORT
    host_header = _parse_authority(host_values[0], default_port)
    if host_header is None or host_header != request_target:
        return None
    if connect is None:
        return request_target
    if request_target != connect:
        return None

    client_sni = _normalize_host(_as_text(getattr(flow.client_conn, "sni", None)))
    server_sni = _normalize_host(_as_text(getattr(flow.server_conn, "sni", None)))
    if client_sni is not None and server_sni is not None and client_sni != server_sni:
        return None
    sni = client_sni or server_sni
    if sni is None:
        if not _is_ip_literal(request_target[0]):
            return None
    elif sni != request_target[0]:
        return None
    return request_target


def _source_ip(flow: http.HTTPFlow) -> str | None:
    peername = getattr(flow.client_conn, "peername", None)
    return str(peername[0]) if peername else None


def _resolved_server_ip(
    flow: http.HTTPFlow,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    for candidate in (
        getattr(flow.server_conn, "peername", None),
        getattr(flow.server_conn, "address", None),
    ):
        if not candidate:
            continue
        try:
            return _normalize_ip(ipaddress.ip_address(candidate[0]))
        except (TypeError, ValueError):
            continue
    return None


def _server_connection_open(flow: http.HTTPFlow) -> bool:
    return bool(
        getattr(flow.server_conn, "peername", None)
        or getattr(flow.server_conn, "timestamp_start", None)
    )


def _error_reason(flow: http.HTTPFlow) -> str:
    message = (flow.error.msg if flow.error else "").lower()
    if "timed out" in message or "timeout" in message:
        return "connection_timeout"
    if "refused" in message:
        return "connection_refused"
    if "client disconnected" in message or "client closed" in message:
        return "request_aborted"
    if _is_tls_flow(flow) and not getattr(flow.server_conn, "tls_established", False):
        return "target_tls_error"
    return "target_io_error"


def _denied_response() -> http.Response:
    return http.Response.make(
        403,
        b"denied by Hypershell policy\n",
        {"Content-Type": "text/plain", "Connection": "close"},
    )


def _audit_failure_response() -> http.Response:
    return http.Response.make(
        503,
        b"audit unavailable\n",
        {"Content-Type": "text/plain", "Connection": "close"},
    )


class PolicyAddon:
    def __init__(self) -> None:
        state_dir = Path(os.environ["HYPERSHELL_MITM_STATE_DIR"])
        self.sources_dir = state_dir / "sources"
        self.policies_dir = state_dir / "policies"
        self.audits_dir = state_dir / "audits"
        self.finish_dir = state_dir / "finish"
        self.acks_dir = state_dir / "acks"
        self.cleanup_dir = os.environ.get("HYPERSHELL_MITM_CLEANUP_DIR")
        self._connect_targets: OrderedDict[int, tuple[str, int]] = OrderedDict()
        self._pending_by_client: dict[int, dict[int, dict[str, Any]]] = {}
        self._audit_failed_jobs: set[str] = set()
        self._finish_task: asyncio.Task[None] | None = None

    def running(self) -> None:
        if self._finish_task is not None:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            LOGGER.error("finish watcher cannot start without a running event loop")
            return
        self._finish_task = loop.create_task(self._watch_job_finishes())

    def done(self) -> None:
        if self.cleanup_dir:
            shutil.rmtree(self.cleanup_dir, ignore_errors=True)

    async def _watch_job_finishes(self) -> None:
        while True:
            try:
                self._process_finish_markers()
            except Exception as error:
                LOGGER.error("finish marker processing failed: %s", error)
            await asyncio.sleep(FINISH_POLL_INTERVAL)

    def _process_finish_markers(self) -> None:
        try:
            with os.scandir(self.finish_dir) as iterator:
                entries = list(iterator)
        except FileNotFoundError:
            return
        for entry in entries:
            if not entry.is_file(follow_symlinks=False) or not JOB_ID.fullmatch(
                entry.name
            ):
                continue
            settled = self._finish_job(entry.name)
            self._write_ack(entry.name, settled)
            try:
                os.unlink(entry.path)
            except FileNotFoundError:
                pass
            self._audit_failed_jobs.discard(entry.name)

    def _finish_job(self, job_id: str) -> bool:
        settled = job_id not in self._audit_failed_jobs
        for key, pending_flows in list(self._pending_by_client.items()):
            for flow_id, pending in list(pending_flows.items()):
                if pending.get("settled"):
                    pending_flows.pop(flow_id, None)
                    continue
                context = pending.get("context")
                if not isinstance(context, JobContext) or context.job_id != job_id:
                    continue
                settled = (
                    self._audit_pending_failure(
                        None, pending, reason="request_aborted"
                    )
                    and settled
                )
                pending_flows.pop(flow_id, None)
            if not pending_flows:
                self._pending_by_client.pop(key, None)
        return settled

    def _write_ack(self, job_id: str, settled: bool) -> None:
        temporary = self.acks_dir / f".{job_id}.{os.getpid()}.{time.monotonic_ns()}.tmp"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        try:
            descriptor = os.open(temporary, flags, 0o600)
        except FileExistsError:
            return
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as output:
                output.write("settled\n" if settled else "audit-error\n")
            os.replace(temporary, self.acks_dir / job_id)
        except Exception:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
            raise

    def client_disconnected(self, client: Any) -> None:
        key = id(client)
        self._connect_targets.pop(key, None)
        pending_flows = self._pending_by_client.pop(key, {})
        for pending in pending_flows.values():
            self._audit_pending_failure(None, pending, reason="request_aborted")

    def _remember_connect(self, client: Any, target: tuple[str, int]) -> None:
        key = id(client)
        self._connect_targets[key] = target
        self._connect_targets.move_to_end(key)
        while len(self._connect_targets) > MAX_TRACKED_CONNECTS:
            self._connect_targets.popitem(last=False)

    def _remember_pending(self, flow: http.HTTPFlow, pending: dict[str, Any]) -> None:
        flow.metadata["hypershell.audit_pending"] = pending
        self._pending_by_client.setdefault(id(flow.client_conn), {})[id(flow)] = pending

    def _take_pending(self, flow: http.HTTPFlow) -> dict[str, Any] | None:
        pending = flow.metadata.pop("hypershell.audit_pending", None)
        if pending is None:
            return None
        key = id(flow.client_conn)
        pending_flows = self._pending_by_client.get(key)
        if pending_flows is not None:
            if pending_flows.get(id(flow)) is pending:
                pending_flows.pop(id(flow), None)
            if not pending_flows:
                self._pending_by_client.pop(key, None)
        if pending.get("settled"):
            return None
        return pending

    def _context(self, flow: http.HTTPFlow) -> JobContext | None:
        cached = flow.metadata.get("hypershell.job_context")
        if isinstance(cached, JobContext):
            return cached

        peername = getattr(flow.client_conn, "peername", None)
        try:
            port = int(peername[1])
        except (IndexError, TypeError, ValueError):
            return None
        try:
            job_id = (self.sources_dir / str(port)).read_text(encoding="utf-8").strip()
        except OSError:
            return None
        if not JOB_ID.fullmatch(job_id):
            return None
        try:
            policy = json.loads(
                (self.policies_dir / f"{job_id}.json").read_text(encoding="utf-8")
            )
        except (OSError, TypeError, ValueError):
            return None
        if not isinstance(policy, dict):
            return None

        context = JobContext(job_id, policy, self.audits_dir / f"{job_id}.jsonl")
        flow.metadata["hypershell.job_context"] = context
        return context

    def _audit(
        self,
        *,
        context: JobContext,
        flow: http.HTTPFlow | None = None,
        domain: str,
        method: str,
        path: str,
        action: str,
        reason: str,
        rule_id: str | None,
        status_code: int,
        target_ips: list[str],
        source_ip: str | None = None,
    ) -> None:
        entry: dict[str, Any] = {
            "timestamp": int(time.time() * 1000),
            "container_id": str(context.policy.get("container_id", "")),
            "scenario": SCENARIO,
            "domain": domain,
            "url_path": path,
            "method": method,
            "status_code": status_code,
            "action": action,
            "reason": reason,
            "source_ip": (
                source_ip
                if source_ip is not None
                else (_source_ip(flow) if flow is not None else None)
            ),
            "target_ip": _format_ips(target_ips),
            "type": 0,
        }
        if rule_id is not None:
            entry["rule_id"] = rule_id
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        descriptor = os.open(context.audit_path, flags, 0o600)
        with os.fdopen(descriptor, "a", encoding="utf-8") as output:
            output.write(json.dumps(entry, sort_keys=True) + "\n")

    def _try_audit(self, **fields: Any) -> bool:
        try:
            self._audit(**fields)
            return True
        except Exception as error:
            context = fields.get("context")
            if isinstance(context, JobContext):
                self._audit_failed_jobs.add(context.job_id)
            job_id = context.job_id if isinstance(context, JobContext) else "-"
            LOGGER.error("audit write failed for job %s: %s", job_id, error)
            return False

    def _deny_authority_mismatch(
        self,
        *,
        context: JobContext,
        flow: http.HTTPFlow,
        domain: str,
        method: str,
        path: str,
    ) -> None:
        flow.response = _denied_response()
        self._try_audit(
            context=context,
            flow=flow,
            domain=domain,
            method=method,
            path=path,
            action="deny",
            reason="authority_mismatch",
            rule_id="authority-mismatch",
            status_code=0,
            target_ips=[],
        )

    def _resolve(
        self, host: str, port: int
    ) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        try:
            return [_normalize_ip(ipaddress.ip_address(host))]
        except ValueError:
            pass
        addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
        try:
            for family, _, _, _, sockaddr in socket.getaddrinfo(
                host, port, type=socket.SOCK_STREAM
            ):
                if family not in (socket.AF_INET, socket.AF_INET6):
                    continue
                address = _normalize_ip(ipaddress.ip_address(sockaddr[0]))
                if address not in addresses:
                    addresses.append(address)
        except OSError:
            return []
        return addresses

    def _network_decision(
        self,
        policy: dict[str, Any],
        host: str,
        port: int,
        address_override: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None,
    ) -> tuple[
        bool,
        str | None,
        list[ipaddress.IPv4Address | ipaddress.IPv6Address],
        list[ipaddress.IPv4Address | ipaddress.IPv6Address],
        str,
    ]:
        addresses = [address_override] if address_override else self._resolve(host, port)
        if not addresses:
            return False, None, [], [], "dns_resolve_error"
        if policy.get("block_cloud_metadata", True):
            if any(address in METADATA_IPS for address in addresses):
                return False, "cloud-metadata", [], addresses, "blacklist_match"
        if not policy.get("allow_private_destinations", False):
            if any(_is_private(address) for address in addresses):
                return False, "private-destination", [], addresses, "blacklist_match"
        for rule in policy.get("rules", []):
            if port not in rule.get("ports", []) and "*" not in rule.get("ports", []):
                continue
            host_match = _matches(host, rule.get("hosts", []), ignore_case=True)
            matched_networks = [
                ipaddress.ip_network(cidr, strict=False)
                for cidr in rule.get("cidrs", [])
            ]
            cidr_addresses = [
                address
                for address in addresses
                if any(address in network for network in matched_networks)
            ]
            if not host_match and not cidr_addresses:
                continue
            selected = addresses if host_match else cidr_addresses
            if rule.get("action") != "allow":
                return False, rule.get("id"), [], addresses, "blacklist_match"
            return True, rule.get("id"), selected, addresses, "whitelist_match"
        if policy.get("default", "deny") == "allow":
            return True, None, addresses, addresses, "default_policy"
        return False, None, [], addresses, "default_policy"

    def _http_decision(
        self,
        policy: dict[str, Any],
        host: str,
        port: int,
        method: str,
        path: str,
        resolved_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
    ) -> tuple[bool, str | None, str]:
        matching_rules: list[dict[str, Any]] = []
        for rule in policy.get("rules", []):
            if port not in rule.get("ports", []) and "*" not in rule.get("ports", []):
                continue
            host_match = _matches(host, rule.get("hosts", []), ignore_case=True)
            cidr_match = resolved_ip is not None and any(
                resolved_ip in ipaddress.ip_network(cidr, strict=False)
                for cidr in rule.get("cidrs", [])
            )
            if not host_match and not cidr_match:
                continue
            matching_rules.append(rule)
        if not matching_rules:
            if policy.get("default", "deny") == "allow":
                return True, None, "default_policy"
            return False, None, "default_policy"

        allowed_rule = None
        for rule in matching_rules:
            if rule.get("action") != "allow":
                return False, rule.get("id"), "blacklist_match"
            target_rules = rule.get("http", [])
            if not target_rules:
                allowed_rule = allowed_rule or rule.get("id")
                continue
            matched = False
            for target in target_rules:
                methods = target.get("methods", ["*"])
                paths = target.get("paths", ["*"])
                if not _matches(method, methods) or not _matches(path, paths):
                    continue
                matched = True
                if target.get("action", "deny") != "allow":
                    return False, rule.get("id"), "blacklist_match"
                allowed_rule = rule.get("id") or allowed_rule
            if not matched:
                return False, None, "default_policy"
        if allowed_rule is None:
            return True, None, "default_policy"
        return True, allowed_rule, "whitelist_match"

    def http_connect(self, flow: http.HTTPFlow) -> None:
        context = self._context(flow)
        if context is None:
            flow.response = _denied_response()
            return
        target = _request_target(flow)
        if target is None:
            self._deny_authority_mismatch(
                context=context,
                flow=flow,
                domain="",
                method="CONNECT",
                path="",
            )
            return
        connect_host, connect_port = target
        connect_host_headers = _header_values(flow.request.headers, "host")
        if connect_host_headers:
            connect_host_header = (
                _parse_authority(connect_host_headers[0], DEFAULT_HTTPS_PORT)
                if len(connect_host_headers) == 1
                else None
            )
            if connect_host_header != target:
                self._deny_authority_mismatch(
                    context=context,
                    flow=flow,
                    domain=connect_host,
                    method="CONNECT",
                    path="",
                )
                return
        policy = context.policy
        host = connect_host
        port = connect_port
        allow, rule_id, selected, addresses, reason = self._network_decision(
            policy, host, port
        )
        if allow:
            if selected:
                flow.server_conn.address = (str(selected[0]), port)
            # CONNECT metadata is not carried into the inner HTTP flow, while
            # the client connection object is. Pin the verified authority on
            # that connection for the inner Host/SNI consistency check.
            self._remember_connect(flow.client_conn, target)
            return
        flow.response = _denied_response()
        self._try_audit(
            context=context,
            flow=flow,
            domain=host,
            method="CONNECT",
            path="",
            action="deny",
            reason=reason,
            rule_id=rule_id,
            status_code=0,
            target_ips=[str(address) for address in addresses],
        )

    def request(self, flow: http.HTTPFlow) -> None:
        context = self._context(flow)
        if context is None:
            flow.response = _denied_response()
            return
        connect = self._connect_targets.get(id(flow.client_conn))
        if _is_tls_flow(flow) and connect is None:
            self._deny_authority_mismatch(
                context=context,
                flow=flow,
                domain=_normalize_host(
                    _as_text(getattr(flow.client_conn, "sni", None))
                )
                or "",
                method=flow.request.method,
                path=flow.request.path.split("?", 1)[0],
            )
            return
        target = _validated_request_target(flow, connect)
        if target is None:
            fallback = _request_target(flow)
            self._deny_authority_mismatch(
                context=context,
                flow=flow,
                domain=(connect[0] if connect else fallback[0] if fallback else ""),
                method=flow.request.method,
                path=flow.request.path.split("?", 1)[0],
            )
            return
        policy = context.policy
        host, port = target
        path = flow.request.path.split("?", 1)[0]
        resolved_ip = _resolved_server_ip(flow)
        allow_network, network_rule, selected, addresses, reason = (
            self._network_decision(policy, host, port, resolved_ip)
        )
        if not allow_network:
            flow.response = _denied_response()
            self._try_audit(
                context=context,
                flow=flow,
                domain=host,
                method=flow.request.method,
                path=path,
                action="deny",
                reason=reason,
                rule_id=network_rule,
                status_code=0,
                target_ips=[str(address) for address in addresses],
            )
            return
        if resolved_ip is None and selected:
            resolved_ip = selected[0]
            if not _server_connection_open(flow):
                flow.server_conn.address = (str(resolved_ip), port)
        allow, rule_id, allow_reason = self._http_decision(
            policy,
            host,
            port,
            flow.request.method,
            path,
            resolved_ip,
        )
        if not allow:
            flow.response = _denied_response()
            self._try_audit(
                context=context,
                flow=flow,
                domain=host,
                method=flow.request.method,
                path=path,
                action="deny",
                reason=allow_reason,
                rule_id=rule_id,
                status_code=0,
                target_ips=[str(address) for address in addresses],
            )
            return
        self._remember_pending(
            flow,
            {
                "context": context,
                "domain": host,
                "method": flow.request.method,
                "path": path,
                "reason": allow_reason,
                "rule_id": rule_id,
                "target_ips": [str(address) for address in addresses],
                "source_ip": _source_ip(flow),
            },
        )

    def _audit_pending_failure(
        self,
        flow: http.HTTPFlow | None,
        pending: dict[str, Any],
        *,
        reason: str | None = None,
    ) -> bool:
        if pending.get("settled"):
            return True
        pending["settled"] = True
        context = pending.pop("context", None)
        if not isinstance(context, JobContext):
            return True
        return self._try_audit(
            context=context,
            flow=flow,
            domain=pending["domain"],
            method=pending["method"],
            path=pending["path"],
            action="deny",
            reason=reason or _error_reason(flow),
            rule_id=pending["rule_id"],
            status_code=0,
            target_ips=pending["target_ips"],
            source_ip=pending["source_ip"],
        )

    def response(self, flow: http.HTTPFlow) -> None:
        pending = self._take_pending(flow)
        if pending is None:
            return
        if getattr(flow, "error", None) is not None:
            self._audit_pending_failure(flow, pending)
            return
        context = pending.pop("context", None)
        if not isinstance(context, JobContext):
            return
        pending["settled"] = True
        if not context.policy.get("record_allowed", False):
            return
        if not self._try_audit(
            context=context,
            flow=flow,
            domain=pending["domain"],
            method=pending["method"],
            path=pending["path"],
            action="allow",
            reason=pending["reason"],
            rule_id=pending["rule_id"],
            status_code=flow.response.status_code if flow.response else 0,
            target_ips=pending["target_ips"],
            source_ip=pending["source_ip"],
        ):
            flow.response = _audit_failure_response()

    def error(self, flow: http.HTTPFlow) -> None:
        pending = self._take_pending(flow)
        if pending is None:
            return
        self._audit_pending_failure(flow, pending)


addons = [PolicyAddon()]
