"""Build a read-only inventory from network evidence saved with a scan."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from stryx.interface.viewer.transcript import (
    build_run_state,
    read_run_summary,
    read_vulnerabilities,
)


if TYPE_CHECKING:
    from pathlib import Path


def _dict_rows(value: Any) -> list[dict[str, Any]]:
    return [row for row in value if isinstance(row, dict)] if isinstance(value, list) else []


def _address(value: Any) -> tuple[str, str, str] | None:
    if not isinstance(value, str) or any(c.isspace() for c in value):
        return None
    try:
        url = urlsplit(value)
        host, port = url.hostname, url.port
    except ValueError:
        return None
    if url.scheme not in {"http", "https"} or not host:
        return None
    authority = f"[{host}]" if ":" in host else host
    if port is not None and port != (443 if url.scheme == "https" else 80):
        authority = f"{authority}:{port}"
    return host, f"{url.scheme}://{authority}", url.path or "/"


def _proxy_url(request: dict[str, Any]) -> str:
    host = request.get("host")
    if not isinstance(host, str) or not host:
        return ""
    authority = f"[{host}]" if ":" in host and not host.startswith("[") else host
    port = request.get("port")
    scheme = "https" if request.get("is_tls") else "http"
    path = request.get("path") or "/"
    return f"{scheme}://{authority}{f':{port}' if port else ''}{path}"


def _add_response(hosts: dict[str, Any], url: Any, method: Any, response: Any, source: str) -> None:
    status = response.get("status_code") if isinstance(response, dict) else None
    if not isinstance(status, int) or not 100 <= status <= 599:
        return
    address = _address(url)
    if address is None:
        return
    host, origin, path = address
    recorded_method = str(method or "").upper()
    if not re.fullmatch(r"[A-Z]+", recorded_method):
        recorded_method = ""
    endpoints = hosts.setdefault(host, {}).setdefault(origin, {})
    entry = endpoints.setdefault((path, recorded_method), {"statuses": set(), "sources": set()})
    entry["statuses"].add(status)
    entry["sources"].add(source)


def _collect_responses(run_dir: Path) -> dict[str, Any]:
    hosts: dict[str, Any] = {}
    for event in _dict_rows(build_run_state(run_dir).get("events")):
        data = event.get("data")
        if event.get("type") != "tool" or not isinstance(data, dict):
            continue
        result = data.get("result")
        if not isinstance(result, dict):
            continue
        if data.get("tool_name") == "list_requests":
            for row in _dict_rows(result.get("entries")):
                request = row.get("request")
                if isinstance(request, dict):
                    _add_response(
                        hosts,
                        _proxy_url(request),
                        request.get("method"),
                        row.get("response"),
                        "Proxy capture",
                    )
    return hosts


def _reported_addresses(run_dir: Path) -> list[dict[str, str]]:
    reported: set[tuple[str, str]] = set()
    record = read_run_summary(run_dir)
    sources = (
        ("Scan target", (row.get("original") for row in _dict_rows(record.get("targets_info")))),
        ("Finding", (row.get("endpoint") for row in _dict_rows(read_vulnerabilities(run_dir)))),
    )
    for source, values in sources:
        for value in values:
            address = _address(value)
            if address is not None:
                _, origin, path = address
                reported.add((origin + path, source))
    return [{"url": url, "source": source} for url, source in sorted(reported)]


def inventory(run_dir: Path) -> dict[str, Any]:
    """Return observed hosts, grouped by service and endpoint, and reported URLs."""
    hosts = _collect_responses(run_dir)
    tree = []
    observed_urls: set[str] = set()
    for host, origins in sorted(hosts.items()):
        services = []
        for origin, endpoints in sorted(origins.items()):
            rows = []
            for (path, method), entry in sorted(endpoints.items()):
                observed_urls.add(origin + path)
                rows.append(
                    {
                        "path": path,
                        "method": method,
                        "statuses": sorted(entry["statuses"]),
                        "sources": sorted(entry["sources"]),
                    }
                )
            services.append({"origin": origin, "endpoints": rows})
        tree.append({"host": host, "services": services})
    return {
        "run": run_dir.name,
        "hosts": tree,
        "reported_only": [
            row for row in _reported_addresses(run_dir) if row["url"] not in observed_urls
        ],
    }
