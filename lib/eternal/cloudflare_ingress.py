"""Read-only Cloudflare discovery for Remote MCP ingress planning."""

from __future__ import annotations

import json
import math
import re
from collections.abc import Callable
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .ingress import IngressError

API_BASE = "https://api.cloudflare.com/client/v4"
MAX_PAGES = 50
PORTAL_ID = re.compile(r"^[a-z0-9_]+(?:-[a-z0-9_]+)*$")
ACCOUNT_ID = re.compile(r"^[0-9a-f]{32}$")
TUNNEL_ID = re.compile(r"^[0-9a-f]{32}$")
HEADER_VALUE = re.compile(r"^[\x21-\x7e]{1,512}$")


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


def _urlopen(request: Request, timeout: float) -> dict[str, Any]:
    with build_opener(_NoRedirect).open(request, timeout=timeout) as response:  # noqa: S310
        try:
            value = json.loads(response.read())
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise IngressError("Cloudflare API returned invalid JSON") from None
    if not isinstance(value, dict):
        raise IngressError("Cloudflare API returned an invalid response envelope")
    return value


class CloudflareReadOnly:
    """Narrow GET-only Cloudflare v4 client; credentials are never included in errors."""

    def __init__(
        self,
        account_id: str,
        api_token: str,
        *,
        requester: Callable[[Request, float], dict[str, Any]] | None = None,
        timeout: float = 15.0,
    ) -> None:
        if not isinstance(account_id, str) or not ACCOUNT_ID.fullmatch(account_id):
            raise IngressError("Cloudflare account ID must be a 32-character lowercase hex identity")
        if not isinstance(api_token, str) or not HEADER_VALUE.fullmatch(api_token):
            raise IngressError("Cloudflare API token is missing or contains invalid header characters")
        if not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
            raise IngressError("Cloudflare API timeout must be positive")
        self.account_id = account_id
        self._api_token = api_token
        self._requester = requester or _urlopen
        self._timeout = timeout

    def request(
        self,
        method: str,
        path: str,
        query: dict[str, str | int] | None = None,
    ) -> dict[str, Any]:
        if method != "GET":
            raise IngressError("Cloudflare discovery client is read-only")
        approved = (
            path == "/gateway/rules"
            or path == "/zerotrust/routes/hostname"
            or re.fullmatch(r"/access/ai-controls/mcp/portals/[a-z0-9_-]+", path)
            or re.fullmatch(r"/access/ai-controls/mcp/servers/[a-z0-9_-]+", path)
        )
        if not approved:
            raise IngressError("Cloudflare endpoint is not an approved discovery resource")
        url = f"{API_BASE}/accounts/{self.account_id}{path}"
        if query:
            url = f"{url}?{urlencode(query)}"
        request = Request(  # noqa: S310 - scheme and host are fixed; only approved API paths are accepted
            url,
            headers={
                "Authorization": f"Bearer {self._api_token}",
                "Accept": "application/json",
            },
            method="GET",
        )
        try:
            response = self._requester(request, self._timeout)
        except HTTPError as exc:
            exc.close()
            raise IngressError(f"Cloudflare API request failed (HTTP {exc.code})") from None
        except (OSError, URLError, TimeoutError):
            raise IngressError("Cloudflare API request failed (network or TLS error)") from None
        if not isinstance(response, dict) or response.get("success") is not True:
            raise IngressError("Cloudflare API reported an unsuccessful request")
        return response

    def list_resource(self, path: str, query: dict[str, str | int] | None = None) -> list[dict[str, Any]]:
        collected: list[dict[str, Any]] = []
        page = 1
        while page <= MAX_PAGES:
            response = self.request("GET", path, {**(query or {}), "page": page, "per_page": 100})
            result = response.get("result")
            if not isinstance(result, list) or not all(isinstance(item, dict) for item in result):
                raise IngressError("Cloudflare API list response has an unexpected shape")
            collected.extend(result)
            info = response.get("result_info", {})
            if not isinstance(info, dict) or "total_pages" not in info:
                raise IngressError("Cloudflare API pagination metadata has an unexpected shape")
            total_pages = info["total_pages"]
            if type(total_pages) is not int or total_pages < page or total_pages > MAX_PAGES:
                raise IngressError("Cloudflare API pagination metadata is invalid or exceeds the safety limit")
            if page >= total_pages:
                return collected
            page += 1
        raise IngressError("Cloudflare API pagination exceeded the safety limit")

    def read_resource(self, path: str) -> dict[str, Any]:
        response = self.request("GET", path)
        result = response.get("result")
        if not isinstance(result, dict):
            raise IngressError("Cloudflare API resource response has an unexpected shape")
        return result

    def inventory(self, tunnel_id: str, portal_id: str, server_id: str) -> dict[str, Any]:
        if (not TUNNEL_ID.fullmatch(tunnel_id) or not PORTAL_ID.fullmatch(portal_id)
                or not PORTAL_ID.fullmatch(server_id)):
            raise IngressError("Cloudflare discovery requires explicit tunnel, portal and server identities")
        routes = self.list_resource("/zerotrust/routes/hostname", {"tunnel_id": tunnel_id})
        rules = self.list_resource("/gateway/rules")
        portal = self.read_resource(f"/access/ai-controls/mcp/portals/{portal_id}")
        server = self.read_resource(f"/access/ai-controls/mcp/servers/{server_id}")
        portal_servers = portal.get("servers", [])
        if not isinstance(portal_servers, list) or not all(isinstance(item, dict) for item in portal_servers):
            raise IngressError("MCP Portal server list has an unexpected shape")
        return {
            "routes": [
                {key: item[key] for key in ("id", "hostname", "tunnel_id", "virtual_network_id") if key in item}
                for item in routes
            ],
            "gatewayRules": [
                {key: item[key] for key in ("id", "name", "action", "enabled", "precedence", "filters") if key in item}
                for item in rules
            ],
            "portal": {
                "id": portal.get("id"),
                "name": portal.get("name"),
                "hostname": portal.get("hostname"),
                "serverIds": [
                    item.get("server_id", item.get("id"))
                    for item in portal_servers
                    if isinstance(item.get("server_id", item.get("id")), str)
                ],
            },
            "server": {
                key: server[key]
                for key in ("id", "name", "hostname", "auth_type", "status", "last_successful_sync")
                if key in server
            },
            "mode": "read-only",
        }
