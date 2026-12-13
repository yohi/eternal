from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stdout
from urllib.error import HTTPError
from unittest.mock import Mock, patch

from helpers import REPO  # noqa: F401
from eternal.cloudflare_ingress import CloudflareReadOnly
from eternal.cli import main
from eternal.ingress import IngressError


class CloudflareReadOnlyTests(unittest.TestCase):
    def test_inventory_reads_only_expected_resources_and_sanitizes_output(self) -> None:
        requester = Mock(side_effect=[
            {
                "success": True,
                "result": [{"id": "route-1", "hostname": "mcp.example", "tunnel_id": "tunnel-1"}],
                "result_info": {"total_pages": 1},
            },
            {
                "success": True,
                "result": [{"id": "policy-1", "name": "MCP policy", "action": "allow"}],
                "result_info": {"total_pages": 1},
            },
            {"success": True, "result": {"id": "portal-1", "name": "Personal", "servers": [{"server_id": "srv-1", "auth_type": "bearer"}]}},
            {"success": True, "result": {"id": "srv-1", "name": "ChronosGraph", "hostname": "https://mcp.example/mcp", "auth_type": "bearer", "auth_credentials": "secret"}},
        ])
        api = CloudflareReadOnly("a" * 32, "not-a-real-token", requester=requester)

        inventory = api.inventory("b" * 32, "portal-1", "srv-1")

        self.assertEqual([item["id"] for item in inventory["routes"]], ["route-1"])
        self.assertEqual([item["id"] for item in inventory["gatewayRules"]], ["policy-1"])
        self.assertEqual(inventory["portal"]["serverIds"], ["srv-1"])
        self.assertEqual(inventory["server"]["id"], "srv-1")
        self.assertNotIn("auth_credentials", json.dumps(inventory))
        self.assertEqual(requester.call_count, 4)
        self.assertTrue(all(call.args[0].method == "GET" for call in requester.call_args_list))

    def test_paginated_list_is_bounded_and_follows_total_pages(self) -> None:
        requester = Mock(side_effect=[
            {"success": True, "result": [{"id": "r1"}], "result_info": {"total_pages": 2}},
            {"success": True, "result": [{"id": "r2"}], "result_info": {"total_pages": 2}},
        ])
        api = CloudflareReadOnly("a" * 32, "token", requester=requester)

        result = api.list_resource("/gateway/rules")

        self.assertEqual([item["id"] for item in result], ["r1", "r2"])
        self.assertIn("page=1", requester.call_args_list[0].args[0].full_url)
        self.assertIn("page=2", requester.call_args_list[1].args[0].full_url)

    def test_rejects_write_methods_and_unapproved_paths(self) -> None:
        api = CloudflareReadOnly("a" * 32, "token", requester=Mock())

        with self.assertRaisesRegex(IngressError, "read-only"):
            api.request("POST", "/gateway/rules")
        with self.assertRaisesRegex(IngressError, "not an approved"):
            api.request("GET", "/zones")

    def test_api_errors_are_sanitized(self) -> None:
        api = CloudflareReadOnly(
            "a" * 32,
            "secret-token",
            requester=Mock(side_effect=HTTPError(
                f"https://api.cloudflare.com/client/v4/accounts/{'a' * 32}/gateway/rules",
                403,
                "Forbidden",
                {},
                None,
            )),
        )

        with self.assertRaisesRegex(IngressError, "HTTP 403") as error:
            api.list_resource("/gateway/rules")
        self.assertNotIn("secret-token", str(error.exception))

    def test_unknown_pagination_shape_fails_closed(self) -> None:
        api = CloudflareReadOnly(
            "a" * 32,
            "token",
            requester=Mock(return_value={"success": True, "result": {}}),
        )

        with self.assertRaisesRegex(IngressError, "list response"):
            api.list_resource("/gateway/rules")

    def test_missing_pagination_metadata_cannot_claim_complete_inventory(self) -> None:
        api = CloudflareReadOnly(
            "a" * 32,
            "token",
            requester=Mock(return_value={"success": True, "result": []}),
        )

        with self.assertRaisesRegex(IngressError, "pagination metadata"):
            api.list_resource("/gateway/rules")

    def test_account_and_tunnel_ids_reject_fixture_placeholders(self) -> None:
        with self.assertRaisesRegex(IngressError, "32-character"):
            CloudflareReadOnly("fixture-account", "token", requester=Mock())
        with self.assertRaisesRegex(IngressError, "invalid header characters"):
            CloudflareReadOnly("a" * 32, "token\nX-Injected: yes", requester=Mock())

        api = CloudflareReadOnly("a" * 32, "token", requester=Mock())
        with self.assertRaisesRegex(IngressError, "explicit tunnel"):
            api.inventory("fixture-tunnel", "portal-1", "server-1")

    def test_cli_discovery_requires_token_and_does_not_print_it(self) -> None:
        args = [
            "ingress", "discover",
            "--account-id", "a" * 32,
            "--tunnel-id", "b" * 32,
            "--portal-id", "portal-1",
            "--server-id", "server-1",
        ]
        with patch.dict("os.environ", {}, clear=True):
            self.assertNotEqual(main(args), 0)

        api = Mock()
        api.return_value.inventory.return_value = {"mode": "read-only"}
        output = io.StringIO()
        with patch.dict("os.environ", {"ETERNAL_CLOUDFLARE_API_TOKEN": "secret-token"}), \
                patch("eternal.cloudflare_ingress.CloudflareReadOnly", api), \
                redirect_stdout(output):
            self.assertEqual(main(args), 0)
        self.assertNotIn("secret-token", output.getvalue())
        api.assert_called_once_with("a" * 32, "secret-token")
        api.return_value.inventory.assert_called_once_with("b" * 32, "portal-1", "server-1")


if __name__ == "__main__":
    unittest.main()
