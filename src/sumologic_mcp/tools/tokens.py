"""Token library tools (collector registration / installation tokens)."""

from __future__ import annotations

import logging

from mcp.server.fastmcp import FastMCP

from ..cache import store_and_profile
from ..client import request_json
from ..multi import multi_instance
from ..util import format_response, safe_id, tool_safe

logger = logging.getLogger(__name__)


def register_tools(mcp: FastMCP) -> None:

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def list_installation_tokens(instance: str) -> str:
        """[READ] List all collector installation tokens in the token library.

        Installation tokens (a.k.a. collector registration tokens) authorize
        new Installed Collectors to register with the org. Each token's
        `encodedTokenAndUrl` is the value pasted into a collector's
        `user.properties` as `token=<value>` at install time.

        Returns a cache_id + schema profile (id, name, status, type, ...).
        `encodedTokenAndUrl` — the live registration credential — is STRIPPED
        from the listing so a fleet-wide call does not write every org's
        collector-registration tokens into the cache mirrors on disk; fetch
        one token's value with get_installation_token when you need it.

        Args:
            instance: Name of the registered Sumo Logic instance.
        """
        logger.info("list_installation_tokens: instance=%s", instance)
        data = await request_json(instance, "GET", "/v1/tokens")
        tokens = data.get("data", []) if isinstance(data, dict) else []
        tokens = [
            {k: v for k, v in t.items() if k != "encodedTokenAndUrl"} for t in tokens
        ]
        active = sum(1 for t in tokens if t.get("status") == "Active")
        return store_and_profile(
            tokens, f"installation_tokens:{instance}",
            extra={"summary": {
                "total": len(tokens),
                "active": active,
                "inactive": len(tokens) - active,
            }},
        )

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def get_installation_token(instance: str, token_id: str) -> str:
        """[READ] Get a single collector installation token by ID.

        Returns the full token object including `encodedTokenAndUrl` — the
        value pasted into an Installed Collector's `user.properties` as
        `token=<value>` at install time.

        Args:
            instance: Name of the registered Sumo Logic instance.
            token_id: The token's identifier (from list_installation_tokens).
        """
        safe_id(token_id, "token_id")
        data = await request_json(instance, "GET", f"/v1/tokens/{token_id}")
        return format_response(data=data)
