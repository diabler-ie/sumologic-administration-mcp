"""Parser Library management tools.

Parsers are used in the '_parser' field for collectors, FERs, or queries.
The Parsers Library is a folder/parser hierarchy — paths follow the
convention /Parsers/System/<Vendor>/<Parser Name>.

API: /v1/parsers (Parsers Library Management)
"""

from __future__ import annotations

import json
import logging
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..client import ensure_success, request, request_json
from ..cache import store_and_profile
from ..util import format_response, safe_id, tool_safe, write_tool
from ..util import identity_guard, label_content_path, label_name
from ..multi import multi_instance, _resolve_targets, multi_instance_write, capture_identities, verify_identity
from ..approval import confirm_with_user

logger = logging.getLogger(__name__)


def _parser_identity(parser_id: str):
    async def fetch(target: str) -> str | None:
        resp = await request(target, "GET", f"/v1/parsers/{parser_id}")
        if resp.status_code == 404:
            return None
        ensure_success(resp)
        obj = resp.json()
        path = await request_json(target, "GET", f"/v1/parsers/{parser_id}/path")
        if not obj.get("name") or not path.get("path") or obj.get("version") is None:
            raise ValueError("Parser identity lookup lacks name, full path, or version; refusing approval.")
        return json.dumps({"name": obj["name"], "path": path["path"], "version": obj["version"], "type": obj.get("type")}, sort_keys=True)
    return fetch


def register_tools(mcp: FastMCP) -> None:

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def search_parsers(
        instance: str,
        query: str,
        limit: int = 100,
        offset: int = 0,
    ) -> str:
        """[READ] Search for parsers and folders in the Parsers Library.

        Use this to find parser paths, IDs, and metadata before configuring
        FERs. Returns each result with its item details and full path.

        Common searches:
        - Find a vendor's parsers: query="Check Point"
        - Find by content type: query="contentType:Parser"
        - Find by name: query="name:KnowBe4"

        Args:
            instance: Name of the registered Sumo Logic instance.
            query: Search query (e.g. "Check Point", "contentType:Parser").
            limit: Maximum results to return. Default 100.
            offset: Starting offset for pagination. Default 0.
        """
        logger.info("search_parsers: instance=%s, query=%r", instance, query)
        params: dict[str, Any] = {
            "query": query,
            "limit": limit,
            "offset": offset,
        }
        data = await request_json(
            instance, "GET", "/v1/parsers/search",
            params=params,
        )
        items = data if isinstance(data, list) else data.get("data", [data])

        logger.info("search_parsers: %d results for %r", len(items), query)
        return store_and_profile(
            items, f"parsers:{instance}",
            extra={"summary": {"total": len(items), "query": query}},
        )

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def get_parser(instance: str, parser_id: str) -> str:
        """[READ] Get a parser or folder by ID.

        Args:
            instance: Name of the registered Sumo Logic instance.
            parser_id: The parser/folder ID.
        """
        safe_id(parser_id, "parser_id")
        data = await request_json(
            instance, "GET", f"/v1/parsers/{parser_id}",
        )
        return format_response(data=data)

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def get_parser_by_path(instance: str, path: str) -> str:
        """[READ] Look up a parser or folder by its full path.

        Use this to verify a parser path exists before using it in a FER.
        Returns the full parser object if found, or an error if the path
        does not exist.

        Args:
            instance: Name of the registered Sumo Logic instance.
            path: Full path (e.g. "/Parsers/System/KnowBe4/KnowBe4 KMSAT C2C").
        """
        data = await request_json(
            instance, "GET", "/v1/parsers/path",
            params={"path": path},
        )
        return format_response(data=data)

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def get_parser_full_path(instance: str, parser_id: str) -> str:
        """[READ] Get the full path of a parser or folder by its ID.

        Returns the path string and path elements (each with id and name).

        Args:
            instance: Name of the registered Sumo Logic instance.
            parser_id: The parser/folder ID.
        """
        safe_id(parser_id, "parser_id")
        data = await request_json(
            instance, "GET", f"/v1/parsers/{parser_id}/path",
        )
        return format_response(data=data)

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def export_parser(instance: str, parser_id: str) -> str:
        """[READ] Export a parser or folder definition.

        Returns the portable definition that can be imported into another
        instance or folder. Use with import_parser to copy parsers between
        instances.

        Args:
            instance: Name of the registered Sumo Logic instance.
            parser_id: ID of the parser/folder to export.
        """
        safe_id(parser_id, "parser_id")
        data = await request_json(
            instance, "GET", f"/v1/parsers/{parser_id}/export",
        )
        return format_response(data=data)

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @identity_guard("parent_id", "/v1/parsers/{parent_id}/path", label_content_path)
    @write_tool
    async def create_parser(
        instance: str,
        parent_id: str,
        name: str,
        description: str,
        parser_type: str,
        content: str = "",
    ) -> str:
        """[WRITE] Create a new parser or folder in the Parsers Library. Requires confirmation before execution.

        Args:
            instance: Name of the registered Sumo Logic instance.
            parent_id: ID of the parent folder to create in.
            name: Name of the parser or folder.
            description: Description of the parser or folder.
            parser_type: Object type — "ParsersLibraryParser" for a parser,
                "ParsersLibraryFolder" for a folder.
            content: Parser definition content using Sumo Logic parser syntax
                     (NOBOUNDS, CSV, JSON, KEYVALUE stanzas). Use export_parser
                     on an existing parser to see the format. For parsers only,
                     not folders.
        """
        logger.info(
            "create_parser: instance=%s, name=%r, parent=%s",
            instance, name, parent_id,
        )
        # Validate client-side (no-silent-no-ops rule): the POST /v1/parsers
        # discriminator accepts exactly these two values. The "...ExportItem"
        # forms this tool used to document exist nowhere in the API spec.
        if parser_type not in ("ParsersLibraryParser", "ParsersLibraryFolder"):
            return format_response(
                status="error",
                message=(
                    f"Invalid parser_type {parser_type!r}. Use "
                    f"'ParsersLibraryParser' for a parser or "
                    f"'ParsersLibraryFolder' for a folder."
                ),
            )
        body: dict[str, Any] = {
            "name": name,
            "description": description,
            "type": parser_type,
        }
        if content:
            body["stanzas"] = content.replace("\\n", "\n")
        resp = await request(
            instance, "POST", "/v1/parsers",
            params={"parentId": parent_id},
            json=body,
        )
        ensure_success(resp)
        data = resp.json()
        pid = data.get("id", "unknown")
        logger.info("Parser %r created (id=%s) on %s", name, pid, instance)
        return format_response(
            data=data,
            message=f"Parser '{name}' created (id={pid}).",
        )

    @mcp.tool()
    @tool_safe
    @write_tool
    async def update_parser(
        instance: str,
        parser_id: str,
        name: str,
        description: str,
        version: int,
        parser_type: str = "",
        content: str = "",
        local_stanzas: str = "",
        instances: str = "",
    ) -> str:
        """[WRITE] Update a parser or folder. Requires Teams approval.

        Requires the current version number for optimistic locking — get it
        from get_parser first.

        For system parsers (isSystem: true), prefer setting `local_stanzas`
        over `content`. localStanzas is Sumo's per-instance extension slot
        that survives platform updates to the base parser; modifying the
        main stanzas on a system parser risks being overwritten when Sumo
        ships parser content updates.

        Args:
            instance: Name of the registered Sumo Logic instance.
            parser_id: The parser/folder ID.
            name: Updated name.
            description: Updated description.
            version: Current version number (required, for optimistic locking).
            parser_type: Object type string. Leave empty to keep current.
            content: Updated parser definition content (the main `stanzas` field).
                     Leave empty to keep current.
            local_stanzas: Per-instance extension stanzas appended to the system
                           parser body. Use this on system parsers (isSystem: true)
                           to add directives/transforms without touching the
                           shipped stanzas. Pass a single space (" ") to explicitly
                           clear an existing localStanzas. Leave empty to keep current.
            instances: Comma-separated instance names, or "all". One approval
                card gates the fan-out across every listed instance.
        """
        safe_id(parser_id, "parser_id")
        target_names = _resolve_targets(instance, instances)

        fetch_identity = _parser_identity(parser_id)
        identities, error = await capture_identities(target_names, fetch_identity, what=f"parser {parser_id}")
        if error:
            return format_response(status="error", message=error)
        if any(json.loads(label)["version"] != version for label in identities.values()):
            return format_response(status="error", message="Parser version differs from the requested version on a target; fetch current versions and retry.")

        async def _apply_one(name_: str) -> dict[str, Any]:
            await verify_identity(name_, fetch_identity, identities[name_], what=f"parser {parser_id}", tool_name="update_parser")
            # Sumo requires `stanzas` on every PUT, even metadata-only changes.
            # Fetch on each target so per-instance current state is preserved
            # for the fields the caller didn't supply.
            need_existing = not content or not local_stanzas
            existing: dict[str, Any] = {}
            if need_existing:
                existing = await request_json(name_, "GET", f"/v1/parsers/{parser_id}")
            if content:
                # Tool parameters pass literal \n as two characters; API wants real newlines.
                resolved_stanzas = content.replace("\\n", "\n")
            else:
                resolved_stanzas = existing.get("stanzas", "")
            if local_stanzas:
                # Empty-string-as-sentinel means "keep current"; pass a single
                # space to explicitly clear an existing localStanzas.
                resolved_local = (
                    "" if local_stanzas.strip() == "" else local_stanzas.replace("\\n", "\n")
                )
            else:
                resolved_local = existing.get("localStanzas", "")
            # PUT discriminator differs from GET ("ParsersLibraryParser[Response]"
            # vs "ParsersLibraryParserUpdate", likewise for folders). Derive the
            # Update type from the fetched object so folder updates work; fall
            # back to the parser Update type when nothing was fetched.
            if parser_type:
                resolved_type = parser_type
            elif existing.get("type"):
                resolved_type = existing["type"].removesuffix("Response").removesuffix("Update") + "Update"
            else:
                resolved_type = "ParsersLibraryParserUpdate"
            body: dict[str, Any] = {
                "name": name,
                "description": description,
                "version": version,
                "type": resolved_type,
                "stanzas": resolved_stanzas,
                "localStanzas": resolved_local,
            }
            resp = await request(name_, "PUT", f"/v1/parsers/{parser_id}", json=body)
            ensure_success(resp)
            logger.info("Parser %s updated on %s", parser_id, name_)
            return resp.json()

        return await multi_instance_write(
            tool_name="update_parser",
            action_summary=f"update_parser({parser_id}, name={name!r}, version={version})",
            parameters={
                "parser_id": parser_id, "parser_targets": {n: json.loads(v) for n, v in identities.items()},
                "changes": {"name": name, "description": description, "content": content,
                            "local_stanzas": local_stanzas, "parser_type": parser_type},
                "version": version, "instances": target_names,
            },
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"parser_id": parser_id},
        )

    @mcp.tool()
    @tool_safe
    @write_tool
    async def delete_parser(
        instance: str,
        parser_id: str,
        instances: str = "",
    ) -> str:
        """[WRITE] Delete a parser or folder. Requires Teams approval.

        Args:
            instance: Name of the registered Sumo Logic instance.
            parser_id: The parser/folder ID to delete.
            instances: Comma-separated instance names, or "all". One approval
                card gates the fan-out across every listed instance.
        """
        safe_id(parser_id, "parser_id")
        target_names = _resolve_targets(instance, instances)

        fetch_identity = _parser_identity(parser_id)
        identities, error = await capture_identities(target_names, fetch_identity, what=f"parser {parser_id}")
        if error:
            return format_response(status="error", message=error)

        async def _apply_one(name: str) -> dict[str, Any]:
            noop = await verify_identity(name, fetch_identity, identities[name], what=f"parser {parser_id}", tool_name="delete_parser", vanished_is_noop=True)
            if noop:
                return noop
            resp = await request(name, "DELETE", f"/v1/parsers/{parser_id}")
            ensure_success(resp)
            logger.info("Parser %s deleted on %s", parser_id, name)
            return {"status": "success"}

        return await multi_instance_write(
            tool_name="delete_parser",
            action_summary=f"delete_parser({parser_id})",
            parameters={"parser_id": parser_id, "parser_targets": {n: json.loads(v) for n, v in identities.items()}, "instances": target_names},
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"parser_id": parser_id},
        )

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @identity_guard("parser_id", "/v1/parsers/{parser_id}", label_name)
    @identity_guard("parent_id", "/v1/parsers/{parent_id}/path", label_content_path)
    @write_tool
    async def copy_parser(
        instance: str,
        parser_id: str,
        parent_id: str,
        name: str = "",
        description: str = "",
    ) -> str:
        """[WRITE] Copy a parser or folder to another location. Requires confirmation before execution.

        Args:
            instance: Name of the registered Sumo Logic instance.
            parser_id: ID of the parser/folder to copy.
            parent_id: ID of the destination parent folder.
            name: Optional new name for the copy. Leave empty to keep original.
            description: Optional new description. Leave empty to keep original.
        """
        logger.info(
            "copy_parser: instance=%s, %s -> parent=%s",
            instance, parser_id, parent_id,
        )
        safe_id(parser_id, "parser_id")
        body: dict[str, Any] = {"parentId": parent_id}
        if name:
            body["name"] = name
        if description:
            body["description"] = description
        resp = await request(
            instance, "POST", f"/v1/parsers/{parser_id}/copy",
            json=body,
        )
        ensure_success(resp)
        data = resp.json()
        new_id = data.get("id", "unknown")
        logger.info(
            "Parser %s copied (new id=%s) on %s",
            parser_id, new_id, instance,
        )
        return format_response(
            data=data,
            message=f"Parser copied (new id={new_id}).",
        )

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @identity_guard("parser_id", "/v1/parsers/{parser_id}", label_name)
    @identity_guard("parent_id", "/v1/parsers/{parent_id}/path", label_content_path)
    @write_tool
    async def move_parser(
        instance: str,
        parser_id: str,
        parent_id: str,
    ) -> str:
        """[WRITE] Move a parser or folder to another location. Requires confirmation before execution.

        Args:
            instance: Name of the registered Sumo Logic instance.
            parser_id: ID of the parser/folder to move.
            parent_id: ID of the destination parent folder.
        """
        logger.info(
            "move_parser: instance=%s, %s -> parent=%s",
            instance, parser_id, parent_id,
        )
        safe_id(parser_id, "parser_id")
        resp = await request(
            instance, "POST", f"/v1/parsers/{parser_id}/move",
            params={"parentId": parent_id},
        )
        ensure_success(resp)
        data = resp.json()
        logger.info("Parser %s moved on %s", parser_id, instance)
        return format_response(data=data, message=f"Parser {parser_id} moved.")

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @identity_guard("parent_id", "/v1/parsers/{parent_id}/path", label_content_path)
    @write_tool
    async def import_parser(
        instance: str,
        parent_id: str,
        definition: str,
    ) -> str:
        """[WRITE] Import a parser or folder definition. Requires confirmation before execution.

        Use with export_parser to copy parsers between instances.

        Args:
            instance: Name of the registered Sumo Logic instance.
            parent_id: ID of the parent folder to import into.
            definition: JSON string of the parser/folder definition
                (from export_parser output).
        """
        logger.info("import_parser: instance=%s, parent=%s", instance, parent_id)
        safe_id(parent_id, "parent_id")
        try:
            body = json.loads(definition)
        except json.JSONDecodeError as e:
            return format_response(status="error", message=f"Invalid JSON in definition parameter: {e}")
        resp = await request(
            instance, "POST", f"/v1/parsers/{parent_id}/import",
            json=body,
        )
        ensure_success(resp)
        data = resp.json()
        pid = data.get("id", "unknown")
        name = data.get("name", "unknown")
        logger.info("Parser %r imported (id=%s) on %s", name, pid, instance)
        return format_response(
            data=data,
            message=f"Parser '{name}' imported (id={pid}).",
        )

    @mcp.tool()
    @tool_safe
    @write_tool
    async def lock_parser(
        instance: str,
        parser_id: str,
        instances: str = "",
    ) -> str:
        """[WRITE] Lock a parser or folder. Requires Teams approval.

        Locked objects can only be localized. Updating or moving requires
        unlocking first. Locking recursively locks all children.

        Args:
            instance: Name of the registered Sumo Logic instance.
            parser_id: ID of the parser/folder to lock.
            instances: Comma-separated instance names, or "all". One approval
                card gates the fan-out across every listed instance.
        """
        safe_id(parser_id, "parser_id")
        target_names = _resolve_targets(instance, instances)
        fetch_identity = _parser_identity(parser_id)
        identities, error = await capture_identities(target_names, fetch_identity, what=f"parser {parser_id}")
        if error:
            return format_response(status="error", message=error)

        async def _apply_one(name: str) -> dict[str, Any]:
            await verify_identity(name, fetch_identity, identities[name], what=f"parser {parser_id}", tool_name="lock_parser")
            resp = await request(name, "POST", f"/v1/parsers/{parser_id}/lock")
            ensure_success(resp)
            logger.info("Parser %s locked on %s", parser_id, name)
            return resp.json()

        return await multi_instance_write(
            tool_name="lock_parser",
            action_summary=f"lock_parser({parser_id})",
            parameters={"parser_id": parser_id, "parser_targets": {n: json.loads(v) for n, v in identities.items()}, "instances": target_names},
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"parser_id": parser_id},
        )

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def test_parser(
        instance: str,
        stanzas: str,
        messages: str,
        parent_folder_id: str,
        parser_name: str = "mcp_test_parser",
        description: str = "Ad-hoc parser test via MCP",
        sample_per_bucket: int = 3,
    ) -> str:
        """[READ] Test parser stanzas against sample messages (dry-run).

        Uses Sumo's parserTester endpoint to compile and apply the provided
        stanzas against sample messages WITHOUT modifying the live parser.
        Returns bucket counts (Parsed/Unparsed/Errors/Dropped) plus example
        events from each bucket showing extracted fields and transforms fired.

        Use to validate a parser change before calling update_parser.
        Iterate: test -> observe failures -> refine stanzas -> retest.

        Notes:
        - The endpoint is undocumented but stable; accepts Basic auth.
        - The parser is ephemeral — nothing is written to the Library.
        - parser_name MUST NOT collide with any transform name in the
          stanzas (triggers a "banned recursion attempt" error).
        - Common compile warnings (e.g. unknown directives) appear in
          configurationCompilationErrors or in per-event warningMessages.

        Args:
            instance: Name of the registered Sumo Logic instance.
            stanzas: Parser configuration (FORMAT, TRANSFORM, MAPPER, etc.).
            messages: Sample log lines. Either a JSON array string
                ('["line1", "line2"]') or newline-separated text.
            parent_folder_id: Folder ID for compile context (required by
                Sumo). Use any Custom folder you have access to — the
                test parser isn't saved, but the folder scopes the compile.
            parser_name: Friendly name for the ephemeral test parser.
            description: Optional description.
            sample_per_bucket: Max example events to include per bucket
                in the summary (default 3).
        """
        logger.info(
            "test_parser: instance=%s, parser_name=%r, parent_folder=%s",
            instance, parser_name, parent_folder_id,
        )
        stripped = messages.strip()
        msg_list: list[str] = []
        if stripped.startswith("["):
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, list):
                    msg_list = [str(m) for m in parsed]
            except json.JSONDecodeError:
                pass
        if not msg_list:
            msg_list = [m for m in messages.splitlines() if m.strip()]

        if not msg_list:
            return format_response(
                status="error",
                message="No messages provided (empty after parse).",
            )

        payload: dict[str, Any] = {
            "events": {"messages": [{"message": m} for m in msg_list]},
            "parentFolderId": parent_folder_id,
            "parser": {
                "name": parser_name,
                "description": description,
                "stanzas": stanzas.replace("\\n", "\n"),
                "localStanzas": "",
                "isPartial": False,
                "type": "ParsersLibraryParser",
            },
        }

        resp = await request(
            instance, "POST", "/v1/parserTester",
            json=payload,
        )
        ensure_success(resp)
        data = resp.json()

        results = data.get("results", {})
        compile_errors = data.get("configurationCompilationErrors", [])

        summary: dict[str, Any] = {
            "total_messages": len(msg_list),
            "bucket_counts": {b: len(results.get(b, [])) for b in results},
        }
        if compile_errors:
            summary["configurationCompilationErrors"] = compile_errors

        examples: dict[str, list[dict[str, Any]]] = {}
        for bucket in (
            "Parsed Events",
            "Unparsed Events",
            "Events With Errors",
            "Dropped Events",
        ):
            evs = results.get(bucket, [])
            if not evs:
                continue
            slim: list[dict[str, Any]] = []
            for ev in evs[:sample_per_bucket]:
                fields = ev.get("fields", {}) or {}
                compact_fields = {
                    k: (v[0] if isinstance(v, list) and v else v)
                    for k, v in fields.items()
                }
                slim.append({
                    "logEntry": (ev.get("logEntry") or "")[:300],
                    "transforms": ev.get("transforms", []),
                    "errors": ev.get("errors", []),
                    "fatalMessages": ev.get("fatalMessages", []),
                    "warningMessages": ev.get("warningMessages", []),
                    "fields": compact_fields,
                })
            examples[bucket] = slim
        if examples:
            summary["examples"] = examples

        logger.info(
            "test_parser: %s",
            summary["bucket_counts"],
        )
        return format_response(data=summary)

    @mcp.tool()
    @tool_safe
    @write_tool
    async def unlock_parser(
        instance: str,
        parser_id: str,
        instances: str = "",
    ) -> str:
        """[WRITE] Unlock a parser or folder. Requires Teams approval.

        Args:
            instance: Name of the registered Sumo Logic instance.
            parser_id: ID of the parser/folder to unlock.
            instances: Comma-separated instance names, or "all". One approval
                card gates the fan-out across every listed instance.
        """
        safe_id(parser_id, "parser_id")
        target_names = _resolve_targets(instance, instances)
        fetch_identity = _parser_identity(parser_id)
        identities, error = await capture_identities(target_names, fetch_identity, what=f"parser {parser_id}")
        if error:
            return format_response(status="error", message=error)

        async def _apply_one(name: str) -> dict[str, Any]:
            await verify_identity(name, fetch_identity, identities[name], what=f"parser {parser_id}", tool_name="unlock_parser")
            resp = await request(name, "POST", f"/v1/parsers/{parser_id}/unlock")
            ensure_success(resp)
            logger.info("Parser %s unlocked on %s", parser_id, name)
            return resp.json()

        return await multi_instance_write(
            tool_name="unlock_parser",
            action_summary=f"unlock_parser({parser_id})",
            parameters={"parser_id": parser_id, "parser_targets": {n: json.loads(v) for n, v in identities.items()}, "instances": target_names},
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"parser_id": parser_id},
        )
