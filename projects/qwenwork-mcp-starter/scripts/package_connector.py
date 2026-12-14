#!/usr/bin/env python3
"""Validate and package a QwenWork MCP connector ZIP archive.

Usage:
    python3 scripts/package_connector.py --mode oauth --url https://your-domain.com/mcp --provider-name "Acme Corp"
    python3 scripts/package_connector.py --mode api_key --url https://your-domain.com/mcp --provider-name "Acme Corp" --out dist/my-connector.zip
"""

from __future__ import annotations

import argparse
import json
import re
import zipfile
from pathlib import Path
from urllib.parse import urlparse

SERVER_KEY_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,127}$")
TEMPLATE_VAR_RE = re.compile(r"\{([A-Za-z0-9_]+)\}")
MAX_ZIP_BYTES = 50 * 1024 * 1024
PLACEHOLDER_URL_HOSTS = {"api.example.com", "example.com"}


def _validate_credential_config(credential_config: dict | None) -> list[str]:
    errors: list[str] = []
    if not isinstance(credential_config, dict):
        return ["api_key mode requires a valid credential-config.json object."]

    fields = credential_config.get("fields")
    if not isinstance(fields, list) or not fields:
        errors.append("credential-config.json must define a non-empty 'fields' list.")
        declared_keys: set[str] = set()
    else:
        declared_keys = set()
        for idx, item in enumerate(fields):
            if not isinstance(item, dict) or not item.get("key") or not item.get("display_name"):
                errors.append(
                    f"credential-config.json fields[{idx}] must include 'key' and 'display_name'."
                )
            else:
                declared_keys.add(str(item["key"]))

    headers = credential_config.get("headers")
    if not isinstance(headers, list) or not headers:
        errors.append("credential-config.json must define a non-empty 'headers' list.")
    elif len(headers) > 16:
        errors.append("credential-config.json supports at most 16 header mappings.")
    else:
        for idx, hdr in enumerate(headers):
            if not isinstance(hdr, dict) or not hdr.get("name") or not hdr.get("value_template"):
                errors.append(
                    f"credential-config.json headers[{idx}] must include 'name' and 'value_template'."
                )
                continue
            refs = set(TEMPLATE_VAR_RE.findall(str(hdr["value_template"])))
            unknown_refs = refs - declared_keys
            if unknown_refs:
                errors.append(
                    f"credential-config.json headers[{idx}] references undeclared field(s): {sorted(unknown_refs)}"
                )

    return errors


def validate_configs(
    connector: dict,
    mcp: dict,
    credential_config: dict | None,
    *,
    allow_placeholders: bool = False,
) -> list[str]:
    errors: list[str] = []
    server_key = connector.get("server_key", "")
    if not isinstance(server_key, str) or not SERVER_KEY_RE.match(server_key):
        errors.append(
            f"Invalid server_key {server_key!r}: must be 2-128 chars, lowercase alphanumeric/_/-, starting with alphanumeric."
        )

    desc = connector.get("description", "")
    if not isinstance(desc, str) or not desc.strip() or len(desc) > 4000:
        errors.append("connector.json description must be a non-empty string <= 4000 characters.")

    for req_field in ("display_name", "display_name_cn", "version", "provider_name", "category_code"):
        val = connector.get(req_field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"connector.json missing required field: {req_field}")

    provider_name = str(connector.get("provider_name", ""))
    if not allow_placeholders and ("[请填写" in provider_name or "example" in provider_name.lower()):
        errors.append(
            f"connector.json provider_name ({provider_name!r}) still looks like a placeholder; pass --provider-name or edit connector.json."
        )

    servers = mcp.get("mcpServers")
    if not isinstance(servers, dict) or len(servers) != 1:
        errors.append(".mcp.json must define exactly one server under 'mcpServers'.")
        return errors

    if server_key not in servers:
        errors.append(
            f".mcp.json mcpServers key ({list(servers.keys())}) must exactly match connector.json server_key ({server_key!r})."
        )
        return errors

    server_cfg = servers[server_key]
    if not isinstance(server_cfg, dict):
        errors.append(f".mcp.json mcpServers[{server_key!r}] must be an object.")
        return errors

    if server_cfg.get("type") != "http":
        errors.append(".mcp.json server 'type' must be 'http'.")

    url = str(server_cfg.get("url", ""))
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        errors.append(f".mcp.json server 'url' must be a valid HTTPS URL (got {url!r}).")
    elif not allow_placeholders and (parsed.hostname or "").lower() in PLACEHOLDER_URL_HOSTS:
        errors.append(
            f".mcp.json server 'url' ({url!r}) uses a placeholder host; pass --url https://your-domain/mcp."
        )

    if server_cfg.get("headers"):
        errors.append(
            ".mcp.json must NOT contain non-empty static 'headers'; configure credentials via auth_type."
        )

    auth_type = server_cfg.get("auth_type")
    if auth_type not in ("none", "api_key", "oauth"):
        errors.append(f".mcp.json auth_type must be none|api_key|oauth (got {auth_type!r}).")

    if auth_type == "api_key":
        errors.extend(_validate_credential_config(credential_config))

    return errors


def build_connector_zip(
    *,
    source_dir: Path,
    output_zip: Path,
    override_url: str | None = None,
    override_server_key: str | None = None,
    override_provider_name: str | None = None,
    allow_placeholders: bool = False,
) -> Path:
    connector_path = source_dir / "connector.json"
    mcp_path = source_dir / ".mcp.json"
    cred_path = source_dir / "credential-config.json"

    connector = json.loads(connector_path.read_text(encoding="utf-8"))
    mcp = json.loads(mcp_path.read_text(encoding="utf-8"))
    credential_config = (
        json.loads(cred_path.read_text(encoding="utf-8")) if cred_path.exists() else None
    )

    if override_provider_name is not None:
        connector["provider_name"] = override_provider_name

    if override_server_key:
        old_key = connector.get("server_key")
        connector["server_key"] = override_server_key
        servers = mcp.get("mcpServers")
        if isinstance(servers, dict) and isinstance(old_key, str) and old_key in servers:
            servers[override_server_key] = servers.pop(old_key)

    if override_url:
        key = connector.get("server_key")
        servers = mcp.get("mcpServers")
        if isinstance(servers, dict) and isinstance(key, str) and key in servers and isinstance(servers[key], dict):
            servers[key]["url"] = override_url

    errors = validate_configs(
        connector,
        mcp,
        credential_config,
        allow_placeholders=allow_placeholders,
    )
    if errors:
        raise ValueError("Connector validation failed:\n- " + "\n- ".join(errors))

    output_zip.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "connector.json",
            json.dumps(connector, ensure_ascii=False, indent=2) + "\n",
        )
        zf.writestr(
            ".mcp.json",
            json.dumps(mcp, ensure_ascii=False, indent=2) + "\n",
        )
        if credential_config is not None:
            zf.writestr(
                "credential-config.json",
                json.dumps(credential_config, ensure_ascii=False, indent=2) + "\n",
            )

    if output_zip.stat().st_size > MAX_ZIP_BYTES:
        raise ValueError("Generated ZIP exceeds QwenWork's 50 MB limit.")
    return output_zip


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate and package a QwenWork MCP connector ZIP.")
    parser.add_argument(
        "--mode",
        choices=("none", "api_key", "oauth"),
        required=True,
        help="Authentication mode template under connector-configs/",
    )
    parser.add_argument("--url", help="Override HTTPS MCP server URL (e.g. https://api.your-domain.com/mcp)")
    parser.add_argument("--server-key", help="Override server_key in both connector.json and .mcp.json")
    parser.add_argument("--provider-name", help="Override provider_name in connector.json")
    parser.add_argument(
        "--allow-placeholders",
        action="store_true",
        help="Allow template placeholder provider_name or api.example.com URL (for dry-run only)",
    )
    parser.add_argument("--out", help="Output ZIP path (default: dist/<server_key>.zip)")
    args = parser.parse_args()

    project_root = Path(__file__).resolve().parent.parent
    source_dir = project_root / "connector-configs" / args.mode
    default_key = args.server_key or json.loads(
        (source_dir / "connector.json").read_text(encoding="utf-8")
    )["server_key"]
    output_zip = Path(args.out) if args.out else project_root / "dist" / f"{default_key}.zip"

    result = build_connector_zip(
        source_dir=source_dir,
        output_zip=output_zip,
        override_url=args.url,
        override_server_key=args.server_key,
        override_provider_name=args.provider_name,
        allow_placeholders=args.allow_placeholders,
    )
    print(f"Packaged QwenWork connector ZIP: {result}")
    with zipfile.ZipFile(result, "r") as zf:
        for info in zf.infolist():
            print(f"  - {info.filename} ({info.file_size} bytes)")


if __name__ == "__main__":
    main()
