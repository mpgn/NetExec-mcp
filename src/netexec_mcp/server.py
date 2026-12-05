"""FastMCP application entry point.

Milestone 1: boot the server, resolve config + base command, and expose a single
`nxc_health` tool backed by a boot-time `--version` health check. Per PLAN.md the
server refuses to start if the health check fails -- except in suggest mode
(NXC_MODE=suggest), where it warns and continues so the command resolution can be
exercised without nxc.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys

from fastmcp import FastMCP
from fastmcp.server.middleware import Middleware
from fastmcp.tools import ToolResult
from mcp.types import TextContent
from pydantic import TypeAdapter, ValidationError

from .config import Config, ConfigError, nxc_home, pin_nxc_path
from .executor import _folded_args, parse_version, reset_current_tool, run, set_current_tool
from .results import model_view
from . import dynamic, meta, resources
from .modules import register_enabled, workspace

mcp = FastMCP("netexec-mcp")


class ToolAuditMiddleware(Middleware):
    """Record which MCP tool issued each command, for the audit log. Wraps every tool call
    in both tool modes and stashes the tool name in a contextvar that executor.execute()
    reads when writing the audit. In dynamic mode the inner ``mcp.call_tool`` re-enters this
    hook, so the REAL tool (e.g. ``smb_ntds``) is recorded, not the ``nxc_call`` wrapper --
    a crash-proof, mode-independent record of what actually ran."""

    async def on_call_tool(self, context, call_next):
        name = getattr(getattr(context, "message", None), "name", None)
        token = set_current_tool(name)
        try:
            return await call_next(context)
        finally:
            reset_current_tool(token)


class ModelViewMiddleware(Middleware):
    """The single model boundary: rewrite every tool result into its ``model_view`` (capped
    redundant stdout, no duplicate argv, verdict first), in BOTH tool modes. Rebuilds both the
    ``structuredContent`` and the serialized-JSON text block, so whichever one a client hands
    its model is the same view. Only touches results whose content is that JSON text (a dict
    return); anything else passes through. In dynamic mode the inner ``mcp.call_tool`` of
    ``nxc_call`` re-enters this hook, so the view runs twice there -- it is idempotent."""

    async def on_call_tool(self, context, call_next):
        result = await call_next(context)
        sc = getattr(result, "structured_content", None)
        if not isinstance(sc, dict) or not all(
            isinstance(block, TextContent) for block in (result.content or [])
        ):
            return result
        view = model_view(sc)
        if list(view.items()) == list(sc.items()):
            return result
        return ToolResult(structured_content=view, meta=result.meta, is_error=result.is_error)


# Keys that only ever appear in a JSON Schema, never in a real argument payload.
_SCHEMA_ECHO_KEYS = {"type", "properties", "additionalProperties", "required",
                     "$schema", "title", "description", "definitions", "$defs"}
_JSON_SCHEMA_TYPES = {"object", "array", "string", "number", "integer", "boolean", "null"}

# The types of nxc_call's own common params (dynamic.register, nxc_call's signature).
_COMMON_TYPES = {"targets": TypeAdapter(list | str | None),
                 "local_auth": TypeAdapter(bool | None)}
_STR_OR_NONE = TypeAdapter(str | None)


def _fits_nxc_call(param: str, value) -> bool:
    try:
        _COMMON_TYPES.get(param, _STR_OR_NONE).validate_python(value)
    except ValidationError:
        return False
    return True


class NormalizeArgsMiddleware(Middleware):
    """Repair common small-model call-shape failures, before pydantic validation, in both tool
    modes. Two independent repairs:

    (1) FLATTENED / JSON-STRING nxc_call. Weaker models put the *target tool's* parameters at the
    top level of nxc_call -- nxc_call(name="smb_get_file", share="all", ...) -- instead of nested
    under `arguments`, or send `arguments` as a JSON *string*. FastMCP would reject the strays as
    unexpected kwargs (a misleading error the model then loops on). Fold them into `arguments` so
    the call routes. A flatten is recorded in `_folded_args` so execute() notes it in the audit
    and nxc_call hints the model to nest next time; an explicit `arguments` entry wins over a
    flattened duplicate. Only nxc_call has the name+arguments indirection -- its inner dispatch
    re-enters this hook as the real tool (name != "nxc_call") and is left alone.

    (2) SCHEMA ECHO. Some clients (e.g. Cline) render a tool's input *schema* under a heading
    literally called "Arguments", and weaker models copy that schema back as the call arguments
    -- e.g. nxc_health(type="object", properties={}, additionalProperties=false). A no-arg tool
    hard-errors on that, so the model burns a step or loops. When the payload is unmistakably a
    schema echo (a JSON `type` plus properties/additionalProperties, and nothing but schema keys),
    replace it with {} so the call proceeds: no-arg tools succeed, and tools with required args
    return a clean "field required" error. The signature is narrow enough never to touch a genuine
    call."""

    async def on_call_tool(self, context, call_next):
        msg = getattr(context, "message", None)
        args = getattr(msg, "arguments", None)
        token = None
        # (1) flattened / JSON-string nxc_call -> fold into `arguments`
        if isinstance(args, dict) and getattr(msg, "name", None) == "nxc_call":
            a = dict(args)
            changed = False
            if isinstance(a.get("arguments"), str):
                try:
                    a["arguments"] = json.loads(a["arguments"])
                    changed = True
                except (ValueError, TypeError):
                    pass
            # (1a) a common param of the wrong type at the top level (username=123,
            # local_auth="maybe"): pydantic would reject nxc_call itself, before nxc_call could
            # answer with the mode refusal (review of 12-05). Moved into `arguments`, where the
            # tool's own check judges it, after the mode; an `arguments` entry of that name wins.
            bad = [k for k in dynamic.NXC_CALL_FIRST_CLASS
                   if k in a and not _fits_nxc_call(k, a[k])]
            if bad and isinstance(a.get("arguments") or {}, dict):
                inner = dict(a.get("arguments") or {})
                for k in bad:
                    v = a.pop(k)
                    if dynamic._absent(inner.get(k)):
                        inner[k] = v
                a["arguments"] = inner
                changed = True
            # First-class nxc_call params (targets/username/password/domain) are declared kwargs,
            # not strays: leave them top-level for nxc_call to fold silently (no nag).
            strays = {k: v for k, v in a.items()
                      if k not in ("name", "arguments") and k not in dynamic.NXC_CALL_FIRST_CLASS}
            if strays and "name" in a:
                inner = a.get("arguments")
                inner = dict(inner) if isinstance(inner, dict) else {}
                # Preserve first-class top-level params (targets/...) in place; fold only the
                # genuine strays. (A bare rebuild to {name, arguments} would drop them.)
                kept = {k: v for k, v in a.items() if k in dynamic.NXC_CALL_FIRST_CLASS}
                a = {"name": a["name"], **kept, "arguments": {**strays, **inner}}
                changed = True
                token = _folded_args.set(sorted(strays))
            if changed:
                msg.arguments = a
                args = a
            # (1b) no `name`: pydantic would answer "name: Missing required argument" and call
            # every tool parameter sent next to it an "Unexpected keyword argument" (the fold
            # above needs the name). Answer with what `name` is and where those parameters go,
            # still flagged as an error like pydantic's (the bench and clients key on isError).
            if not a.get("name"):
                reply = dynamic.missing_name_reply(a)
                if reply is not None:
                    return ToolResult(structured_content=reply, is_error=True)
        # (2) schema echo -> {}
        if (isinstance(args, dict) and args.get("type") in _JSON_SCHEMA_TYPES
                and ("properties" in args or "additionalProperties" in args)
                and set(args) <= _SCHEMA_ECHO_KEYS):
            msg.arguments = {}
            args = {}
        # (3) wrapper bleed: the dynamic-mode `arguments` convention leaks onto SIBLING tools.
        # A zero-arg/other tool called as {"arguments": {...}} would pydantic-reject as
        # extra_forbidden (nxc_health was the #1 retry victim fleet-wide), so unwrap it. nxc_call
        # itself legitimately takes `arguments`, so it is exempt.
        if (isinstance(args, dict) and getattr(msg, "name", None) != "nxc_call"
                and set(args) == {"arguments"}):
            inner = args.get("arguments")
            msg.arguments = dict(inner) if isinstance(inner, dict) else {}
        try:
            return await call_next(context)
        finally:
            if token is not None:
                _folded_args.reset(token)


# Resolved once at startup by main(); cached for tool calls.
_config: Config | None = None


def get_config() -> Config:
    global _config
    if _config is None:
        _config = Config.from_env()
    return _config


def _check_version(config: Config) -> dict:
    """Run `<base> --version` and summarise the result."""
    try:
        result = run([*config.base_command, "--version"], timeout=config.timeout)
    except FileNotFoundError:
        return {
            "ok": False,
            "version": None,
            "base_command": config.base_command,
            "returncode": None,
            "error": f"Executable not found: {config.base_command[0]!r}",
            # Surfaced even on failure so an operator can see WHERE we looked.
            "nxc_home": str(nxc_home()),
            "workspace": config.workspace,
        }

    version = parse_version(result.stdout) or parse_version(result.stderr)
    last_line = next(
        (ln.strip() for ln in reversed(result.stdout.splitlines()) if ln.strip()),
        "",
    )
    # Health is gauged by whether we got a parseable version back, NOT by the
    # exit code: nxc returns 1 even on a successful `--version`. A missing
    # executable is already handled above via FileNotFoundError.
    return {
        "ok": version is not None,
        "version": version,
        "base_command": config.base_command,
        "returncode": result.returncode,
        "detail": last_line,
        # The resolved nxc home (honors NXC_PATH) and the active workspace. These
        # pin down WHERE nxc writes and where our workspace_* reads look, so an
        # agent running one isolated home per lab/run can confirm the isolation
        # (e.g. NXC_PATH=/runs/lab-x -> nxc_home ".../lab-x"). See the per-run
        # isolation note in the README.
        "nxc_home": str(nxc_home()),
        "workspace": config.workspace,
    }


@mcp.tool()
def nxc_health() -> dict:
    """Report the configured NetExec base command and its --version output.

    Returns a dict with `ok`, the parsed `version`, the resolved `base_command`,
    the process `returncode`, the raw version `detail` line, the resolved
    `nxc_home` (honors NXC_PATH), and the active `workspace`. The last two let an
    agent confirm per-run isolation: launch the server with a unique NXC_PATH per
    lab/run and each run reads and writes its own nxc home.
    """
    return _check_version(get_config())


def _warn_if_surface_too_large(mcp) -> None:
    """Full mode: warn if the tool surface likely overflows a small model's context."""
    try:
        import json

        tools = asyncio.run(mcp.list_tools())
        approx = sum(
            len(json.dumps(t.to_mcp_tool().model_dump(exclude_none=True)))
            for t in tools
        ) // 4
    except Exception:
        return
    if approx > 30_000:
        print(
            f"[netexec-mcp] WARNING: tool surface ~{approx:,} tokens across "
            f"{len(tools)} tools -- small-context models (<~40k) will likely fail or "
            f"truncate. Set NXC_TOOL_MODE=dynamic, or narrow NXC_PROTOCOLS.",
            file=sys.stderr,
        )


def main() -> None:
    pin_nxc_path()           # before anything reads NXC_PATH: this process and every nxc it starts
    try:
        config = Config.from_env()
    except ConfigError as exc:
        print(f"[netexec-mcp] configuration error: {exc}", file=sys.stderr)
        sys.exit(2)

    global _config
    _config = config

    health = _check_version(config)
    base = " ".join(config.base_command)
    if health["ok"]:
        print(f"[netexec-mcp] NetExec {health['version']} OK via: {base}", file=sys.stderr)
        print(f"[netexec-mcp] operating mode: {config.mode}", file=sys.stderr)
    else:
        reason = health.get("error") or f"returncode={health['returncode']}"
        msg = f"[netexec-mcp] NetExec health check failed for {base!r} ({reason})."
        if config.dry_run:
            print(msg + " Continuing because NXC_MODE=suggest.", file=sys.stderr)
        else:
            print(
                msg + " Refusing to start. Set NXC_COMMAND or fix the install.",
                file=sys.stderr,
            )
            sys.exit(1)

    meta.register(mcp, get_config)
    resources.register(mcp, get_config)
    workspace.register(mcp, get_config)  # offline recall of nxc's workspace DB (always on)
    registered = register_enabled(mcp, get_config, config.protocols)
    skipped = [p for p in config.protocols if p not in registered]
    print(f"[netexec-mcp] protocol tools registered: {', '.join(registered) or 'none'}", file=sys.stderr)
    if skipped:
        print(f"[netexec-mcp] enabled but not yet implemented: {', '.join(skipped)}", file=sys.stderr)

    # Repair schema-echo argument payloads before validation (both modes), record the issuing
    # tool on every audited command, then rewrite each result into its model view. All three
    # only hook on_call_tool, so they don't affect tool listing; all are added before the
    # dynamic middleware.
    mcp.add_middleware(NormalizeArgsMiddleware())
    mcp.add_middleware(ToolAuditMiddleware())
    mcp.add_middleware(ModelViewMiddleware())

    if config.tool_mode == "dynamic":
        # Snapshot the full tool surface BEFORE installing the hiding middleware -- the
        # middleware filters the server's own list_tools too (see dynamic.py).
        full_tools = asyncio.run(mcp.list_tools())
        # The nxc -M module catalog, so the long-tail modules (raisechild, nopac, ...)
        # are searchable via nxc_find_tool and route to nxc_run_module -- otherwise they are
        # invisible to discovery. Default: the list shipped with the MCP (no nxc process at
        # startup); NXC_MODULE_CATALOG=live asks the installed nxc, one -L per enabled protocol.
        modules, catalog = None, "live: one `nxc -L` per protocol"
        if config.module_catalog == "static":
            modules, catalog = meta.static_module_catalog(config.protocols, health.get("detail"))
        if modules is None:
            modules = asyncio.run(meta.collect_module_catalog(get_config, config.protocols))
        print(f"[netexec-mcp] module catalog: {catalog}", file=sys.stderr)
        index = dynamic.build_index(full_tools, modules)
        dynamic.register(mcp, get_config, index)
        mcp.add_middleware(dynamic.DynamicModeMiddleware())
        mcp.instructions = dynamic.DYNAMIC_INSTRUCTIONS
        n_tools = sum(1 for e in index if e.kind == "tool")
        n_modules = sum(1 for e in index if e.kind == "module")
        print(
            f"[netexec-mcp] tool mode: dynamic (default) -- {n_tools} tools (+{n_modules} -M "
            f"modules) behind {len(dynamic.DYNAMIC_VISIBLE)} meta-tools; discover via "
            f"nxc_find_tool/nxc_catalog, run via nxc_call. Set NXC_TOOL_MODE=static to expose every tool.",
            file=sys.stderr,
        )
    else:
        _warn_if_surface_too_large(mcp)

    # Suppress FastMCP's startup banner (v4+) by default -- it is cosmetic noise that
    # clutters the client's server log on every launch. Re-enable with
    # FASTMCP_SHOW_SERVER_BANNER=true. (Passing show_banner explicitly bypasses
    # FastMCP's own reading of that env var, so we read it here ourselves.)
    show_banner = os.environ.get("FASTMCP_SHOW_SERVER_BANNER", "").strip().lower() in (
        "1", "true", "yes", "on",
    )
    mcp.run(show_banner=show_banner)


if __name__ == "__main__":
    main()
