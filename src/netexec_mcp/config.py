"""Environment resolution and NetExec base-command detection.

The base command is how this server invokes nxc. Resolution order (per PLAN.md):
  1. NXC_COMMAND env (shlex-parsed) if set -- covers uv/poetry/pipx/docker installs.
  2. else auto-detect `nxc` / `netexec` on PATH.
  3. else fail fast with setup help.
"""

from __future__ import annotations

import asyncio
import configparser
import os
import re
import shlex
import shutil
from dataclasses import dataclass
from pathlib import Path

# All protocol-modules nxc supports that we expose as tool groups. Enabled subset
# is controlled by NXC_PROTOCOLS; default is all of them.
DEFAULT_PROTOCOLS = [
    "smb", "ldap", "winrm", "ssh", "mssql", "wmi", "rdp", "ftp", "nfs", "vnc", "psql",
]

# The single operating-mode control (NXC_MODE), with four escalating levels:
#   suggest -- return the resolved command, never execute (the auditor runs it).
#              Scope is still enforced; offensive commands *can* be previewed.
#   recon   -- execute read-only enumeration; everything beyond it is blocked. (default)
#   loot    -- also permit read-only *credential-dumping* (sam/lsa/ntds/gpp/roasting):
#              no state change on the target, but it harvests credential material.
#   full    -- execute everything, including state-changing / privilege-escalation
#              actions (exec, write, spray, coercion-with-listener, exploits).
# The recon<loot<full split mirrors nxc's own module taxonomy (ENUMERATION <
# CREDENTIAL_DUMPING < PRIVILEGE_ESCALATION).
VALID_MODES = ("suggest", "recon", "loot", "full")

# How the tool surface is presented (NXC_TOOL_MODE), independent of the operating
# mode above:
#   dynamic -- (DEFAULT) expose only a few meta-tools (catalog/find/describe/call);
#              the real tools stay registered + callable but are hidden from tools/list.
#              Keeps the ~46k-token tool surface out of the model's context window --
#              what makes the server usable on small-context models (and ~8x cheaper on
#              big ones, same quality). See dynamic.py. Benchmark: dynamic is net-positive
#              or neutral for 4/5 models tested and the ONLY viable mode for <=8B/32k.
#   static  -- register every enabled tool as a first-class MCP tool (opt-out). Best for
#              a decisive one-shot model, or to avoid discovery round-trips on a
#              big-context model. On a small context the ~46k surface overflows -> a
#              startup warning is emitted.
VALID_TOOL_MODES = ("static", "dynamic")

# NXC_MODULE_CATALOG -- where the dynamic mode's `-M` module catalog comes from:
#   static -- the list shipped in netexec_mcp/data/nxc_modules.json (default), generated from a
#             given nxc by scripts/gen_module_catalog.py: no nxc process at startup, and the same
#             index on every start.
#   live   -- ask the installed nxc at every startup (`nxc <proto> -L` per protocol): sees custom
#             modules in NXC_PATH/modules and an nxc newer than the shipped list.
VALID_MODULE_CATALOGS = ("static", "live")


class ConfigError(RuntimeError):
    """Raised when the server cannot determine a valid configuration."""


def nxc_home() -> Path:
    """nxc's home dir, mirroring ``nxc/paths.py``: ``$NXC_PATH`` if set, else
    ``~/.nxc``. Identical on Linux/macOS/Windows -- nxc uses ``expanduser`` (no
    ``%APPDATA%``/appdirs), so ``~`` resolves to ``C:\\Users\\<user>`` on Windows.
    Honoring nxc's own env var keeps our reads aligned with wherever nxc writes.
    """
    override = os.environ.get("NXC_PATH")
    if override and override.strip():
        return Path(os.path.expanduser(override.strip()))
    return Path(os.path.expanduser("~/.nxc"))


def nxc_config_path() -> Path:
    """Path to ``nxc.conf`` under the resolved nxc home."""
    return nxc_home() / "nxc.conf"


def nxc_workspace_dir() -> Path:
    """The ``workspaces/`` dir (per-protocol ``.db`` files) under the nxc home."""
    return nxc_home() / "workspaces"


def loot_dir() -> Path:
    """Per-run loot dir under the nxc home (NXC_PATH-isolated). Default output location for the
    roasting tools' hash files."""
    return nxc_home() / "loot"


def output_dir() -> Path:
    """Per-run dir under the nxc home (NXC_PATH-isolated) for the files nxc writes on a tool's
    behalf: relay list, hosts file, krb5.conf, ticket ccache."""
    return nxc_home() / "output"


def written_file(path: str, base: Path, *, create: bool) -> str:
    """ABSOLUTE path for a file nxc writes on a tool's behalf. An absolute ``path`` is used
    verbatim; a relative one resolves under ``base``, clamped inside it (a ``../`` escape keeps only
    its basename, as in :func:`download_target`). nxc would otherwise resolve it against ITS OWN
    cwd, which depends on how nxc is launched: the NetExec checkout under ``uv run --directory``,
    the MCP client's cwd with a plain binary (pipx, ``uv tool``, a venv). The file then landed where
    the agent was never told, and the tools that read it back (hosts file, krb5.conf) looked in the
    MCP's own cwd and silently returned nothing. ``create`` makes the parent dir, for a call that
    will actually run."""
    p = os.path.expanduser(path)
    if not os.path.isabs(p):
        b = os.path.normpath(str(base))
        p = os.path.normpath(os.path.join(b, p))
        if p == b or not p.startswith(b + os.sep):
            bn = os.path.basename(path.rstrip("/\\"))
            p = os.path.join(b, bn if bn not in ("", ".", "..") else "output")
    if create:
        os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
    return p


def disk_state(path: str, folder: bool = False):
    """What sits at ``path`` before a retrieval, to compare after it: None when nothing is
    there; for a file its (mtime_ns, size, inode); for a folder the same for every file and
    subfolder under it, by relative path. nxc opens the destination for writing, so a call
    that wrote the file changes its mtime even when the bytes are the same."""
    try:
        if folder:
            if not os.path.isdir(path):
                return None
            state = {}
            for root, dirs, files in os.walk(path):
                for name in dirs + files:
                    full = os.path.join(root, name)
                    try:
                        st = os.lstat(full)   # a dangling link made the whole state None
                    except OSError:           # an entry removed during the walk
                        continue
                    state[os.path.relpath(full, path)] = (st.st_mtime_ns, st.st_size, st.st_ino)
            return state
        if not os.path.isfile(path):
            return None
        st = os.stat(path)
        return (st.st_mtime_ns, st.st_size, st.st_ino)
    except OSError:
        return None


def report_download(result: dict, cfg, path: str, was_rel: bool, *, folder: bool = False,
                    before=None) -> dict:
    """Set ``saved_to`` from what is on disk after the call, not from the path that was asked:
    a call that retrieved nothing used to return ``saved_to`` all the same. ``before`` is the
    :func:`disk_state` of ``path`` taken before the call (download_target returns it): a file
    an earlier call left there, unchanged by this one, is not this call's download. Without
    that check a failed retrieval to a used path reported the old file (psql_get_file as a role
    without the right, after a superuser had fetched the same file, 2026-12-18). It cannot tell
    two calls apart that write the same path at the same time: each sees the file change.
    In suggest mode nothing ran, so ``saved_to`` is where the file would land."""
    kind = "folder" if folder else "file"
    found = os.path.isdir(path) if folder else os.path.isfile(path)
    if not cfg.dry_run and not found:
        result["saved_to"] = None
        result["download_note"] = (f"no {kind} at {path} after the call: nothing was retrieved. "
                                   "Read records/stdout for the reason.")
        return result
    if not cfg.dry_run and before is not None and disk_state(path, folder) == before:
        result["saved_to"] = None
        result["download_note"] = (f"the {kind} at {path} is from before this call, which did not "
                                   f"change it: nothing was retrieved. Read records/stdout for the "
                                   f"reason; the {kind} there is an earlier download.")
        return result
    result["saved_to"] = path
    if not cfg.dry_run and result.get("timed_out"):
        # nxc writes the file as it receives it: a timeout leaves part of it, over any earlier copy
        result["download_note"] = (f"the call timed out, so the {kind} at {path} may be a partial "
                                   "download: read records/stdout, and retry with a longer timeout.")
    elif not cfg.dry_run and not folder and os.path.getsize(path) == 0:
        result["download_note"] = (f"{path} is empty. nxc creates the file before it downloads, "
                                   "so the transfer may have failed: read records/stdout.")
    if was_rel:
        result["local_path_note"] = (f"local_path was relative/omitted; {kind} written to {path!r}. "
                                     "Use that absolute path (saved_to) to read it.")
    return result


def ccache_name(path: str) -> str:
    """nxc saves --generate-tgt / --generate-st as ``<name>.ccache`` whatever the name given
    (it strips a trailing .ccache, then adds one), so the path reported must carry it too."""
    return path if path.endswith(".ccache") else path + ".ccache"


def input_file(path: str, cfg) -> str:
    """ABSOLUTE path for a local file nxc READS on a tool's behalf: a ccache, a certificate or key,
    a DPAPI masterkey or backup key file, a file to upload. The reading side of
    :func:`written_file` / :func:`download_target`: nxc resolves a relative path against ITS OWN cwd
    (the NetExec checkout under ``uv run --directory``), so a relative ccache was "File not found"
    (klist lab test, 2026-11-12). A relative path is looked up where the tools write, so a file one
    tool wrote reads back by the same name: the nxc home, then its output, downloads and loot dirs
    (:func:`input_file_dirs`), first match wins; with no match it is taken from the nxc home and the
    executor refuses the call. Never the MCP's cwd, which depends on how the client launched it."""
    p = os.path.expanduser(path)
    if os.path.isabs(p):
        return p
    for base in input_file_dirs(cfg):
        candidate = os.path.abspath(os.path.join(str(base), p))
        if os.path.isfile(candidate):
            return candidate
    return os.path.abspath(os.path.join(str(nxc_home()), p))


def input_file_dirs(cfg) -> list[Path]:
    """Where a relative input path is looked up, in order: the nxc home, then the dirs the tools
    write into (smb_generate_tgt and store_ticket -> output, the get-file tools -> downloads, the
    roasting tools -> loot)."""
    return [nxc_home(), output_dir(), resolve_downloads_dir(cfg), loot_dir()]


def pin_nxc_path() -> str | None:
    """Make NXC_PATH absolute for this process and every nxc it starts; call once at startup.

    nxc reads NXC_PATH with ``normpath`` only (nxc/paths.py): no ``~`` expansion (it made a folder
    literally named ``~``), ``""`` becomes ``.`` (nxc's own cwd), and a relative value resolves
    against nxc's cwd while this server resolved it against its own, so the two looked in different
    places (klist dumps came back empty, input and output paths stayed relative). A blank value is
    removed, so both fall back to ``~/.nxc``. The folder is created when missing (nxc failed at
    startup when its parent did not exist). Returns the pinned path, or None when unset."""
    raw = os.environ.get("NXC_PATH")
    if raw is None:
        return None
    if not raw.strip():
        del os.environ["NXC_PATH"]
        return None
    pinned = os.path.abspath(os.path.expanduser(raw.strip()))
    os.environ["NXC_PATH"] = pinned
    try:
        os.makedirs(pinned, exist_ok=True)
    except OSError:
        pass                                   # nxc reports its own error on the first call
    return pinned


# One --klist-dump at a time in this server: all dumps share one folder, and two at once on a
# host would each find the other's files between their before/after snapshots.
KLIST_DUMP_LOCK = asyncio.Lock()


def klist_snapshot(folder=None) -> dict[str, tuple[int, int]]:
    """``{absolute path: (mtime_ns, size)}`` of the ccache files in the klist dump folder
    (``<nxc_home>/logs/klist`` by default), taken before and after a dump."""
    folder = Path(folder) if folder else nxc_home() / "logs" / "klist"
    if not folder.is_dir():
        return {}
    out = {}
    for f in folder.iterdir():
        if f.suffix == ".ccache" and f.is_file():
            st = f.stat()
            out[str(f.resolve())] = (st.st_mtime_ns, st.st_size)
    return out


def klist_ccaches(dumps: list[dict], before: dict[str, tuple[int, int]]) -> list[dict]:
    """The ccache files a ``--klist-dump`` call wrote, as ``[{host, principal, logon_id, ccache}]``
    with an ABSOLUTE ``ccache`` path. nxc prints only the folder (``results.parse_klist_dumps``)
    and names each file ``<hostname>_<host>_<date>_<time>_<principal>_<logon id>.ccache`` in a
    folder shared by every host and every earlier dump, so a file counts when it is new or changed
    since ``before`` (a :func:`klist_snapshot` taken under :data:`KLIST_DUMP_LOCK`) and its name
    carries the host."""
    out: list[dict] = []
    for host, folder in dict.fromkeys((d["host"], d["dir"]) for d in dumps):
        # nxc's file names turn the ":" of an IPv6 host into "_".
        name_re = re.compile(rf"_{re.escape(host.replace(':', '_'))}_\d{{4}}-\d{{2}}-\d{{2}}_\d{{6}}_"
                             r"(?P<principal>.+)_(?P<logon_id>0x[0-9a-fA-F]+)\.ccache$")
        for path, stamp in sorted(klist_snapshot(folder).items()):
            if before.get(path) == stamp:
                continue                             # there before the call, untouched
            m = name_re.search(os.path.basename(path))
            if m:
                out.append({"host": host, "principal": m["principal"],
                            "logon_id": m["logon_id"], "ccache": path})
    return out


def klist_count_note(dumps: list[dict], tickets: list[dict]) -> str | None:
    """A note when a host's "Dumped N TGT(s)" does not match the files found for it: another
    program wrote into the same NXC_PATH at the same time, or nxc wrote where this server does
    not look. None when every count matches."""
    off = []
    for d in dumps:
        found = sum(1 for t in tickets if t["host"] == d["host"])
        if found != d.get("count", found):
            off.append(f"{d['host']}: nxc dumped {d['count']}, {found} file(s) found")
    if not off:
        return None
    return ("tickets may be incomplete or include another dump's files (" + "; ".join(off)
            + "). Check the paths before use; keep one NXC_PATH per agent.")


def resolve_downloads_dir(cfg) -> Path:
    """ABSOLUTE dir where retrieved files land: the configured ``downloads_dir`` if set, else
    ``<nxc_home>/downloads`` (NXC_PATH-isolated per run). A relative config value is made
    absolute (abspath) so nxc never writes into its own cwd -- the whole point of fix #7."""
    d = getattr(cfg, "downloads_dir", None)
    return Path(os.path.abspath(os.path.expanduser(d))) if d else (nxc_home() / "downloads")


def download_target(cfg, local_path, remote_path, *, folder: bool = False) -> tuple[str, bool, object]:
    """Resolve where a retrieved file/folder lands, as an ABSOLUTE path handed to nxc, and
    whether the caller's ``local_path`` was relative/omitted.

    An absolute ``local_path`` is used verbatim; a relative or omitted one resolves under
    ``resolve_downloads_dir(cfg)`` (default ``<nxc_home>/downloads``, NXC_PATH-isolated),
    defaulting to the remote basename and clamped inside the downloads dir. nxc otherwise
    writes a relative path into its own cwd and never says where, so the agent cannot find the
    file. The dir is created only when a call will actually run (not dry-run, and the mode
    permits the retrieval), so a refused call leaves no stray dir. Shared by every
    file-retrieval tool. Returns ``(abs_path, was_relative, before)``, ``before`` being the
    :func:`disk_state` of the path now, for :func:`report_download` (None in a dry run).
    """
    if local_path and os.path.isabs(os.path.expanduser(local_path)):
        abs_path = os.path.expanduser(local_path)
        was_rel = False
    else:
        base = os.path.normpath(str(resolve_downloads_dir(cfg)))
        name = (local_path or "").strip()
        if name:
            abs_path = os.path.normpath(os.path.join(base, name))
            if abs_path != base and not abs_path.startswith(base + os.sep):
                # a relative path that escaped the downloads dir (../) -> clamp to its basename
                bn = os.path.basename(name)
                abs_path = os.path.join(base, "download" if bn in ("", ".", "..") else bn)
        else:
            # remote_path is usually a WINDOWS path -> split on both separators (os.path.basename
            # on Linux won't split a backslash).
            remote_base = remote_path.rstrip("/\\").replace("\\", "/").rsplit("/", 1)[-1]
            abs_path = os.path.join(base, remote_base or "download")
        was_rel = True
    gated_ok = getattr(cfg, "allow_loot", False) or getattr(cfg, "allow_offensive", False)
    if not getattr(cfg, "dry_run", False) and gated_ok:
        os.makedirs(os.path.dirname(abs_path) or ".", exist_ok=True)
    before = None if getattr(cfg, "dry_run", False) else disk_state(abs_path, folder)
    return abs_path, was_rel, before


# nxc's own fallbacks when nxc.conf is absent or a key is unset.
_NXC_CONF_DEFAULTS = {"pwn3d_label": "Pwn3d!", "workspace": "default"}


def read_nxc_conf() -> dict:
    """Read the operator-configurable ``[nxc]`` ``pwn3d_label`` and ``workspace``.

    Both live in ``nxc.conf`` and can be changed by the operator, so we read them
    from that single source of truth instead of hardcoding. Falls back to nxc's
    own defaults when the file is missing/unreadable. ``pwn3d_label`` is preserved
    verbatim when the key exists (even if blank); a blank ``workspace`` collapses
    to ``default``.
    """
    parser = configparser.ConfigParser(interpolation=None)  # values may contain %
    try:
        with open(nxc_config_path(), encoding="utf-8") as fh:
            parser.read_file(fh)
    except (OSError, configparser.Error):
        return dict(_NXC_CONF_DEFAULTS)
    if not parser.has_section("nxc"):
        return dict(_NXC_CONF_DEFAULTS)
    section = parser["nxc"]
    label = section.get("pwn3d_label", _NXC_CONF_DEFAULTS["pwn3d_label"])
    workspace = (section.get("workspace") or "").strip() or _NXC_CONF_DEFAULTS["workspace"]
    return {"pwn3d_label": label, "workspace": workspace}


def _env_list(name: str) -> list[str]:
    """Parse a comma/newline-separated env var into a clean list of tokens."""
    raw = os.environ.get(name, "")
    return [p.strip() for p in raw.replace("\n", ",").split(",") if p.strip()]


def resolve_base_command() -> list[str]:
    """Resolve the nxc base command as an argv list (never via a shell).

    Tokens are user-expanded so values like
    `uv run --directory ~/NetExec netexec` work as written.
    """
    explicit = os.environ.get("NXC_COMMAND")
    if explicit and explicit.strip():
        argv = [os.path.expanduser(tok) for tok in shlex.split(explicit)]
        if not argv:
            raise ConfigError("NXC_COMMAND is set but empty after parsing.")
        return argv

    for candidate in ("nxc", "netexec"):
        found = shutil.which(candidate)
        if found:
            return [found]

    raise ConfigError(
        "Could not find NetExec. Set NXC_COMMAND (e.g. "
        "\"uv run --no-sync --directory ~/NetExec netexec\") or put 'nxc'/'netexec' on PATH."
    )


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer.") from exc
    if value <= 0:
        raise ConfigError(f"{name} must be a positive integer.")
    return value


def _resolve_mode() -> tuple[str, bool, bool]:
    """Resolve the operating mode -> (mode, dry_run, allow_offensive).

    `NXC_MODE` (suggest|recon|full) is the canonical control; the `dry_run` and
    `allow_offensive` booleans are derived from it. Defaults to `recon` when unset.
    """
    raw = os.environ.get("NXC_MODE")
    mode = raw.strip().lower() if raw and raw.strip() else "recon"
    if mode not in VALID_MODES:
        raise ConfigError(
            f"NXC_MODE must be one of {', '.join(VALID_MODES)}; got {raw!r}."
        )
    return mode, mode == "suggest", mode == "full"


def _resolve_tool_mode() -> str:
    """Resolve NXC_TOOL_MODE (static|dynamic); defaults to dynamic (progressive disclosure
    -- usable on small-context models, cheaper on large ones; set static to opt out)."""
    raw = (os.environ.get("NXC_TOOL_MODE") or "dynamic").strip().lower()
    if raw not in VALID_TOOL_MODES:
        raise ConfigError(
            f"NXC_TOOL_MODE must be one of {', '.join(VALID_TOOL_MODES)}; got {raw!r}."
        )
    return raw


def _resolve_module_catalog() -> str:
    """Resolve NXC_MODULE_CATALOG (static|live); defaults to static (see VALID_MODULE_CATALOGS)."""
    raw = (os.environ.get("NXC_MODULE_CATALOG") or "static").strip().lower()
    if raw not in VALID_MODULE_CATALOGS:
        raise ConfigError(
            f"NXC_MODULE_CATALOG must be one of {', '.join(VALID_MODULE_CATALOGS)}; got {raw!r}."
        )
    return raw


@dataclass(frozen=True)
class Config:
    base_command: list[str]
    protocols: list[str]
    scope: list[str]
    allow_offensive: bool
    dry_run: bool
    timeout: int
    max_targets: int
    audit_log: str | None
    workspace: str | None
    mode: str = "recon"
    # loot mode permits credential-dumping (offensive but read-only) on top of recon;
    # full implies loot. Derived from `mode` in from_env(); see check_offensive().
    allow_loot: bool = False
    # Tool-surface presentation (NXC_TOOL_MODE), orthogonal to `mode`. Default "dynamic"
    # hides the full tool surface behind meta-tools so small-context models can use the
    # server (see dynamic.py); "static" opts out to listing every tool.
    tool_mode: str = "dynamic"
    # From nxc.conf's `[nxc] pwn3d_label` (operator-configurable). Surfaced to the
    # agent via the auth guide; the MCP itself keys auth on the `[+]` marker, which
    # nxc does not make configurable.
    pwn3d_label: str = "Pwn3d!"
    # Where smb_get_file/smb_get_folder write retrieved files (NXC_DOWNLOADS_DIR). None ->
    # <nxc_home>/downloads, which is NXC_PATH-isolated per run. Added last with a default so
    # existing Config(**...) constructions in tests keep working.
    downloads_dir: str | None = None
    # NXC_LOG_DIR: when set, every executed call gets its own nxc `--log` file here (the full
    # raw output, kept even when the model-facing stdout is capped). None -> no per-call log.
    log_dir: str | None = None
    # NXC_MODULE_CATALOG: "static" (the shipped list, default) or "live" (`nxc -L` at startup).
    module_catalog: str = "static"

    @classmethod
    def from_env(cls) -> "Config":
        mode, dry_run, allow_offensive = _resolve_mode()
        conf = read_nxc_conf()
        return cls(
            base_command=resolve_base_command(),
            protocols=_env_list("NXC_PROTOCOLS") or list(DEFAULT_PROTOCOLS),
            scope=_env_list("NXC_SCOPE"),
            allow_offensive=allow_offensive,
            # loot and full both permit credential-dumping; full additionally permits
            # state-changing/offensive actions (allow_offensive).
            allow_loot=mode in ("loot", "full"),
            dry_run=dry_run,
            timeout=_env_int("NXC_TIMEOUT", 300),
            max_targets=_env_int("NXC_MAX_TARGETS", 256),
            audit_log=os.environ.get("NXC_AUDIT_LOG"),
            # NXC_WORKSPACE wins; else default to whatever nxc.conf writes to, so
            # our reads track nxc's writes without extra configuration.
            workspace=os.environ.get("NXC_WORKSPACE") or conf["workspace"],
            mode=mode,
            tool_mode=_resolve_tool_mode(),
            pwn3d_label=conf["pwn3d_label"],
            downloads_dir=os.environ.get("NXC_DOWNLOADS_DIR") or None,
            log_dir=os.environ.get("NXC_LOG_DIR") or None,
            module_catalog=_resolve_module_catalog(),
        )
