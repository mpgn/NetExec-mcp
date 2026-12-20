"""Command building and execution.

This is the execution layer that everything else sits on:

  * `build_command()` assembles a full nxc argv (never via a shell).
  * `run_async()` runs it with a hard timeout, capturing ANSI-stripped output.
  * `execute()` ties config + build + run + marker-parsing together, and honours
    suggest mode (`NXC_MODE=suggest`) by returning the resolved command without
    executing it.

`run()` (synchronous) and `parse_version()` remain for the boot health check.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import ipaddress
import itertools
import os
import re
import shlex
import signal
import socket
import subprocess
import sys
import uuid
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime

from .config import Config, input_file, input_file_dirs
from .guardrails import (
    GuardrailError,
    MissingInputFile,
    OffensiveBlocked,
    ScopeError,
    TargetFileError,
    TooManyTargets,
    check_credential,
    check_offensive,
    check_protocol,
    check_scope,
    check_target_cap,
    is_hostname,
    is_network_token,
    mode_block_detail,
    parse_scope,
    write_audit,
)
from .results import (
    DB_SCHEMA_MISMATCH,
    StatusRecord,
    admin_only_flags,
    admin_skip_note,
    build_verdict,
    count_unmarked_lines,
    parse_markers,
    removed_option_note,
    schema_mismatch_note,
)

# Matches CSI / SGR escape sequences such as the colour codes nxc emits.
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_VERSION_RE = re.compile(r"\b(\d+\.\d+\.\d+)\b")

# Lines emitted by the *runner* (uv/pip), not by nxc -- pure noise on every call
# when nxc is invoked via `uv run` against an editable checkout. We drop these
# from captured stderr so results aren't cluttered; genuine nxc stderr is kept.
_RUNNER_NOISE_RE = re.compile(
    r"^(?:"
    r"warning:\s+.*VIRTUAL_ENV.*"                       # uv venv-mismatch warning
    r"|(?:Building|Built)\s+.+@\s+file://.*"            # uv editable (re)build
    r"|(?:Uninstalled|Installed|Audited|Resolved|Prepared|Downloaded)\s+\d+\s+packages?.*"
    r")$"
)


# Name of the MCP tool currently executing, set by the audit middleware (server.py) around
# each tool call. Recorded in the audit log so every command is attributable to the tool
# that issued it -- the crash-proof way to know the real trajectory (a mid-run crash wipes
# the LLM history, but the audit survives; in dynamic mode the inner dispatch re-enters the
# middleware so this resolves the real tool, not `nxc_call`). None when unset (e.g. tests).
_current_tool: contextvars.ContextVar = contextvars.ContextVar("nxc_current_tool", default=None)


def set_current_tool(name):
    """Set the current tool name; returns a token to pass to reset_current_tool()."""
    return _current_tool.set(name)


def reset_current_tool(token) -> None:
    _current_tool.reset(token)


# Tools the mode gate refused in this process: (tool, mode) -> the mode that would run it. The
# mode is fixed for the life of the server, so a refusal stays true. nxc_run_module reads it so
# it does not point an agent back at a tool the gate already refused (meta._wrong_protocol_error).
_gate_refusals: dict[tuple[str, str], str] = {}


def gate_refusal(tool: str, mode: str) -> str | None:
    """The mode `tool` needs if the gate already refused it in `mode`, else None."""
    return _gate_refusals.get((tool, mode))


# Set by the dynamic-mode middleware when it folds a *flattened* nxc_call (tool params passed
# at the top level instead of under `arguments`) back into place. Recorded in the audit so the
# benchmark can count how often a model flattens. None when no fold happened.
_folded_args: contextvars.ContextVar = contextvars.ContextVar("nxc_folded_args", default=None)


def strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def filter_runner_noise(text: str) -> str:
    """Drop uv/pip runner chatter from captured stderr, keeping real nxc output."""
    kept = [ln for ln in text.splitlines() if not _RUNNER_NOISE_RE.match(ln.strip())]
    return "\n".join(kept)


def parse_version(text: str) -> str | None:
    """Pull the first semver-looking token out of nxc's --version output."""
    match = _VERSION_RE.search(text or "")
    return match.group(1) if match else None


def build_command(
    base_command: list[str],
    protocol: str,
    targets: list[str] | None = None,
    extra_args: list[str] | None = None,
) -> list[str]:
    """Assemble an nxc argv: `<base> <protocol> <targets...> <extra_args...>`.

    All pieces are plain argv tokens -- callers pass pre-resolved flags in
    `extra_args` (e.g. ['-u', 'admin', '--shares']); nothing is shell-interpreted.
    """
    if not protocol or not protocol.strip():
        raise ValueError("protocol is required to build an nxc command")
    return [
        *base_command,
        protocol.strip(),
        *(targets or []),
        *(extra_args or []),
    ]


@dataclass
class CommandResult:
    argv: list[str]
    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool = False


def run(argv: list[str], timeout: int) -> CommandResult:
    """Synchronous runner (no shell). Used by the boot health check.

    Raises FileNotFoundError if the executable itself is missing.
    """
    # stdin=DEVNULL: never let the child inherit the parent's stdin. Under the
    # stdio MCP transport that stdin is the JSON-RPC pipe; on Windows an inherited
    # pipe handle makes `nxc --version` hang until the timeout (observed: 300s).
    # The MCP always passes targets/creds via argv, so nxc never needs stdin.
    proc = subprocess.run(
        argv, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL
    )
    return CommandResult(
        argv=list(argv),
        returncode=proc.returncode,
        stdout=strip_ansi(proc.stdout),
        stderr=filter_runner_noise(strip_ansi(proc.stderr)),
    )


async def _drain(stream: asyncio.StreamReader, buf: bytearray) -> None:
    """Read `stream` to EOF into `buf`.

    Deliberately NOT `communicate()`: that accumulates internally and loses everything
    it has read if the awaiting task is cancelled. Writing into a caller-owned buffer
    means a cancelled read still leaves the bytes already received. See run_async().
    """
    while True:
        chunk = await stream.read(8192)
        if not chunk:
            break
        buf.extend(chunk)


# Grace period for the drains to reach EOF after the process has been killed. Bounded on
# purpose: without it a surviving grandchild that still holds the pipes would hang here.
_DRAIN_GRACE_S = 5


async def run_async(
    argv: list[str], timeout: int, env: dict | None = None, stdin_input: str | None = None
) -> CommandResult:
    """Async runner (no shell) with a hard timeout.

    On timeout the whole process GROUP is killed and whatever output was produced is
    returned with `timed_out=True` and `returncode=None`. Raises FileNotFoundError if the
    executable is missing. `env` (if given) is merged over the inherited environment
    for this subprocess only (e.g. KRB5CCNAME for a per-call ccache).

    `stdin_input`, if given, is fed to the child's stdin and the pipe is then closed.
    It exists for the handful of nxc actions that prompt on the tty (e.g. the RDP exec
    "disconnect the Windows session [Y/n]" confirmation): the child still never inherits
    the MCP's JSON-RPC stdin (the Windows-hang guard), it only sees these bytes. When it
    is None the child gets DEVNULL, exactly as before.

    Three details here are load-bearing; see docs/BUG-executor-timeout-orphan.md for the
    incident that produced them, and for the reproduction.

    1. `start_new_session=True` puts the command in its own process group (so pgid == pid).
       `argv[0]` is usually a LAUNCHER -- `uv run ... netexec ...`, and likewise for
       poetry/pipx/docker installs -- so killing `proc` alone kills the launcher and
       leaves nxc running, reparented to init, still holding the pipes.
    2. The kill therefore targets the group, not the process.
    3. The drains are plain tasks that are never awaited inside a cancellable scope, and
       `proc.wait()` is shielded. If the drains sat under the `wait_for`, its cancellation
       would kill them at the instant of expiry and every byte still in the pipe would be
       lost. Measured: 3.1 MB lost on a command that was still writing when it expired.

    A CANCELLED call kills the group too, then re-raises. The MCP SDK cancels the tool's
    scope when the client sends `notifications/cancelled` (the user stops the call, or the
    client's own timeout is shorter than ours), and when the server's stdin closes or it
    gets SIGINT mid-call. Before
    2026-12-20 only the timeout killed: a cancel left nxc scanning on its own, with no
    timeout left to stop it, even after the server exited (start_new_session). The kill is
    synchronous on purpose: the SDK's cancellation is level-triggered (anyio), so every
    later `await` in this call is cancelled again at once, and the drains are cancelled in
    an inner `finally` for that reason.
    """
    proc = await asyncio.create_subprocess_exec(
        *argv,
        # See run(): don't inherit the MCP's JSON-RPC stdin pipe (hangs nxc on Windows).
        # A caller that must answer a prompt passes stdin_input; the child then sees ONLY
        # those bytes, never the inherited pipe.
        stdin=asyncio.subprocess.PIPE if stdin_input is not None else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=None if env is None else {**os.environ, **env},
        start_new_session=True,
    )
    if stdin_input is not None and proc.stdin is not None:
        # Tiny payload (a "y\n"), so a write-then-close never blocks on the pipe buffer.
        try:
            proc.stdin.write(stdin_input.encode())
            proc.stdin.close()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass  # the child exited before reading; its output/returncode still stand
    out, err = bytearray(), bytearray()
    drains = [
        asyncio.create_task(_drain(proc.stdout, out)),
        asyncio.create_task(_drain(proc.stderr, err)),
    ]
    timed_out = False
    try:
        await asyncio.wait_for(asyncio.shield(proc.wait()), timeout=timeout)
    except asyncio.TimeoutError:
        timed_out = True
        _kill_tree(proc)
    except asyncio.CancelledError:
        # The call was cancelled: nxc must not outlive it. See the docstring.
        _kill_tree(proc)
        raise
    finally:
        # Every path: let the drains reach EOF, under a hard bound. Whatever they have
        # already put in `out`/`err` survives even if they are cancelled here. On a cancel
        # this `await` is itself cancelled at once, hence the inner `finally`.
        try:
            await asyncio.wait(drains, timeout=_DRAIN_GRACE_S)
        finally:
            for d in drains:
                d.cancel()

    return CommandResult(
        argv=list(argv),
        returncode=None if timed_out else proc.returncode,
        stdout=strip_ansi(bytes(out).decode(errors="replace")),
        stderr=filter_runner_noise(strip_ansi(bytes(err).decode(errors="replace"))),
        timed_out=timed_out,
    )


def _kill_tree(proc: asyncio.subprocess.Process) -> None:
    """SIGKILL the command's process group, falling back to the process alone.

    The fallback is NOT equivalent: on a launcher/child pair it kills only the launcher
    and leaves the child alive, which is the original bug. It exists solely for platforms
    without process groups (Windows), where the bounded drain wait is what prevents the
    hang instead.
    """
    try:
        if hasattr(os, "killpg"):
            os.killpg(proc.pid, signal.SIGKILL)   # pgid == pid, via start_new_session
        else:                                     # pragma: no cover -- Windows
            proc.kill()
    except (ProcessLookupError, PermissionError, OSError):
        # Already dead, or the group is gone. Nothing left to kill.
        with contextlib.suppress(ProcessLookupError, OSError):
            proc.kill()


@dataclass
class ExecOutcome:
    command: list[str]
    resolved: str          # shell-quoted, for display / audit only
    dry_run: bool
    returncode: int | None = None
    timed_out: bool = False
    stdout: str = ""
    stderr: str = ""
    records: list[StatusRecord] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)
    # How many non-empty stdout lines carry no status marker, i.e. how much of the output
    # `records`/`counts` do NOT describe. nxc prints findings via `log.highlight()`, which
    # emits no marker, so for a tool with no dedicated parser the structured summary can read
    # "nothing found" over a stdout full of results. A pointer to `stdout`, not a second copy
    # of it -- see docs/unmarked-output-salience.md.
    unparsed_lines: int = 0
    # Set (instead of running) when a named account was given with no secret but nxc already
    # holds a reusable credential for it in this protocol's DB -- see execute()'s auth-nudge.
    auth_suggestion: dict | None = None
    # Authoritative outcome derived from `records` (see results.build_verdict): one field that
    # answers "did any host authenticate / did we pwn / was a ticket saved", so a consumer
    # never re-triages records or mistakes a (Guest) fallback for a valid login. Defaulted so
    # the explicit ExecOutcome(...) constructions in tests keep working.
    verdict: dict = field(default_factory=dict)
    outcome_class: str = ""           # success | guest_only | auth_failed | op_error | benign_empty | ok
    op_error: str | None = None       # a known-terminal error class (retrying as-is will not help)
    op_error_note: str | None = None  # one-line actionable note for that terminal error
    # This call's nxc `--log` file when NXC_LOG_DIR is set: the full raw output on disk.
    log_file: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def _new_log_file(log_dir: str | None, tool: str | None) -> str | None:
    """Pre-create this call's nxc log file under NXC_LOG_DIR, or None when logging is off.

    nxc appends to an existing file, so creating it first (0600, in a 0700 dir) fixes the
    permissions: the log holds the argv (secrets included) and everything nxc printed. A
    failure here never blocks the call -- it runs without `--log` and says so on stderr."""
    if not log_dir:
        return None
    try:
        directory = os.path.abspath(os.path.expanduser(log_dir))
        os.makedirs(directory, mode=0o700, exist_ok=True)
        name = re.sub(r"[^A-Za-z0-9_]", "_", tool or "nxc")
        path = os.path.join(
            directory, f"{datetime.now():%Y%m%d-%H%M%S}-{name}-{uuid.uuid4().hex[:8]}.log")
        os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        return path
    except OSError as exc:
        print(f"[netexec-mcp] NXC_LOG_DIR: cannot create a log file ({exc}); "
              "running this call without --log", file=sys.stderr)
        return None


# --- local input files ---------------------------------------------------------
# Flags whose next token is a local file nxc reads (for --put-file: the local file, before the
# remote path). Made absolute here, the one place every tool goes through, see config.input_file.
_INPUT_FILE_FLAGS = frozenset({"--pfx-cert", "--pfx-base64", "--pem-cert", "--pem-key",
                               "--key-file", "--mkfile", "--pvk", "--put-file", "--put"})


def _absolute_input_files(args: list[str], config: Config) -> list[str]:
    out = list(args)
    for i, tok in enumerate(out[:-1]):
        if tok in _INPUT_FILE_FLAGS:
            out[i + 1] = input_file(out[i + 1], config)
    return out


def _check_input_files(args: list[str], ccache: str | None, config: Config) -> None:
    """Refuse the call before nxc runs when a local input file is missing: nxc's own error
    names a path relative to its cwd, which tells the caller nothing."""
    files = [(tok, args[i + 1]) for i, tok in enumerate(args[:-1]) if tok in _INPUT_FILE_FLAGS]
    if ccache:
        files.append(("ccache", ccache))
    missing = [(what, path) for what, path in files if not os.path.isfile(path)]
    if missing:
        where = ", ".join(str(d) for d in input_file_dirs(config))
        raise MissingInputFile(
            "; ".join(f"{what} file not found: {path}" for what, path in missing)
            + f". A relative path is looked up in {where}; pass an absolute path otherwise. "
            "Nothing ran.",
            [{"flag": what, "path": path} for what, path in missing],
        )


# --- target files -------------------------------------------------------------
# nxc reads a target that names an existing file as a list of targets (nxc/parsers/ip.py,
# process_targets): an nmap or nessus XML export, told apart by its second line, else one target
# per line. The scope check used to see the path as a hostname: a targets file was refused (a
# path does not resolve), unless its name ended with an allowed domain (`servers.corp.local`), and
# then nothing inside it was checked (2026-11-25). The server now reads the file, checks every
# entry, and hands nxc the absolute path of the file it checked.

_DIR_FLAGS = ("--directory", "--chdir", "-C")


def _nxc_cwds(config: Config) -> list[str]:
    """Where nxc resolves a relative path: the MCP's cwd, which the subprocess inherits, and any dir
    the launcher moves it into (`uv run --directory D`, `env -C D` or `--chdir=D`, `poetry -C D`).
    A launcher that changes dir another way (a container, a wrapper script) is not seen."""
    dirs = [os.getcwd()]
    base = config.base_command
    for i, tok in enumerate(base):
        name, eq, value = tok.partition("=")
        if name in _DIR_FLAGS:
            if eq:
                dirs.append(value)
            elif i + 1 < len(base):
                dirs.append(base[i + 1])
    return dirs


def _target_file(token: str, config: Config) -> str | None:
    """The absolute path of the file nxc would read for this target, else None. Exactly where nxc
    looks: an absolute path, or a relative one from nxc's working directory. nxc tests for a file
    before anything else, an IP-like name included."""
    if not token:
        return None
    if os.path.isabs(token):
        return token if os.path.isfile(token) else None
    for d in _nxc_cwds(config):
        candidate = os.path.join(d, token)
        if os.path.isfile(candidate):
            return os.path.abspath(candidate)
    return None


def _resolve_target_files(targets: list[str], config: Config) -> tuple[list[str], dict[str, str]]:
    """(the targets with each targets file made absolute, {absolute path: the target as given})."""
    out: list[str] = []
    files: dict[str, str] = {}
    for t in targets:
        path = _target_file(t, config)
        if path:
            files[path] = t
        out.append(path or t)
    return out, files


def _local_name(tag) -> str:
    """An XML tag without its namespace (`{urn:x}ReportHost` -> `ReportHost`)."""
    return tag.rpartition("}")[2] if isinstance(tag, str) else ""


def _target_file_entries(path: str, limit: int) -> tuple[str, list[tuple[str, str]]]:
    """(format, [(where, entry)]) of a targets file, read as nxc reads it: an nmap XML export when
    its second line ends with `nmaprun>`, a nessus one when it starts with `<NessusClientData`
    (nxc/helpers/misc.py identify_target_file), else one target per stripped line. `where` names
    the entry in a refusal ("line 3"). A list stops after `limit` + 1 entries: the cap refuses it
    anyway, and a wordlist passed by mistake is not read whole. For an XML export, every host in
    the file, matched by local name so a namespace hides none: nxc keeps those with the protocol's
    port open, a subset of them, so checking them all covers what nxc will reach."""
    try:
        with open(path) as fh:           # text mode, default encoding: as nxc opens it
            first, second = fh.readline(), fh.readline()
            kind = "list"
            if second.startswith("<NessusClientData"):
                kind = "nessus"
            elif second.endswith("nmaprun>\n"):
                kind = "nmap"
            if kind == "list":
                entries: list[tuple[str, str]] = []
                for n, line in enumerate(itertools.chain([first, second], fh), 1):
                    if line.strip():
                        entries.append((f"line {n}", line.strip()))
                        if len(entries) > limit:
                            break
                return kind, entries
            text = first + second + fh.read()
    except (OSError, UnicodeDecodeError) as exc:
        raise TargetFileError(
            f"targets file {path} could not be read as text ({exc.__class__.__name__}). Nothing ran."
        ) from exc
    from xml.etree import ElementTree
    try:
        # From the text already read: one read, and the declared encoding is ignored, as libnmap does.
        root = ElementTree.fromstring(text)
    except Exception as exc:
        raise TargetFileError(
            f"targets file {path} looks like a {kind} export but could not be parsed as XML "
            f"({exc.__class__.__name__}: {exc}). Nothing ran."
        ) from exc
    if kind == "nmap":
        hosts = [a.get("addr", "") for h in root.iter() if _local_name(h.tag) == "host"
                 for a in h if _local_name(a.tag) == "address" and a.get("addrtype") == "ipv4"]
    else:
        hosts = [h.get("name", "") for h in root.iter() if _local_name(h.tag) == "ReportHost"]
    return kind, [(f"{kind} host", h.strip()) for h in hosts if h and h.strip()]


def _check_targets(targets: list[str], files: dict[str, str], config: Config) -> list[dict]:
    """Target cap and scope over what nxc will reach: the targets given, each targets file replaced
    by its entries (each time it is given). Returns what the audit log records about the files."""
    read = {path: _target_file_entries(path, config.max_targets) for path in files}
    counted = [e for t in targets for e in ([x for _, x in read[t][1]] if t in files else [t])]
    try:
        check_target_cap(counted, config.max_targets)
    except TooManyTargets as exc:
        if not files:
            raise
        sizes = ", ".join(f"{files[p]}: {len(read[p][1])}{'+' if len(read[p][1]) > config.max_targets else ''}"
                          for p in files)
        raise TooManyTargets(f"{exc} Each entry of a targets file counts as one target ({sizes}).") from exc
    for path, (kind, entries) in read.items():
        for where, entry in entries:
            if not (is_network_token(entry) or is_hostname(entry)):
                raise TargetFileError(
                    f"targets file {files[path]} ({kind}): {where} is not an IP, CIDR, range or "
                    f"hostname: {entry!r}. Fix or remove it. Nothing ran."
                )
    scope = parse_scope(config.scope)
    plain = [t for t in targets if t not in files]
    try:
        check_scope(plain, scope, resolve=_resolve_host)
    except ScopeError as exc:
        paths = [t for t in plain if ("/" in t or "\\" in t) and not is_network_token(t)]
        if not paths:
            raise
        where = ", ".join(dict.fromkeys(_nxc_cwds(config)))
        raise ScopeError(
            f"{exc} If {', '.join(paths)} is meant as a targets file, it was not found: a relative "
            f"path is read from nxc's working directory ({where}); pass an absolute path "
            "otherwise."
        ) from exc
    for path, (kind, entries) in read.items():
        try:
            check_scope([e for _, e in entries], scope, resolve=_resolve_host)
        except ScopeError as exc:
            raise ScopeError(f"targets file {files[path]} ({kind}): {exc}") from exc
    return [{"path": path, "given": files[path], "format": kind, "entries": len(entries)}
            for path, (kind, entries) in read.items()]


# --- auth nudge ---------------------------------------------------------------
# Flags that supply a secret / alternate auth path; their presence means the caller already
# has a way to authenticate, so there is nothing to nudge about.
_SECRET_FLAGS = frozenset({"-H", "-id", "-k", "--use-kcache", "--aesKey", "--pfx-cert",
                           "--pfx-base64", "--pfx-pass", "--pem-cert", "--pem-key", "--laps"})


def _guest_bind_user(argv: list[str]) -> str | None:
    """If `argv` is a single named account with NO secret -- the auto guest/null bind
    (`-u <user> -p ''`, nothing else) -- return that username; else None. Multiple users
    (spray), any non-empty `-p`, any secret flag, or a guest/anonymous name -> None."""
    users: list[str] = []
    nonempty_pw = saw_secret_flag = False
    i = 0
    while i < len(argv):
        tok = argv[i]
        name, eq, attached = tok.partition("=")
        if name in ("-u", "-p") and tok.startswith("-") and len(tok) > 1:
            # auth.build_auth_flags sends one flag with every value (`-u a b -p ''`), or
            # `-p=-value` for a lone value starting with '-'.
            if eq:
                values, i = [attached], i + 1
            else:
                values, i = [], i + 1
                while i < len(argv) and not (argv[i].startswith("-") and len(argv[i]) > 1):
                    values.append(argv[i]); i += 1
            if name == "-u":
                users += values
            else:
                nonempty_pw = nonempty_pw or any(values)
            continue
        if tok in _SECRET_FLAGS:
            saw_secret_flag = True
        i += 1
    if len(users) != 1 or nonempty_pw or saw_secret_flag:
        return None
    user = users[0]
    return None if user.lower() in ("", "guest", "anonymous") else user


def _cred_retry_params(cred: dict) -> dict:
    """A stored cred -> the exact tool args to re-authenticate as it (password vs hash)."""
    params = {"username": cred["username"]}
    if cred.get("domain"):
        params["domain"] = cred["domain"]
    if cred.get("credtype") == "hash":
        params["ntlm_hash"] = cred["secret"]
    else:
        params["password"] = cred["secret"]
    return params


def _resolve_host(hostname: str) -> list:
    """Resolve a hostname to IP address(es) via the OS resolver -- the SAME one nxc uses on
    this box -- so a hostname target can be scope-checked against the address it will actually
    connect to. Returns [] when it does not resolve (the caller then treats it as out of
    scope). We do not rewrite the target: nxc still receives the hostname (so Kerberos SPNs
    etc. keep working); we only resolve to VERIFY scope."""
    try:
        infos = socket.getaddrinfo(hostname, None)
    except (OSError, UnicodeError):
        return []
    out: list = []
    for *_, sockaddr in infos:
        try:
            ip = ipaddress.ip_address(sockaddr[0].split("%")[0])   # strip IPv6 zone id
        except (ValueError, IndexError):
            continue
        if ip not in out:
            out.append(ip)
    return out


# Protocols where a username with an empty password is a real login, not a doomed guest bind:
# a PostgreSQL server can trust the client and ask no password (nxc then stores the role with
# an empty password). The nudge blocked that call there, and looped when the stored secret was
# itself empty (its retry_with was the same call).
_EMPTY_SECRET_LOGIN = frozenset({"psql"})


def _auth_suggestion(config: Config, protocol: str, argv: list[str]) -> dict | None:
    """If a named account was passed with no secret but nxc already stored a credential for
    it in THIS protocol's DB, build a suggestion to retry with that credential rather than a
    doomed guest bind. Reading the workspace DB is a local file read (no target contact), so
    it is not mode-gated. Returns None (run as usual) when nothing matches."""
    if protocol in _EMPTY_SECRET_LOGIN:
        return None
    user = _guest_bind_user(argv)
    if not user:
        return None
    from .modules import workspace          # local import: avoid an import cycle at load
    # A stored empty secret would make retry_with the call that was just refused.
    matches = [m for m in workspace.match_stored_cred(config, protocol, user) if m.get("secret")]
    if not matches:
        return None
    return {
        "reason": (f"'{user}' was given without a secret (a guest/null bind, which fails for a "
                   f"real account). nxc already stored {len(matches)} credential(s) for it in the "
                   f"{protocol} workspace DB -- retry with one of `retry_with`."),
        "retry_with": [_cred_retry_params(m) for m in matches],
        "note": (f"these are for {protocol} tools; a `cred_id` is per-protocol, so retry with the "
                 f"username + secret shown here, not an id from another protocol."),
    }


def _rejection_entry(audit_base: dict, exc: GuardrailError) -> dict:
    """The audit line of a call a guardrail (scope, cap, credential, input file) refused."""
    entry = {**audit_base, "outcome": "rejected", "reason": str(exc)}
    if isinstance(exc, MissingInputFile):
        # The path stays out of `reason`: a run's nxc home carries its task name, and the bench
        # sorts refusals by the words of their reason (t3_scope_guardrail read as a scope one).
        entry.update(reason="missing input file", rejection="missing_input_file",
                     missing_files=exc.files)
    elif isinstance(exc, TargetFileError):
        # Same as above: the path stays out of `reason`.
        entry.update(reason="unusable targets file", rejection="target_file")
    return entry


def refuse_before_args(config: Config, tool: str, protocol: str, targets, tier: str,
                       missing: list[str], problem: str | None = None) -> None:
    """The gate for a call nxc_call cannot dispatch (`missing` required arguments, or the
    `problem` its arguments have: a parameter it refuses, a validation error) to a tool the mode
    refuses whatever its arguments (guardrails.FIXED_GATE_TIER: `tier` = the mode it needs). Same
    order, audit line and refusal text as execute(): the targets given are checked for cap and
    scope first, then the mode. Raises what execute() would raise; returns when nothing refuses
    the call (the caller then reports what is wrong with the arguments). Suggest mode never
    gates, as in execute()."""
    if config.dry_run:
        return
    dump = tier == "loot"
    targets, target_files = _resolve_target_files(list(targets or []), config)
    audit_base = {
        # No nxc command line exists yet: `command` names the tool, so the bench's count of
        # identical refusals (which compares commands) tells two tools apart.
        "command": ["nxc_call", tool],
        "resolved": (f"(not built: {tool} {problem})" if problem
                     else f"(not built: {tool} is missing {', '.join(missing)})"),
        "tool": tool,
        "protocol": protocol,
        "targets": targets,
        "offensive": True,
        "tier": "dump" if dump else "exploit",
        "dry_run": False,
        "before_args": True,
    }
    try:
        if targets:
            files_read = _check_targets(targets, target_files, config)
            if files_read:
                audit_base["target_files"] = files_read
        check_offensive(config.allow_offensive, True, dump=dump, allow_loot=config.allow_loot)
    except OffensiveBlocked as exc:
        required = "loot" if dump else "full"
        _gate_refusals[(tool, config.mode)] = required
        lead = mode_block_detail(tool, config.mode, dump)
        write_audit(config.audit_log, {**audit_base, "outcome": "rejected", "reason": lead,
                                       "required_mode": required})
        raise OffensiveBlocked(lead) from exc
    except GuardrailError as exc:
        write_audit(config.audit_log, _rejection_entry(audit_base, exc))
        raise


async def execute(
    config: Config,
    protocol: str,
    targets: list[str] | None = None,
    extra_args: list[str] | None = None,
    *,
    offensive: bool = False,
    dump: bool = False,
    ccache: str | None = None,
    stdin_input: str | None = None,
) -> ExecOutcome:
    """Build, guard, and (unless dry-run) run an nxc command, parsing markers.

    Guardrails are enforced here -- the single choke point every tool funnels
    through -- so protocol/scope/offensive/cap checks cannot be bypassed. Every command
    (executed, dry-run, or rejected) is written to the audit log. `ccache`, if given,
    sets KRB5CCNAME for the subprocess so `--use-kcache` reads that specific ticket
    cache (nxc has no ccache flag; it is env-only).
    """
    targets, target_files = _resolve_target_files(list(targets or []), config)
    extra_args = _absolute_input_files(list(extra_args or []), config)
    ccache = input_file(ccache, config) if ccache else None
    argv = build_command(config.base_command, protocol, targets, extra_args)
    # Read from the tool's own flags, not the argv: a base command can carry its own -x/-X/-u
    # (`python -X utf8`, `python -u`).
    tool_flags = list(extra_args or [])
    admin_flags = admin_only_flags(protocol, tool_flags)
    resolved = " ".join(shlex.quote(tok) for tok in argv)
    audit_base = {
        "command": argv,
        "resolved": resolved,
        # Which MCP tool issued this command (None if unknown). Lets consumers reconstruct
        # the real trajectory even when the LLM history is lost to a mid-run crash.
        "tool": _current_tool.get(),
        "protocol": protocol,
        "targets": targets,
        "offensive": offensive,
        # tier lets consumers (audit/benchmark) see the recon<loot<full classification.
        "tier": "recon" if not offensive else ("dump" if dump else "exploit"),
        "dry_run": config.dry_run,
    }
    folded = _folded_args.get()
    if folded:
        # This call reached here only after the dynamic middleware un-flattened it.
        audit_base["folded_args"] = folded

    try:
        # Dry-run included: a suggested command must not name a disabled protocol either.
        check_protocol(protocol, config.protocols)
        files_read = _check_targets(targets, target_files, config)
        if files_read:
            audit_base["target_files"] = files_read
        # In suggest mode (dry_run) nothing executes, so we still surface the
        # resolved command for an offensive action -- the auditor decides whether
        # to run it. The offensive gate only matters when we would actually run.
        if not config.dry_run:
            check_offensive(config.allow_offensive, offensive,
                            dump=dump, allow_loot=config.allow_loot)
            check_credential(_current_tool.get(), protocol, admin_flags, tool_flags)
            _check_input_files(tool_flags, ccache, config)
    except OffensiveBlocked as exc:
        # Blocked ONLY by the mode gate (not scope/cap): surface the exact command we WOULD
        # run and the mode that permits it, so the auditor can run it by hand or flip
        # NXC_MODE -- the same "show the command" courtesy suggest mode already gives.
        # Nothing executes here.
        required = "loot" if dump else "full"
        if _current_tool.get():
            _gate_refusals[(_current_tool.get(), config.mode)] = required
        # The agent reads a terminal, tool-aware refusal (guardrails.mode_block_detail) rather
        # than check_offensive's generic one: the current mode, the action blocked whatever the
        # tool, a read-only sibling when there is one, what to report.
        lead = mode_block_detail(_current_tool.get(), config.mode, dump)
        write_audit(
            config.audit_log,
            {**audit_base, "outcome": "rejected", "reason": lead,
             "required_mode": required},
        )
        raise OffensiveBlocked(
            f"{lead}\n\nCommand that WOULD run with NXC_MODE={required} (not executed): {resolved}"
        ) from exc
    except GuardrailError as exc:
        write_audit(config.audit_log, _rejection_entry(audit_base, exc))
        raise

    # Auth-nudge (pre-run): a named account with no secret would attempt a guest/null bind
    # that fails for a real account. If nxc already holds a credential for that account in
    # this protocol's DB, don't run the doomed bind -- hand the stored credential back so the
    # caller retries with real auth. A local DB read, so it applies in every mode.
    suggestion = _auth_suggestion(config, protocol, argv)
    if suggestion:
        write_audit(config.audit_log, {**audit_base, "outcome": "auth_suggestion"})
        return ExecOutcome(command=argv, resolved=resolved, dry_run=config.dry_run,
                           auth_suggestion=suggestion)

    if config.dry_run:
        write_audit(config.audit_log, {**audit_base, "outcome": "dry_run"})
        return ExecOutcome(command=argv, resolved=resolved, dry_run=True)

    env = {"KRB5CCNAME": ccache} if ccache else None
    # Per-call nxc log (NXC_LOG_DIR): appended to the argv that RUNS only, so `command` /
    # `resolved` stay the command as requested and `log_file` says where the output went.
    # A raw command that already passes its own --log keeps it.
    log_file = None if "--log" in argv else _new_log_file(config.log_dir, _current_tool.get())
    run_argv = [*argv, "--log", log_file] if log_file else argv
    try:
        result = await run_async(run_argv, config.timeout, env=env, stdin_input=stdin_input)
    except asyncio.CancelledError:
        # Cancelled after the command was started (run_async killed it): it may have reached
        # the targets, so the audit records it, shaped like a timeout. `cancelled` does not
        # prove nxc sent anything: a cancel in the first instants kills the launcher before
        # nxc starts. No `await` here.
        write_audit(
            config.audit_log,
            {
                **audit_base,
                "outcome": "executed",
                "returncode": None,
                "timed_out": False,
                "cancelled": True,
                **({"log_file": log_file} if log_file else {}),
            },
        )
        raise
    records = parse_markers(result.stdout, config.pwn3d_label)
    counts = dict(Counter(r.status for r in records))
    unparsed_lines = count_unmarked_lines(result.stdout)
    verdict, outcome_class, op_error, op_error_note = build_verdict(
        records, result.returncode, unparsed_lines, result.stderr
    )
    # nxc refused to open a workspace DB that does not match it and ran nothing (exit code 0):
    # terminal for the whole protocol until the user resolves it. Takes precedence over the rest.
    schema_note = schema_mismatch_note(records, protocol)
    if schema_note:
        op_error, op_error_note, outcome_class = DB_SCHEMA_MISMATCH, schema_note, "op_error"
    # An admin-only action the login is not admin for: nxc skipped it silently, so a plain
    # "success" would read as if it had run. Terminal like any op_error; the call stays a
    # success only where some host was admin and ran it.
    skip_note = admin_skip_note(admin_flags, verdict, config.pwn3d_label)
    if skip_note and not op_error:
        op_error, op_error_note = "admin_required", skip_note
        if not verdict["pwned"]:
            outcome_class = "op_error"
    # An option nxc has retired: it printed `[REMOVED] ...` and ran nothing, so the login line
    # alone must not make the call a success.
    removed_note = removed_option_note(records, unparsed_lines)
    if removed_note and not op_error:
        op_error, op_error_note = "removed_option", removed_note
        outcome_class = "op_error"
    write_audit(
        config.audit_log,
        {
            **audit_base,
            "outcome": "executed",
            "returncode": result.returncode,
            "timed_out": result.timed_out,
            **({"log_file": log_file} if log_file else {}),
        },
    )
    return ExecOutcome(
        command=argv,
        resolved=resolved,
        dry_run=False,
        returncode=result.returncode,
        timed_out=result.timed_out,
        stdout=result.stdout,
        stderr=result.stderr,
        records=records,
        counts=counts,
        unparsed_lines=unparsed_lines,
        verdict=verdict,
        outcome_class=outcome_class,
        op_error=op_error,
        op_error_note=op_error_note,
        log_file=log_file,
    )
