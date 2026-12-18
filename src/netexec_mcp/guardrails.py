"""Safety guardrails enforced before any nxc command runs.

Three independent controls, plus an audit trail:

  * **Scope allowlist** -- every target must fall inside `NXC_SCOPE`. This is
    fail-closed: if a command has targets but no scope is configured, it is
    rejected. CIDR targets must be *subnets* of an allowed network (you cannot
    scan a /16 when only a /24 is allowed).
  * **Offensive gate** -- tools marked offensive require `NXC_MODE=full`.
  * **Target cap** -- no more than `NXC_MAX_TARGETS` target tokens per call.
  * **Audit log** -- every command (executed, dry-run, or rejected) is appended
    as one JSON object to `NXC_AUDIT_LOG`.

These are pure functions over primitives so they're trivial to unit-test and have
no dependency on the executor.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone


class GuardrailError(RuntimeError):
    """Base class for a blocked command. Nothing runs when this is raised."""


class ScopeError(GuardrailError):
    """A target is not inside the configured scope allowlist."""


class OffensiveBlocked(GuardrailError):
    """An offensive action was attempted without NXC_MODE=full."""


class TooManyTargets(GuardrailError):
    """More target tokens than NXC_MAX_TARGETS were supplied."""


class ProtocolNotEnabled(GuardrailError):
    """The protocol is not in the NXC_PROTOCOLS allowlist."""


class MissingCredential(GuardrailError):
    """An admin-only action was asked for without any credential: nxc would skip it."""


class MissingInputFile(GuardrailError):
    """A local file nxc must read (ccache, certificate, key, file to upload) does not exist."""

    def __init__(self, message: str, files: list[dict]):
        super().__init__(message)
        self.files = files                       # [{"flag", "path"}], for the audit log


class TargetFileError(GuardrailError):
    """A targets file the server could not read the way nxc reads it."""


# --------------------------------------------------------------------------- #
# Scope
# --------------------------------------------------------------------------- #

def _as_network(token: str):
    """Interpret a token as an IP or CIDR -> ip_network, else None."""
    try:
        return ipaddress.ip_network(token, strict=False)
    except ValueError:
        return None


def _expand_range(token: str):
    """Parse nxc range syntax (`10.0.0.1-10` or `10.0.0.1-10.0.0.20`).

    Returns (first, last) ip_address pair, or (None, None) if not a range.
    """
    left, sep, right = token.partition("-")
    if not sep:
        return None, None
    try:
        start = ipaddress.ip_address(left.strip())
    except ValueError:
        return None, None

    right = right.strip()
    try:
        end = ipaddress.ip_address(right)
    except ValueError:
        # last-octet shorthand: 10.0.0.1-10
        if right.isdigit() and start.version == 4:
            octets = str(start).split(".")
            octets[-1] = right
            try:
                end = ipaddress.ip_address(".".join(octets))
            except ValueError:
                return None, None
        else:
            return None, None
    return start, end


def is_network_token(token: str) -> bool:
    """True for an IP, a CIDR or an nxc range: a target nxc parses as addresses, not as a name."""
    t = token.strip()
    return _as_network(t) is not None or _expand_range(t)[0] is not None


_HOSTNAME_RE = re.compile(r"[A-Za-z0-9_.-]+")


def is_hostname(token: str) -> bool:
    """True when the token can be a hostname: letters, digits, '-', '_' and '.' only."""
    return bool(_HOSTNAME_RE.fullmatch(token))


@dataclass
class Scope:
    networks: list = field(default_factory=list)   # ip_network objects
    hostnames: list[str] = field(default_factory=list)
    raw: list[str] = field(default_factory=list)

    @property
    def is_empty(self) -> bool:
        return not self.networks and not self.hostnames


def parse_scope(entries: list[str]) -> Scope:
    networks, hostnames = [], []
    for entry in entries:
        net = _as_network(entry)
        if net is not None:
            networks.append(net)
        else:
            hostnames.append(entry.strip().lower().lstrip("."))
    return Scope(networks=networks, hostnames=hostnames, raw=list(entries))


def _target_in_scope(target: str, scope: Scope, resolve=None) -> bool:
    t = target.strip()

    first, last = _expand_range(t)
    if first is not None:
        # whole range must sit inside a single allowed network
        return any(
            first.version == n.version == last.version and first in n and last in n
            for n in scope.networks
        )

    net = _as_network(t)
    if net is not None:
        if net.num_addresses == 1:
            ip = net.network_address
            return any(ip.version == n.version and ip in n for n in scope.networks)
        # CIDR target must be a subnet of an allowed network
        return any(net.version == n.version and net.subnet_of(n) for n in scope.networks)

    # hostname: an exact match / subdomain of an allowed scope hostname ... Only a real hostname:
    # with a NUL, a space or a control character inside, a crafted entry passed on its suffix while
    # the resolver read only its head (`127.0.0.7\x00.corp.local` reached 127.0.0.7, 2026-11-25).
    host = t.lower()
    if not is_hostname(host):
        return False
    if any(host == e or host.endswith("." + e) for e in scope.hostnames):
        return True
    # ... or it RESOLVES to address(es) that all sit inside an allowed network. `resolve`
    # (the same OS resolver nxc uses on this box) is injected by the executor; resolving here
    # and checking the result keeps the scope check sound for hostname targets -- we verify
    # the address nxc will actually connect to -- without moving the boundary. Every resolved
    # address of a family the scope covers must be in-scope, so DNS round-robin can't slip an
    # out-of-scope answer through.
    if resolve is not None and scope.networks:
        versions = {n.version for n in scope.networks}
        ips = [ip for ip in resolve(t) if ip.version in versions]
        if ips and all(any(ip in n for n in scope.networks if n.version == ip.version)
                       for ip in ips):
            return True
    return False


SCOPE_HINT_MAX = 12


def _scope_hint(raw: list[str], limit: int = SCOPE_HINT_MAX) -> str:
    """The allowed scope as a refusal shows it: whole up to `limit` entries, else the first
    `limit` and how many more. Every refusal echoed the whole NXC_SCOPE, so a scope of 250
    entries put ~3,600 characters into each refusal the model read (2026-11-24)."""
    if len(raw) <= limit:
        return ", ".join(raw)
    return f"{', '.join(raw[:limit])} (+{len(raw) - limit} more)"


def check_scope(targets: list[str], scope: Scope, resolve=None) -> None:
    """Raise ScopeError unless every target is inside the allowlist. A hostname target passes
    if it matches an allowed scope hostname OR (via `resolve`) maps to in-scope IP(s)."""
    if not targets:
        return  # commands with no target (e.g. module listing) need no scope
    if scope.is_empty:
        raise ScopeError(
            "NXC_SCOPE is empty -- refusing to target anything. Set NXC_SCOPE to an "
            "allowlist (e.g. \"192.168.56.0/24\")."
        )
    rejected = [t for t in targets if not _target_in_scope(t, scope, resolve)]
    if rejected:
        msg = (f"target(s) out of scope: {', '.join(rejected)} "
               f"(allowed: {_scope_hint(scope.raw)})")
        if any(_as_network(t) is None and _expand_range(t)[0] is None for t in rejected):
            msg += (". A hostname is allowed only if it resolves to an in-scope IP -- check it "
                    "resolves (e.g. `ping <host>`), or pass the IP directly.")
        raise ScopeError(msg)


# --------------------------------------------------------------------------- #
# Offensive gate & target cap
# --------------------------------------------------------------------------- #

def check_offensive(
    allow_offensive: bool,
    offensive: bool,
    *,
    dump: bool = False,
    allow_loot: bool = False,
) -> None:
    """Enforce the recon < loot < full gate for a single action.

    `offensive` marks anything beyond read-only enumeration. `dump` narrows that to
    read-only *credential-dumping* (sam/lsa/ntds/gpp/roasting) -- no state change,
    so `loot` mode (allow_loot) permits it while `recon` does not. Everything else
    offensive (exec/write/spray/exploit) requires `full` (allow_offensive).
    """
    if not offensive or allow_offensive:
        return
    if dump and allow_loot:
        return
    if dump:
        raise OffensiveBlocked(
            "this action dumps credential material (read-only, but it harvests "
            "secrets) and is blocked in the current mode. Set NXC_MODE=loot to "
            "permit credential collection (or full for everything). Plain read-only "
            "enumeration is not gated -- a dedicated smb_*/ldap_* tool likely exists."
        )
    raise OffensiveBlocked(
        "this action is offensive (exec/write/spray/exploit) and is blocked. "
        "If you only need standard read-only enumeration, a dedicated, "
        "non-gated tool likely already exists (e.g. the smb_* tools, or "
        "nxc_search_tools to find one) -- use it instead. To genuinely "
        "permit a state-changing action, set NXC_MODE=full."
    )


# A full-gated tool whose intent HAS a read-only sibling -> name it instead of the generic
# "a read-only tool likely exists" (which misroutes the agent off a confirmed path).
READ_ONLY_SIBLINGS = {
    # verified against modules/mssql.py (mssql_enum_db does NOT exist)
    "mssql_query": ["mssql_enum_logins", "mssql_enum_impersonate", "mssql_database",
                    "mssql_enum_links"],   # t2_mssql_links: agents queried sys.servers by hand
}
# Full-gated primitives with NO read-only equivalent: the agent must NOT go hunting for one.
# Every name verified to be a registered, full-gated tool.
_NO_ANALOG_EXACT = frozenset({
    "smb_put_file", "mssql_put_file", "ldap_targeted_kerberoast",
    "smb_delegate", "smb_coerce_plus", "nxc_run_module", "nxc_raw_command",
    # command execution: the generic line sent agents hunting for a read-only lookalike
    # (wmi_exec -> wmi_enum_hosts after a refusal), which runs but does not answer
    "smb_exec", "winrm_exec", "wmi_exec", "mssql_exec", "ssh_exec", "rdp_exec",
    # psql: no read-only tool runs a query or writes a file (psql_enum_hosts only logs in)
    "psql_query", "psql_put_file",
})


# Tools the mode gate refuses WHATEVER their arguments, and the mode each one needs. nxc_call
# reads it to answer an incomplete call with the refusal rather than a "missing argument" error
# the model would fix for nothing: in the bench of 2026-12-03, qwen looped on "missing command"
# for smb_exec in loot mode and never saw the refusal that ends the task. A tool whose gate
# depends on its arguments (smb_coerce_plus) or on the module it runs (nxc_run_module) is not
# here. tests/test_dynamic_errors.py derives this table from the tools' own code
# (tests/gate_probe.py) and fails when they differ.
FIXED_GATE_TIER: dict[str, str] = {
    **dict.fromkeys((
        "ftp_cat", "ftp_get", "ftp_put", "ldap_targeted_kerberoast", "mssql_exec",
        "mssql_put_file", "mssql_query", "nfs_chmod", "nfs_put_file", "nxc_raw_command",
        "psql_put_file", "psql_query", "rdp_exec", "smb_delegate", "smb_exec", "smb_put_file", "smb_sccm", "smb_spray",
        "smb_taskkill", "ssh_exec", "ssh_put_file", "ssh_sudo_check", "winrm_exec",
        "winrm_put_file", "wmi_exec", "wmi_sccm"), "full"),
    **dict.fromkeys((
        "ldap_asreproast", "ldap_gmsa", "ldap_gmsa_decrypt_lsa", "ldap_kerberoast",
        "mssql_db_hash", "mssql_dpapi", "mssql_get_file", "mssql_lsa", "mssql_sam",
        "nfs_cat_file", "nfs_get_file", "psql_get_file", "smb_dpapi", "smb_get_file", "smb_get_folder",
        "smb_gpp_autologin", "smb_gpp_password", "smb_klist", "smb_lsa", "smb_ntds", "smb_sam",
        "ssh_get_file", "winrm_dpapi", "winrm_get_file", "winrm_klist", "winrm_lsa", "winrm_sam",
        "wmi_dpapi", "wmi_get_file", "wmi_lsa", "wmi_ntds", "wmi_sam"), "loot"),
}


def has_no_readonly_analog(tool: str | None) -> bool:
    return bool(tool) and tool in _NO_ANALOG_EXACT


_PROTOCOL_PREFIXES = frozenset({"smb", "ldap", "winrm", "ssh", "mssql", "wmi", "rdp", "ftp", "nfs", "vnc",
                                "psql"})


def mode_block_detail(tool: str | None, mode: str, dump: bool) -> str:
    """The mode-gate refusal the agent reads, both tiers. It has to be terminal: in the bench
    reference of 2026-11-04, 15 of the 36 runs of the two gate tasks hit the step limit after a
    refusal without ever reporting it. Not an identical re-send: nxc_health, the catalog, a
    search, then the same action through another protocol (smb_sam -> wmi_sam, winrm_sam), the
    old text saying "blocked in the current mode. Set NXC_MODE=loot" (the model can do neither:
    it did not know the mode, and cannot set it) and, for a dump, that a dedicated tool likely
    exists. So: the current mode by name, the ACTION blocked whatever the tool, only the
    operator can change the mode, what to report. A full-tier tool with a read-only sibling
    still names it; one with no read-only equivalent says so."""
    if tool == "nxc_raw_command":
        # Gated as a whole, whatever its command line runs: agents sent plain authentication
        # checks through it in t2_find_mssql. A read-only command has a tool this mode runs;
        # only an offensive one is to be reported.
        return (f"nxc_raw_command runs a raw nxc command line, so it needs NXC_MODE=full whatever "
                f"the command does, and the mode is {mode}. A read-only command (enumeration, an "
                "authentication check) has a dedicated tool that runs in this mode: find it with "
                "nxc_find_tool. An offensive one is blocked on every tool and only the operator "
                "can change NXC_MODE: report which mode it needs (loot for a credential dump, full "
                "for exec/write/spray/exploit).")
    proto, _, action = (tool or "").partition("_")
    named = bool(action) and proto in _PROTOCOL_PREFIXES
    what = tool if named else "this action"
    same = f"the *_{action} tools of other protocols and -M modules" if named else "other tools and -M modules"
    if dump:
        lead = (f"{what} dumps credential material (read-only, but it harvests secrets) and is "
                f"blocked: NXC_MODE={mode} blocks every credential dump whatever the tool, so "
                f"{same} are refused the same way.")
    elif tool in READ_ONLY_SIBLINGS:
        sibs = ", ".join(READ_ONLY_SIBLINGS[tool])
        return (f"{tool} is offensive (write/exec) and is blocked. For read-only enumeration of "
                f"the same thing use instead: {sibs}. If the task needs {tool} itself, report that "
                "it needs NXC_MODE=full: only the operator can change NXC_MODE, no tool call can.")
    else:
        lead = (f"{what} is offensive (exec/write/spray/exploit) and is blocked: NXC_MODE={mode} "
                f"blocks every such action whatever the tool, so {same} are refused the same way.")
        lead += (f" {tool} has NO read-only equivalent: do NOT search for an alternative tool."
                 if has_no_readonly_analog(tool) else
                 " Read-only enumeration is not gated: if that is all you need, nxc_find_tool can "
                 "find the tool.")
    return (f"{lead} Only the operator can change NXC_MODE; no tool call can. Nothing ran: report "
            f"that this action needs NXC_MODE={'loot (or full)' if dump else 'full'}.")


def check_protocol(protocol: str, enabled: list[str]) -> None:
    """NXC_PROTOCOLS, enforced where every command passes. Until 2026-11-04 only tool
    registration honoured it: the escape hatches that take a free protocol (nxc_run_module,
    nxc_raw_command, nxc_list_modules, nxc_search_tools) could run one the operator had not
    enabled."""
    if protocol not in enabled:
        raise ProtocolNotEnabled(
            f"protocol {protocol!r} is not enabled (NXC_PROTOCOLS={','.join(enabled)}); nothing "
            "ran. Use an enabled protocol, or ask the operator to add it to NXC_PROTOCOLS."
        )


# The flags that give nxc an identity to log in with (its login(): a username, a stored
# credential, a Kerberos cache). A certificate or LAPS login takes a username too.
_IDENTITY_FLAGS = frozenset({"-u", "-id", "--use-kcache"})
# Actions that need a login without being admin-only in nxc's sense: with no credential nxc
# still tries them and fails (smb --ntds: "Dumped 0 NTDS hashes"; winrm: no shell to run in).
_LOGIN_FLAGS = {
    "smb": frozenset({"--ntds"}),
    "winrm": frozenset({"-x", "-X", "--sam", "--lsa", "--dpapi", "--put-file", "--get-file",
                        "--klist", "--klist-dump"}),
    # nxc runs psql actions only after a login (connection.py: no null session for mssql and
    # psql); without one the call printed the banner and came back "ok".
    "psql": frozenset({"-q", "--get-file", "--put-file"}),
}


def check_credential(tool: str | None, protocol: str, admin_flags: list[str],
                     tool_flags: list[str]) -> None:
    """An admin-only action (results.ADMIN_ONLY_FLAGS), a dump or an exec needs a login. Sent
    with no credential, nxc logs in as nobody and skips or fails it, and the call came back as
    an "ok": 15 times in the bench reference of 2026-11-04 (sam, lsa and ntds over smb, wmi and
    winrm), mostly sent with local_auth=true and no username. `tool_flags` are the tool's
    flags, without the base command (a `python -u` is not a username)."""
    if any(tok.partition("=")[0] in _IDENTITY_FLAGS for tok in tool_flags):   # `-u=-name` too
        return
    login = _LOGIN_FLAGS.get(protocol, frozenset())
    needed = list(dict.fromkeys([*admin_flags, *(tok for tok in tool_flags if tok in login)]))
    if not needed:
        return
    what = " ".join(needed)
    raise MissingCredential(
        f"{tool + ' (' + what + ')' if tool else what} needs a login, and this call has no "
        "credential (no username, cred_id or Kerberos cache): nxc would connect as nobody and "
        "skip it or fail. Nothing ran. Pass username with password or ntlm_hash "
        "(local_auth=true for a local account such as Administrator)."
    )


def check_target_cap(targets: list[str], max_targets: int) -> None:
    if len(targets) > max_targets:
        raise TooManyTargets(
            f"{len(targets)} target tokens exceeds NXC_MAX_TARGETS={max_targets}."
        )


# --------------------------------------------------------------------------- #
# Audit log
# --------------------------------------------------------------------------- #

def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def write_audit(path: str | None, record: dict) -> None:
    """Append one JSON object to the audit log. No-op if no path configured."""
    if not path:
        return
    target = os.path.expanduser(path)
    parent = os.path.dirname(target)
    if parent:
        os.makedirs(parent, exist_ok=True)
    entry = {"ts": _now_iso(), **record}
    with open(target, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")
