"""PostgreSQL protocol module (`nxc psql`, added to nxc in 7556e6e3).

Every tool funnels through :func:`executor.execute`, so scope/cap/offensive
guardrails and the audit log apply uniformly. PostgreSQL (port 5432) is reached with a
database role, not a domain account:

  * **Read-only** (``offensive=False``) -- fingerprint (PostgreSQL version range, TLS
    support) and login check, which also tells whether the role is a superuser.
  * **Loot** (``NXC_MODE=loot``) -- file download (`pg_read_binary_file`).
  * **Offensive** (``NXC_MODE=full``) -- arbitrary SQL (write-capable; a superuser
    runs OS commands with ``COPY ... FROM PROGRAM``) and file upload (`lo_export`).

**Auth model.** nxc's psql connection implements only ``plaintext_login``: a role name and
its password. No domain, NTLM hash, Kerberos, certificate, or ``--local-auth``. It reuses
the credential subset of :func:`auth.build_auth_flags` (user/pass + stored ``cred_id``),
which also gives ``-u <user> -p ''`` from a username alone (a server that trusts the client
asks no password). nxc marks a SUPERUSER login with its privilege label (``(Pwn3d!)`` by
default). The transport knobs ``--port`` (default 5432), ``--database`` (default
``postgres``, the database the login connects to) and ``--psql-timeout`` are exposed on
every tool.

nxc's file actions carry no ``@requires_admin``: a role without the right gets nxc's
``permission denied`` line back rather than an empty result.
"""

from __future__ import annotations

from ..auth import build_auth_flags
from ..config import download_target, report_download
from ..executor import execute
from ..results import parse_mssql_query


async def _psql_run(
    get_config,
    action_flags: list[str],
    targets: list[str],
    *,
    offensive: bool = False,
    dump: bool = False,
    port=None,
    database=None,
    psql_timeout=None,
    username=None,
    password=None,
    cred_id=None,
) -> dict:
    """Build auth + transport + action flags and run against the psql protocol."""
    auth = build_auth_flags(username=username, password=password, cred_id=cred_id)
    transport: list[str] = []
    if port is not None:
        transport += ["--port", str(port)]
    if database:
        transport += ["--database", database]
    if psql_timeout is not None:
        transport += ["--psql-timeout", str(psql_timeout)]
    extra = auth + transport + list(action_flags)
    outcome = await execute(get_config(), "psql", targets, extra,
                            offensive=offensive, dump=dump)
    return outcome.to_dict()


def register(mcp, get_config) -> None:
    """Attach the PostgreSQL tools to the FastMCP app."""

    # ---- Read-only (recon mode) ---- #

    @mcp.tool()
    async def psql_enum_hosts(
        targets: list[str],
        port: int | None = None,
        database: str | None = None,
        psql_timeout: int | None = None,
        username: str | None = None,
        password: str | None = None,
        cred_id: int | None = None,
    ) -> dict:
        """Fingerprint PostgreSQL and check a login (bare `nxc psql <targets>`).

        Without credentials: whether each target speaks PostgreSQL, its version range and
        whether it accepts TLS. With `username` + `password` (a database role, no domain):
        the login check and the server version; a superuser login carries the privilege
        label `(Pwn3d!)` (`verdict.pwned`). `username` alone tries an empty password.
        `port` overrides 5432, `database` the database to connect to (default `postgres`).
        """
        return await _psql_run(
            get_config, [], targets, port=port, database=database, psql_timeout=psql_timeout,
            username=username, password=password, cred_id=cred_id,
        )

    # ---- Offensive (loot for read-only file harvest; full for write/exec) ---- #

    @mcp.tool()
    async def psql_query(
        targets: list[str],
        query: str,
        port: int | None = None,
        database: str | None = None,
        psql_timeout: int | None = None,
        username: str | None = None,
        password: str | None = None,
        cred_id: int | None = None,
    ) -> dict:
        """Run an arbitrary SQL query on the PostgreSQL server (`-q <query>`); a superuser runs OS commands.

        OFFENSIVE-GATED (NXC_MODE=full): `-q` runs **any** SQL, including writes, role
        changes, and, for a superuser, OS commands through `COPY ... FROM PROGRAM`. Several
        statements separated by `;` run in turn. The query is passed as a single argv token.

        Result sets are parsed into a structured `rows` list (`{column: value}` per row, NULL
        as `NULL`); a statement with no result set prints its status (`[+] INSERT 0 1`).
        Two columns with one name (`SELECT 1, 2`: both `?column?`) become `name`, `name_2`.
        With several targets each row carries the `host` it came from. A value spanning
        several lines does not parse: its first line goes into `rows` and the next lines
        can read as other columns, so select such a value on one line (`replace(v, E'\n',
        ' ')`) or read it in `stdout`.
        """
        if not query or not query.strip():
            raise ValueError("query is required for psql_query")
        result = await _psql_run(
            get_config, ["-q", query], targets, offensive=True, port=port, database=database,
            psql_timeout=psql_timeout, username=username, password=password, cred_id=cred_id,
        )
        result["rows"] = parse_mssql_query(result["stdout"])
        return result

    @mcp.tool()
    async def psql_get_file(
        targets: list[str],
        remote_path: str,
        local_path: str | None = None,
        port: int | None = None,
        database: str | None = None,
        psql_timeout: int | None = None,
        username: str | None = None,
        password: str | None = None,
        cred_id: int | None = None,
    ) -> dict:
        """Download a file from the target via PostgreSQL (`--get-file <remote> <local>`).

        Reads the file with `pg_read_binary_file`. By default only a superuser may: another role
        needs EXECUTE on that function and, for a path outside the data directory, membership
        in PostgreSQL's built-in file-reading role; otherwise nxc prints `permission denied`.
        `remote_path` is the remote file. `local_path` is OPTIONAL: a relative or omitted value
        lands under the downloads dir (NXC_DOWNLOADS_DIR, default <nxc_home>/downloads),
        defaulting to the remote basename; an absolute value is used verbatim. `saved_to` is
        the absolute path of the file, or None when nothing was retrieved.
        LOOT-GATED (NXC_MODE=loot): read-only retrieval (no state change).
        """
        if not remote_path:
            raise ValueError("remote_path is required for psql_get_file")
        abs_path, was_rel, before = download_target(get_config(), local_path, remote_path)
        result = await _psql_run(
            get_config, ["--get-file", remote_path, abs_path], targets, offensive=True,
            dump=True, port=port, database=database, psql_timeout=psql_timeout,
            username=username, password=password, cred_id=cred_id,
        )
        return report_download(result, get_config(), abs_path, was_rel, before=before)

    @mcp.tool()
    async def psql_put_file(
        targets: list[str],
        local_path: str,
        remote_path: str,
        port: int | None = None,
        database: str | None = None,
        psql_timeout: int | None = None,
        username: str | None = None,
        password: str | None = None,
        cred_id: int | None = None,
    ) -> dict:
        """Upload a file to the target via PostgreSQL (`--put-file <local> <remote>`).

        Writes the file with `lo_export`, as the operating-system account PostgreSQL runs
        as, so the role must be a superuser (or have been granted `lo_export`). `local_path` is the file on the nxc host;
        `remote_path` the remote destination. OFFENSIVE-GATED (NXC_MODE=full):
        writes to the remote filesystem.
        """
        if not local_path or not remote_path:
            raise ValueError("local_path and remote_path are required for psql_put_file")
        return await _psql_run(
            get_config, ["--put-file", local_path, remote_path], targets, offensive=True,
            port=port, database=database, psql_timeout=psql_timeout,
            username=username, password=password, cred_id=cred_id,
        )
