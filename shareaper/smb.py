"""Thin wrapper over impacket for enumerating and walking SMB shares.

impacket is imported lazily so the rest of the package (models, rules,
report, the demo) works without it installed.
"""

from __future__ import annotations

import ntpath
from dataclasses import dataclass
from typing import Optional


class SmbUnavailable(RuntimeError):
    """Raised when impacket is not installed."""


def _require_impacket():
    try:
        from impacket.smbconnection import SMBConnection  # noqa: F401
        import impacket.smbconnection as smbc
        return smbc
    except ImportError as exc:  # pragma: no cover
        raise SmbUnavailable(
            "impacket is required for live scanning. Install it with:\n"
            "    pip install impacket"
        ) from exc


# impacket SHARE type low bits.
_STYPE = {0: "DISK", 1: "PRINT", 2: "DEVICE", 3: "IPC"}

# Shares that exist on a default Windows install; interesting only when writable.
_DEFAULT_NAMES = {"ADMIN$", "IPC$", "PRINT$", "FAX$"}


def is_default_share(name: str) -> bool:
    up = name.upper()
    if up in _DEFAULT_NAMES:
        return True
    # Drive admin shares: C$, D$, ... (single letter + $).
    return len(up) == 2 and up[1] == "$" and up[0].isalpha()


@dataclass
class Credential:
    username: str = ""
    password: str = ""
    domain: str = ""
    lmhash: str = ""
    nthash: str = ""
    kerberos: bool = False
    aeskey: str = ""
    kdc_host: str = ""

    @property
    def is_anonymous(self) -> bool:
        return not self.username and not self.password and not self.nthash \
            and not self.kerberos

    @property
    def auth_label(self) -> str:
        if self.kerberos:
            return "kerberos"
        if self.nthash:
            return "hash"
        if self.username.lower() == "guest":
            return "guest"
        if self.username or self.password:
            return "creds"
        return "none"

    @classmethod
    def parse_hash(cls, raw: str) -> tuple[str, str]:
        """Accept ``LM:NT`` or bare ``NT`` and return (lmhash, nthash)."""
        if not raw:
            return "", ""
        if ":" in raw:
            lm, nt = raw.split(":", 1)
            return lm.strip(), nt.strip()
        return "", raw.strip()


@dataclass
class ShareInfo:
    name: str
    remark: str
    type: str
    is_default: bool


class SmbSession:
    """One authenticated (or anonymous) SMB connection to one host."""

    def __init__(self, host: str, cred: Credential, port: int = 445,
                 timeout: int = 8):
        self.host = host
        self.cred = cred
        self.port = port
        self.timeout = timeout
        self._conn = None
        self._smbc = _require_impacket()

    # -- lifecycle --------------------------------------------------------- #
    def connect(self) -> None:
        self._conn = self._smbc.SMBConnection(
            remoteName=self.host, remoteHost=self.host,
            sess_port=self.port, timeout=self.timeout,
        )
        cred = self.cred
        if cred.kerberos:
            self._conn.kerberosLogin(
                cred.username, cred.password, cred.domain,
                cred.lmhash, cred.nthash, cred.aeskey, cred.kdc_host or None,
            )
        else:
            # Anonymous/null and guest both go through plain login().
            self._conn.login(
                cred.username, cred.password, cred.domain,
                cred.lmhash, cred.nthash,
            )

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None

    def __enter__(self) -> "SmbSession":
        self.connect()
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # -- server facts ------------------------------------------------------ #
    def server_info(self) -> dict:
        c = self._conn
        info = {}
        for key, fn in (("hostname", c.getServerName),
                        ("os", c.getServerOS),
                        ("domain", c.getServerDomain)):
            try:
                info[key] = fn() or None
            except Exception:
                info[key] = None
        try:
            info["signing"] = bool(c.isSigningRequired())
        except Exception:
            info["signing"] = None
        return info

    # -- shares ------------------------------------------------------------ #
    def list_shares(self) -> list[ShareInfo]:
        shares: list[ShareInfo] = []
        for entry in self._conn.listShares():
            name = str(entry["shi1_netname"]).rstrip("\x00")
            remark = str(entry["shi1_remark"]).rstrip("\x00")
            stype = int(entry["shi1_type"]) & 0x0F
            shares.append(ShareInfo(
                name=name, remark=remark,
                type=_STYPE.get(stype, "UNKNOWN"),
                is_default=is_default_share(name),
            ))
        return shares

    def can_read(self, share: str) -> bool:
        try:
            self._conn.connectTree(share)
            self._conn.listPath(share, "\\*")
            return True
        except Exception:
            return False

    def can_write(self, share: str) -> Optional[bool]:
        """Probe write access by creating and removing a temp directory.

        Returns True/False, or None if the probe errored inconclusively.
        Intrusive - only call when the operator opted in.
        """
        import uuid
        probe = "._sh_" + uuid.uuid4().hex[:10]
        try:
            self._conn.createDirectory(share, probe)
        except Exception:
            return False
        try:
            self._conn.deleteDirectory(share, probe)
        except Exception:
            pass  # left a probe dir behind; report still says writable
        return True

    # -- file I/O ---------------------------------------------------------- #
    def list_path(self, share: str, reldir: str):
        pattern = (ntpath.join(reldir, "*") if reldir else "*")
        return self._conn.listPath(share, pattern)

    def read_head(self, share: str, relpath: str, nbytes: int) -> bytes:
        """Read up to ``nbytes`` from the start of a file."""
        c = self._conn
        tid = c.connectTree(share)
        fid = c.openFile(tid, relpath)
        buf = bytearray()
        try:
            offset = 0
            while len(buf) < nbytes:
                chunk = c.readFile(tid, fid, offset, min(65536, nbytes - len(buf)))
                if not chunk:
                    break
                buf.extend(chunk)
                offset += len(chunk)
        except Exception:
            pass
        finally:
            try:
                c.closeFile(tid, fid)
            except Exception:
                pass
        return bytes(buf[:nbytes])
