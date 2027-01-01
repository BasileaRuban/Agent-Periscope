"""The key that encrypts the history, and the ways to unlock it.

One random key encrypts the database (SQLCipher). That key is never stored as it is. `database.key` holds copies of it that
are each locked in a different way: by the Windows account, or by a password, and by a recovery key once one is made.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import msvcrt
import os
import secrets
import time
import unicodedata
from contextlib import contextmanager
from pathlib import Path

from sqlcipher3 import dbapi2 as sql

from native import system_api

PLAIN_HEADER = b"SQLite format 3\0"
MIN_PASSWORD = 10
COST = 2 ** 17  # About half a second and 128 MB for each guess.


class Locked(Exception):
    """The history cannot be opened. The message is meant for the user."""


def _b(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _derive(secret: str, salt: bytes) -> tuple[bytes, bytes]:
    both = hashlib.scrypt(secret.encode(), salt=salt, n=COST, r=8, p=1, maxmem=256 * COST * 8, dklen=64)
    return both[:32], both[32:]


def seal(key: bytes, secret: str) -> dict:
    """Lock the database key with a secret. The salt is new each time, so the derived pad is used exactly once."""
    salt = secrets.token_bytes(16)
    pad, check = _derive(secret, salt)
    locked = bytes(a ^ b for a, b in zip(key, pad, strict=True))
    return {"salt": _b(salt), "locked": _b(locked), "check": _b(hmac.digest(check, salt + locked, "sha256"))}


def open_seal(box: dict, secret: str) -> bytes | None:
    salt, locked = base64.b64decode(box["salt"]), base64.b64decode(box["locked"])
    pad, check = _derive(secret, salt)
    if not hmac.compare_digest(hmac.digest(check, salt + locked, "sha256"), base64.b64decode(box["check"])):
        return None
    return bytes(a ^ b for a, b in zip(locked, pad, strict=True))


def _password(text: str) -> str:
    return "password:" + unicodedata.normalize("NFKC", text)


def _recovery(text: str) -> str:
    return "recovery:" + "".join(c for c in text.upper() if c.isalnum())


def connect(path: str | Path, key: bytes | None, **kw) -> sql.Connection:
    conn = sql.connect(str(path), isolation_level=None, check_same_thread=False, timeout=15, **kw)
    if key:
        conn.execute(f"PRAGMA key=\"x'{key.hex()}'\"")
    conn.execute("PRAGMA temp_store=MEMORY")  # Sorting a large result must not leave readable text on the disk.
    return conn


class Vault:
    def __init__(self, home: Path):
        self.home, self.file, self.db = home, home / "database.key", home / "periscope.db"
        self.key: bytes | None = None
        self.data: dict = {}

    # ---- key file -------------------------------------------------------
    def _load(self) -> bool:
        if not self.file.exists():
            return False
        try:
            self.data = json.loads(self.file.read_text("utf-8"))
            if not isinstance(self.data, dict) or self.data.get("version") != 1:
                raise ValueError("unknown format")
        except (OSError, ValueError) as exc:
            raise Locked(f"The key file {self.file} cannot be read ({exc}). Restore it from a backup.") from exc
        return True

    def _save(self, **changes) -> None:
        data = {**self.data, "version": 1, **changes}
        temporary = self.file.with_suffix(".key.tmp")
        with open(temporary, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporary, self.file)
        self.data = data

    # ---- unlocking at start ---------------------------------------------
    def unlock(self, ask, say) -> bytes:
        """`ask` reads a hidden line from the user, `say` prints one."""
        if self._load():
            self.key = self._open_existing(ask, say)
        else:
            if self.db.exists() and not self._is_plain(self.db):
                raise Locked(f"The history is encrypted, but its key file {self.file} is missing. Restore that file from a backup.\n"
                             f"  To start with an empty history instead, move {self.db} to another folder.")
            self.key = secrets.token_bytes(32)
            self._save(windows=_b(system_api.protect(self.key)), password=None, recovery=None)
        self._encrypt_old(say)
        return self.key

    def _open_existing(self, ask, say) -> bytes:
        box, recovery = self.data.get("password"), self.data.get("recovery")
        if not box:
            try:
                return system_api.unprotect(base64.b64decode(self.data["windows"]))
            except (OSError, KeyError, TypeError):
                if not recovery:
                    raise Locked("Windows cannot unlock the history, and no recovery key was made. This happens when the files come from another computer "
                                 f"or Windows account.\n  To start with an empty history, move {self.db} and {self.file} to another folder.") from None
                say("Windows cannot unlock the history. This happens after Windows is reinstalled or the account is reset.")
        for left in (2, 1, 0):
            typed = ask("Password, or recovery key: " if box and recovery else "Password: " if box else "Recovery key: ")
            if box and (key := open_seal(box, _password(typed))):
                return key
            if recovery and (key := open_seal(recovery, _recovery(typed))):
                self._recovered(key, ask, say)
                return key
            say("That is not correct." + (f" {left} {'try' if left == 1 else 'tries'} left." if left else ""))
        raise Locked("The history stays locked. Start again to retry." + (
            " If you forgot the password, type the recovery key instead." if box and recovery else ""))

    def _recovered(self, key: bytes, ask, say) -> None:
        self.key = key
        if self.data.get("password"):
            say("Opened with the recovery key. Choose a new password, or press Enter to use none.")
            while new := ask("New password: "):
                try:
                    self._check_new(new)
                except ValueError as exc:
                    say(str(exc))
                    continue
                if ask("Repeat it: ") == new:
                    self._save(windows=None, password=seal(key, _password(new)))
                    say("The new password is set.")
                    return
                say("The two were different. Try again.")
        self._save(windows=_b(system_api.protect(key)), password=None)
        say("Your Windows account unlocks the history from now on.")

    # ---- changes while running -------------------------------------------
    def status(self) -> dict:
        return {"encrypted": True, "password": bool(self.data.get("password")), "recovery": bool(self.data.get("recovery")), "minimum": MIN_PASSWORD}

    @staticmethod
    def _check_new(text: str) -> None:
        if len(text) < MIN_PASSWORD:
            raise ValueError(f"Use at least {MIN_PASSWORD} characters.")

    def _confirm(self, current: str) -> None:
        box = self.data.get("password")
        if box and open_seal(box, _password(current)) != self.key:
            raise PermissionError("The current password is not correct.")

    def new_recovery_key(self, current: str) -> str:
        """Replaces any earlier recovery key. It is returned once and never stored in readable form."""
        self._confirm(current)
        raw = base64.b32encode(secrets.token_bytes(20)).decode()
        text = "-".join(raw[i:i + 4] for i in range(0, len(raw), 4))
        self._save(recovery=seal(self.key, _recovery(text)))
        return text

    def set_password(self, current: str, new: str) -> None:
        self._confirm(current)
        self._check_new(new)
        if not self.data.get("recovery"):
            raise ValueError("Make a recovery key first. Without it, a forgotten password means the history is lost.")
        self._save(windows=None, password=seal(self.key, _password(new)))

    def remove_password(self, current: str) -> None:
        self._confirm(current)
        self._save(windows=_b(system_api.protect(self.key)), password=None)

    # ---- encrypting history from earlier versions --------------------------
    @staticmethod
    def _is_plain(path: Path) -> bool:
        with open(path, "rb") as f:
            return f.read(16) == PLAIN_HEADER

    @staticmethod
    def _counts(conn, schema: str) -> dict:
        names = [r[0] for r in conn.execute(f"SELECT name FROM {schema}.sqlite_master WHERE type='table'")]
        return {n: conn.execute(f'SELECT COUNT(*) FROM {schema}."{n}"').fetchone()[0] for n in names}

    def _encrypt_old(self, say) -> None:
        old, new = self.home / "periscope.plain", self.home / "periscope.encrypting"
        if old.exists() and not self.db.exists():
            os.replace(old, self.db)  # An earlier attempt stopped between the two renames.
        if self.db.exists() and self.db.stat().st_size and self._is_plain(self.db):
            say("Encrypting the stored history. This happens once.")
            new.unlink(missing_ok=True)
            try:
                conn = connect(self.db, None)
                try:
                    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                    conn.execute("PRAGMA journal_mode=DELETE")  # Fails while another program uses the file.
                    conn.execute(f"ATTACH DATABASE ? AS enc KEY \"x'{self.key.hex()}'\"", (str(new),))
                    conn.execute("SELECT sqlcipher_export('enc')")
                    before = self._counts(conn, "main")
                    conn.execute("DETACH DATABASE enc")
                finally:
                    conn.close()
                self._verify(new, before)
                os.replace(self.db, old)
                os.replace(new, self.db)
            except (OSError, sql.Error, ValueError) as exc:
                raise Locked(f"The history could not be encrypted, and was left as it was ({exc}). Close other programs that use it and start again.") from exc
        if old.exists():
            self._verify(self.db, None)
            self._erase(old)

    def _verify(self, path: Path, expected: dict | None) -> None:
        conn = connect(path, self.key)
        try:
            if conn.execute("PRAGMA cipher_integrity_check").fetchall() or conn.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise ValueError("the encrypted copy is damaged")
            if expected is not None and self._counts(conn, "main") != expected:
                raise ValueError("the encrypted copy is not complete")
        finally:
            conn.close()

    @staticmethod
    def _erase(path: Path) -> None:
        """Overwrite before deleting. On an SSD this is best effort, because the drive decides where it writes."""
        size = path.stat().st_size
        with open(path, "r+b") as f:
            for start in range(0, size, 1 << 20):
                f.write(bytes(min(1 << 20, size - start)))
            f.flush()
            os.fsync(f.fileno())
        path.unlink()


@contextmanager
def starting(home: Path):
    """Only one Periscope at a time may unlock or encrypt the history."""
    with open(home / "start.lock", "a+b") as f:
        for attempt in range(40):
            try:
                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
                break
            except OSError:
                time.sleep(0.25)
        else:
            raise Locked("Another Periscope is starting, or waiting for its password.")
        try:
            yield
        finally:
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
