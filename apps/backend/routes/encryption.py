"""The password and recovery key that protect the history."""
from __future__ import annotations

import threading

from fastapi import APIRouter, Body


def router(engine, vault) -> APIRouter:
    api, one = APIRouter(prefix="/api/v1/encryption"), threading.Lock()  # One guess at a time.

    def text(body: dict, name: str) -> str:
        value = body.get(name, "")
        if not isinstance(value, str) or len(value) > 1000:
            raise ValueError("Type a password of at most 1000 characters.")
        return value

    def change(action: str, work):
        with one:
            try:
                out = work()
            except PermissionError:
                engine.store.audit("user", action, "History encryption", "refused", "Wrong password")
                raise
        engine.store.audit("user", action, "History encryption", "saved")
        return {**vault.status(), **(out or {})}

    @api.get("")
    def status():
        return vault.status()

    @api.post("/recovery")
    def recovery(body: dict = Body(...)):
        return change("make recovery key", lambda: {"recovery_key": vault.new_recovery_key(text(body, "current"))})

    @api.post("/password")
    def password(body: dict = Body(...)):
        return change("set password", lambda: vault.set_password(text(body, "current"), text(body, "new")))

    @api.post("/password/remove")
    def remove(body: dict = Body(...)):
        return change("remove password", lambda: vault.remove_password(text(body, "current")))

    return api
