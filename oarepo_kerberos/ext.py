# SPDX-FileCopyrightText: 2024 CESNET z.s.p.o
# SPDX-License-Identifier: MIT

"""Flask extension for kerberos authentication."""

from __future__ import annotations

import logging
import os
from functools import cached_property
from typing import TYPE_CHECKING

import krb5

from . import config

if TYPE_CHECKING:
    from flask import Flask

from flask_gssapi import GSSAPI

from .cli import kerberos

log = logging.getLogger(__name__)


class KerberosExt:
    """OarepoKerberosExt is an extension for Flask applications to handle.

    Kerberos authentication using GSSAPI. It initializes the GSSAPI,
    manages user authentication, and configures CLI commands for Kerberos.
    """

    def __init__(self, app: Flask | None = None) -> None:
        """Initialize the extension.

        Args:
            app (Optional[Flask]): The Flask application instance.

        """
        self.gssapi: GSSAPI | None = None
        if app:
            self.init_app(app)
            self.init_config(app)

    def init_app(self, app: Flask) -> None:
        """Initialize the Flask application with the extension.

        Registering extension, initializing GSSAPI, adding lifecycle hooks, registering Kerberos CLI
        Args:
            app (Flask): The Flask application instance.
        """
        kerberos_enabled = app.config.get("KERBEROS_ENABLED")
        if kerberos_enabled is None:
            kerberos_enabled = bool(os.environ.get("KRB5_KTNAME"))
            app.config["KERBEROS_ENABLED"] = kerberos_enabled

        if kerberos_enabled:
            app.extensions["oarepo-gssapi"] = self.gssapi = GSSAPI(app)
        app.extensions["oarepo-kerberos"] = self

        app.cli.add_command(kerberos)

    def init_config(self, app: Flask) -> None:
        """Initialize the Flask application with the extension."""
        app.config.setdefault("INFO_ENDPOINT_COMPONENTS", []).extend(config.INFO_ENDPOINT_COMPONENTS)

    @cached_property
    def realm(self) -> str | None:
        """Realm of the principal in the default keytab, or None if it cannot be read."""
        # A failed read is cached too, so a missing keytab logs once per worker, not per request.
        return _read_keytab_realm()


def _read_keytab_realm() -> str | None:
    try:
        ctx = krb5.init_context()
        keytab = krb5.kt_default(ctx)
        # Entries repeat once per enctype. Copy values out while the entry is alive:
        # pykrb5 frees the principal together with its entry (holding it segfaults).
        principals = {
            entry.principal.name.decode(): entry.principal.realm.decode()
            for entry in keytab
            if entry.principal.name is not None
        }
    except Exception:
        # The realm is optional metadata; never let it break the caller.
        log.warning("Could not read the default Kerberos keytab", exc_info=True)
        return None
    if not principals:
        log.warning("Kerberos keytab contains no principals")
        return None
    realm = next(iter(principals.values()))
    if len(principals) > 1:
        log.warning(
            "Kerberos keytab contains %d principals (%s), using the realm of the first one: %s",
            len(principals),
            ", ".join(principals),
            realm,
        )
    return realm
