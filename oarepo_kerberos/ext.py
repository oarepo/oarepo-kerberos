# SPDX-FileCopyrightText: 2024 CESNET z.s.p.o
# SPDX-License-Identifier: MIT

"""Flask extension for kerberos authentication."""

from __future__ import annotations

import logging
import os
from typing import TYPE_CHECKING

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
