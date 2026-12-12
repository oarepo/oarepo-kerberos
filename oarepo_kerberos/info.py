# SPDX-FileCopyrightText: 2025 CESNET z.s.p.o
# SPDX-License-Identifier: MIT

"""Component for handling repository info endpoint."""

from __future__ import annotations

from typing import override

from flask import current_app
from oarepo_runtime.info.views import InfoComponent

from oarepo_kerberos.proxies import current_kerberos


class KerberosInfoComponent(InfoComponent):
    """Kerberos repository info endpoint component."""

    @override
    def repository(self, data: dict) -> None:
        """Modify repository info endpoint data."""
        if not current_app.config.get("KERBEROS_ENABLED", False):
            return
        if realm := current_kerberos.realm:
            data["kerberos_realm"] = realm
