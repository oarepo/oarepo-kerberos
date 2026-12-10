# SPDX-FileCopyrightText: 2025 CESNET z.s.p.o
# SPDX-License-Identifier: MIT

"""Component for handling repository info endpoint."""

from __future__ import annotations

import logging
from typing import override

import krb5
from flask import current_app
from oarepo_runtime.info.views import InfoComponent

log = logging.getLogger(__name__)


class KerberosInfoComponent(InfoComponent):
    """Kerberos repository info endpoint component."""

    @override
    def repository(self, data: dict) -> None:
        """Modify repository info endpoint data."""
        if not current_app.config.get("KERBEROS_ENABLED", False):
            return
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
        except krb5.Krb5Error:
            log.warning("Could not read the default Kerberos keytab", exc_info=True)
            return
        if not principals:
            log.warning("Kerberos keytab contains no principals")
            return
        realm = next(iter(principals.values()))
        if len(principals) > 1:
            log.warning(
                "Kerberos keytab contains %d principals (%s), using the realm of the first one: %s",
                len(principals),
                ", ".join(principals),
                realm,
            )
        data["kerberos-realm"] = realm
