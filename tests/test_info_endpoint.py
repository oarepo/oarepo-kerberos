# SPDX-FileCopyrightText: 2026 CESNET z.s.p.o.
# SPDX-License-Identifier: MIT

from __future__ import annotations

import pytest
import requests
from oarepo_runtime.info.views import create_wellknown_blueprint


@pytest.fixture(scope="module")
def info_blueprint(app):
    app.register_blueprint(create_wellknown_blueprint(app))


def test_realm(
    run_flask_in_background,
    datasets_model,
    info_blueprint,
    search_clear,
):
    """Test a successful POST request with correct UserIdentity."""
    response = requests.get("http://localhost:5000/.well-known/repository/", timeout=60)
    assert response.status_code == 200
    assert response.json()["kerberos-realm"] == "EXAMPLE.COM"


def test_info_endpoint_works_without_kerberos(
    app,
    run_flask_in_background,
    datasets_model,
    info_blueprint,
    monkeypatch,
):
    monkeypatch.setitem(app.config, "KERBEROS_ENABLED", value=False)

    response = requests.get("http://localhost:5000/.well-known/repository/", timeout=60)

    assert response.status_code == 200
    assert "kerberos-realm" not in response.json()
