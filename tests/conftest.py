# -*- coding: utf-8 -*-
import os
import shutil
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))


@pytest.fixture(autouse=True)
def isolated_data_dir(monkeypatch):
    """Every test gets its own throwaway SECURITY_LAB_DATA_DIR so tests
    never touch each other's data or a real deployment's /app/data."""
    d = tempfile.mkdtemp(prefix="seclab_test_")
    monkeypatch.setenv("SECURITY_LAB_DATA_DIR", d)
    yield d
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture
def app():
    from flask import Flask
    import security_lab
    app = Flask(__name__)
    app.secret_key = "test-secret"
    app.config["TESTING"] = True
    security_lab.mount_security_lab(app)
    return app


def _attach_csrf_autoheader(test_client):
    """Fetches this feature's CSRF token once (via /security/api/defaults,
    which both creates it in the session and returns it) and monkeypatches
    this test client's .post() so every test below doesn't have to thread
    the header through manually -- tests that specifically want to
    exercise the CSRF check itself (test_csrf.py) pass their own
    `headers=` to override this."""
    r = test_client.get("/security/api/defaults")
    token = r.get_json()["defaults"]["csrf_token"]
    test_client.csrf_token = token
    original_post = test_client.post

    def post_with_csrf(*args, **kwargs):
        headers = dict(kwargs.get("headers") or {})
        headers.setdefault("X-CSRF-Token", token)
        kwargs["headers"] = headers
        return original_post(*args, **kwargs)

    test_client.post = post_with_csrf
    return test_client


@pytest.fixture
def client(app):
    c = app.test_client()
    return _attach_csrf_autoheader(c)


@pytest.fixture
def raw_client(app):
    """A client WITHOUT the CSRF auto-header patch, for tests that need
    to exercise the CSRF check itself."""
    return app.test_client()


def login(client, user="tester"):
    with client.session_transaction() as sess:
        sess["user"] = user
