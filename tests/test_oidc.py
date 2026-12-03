import html
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any, Dict
import unittest
from unittest import mock

from fastapi.testclient import TestClient
import httpx

from lncrawl.config import Config
from lncrawl.context import ctx
from lncrawl.dao import UserRole
from lncrawl.server.app import app
from lncrawl.server.models import CreateRequest, UpdateRequest

from .fake_oidc import FakeProvider

provider: FakeProvider


def setUpModule() -> None:
    global provider
    ctx.config.load()
    ctx.db.bootstrap()
    ctx.users.setup_admin()
    provider = FakeProvider().start()


def tearDownModule() -> None:
    provider.stop()


class OidcConfigTest(unittest.TestCase):
    def test_defaults_keep_oidc_off(self) -> None:
        cfg = Config().oidc
        self.assertFalse(cfg.enabled)
        self.assertEqual(cfg.scopes, "openid profile email groups")
        self.assertEqual(cfg.button_label, "Sign in with SSO")
        self.assertEqual(
            (cfg.name_claim, cfg.email_claim, cfg.groups_claim), ("name", "email", "groups")
        )
        self.assertEqual((cfg.admin_groups, cfg.allowed_groups), ("", ""))
        self.assertFalse(cfg.allow_insecure)

    def test_environment_wins_over_the_file_and_is_never_saved(self) -> None:
        env = {
            "LNCRAWL_OIDC_ISSUER": "https://id.example.com/",
            "LNCRAWL_OIDC_CLIENT_ID": "abc",
            "LNCRAWL_OIDC_CLIENT_SECRET": "xyz",
            "LNCRAWL_OIDC_ALLOW_INSECURE": "true",
            "LNCRAWL_SERVER_TOKEN_EXPIRY_MINUTES": "60",
        }
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "config.json"
            file.write_text(json.dumps({"oidc": {"client_secret": "from-file"}}))
            with mock.patch.dict(os.environ, env):
                config = Config()
                config.load(file)
                self.assertTrue(config.oidc.enabled)
                self.assertEqual(config.oidc.issuer, "https://id.example.com")
                self.assertEqual(config.oidc.client_secret, "xyz")
                self.assertIs(config.oidc.allow_insecure, True)
                self.assertEqual(config.server.token_expiry, 60)
            saved = json.loads(file.read_text())
            self.assertEqual(saved["oidc"]["client_secret"], "from-file")
            self.assertEqual(saved["oidc"]["issuer"], "")
            self.assertEqual(config.oidc.client_secret, "from-file")
            self.assertFalse(config.oidc.enabled)

    def test_oidc_needs_issuer_client_id_and_secret(self) -> None:
        cfg = Config().oidc
        cfg.issuer = "https://id.example.com"
        cfg.client_id = "abc"
        self.assertFalse(cfg.enabled)
        cfg.client_secret = "xyz"
        self.assertTrue(cfg.enabled)


class OidcDisabledTest(unittest.TestCase):
    def setUp(self) -> None:
        ctx.config.oidc.issuer = ""
        self.client = TestClient(app)

    def test_config_says_disabled(self) -> None:
        resp = self.client.get("/api/auth/oidc/config")
        self.assertEqual(resp.json(), {"enabled": False, "button_label": "Sign in with SSO"})

    def test_web_ui_page_loads_the_button_script(self) -> None:
        page = self.client.get("/login").text
        self.assertIn('<div id="root">', page)
        self.assertIn('fetch("/api/auth/oidc/config")', page)

    def test_login_and_callback_return_404(self) -> None:
        for path in ("/api/auth/oidc/login", "/api/auth/oidc/callback?code=x&state=y"):
            resp = self.client.get(path, follow_redirects=False)
            self.assertEqual(resp.status_code, 404, path)
            self.assertIn("OIDC sign-in is not enabled", resp.text)


class OidcSignInTest(unittest.TestCase):
    def setUp(self) -> None:
        provider.reset_user()
        cfg = ctx.config.oidc
        cfg.issuer = provider.issuer
        cfg.client_id = provider.client_id
        cfg.client_secret = provider.client_secret
        cfg.allow_insecure = True
        cfg.admin_groups = "admins"
        cfg.allowed_groups = ""
        ctx.config.server.base_url = "http://testserver"
        self.client = TestClient(app)

    def sign_in(self) -> httpx.Response:
        start = self.client.get("/api/auth/oidc/login", follow_redirects=False)
        self.assertEqual(start.status_code, 302, start.text)
        self.assertIn("httponly", start.headers["set-cookie"].lower())
        authorize = httpx.get(start.headers["location"])
        self.assertEqual(authorize.status_code, 302, authorize.text)
        return self.client.get(authorize.headers["location"])

    def signed_in_user(self, resp: httpx.Response) -> Dict[str, Any]:
        self.assertEqual(resp.status_code, 200, resp.text)
        found = re.search(
            r'<script id="oidc-auth" type="application/json">(.*?)</script>', resp.text
        )
        assert found, resp.text
        auth = json.loads(found.group(1))
        me = self.client.get("/api/auth/me", headers={"Authorization": f"Bearer {auth['token']}"})
        self.assertEqual(me.status_code, 200, me.text)
        self.assertEqual(me.json()["id"], auth["user"]["id"])
        return me.json()

    def assert_refused(self, resp: httpx.Response, status: int, text: str) -> None:
        self.assertEqual(resp.status_code, status, resp.text)
        self.assertIn(text, html.unescape(resp.text))
        self.assertNotIn("oidc-auth", resp.text)

    def test_first_sign_in_creates_user_and_second_matches_by_sub(self) -> None:
        provider.user.update(sub="sub-first", email="first@example.com")
        user = self.signed_in_user(self.sign_in())
        self.assertEqual(user["email"], "first@example.com")
        self.assertEqual(user["name"], "Test Reader")
        self.assertEqual(user["role"], UserRole.USER)
        self.assertNotIn("oidc_sub", user)

        provider.user["email"] = "renamed@example.com"
        again = self.signed_in_user(self.sign_in())
        self.assertEqual(again["id"], user["id"])

    def test_role_follows_admin_groups_at_each_sign_in(self) -> None:
        provider.user.update(sub="sub-role", email="role@example.com", groups=["family", "admins"])
        self.assertEqual(self.signed_in_user(self.sign_in())["role"], UserRole.ADMIN)
        provider.user["groups"] = ["family"]
        self.assertEqual(self.signed_in_user(self.sign_in())["role"], UserRole.USER)

    def test_allowed_groups_refuse_other_users(self) -> None:
        ctx.config.oidc.allowed_groups = "family, admins"
        provider.user.update(sub="sub-guest", email="guest@example.com", groups=["guests"])
        self.assert_refused(self.sign_in(), 403, "none of the allowed groups")
        provider.user["groups"] = "family"
        self.signed_in_user(self.sign_in())

    def test_claims_missing_from_id_token_come_from_userinfo(self) -> None:
        provider.user.update(sub="sub-info", email="info@example.com", groups=["admins"])
        provider.userinfo_only = {"email", "groups"}
        user = self.signed_in_user(self.sign_in())
        self.assertEqual((user["email"], user["role"]), ("info@example.com", UserRole.ADMIN))

    def test_bad_state_is_refused(self) -> None:
        start = self.client.get("/api/auth/oidc/login", follow_redirects=False)
        callback = httpx.get(start.headers["location"]).headers["location"]
        resp = self.client.get(re.sub(r"state=[^&]+", "state=forged", callback))
        self.assert_refused(resp, 401, "The state does not match")

    def test_callback_without_flow_cookie_is_refused(self) -> None:
        start = self.client.get("/api/auth/oidc/login", follow_redirects=False)
        callback = httpx.get(start.headers["location"]).headers["location"]
        self.assert_refused(TestClient(app).get(callback), 401, "session is missing or expired")

    def test_bad_nonce_is_refused(self) -> None:
        provider.id_token_extra = {"nonce": "forged"}
        self.assert_refused(self.sign_in(), 401, "The nonce does not match")

    def test_wrong_audience_is_refused(self) -> None:
        provider.id_token_extra = {"aud": "another-client"}
        self.assert_refused(self.sign_in(), 401, "Invalid audience")

    def test_unsigned_and_hmac_id_tokens_are_refused(self) -> None:
        for alg in ("none", "HS256"):
            provider.id_token_alg = alg
            self.assert_refused(self.sign_in(), 401, f"algorithm '{alg}' is not allowed")

    def test_unverified_email_is_refused(self) -> None:
        provider.user.update(
            sub="sub-unverified", email="unverified@example.com", email_verified=False
        )
        self.assert_refused(self.sign_in(), 401, "Email is not verified")
        self.assertFalse(ctx.users.get_user_exists("unverified@example.com"))

    def test_deactivated_user_is_refused(self) -> None:
        provider.user.update(sub="sub-inactive", email="inactive@example.com")
        user = self.signed_in_user(self.sign_in())
        ctx.users.update(user["id"], UpdateRequest(is_active=False))
        self.assert_refused(self.sign_in(), 403, "User is inactive")

    def test_links_local_user_only_by_verified_email(self) -> None:
        local = ctx.users.create(CreateRequest(email="Local@Example.com", password="local-pass"))
        provider.user.update(sub="sub-link", email="local@example.com")
        provider.user.pop("email_verified")
        self.assert_refused(self.sign_in(), 403, "cannot be linked")
        provider.user["email_verified"] = True
        self.assertEqual(self.signed_in_user(self.sign_in())["id"], local.id)

    def test_private_provider_is_refused_unless_allowed(self) -> None:
        ctx.config.oidc.allow_insecure = False
        resp = self.client.get("/api/auth/oidc/login", follow_redirects=False)
        self.assert_refused(resp, 401, "does not use https")
        ctx.config.oidc.issuer = "https://127.0.0.1:9"
        resp = self.client.get("/api/auth/oidc/login", follow_redirects=False)
        self.assert_refused(resp, 401, "'127.0.0.1' has a private address")


if __name__ == "__main__":
    unittest.main()
