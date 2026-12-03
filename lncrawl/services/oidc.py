"""OpenID Connect sign-in: the Authorization Code flow with PKCE, `state` and `nonce`.

The flow values live in a signed, short-lived cookie, so the server keeps no state and a
restart between the redirect and the callback costs the user one retry at most.
"""

import base64
import hashlib
import hmac
import ipaddress
import logging
import secrets
import socket
from typing import Any, Dict, List, Tuple
from urllib.parse import urlencode, urlsplit

import httpx
from jose import JWTError, jwt

from ..context import ctx
from ..dao import User, UserRole
from ..exceptions import ServerError, ServerErrors

logger = logging.getLogger(__name__)

FLOW_MINUTES = 10

# Asymmetric algorithms only: "none" and HMAC algorithms are never accepted for an ID token.
SIGNING_ALGS = {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512"}


def _split(csv: str) -> List[str]:
    return [x.strip() for x in csv.split(",") if x.strip()]


def _same(a: Any, b: str) -> bool:
    return hmac.compare_digest(str(a or "").encode(), b.encode())


def _failed(reason: str) -> ServerError:
    return ServerErrors.oidc_failed.with_extra(reason)


class OidcService:
    @property
    def redirect_uri(self) -> str:
        return f"{ctx.config.server.base_url}/api/auth/oidc/callback"

    def start(self) -> Tuple[str, str]:
        """Return the URL of the provider login page and the signed flow cookie."""
        cfg = ctx.config.oidc
        meta = self._discover()
        flow = {key: secrets.token_urlsafe(32) for key in ("state", "nonce", "verifier")}
        digest = hashlib.sha256(flow["verifier"].encode()).digest()
        query = urlencode(
            {
                "response_type": "code",
                "client_id": cfg.client_id,
                "redirect_uri": self.redirect_uri,
                "scope": cfg.scopes,
                "state": flow["state"],
                "nonce": flow["nonce"],
                "code_challenge": base64.urlsafe_b64encode(digest).rstrip(b"=").decode(),
                "code_challenge_method": "S256",
            }
        )
        endpoint = self._check_url(str(meta.get("authorization_endpoint", "")))
        url = f"{endpoint}{'&' if '?' in endpoint else '?'}{query}"
        return url, ctx.users.encode_token({"oidc": flow}, FLOW_MINUTES)

    def finish(self, code: Any, state: Any, error: Any, cookie: Any) -> User:
        """Check the callback, the tokens and the claims, then return the signed-in user."""
        cfg = ctx.config.oidc
        meta = self._discover()
        try:
            flow = ctx.users.decode_token(cookie or "")["oidc"]
        except (ServerError, KeyError, TypeError):
            raise _failed("The sign-in session is missing or expired. Start again.") from None
        if not _same(state, flow["state"]):
            raise _failed("The state does not match. Start again.")
        if error:
            raise _failed(f"The provider returned the error '{str(error)[:100]}'")
        if not code:
            raise _failed("The provider sent no authorization code")

        tokens = self._exchange(meta, code, flow["verifier"])
        claims = self._verify_id_token(meta, tokens)
        if not _same(claims.get("nonce"), flow["nonce"]):
            raise _failed("The nonce does not match")
        if cfg.email_claim not in claims or cfg.groups_claim not in claims:
            claims = {**self._userinfo(meta, tokens, claims["sub"]), **claims}

        email = claims.get(cfg.email_claim)
        if not isinstance(email, str) or "@" not in email:
            raise _failed("The provider sent no email")
        verified = claims.get("email_verified")
        if verified in (False, "false"):
            raise ServerErrors.email_not_verified

        groups = claims.get(cfg.groups_claim) or []
        groups = {str(g) for g in (groups if isinstance(groups, list) else [groups])}
        allowed = _split(cfg.allowed_groups)
        if allowed and not groups.intersection(allowed):
            raise ServerErrors.oidc_not_allowed.with_extra("You are in none of the allowed groups")
        admin = groups.intersection(_split(cfg.admin_groups))

        name = claims.get(cfg.name_claim)
        user = ctx.users.oidc_sign_in(
            subject=f"{claims['iss']}|{claims['sub']}",
            email=email,
            name=str(name) if name else None,
            role=UserRole.ADMIN if admin else UserRole.USER,
            email_verified=verified in (True, "true"),
        )
        logger.info(f"OIDC sign-in: {user.email} as {user.role}")
        return user

    def _discover(self) -> Dict[str, Any]:
        cfg = ctx.config.oidc
        if not cfg.enabled:
            raise ServerErrors.oidc_disabled
        meta = self._fetch("GET", f"{cfg.issuer}/.well-known/openid-configuration")
        if str(meta.get("issuer", "")).rstrip("/") != cfg.issuer:
            raise _failed("The discovery document names a different issuer")
        return meta

    def _exchange(self, meta: Dict[str, Any], code: str, verifier: str) -> Dict[str, Any]:
        cfg = ctx.config.oidc
        form = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.redirect_uri,
            "code_verifier": verifier,
        }
        url = str(meta.get("token_endpoint", ""))
        methods = meta.get("token_endpoint_auth_methods_supported") or ["client_secret_basic"]
        if "client_secret_basic" in methods:
            return self._fetch("POST", url, data=form, auth=(cfg.client_id, cfg.client_secret))
        form.update(client_id=cfg.client_id, client_secret=cfg.client_secret)
        return self._fetch("POST", url, data=form)

    def _verify_id_token(self, meta: Dict[str, Any], tokens: Dict[str, Any]) -> Dict[str, Any]:
        id_token = tokens.get("id_token")
        if not isinstance(id_token, str):
            raise _failed("The provider sent no ID token")
        try:
            header = jwt.get_unverified_header(id_token)
        except JWTError:
            raise _failed("The ID token is not a JWT") from None
        alg = header.get("alg")
        offered = meta.get("id_token_signing_alg_values_supported") or ["RS256"]
        if alg not in SIGNING_ALGS or alg not in offered:
            raise _failed(f"The ID token algorithm '{alg}' is not allowed")

        kid = header.get("kid")
        jwks = self._fetch("GET", str(meta.get("jwks_uri", "")))
        keys = [
            key
            for key in jwks.get("keys") or []
            if isinstance(key, dict)
            and key.get("use", "sig") == "sig"
            and key.get("alg", alg) == alg
            and (kid is None or key.get("kid") == kid)
        ]
        if not keys:
            raise _failed("No provider key matches the ID token")
        try:
            claims = jwt.decode(
                id_token,
                {"keys": keys},
                algorithms=[alg],
                audience=ctx.config.oidc.client_id,
                issuer=meta["issuer"],
                access_token=tokens.get("access_token"),
            )
        except JWTError as e:
            raise _failed(f"The ID token is not valid: {e}") from None
        if not claims.get("sub"):
            raise _failed("The ID token has no subject")
        return claims

    def _userinfo(self, meta: Dict[str, Any], tokens: Dict[str, Any], sub: str) -> Dict[str, Any]:
        url = meta.get("userinfo_endpoint")
        if not url:
            return {}
        headers = {"Authorization": f"Bearer {tokens.get('access_token')}"}
        info = self._fetch("GET", str(url), headers=headers)
        if info.get("sub") != sub:
            raise _failed("The userinfo subject does not match the ID token")
        return info

    def _check_url(self, url: str) -> str:
        """Refuse a provider URL on plain http or on a private address, unless allowed."""
        parts = urlsplit(url)
        insecure = ctx.config.oidc.allow_insecure
        if parts.scheme not in ("https", "http") or not parts.hostname:
            raise _failed(f"The provider URL '{url}' is not valid")
        if insecure:
            return url
        if parts.scheme != "https":
            raise _failed(f"The provider URL '{url}' does not use https")
        # shortcut: httpx resolves the host again, so DNS rebinding can slip past this
        # check; pin the checked address if the issuer ever comes from untrusted input.
        try:
            addresses = {str(info[4][0]) for info in socket.getaddrinfo(parts.hostname, None)}
        except OSError:
            raise _failed(f"Cannot resolve the provider host '{parts.hostname}'") from None
        if not all(ipaddress.ip_address(a.split("%")[0]).is_global for a in addresses):
            raise _failed(f"The provider host '{parts.hostname}' has a private address")
        return url

    def _fetch(self, method: str, url: str, **kwargs: Any) -> Dict[str, Any]:
        self._check_url(url)
        try:
            with httpx.Client(timeout=10, follow_redirects=False) as client:
                resp = client.request(method, url, **kwargs)
        except httpx.HTTPError as e:
            raise _failed(f"Cannot reach the provider: {type(e).__name__}") from None
        if resp.status_code != 200:
            raise _failed(f"The provider answered HTTP {resp.status_code} for {urlsplit(url).path}")
        try:
            data = resp.json()
        except ValueError:
            data = None
        if not isinstance(data, dict):
            raise _failed(f"The provider sent no JSON object for {urlsplit(url).path}")
        return data
