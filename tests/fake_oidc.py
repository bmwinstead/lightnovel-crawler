"""A small OIDC provider on 127.0.0.1 for tests and local runs.

It signs ID tokens with a fresh RSA key and serves discovery, authorize, token, JWKS and
userinfo. The authorize endpoint signs in `FakeProvider.user` at once, with no login form.

Run it alone with `uv run python -m tests.fake_oidc --port 9400`.
"""

import argparse
import base64
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import secrets
import threading
import time
from typing import Any, Dict, Optional, Set
from urllib.parse import parse_qs, urlencode, urlsplit

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jose import jwk, jwt


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class FakeProvider:
    def __init__(self, port: int = 0) -> None:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        self.jwk = {
            **jwk.construct(self.pem, "RS256").public_key().to_dict(),
            "kid": "test-key",
            "use": "sig",
        }
        self.client_id = "lncrawl-test"
        self.client_secret = secrets.token_urlsafe(16)
        self.user: Dict[str, Any] = {}
        self.id_token_extra: Dict[str, Any] = {}
        self.userinfo_only: Set[str] = set()
        self.id_token_alg = "RS256"
        self.codes: Dict[str, Dict[str, Any]] = {}
        self.access_tokens: Dict[str, Dict[str, Any]] = {}
        self.reset_user()

        provider = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                pass

            def do_GET(self) -> None:
                provider._get(self)

            def do_POST(self) -> None:
                provider._post(self)

        self.server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.issuer = f"http://127.0.0.1:{self.server.server_address[1]}"

    def reset_user(self) -> None:
        self.user = {
            "sub": "user-1",
            "email": "reader@example.com",
            "email_verified": True,
            "name": "Test Reader",
            "groups": ["family"],
        }
        self.id_token_extra = {}
        self.userinfo_only = set()
        self.id_token_alg = "RS256"

    def start(self) -> "FakeProvider":
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    # ---------------------------------------------------------------- #

    def _send(self, req: BaseHTTPRequestHandler, status: int, body: Any = None, **headers) -> None:
        data = json.dumps(body).encode() if body is not None else b""
        req.send_response(status)
        req.send_header("Content-Type", "application/json")
        req.send_header("Content-Length", str(len(data)))
        for name, value in headers.items():
            req.send_header(name, value)
        req.end_headers()
        req.wfile.write(data)

    def _get(self, req: BaseHTTPRequestHandler) -> None:
        url = urlsplit(req.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if url.path == "/.well-known/openid-configuration":
            return self._send(
                req,
                200,
                {
                    "issuer": self.issuer,
                    "authorization_endpoint": f"{self.issuer}/authorize",
                    "token_endpoint": f"{self.issuer}/token",
                    "jwks_uri": f"{self.issuer}/jwks",
                    "userinfo_endpoint": f"{self.issuer}/userinfo",
                    "id_token_signing_alg_values_supported": ["RS256"],
                    "token_endpoint_auth_methods_supported": ["client_secret_basic"],
                },
            )
        if url.path == "/jwks":
            return self._send(req, 200, {"keys": [self.jwk]})
        if url.path == "/authorize":
            if (
                query.get("client_id") != self.client_id
                or query.get("code_challenge_method") != "S256"
            ):
                return self._send(req, 400, {"error": "invalid_request"})
            code = secrets.token_urlsafe(16)
            self.codes[code] = {**query, "user": dict(self.user)}
            target = f"{query['redirect_uri']}?{urlencode({'code': code, 'state': query['state']})}"
            return self._send(req, 302, Location=target)
        if url.path == "/userinfo":
            token = (req.headers.get("Authorization") or "").replace("Bearer ", "", 1)
            user = self.access_tokens.get(token)
            if not user:
                return self._send(req, 401, {"error": "invalid_token"})
            return self._send(req, 200, user)
        return self._send(req, 404, {"error": "not_found"})

    def _post(self, req: BaseHTTPRequestHandler) -> None:
        length = int(req.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(req.rfile.read(length).decode()).items()}
        if urlsplit(req.path).path != "/token":
            return self._send(req, 404, {"error": "not_found"})
        basic = base64.b64encode(f"{self.client_id}:{self.client_secret}".encode()).decode()
        if req.headers.get("Authorization") != f"Basic {basic}":
            return self._send(req, 401, {"error": "invalid_client"})
        grant = self.codes.pop(form.get("code", ""), None)
        verifier = form.get("code_verifier", "")
        if (
            not grant
            or form.get("grant_type") != "authorization_code"
            or form.get("redirect_uri") != grant["redirect_uri"]
            or _b64(hashlib.sha256(verifier.encode()).digest()) != grant["code_challenge"]
        ):
            return self._send(req, 400, {"error": "invalid_grant"})
        access_token = secrets.token_urlsafe(16)
        self.access_tokens[access_token] = grant["user"]
        return self._send(
            req,
            200,
            {
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": 300,
                "id_token": self._id_token(grant, access_token),
            },
        )

    def _id_token(self, grant: Dict[str, Any], access_token: str) -> str:
        now = int(time.time())
        claims = {k: v for k, v in grant["user"].items() if k not in self.userinfo_only}
        claims.update(
            iss=self.issuer,
            aud=self.client_id,
            iat=now,
            exp=now + 300,
            nonce=grant.get("nonce"),
        )
        claims.update(self.id_token_extra)
        if self.id_token_alg == "none":
            header = _b64(json.dumps({"alg": "none", "typ": "JWT"}).encode())
            return f"{header}.{_b64(json.dumps(claims).encode())}."
        if self.id_token_alg.startswith("HS"):
            return jwt.encode(claims, self.client_secret, algorithm=self.id_token_alg)
        return jwt.encode(
            claims,
            self.pem.decode(),
            algorithm=self.id_token_alg,
            headers={"kid": self.jwk["kid"]},
            access_token=access_token,
        )


def main(argv: Optional[list] = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=9400)
    parser.add_argument("--groups", default="family", help="comma-separated groups of the user")
    args = parser.parse_args(argv)
    provider = FakeProvider(args.port)
    provider.user["groups"] = [g for g in args.groups.split(",") if g]
    print(f"issuer={provider.issuer}", flush=True)
    print(f"client_id={provider.client_id}", flush=True)
    print(f"client_secret={provider.client_secret}", flush=True)
    provider.server.serve_forever()


if __name__ == "__main__":
    main()
