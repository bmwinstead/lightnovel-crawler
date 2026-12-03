import html
import json
import logging
from typing import Optional

from fastapi import APIRouter, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from ...context import ctx
from ...dao import User
from ...exceptions import ServerError
from ...services.oidc import FLOW_MINUTES
from ..models import LoginResponse, OidcConfigResponse

logger = logging.getLogger(__name__)

router = APIRouter()

COOKIE = "lncrawl_oidc"
COOKIE_PATH = "/api/auth/oidc"
NO_STORE = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}

# The web UI keeps its sign-in in redux-persist under "persist:auth". This page writes the
# same record that the UI login action writes, then opens the UI, so the token never
# appears in a URL.
HANDOVER_JS = """
(function () {
  var auth = JSON.parse(document.getElementById("oidc-auth").textContent);
  var state = {}, all = {};
  try { state = JSON.parse(localStorage.getItem("persist:auth")) || {}; } catch (e) {}
  try { all = JSON.parse(state.availableAuths) || {}; } catch (e) {}
  all[auth.user.id] = auth;
  state.auth = JSON.stringify(auth);
  state.availableAuths = JSON.stringify(all);
  localStorage.setItem("persist:auth", JSON.stringify(state));
  location.replace("/");
})();
"""


def _page(body: str, status_code: int = 200) -> HTMLResponse:
    content = (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        "<title>Sign in - Lightnovel Crawler</title></head>"
        '<body style="font-family:sans-serif;max-width:36rem;margin:4rem auto;padding:0 1rem">'
        f"{body}</body></html>"
    )
    return HTMLResponse(content, status_code=status_code, headers=NO_STORE)


def _error_page(error: ServerError) -> HTMLResponse:
    logger.warning(f"OIDC sign-in failed: {error}")
    text = f"{error.detail}. {error.extra}" if error.extra else str(error.detail)
    return _page(
        f"<h1>Sign-in failed</h1><p>{html.escape(text)}</p>"
        '<p><a href="/login">Back to the login page</a></p>',
        error.status_code,
    )


def _handover_page(user: User) -> HTMLResponse:
    token = ctx.users.generate_token(user)
    payload = ctx.users.decode_token(token)
    auth = LoginResponse(token=token, user=user).model_dump(mode="json")
    auth.update(scopes=payload.get("scopes", []), tokenExpiresAt=payload["exp"] * 1000)
    # Escape "<", ">" and "&" so that no claim value can close the script element.
    data = json.dumps(auth).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    return _page(
        "<p>Signing in...</p>"
        f'<script id="oidc-auth" type="application/json">{data}</script>'
        f"<script>{HANDOVER_JS}</script>"
    )


@router.get("/config", summary="Get the public OIDC sign-in settings")
def oidc_config() -> OidcConfigResponse:
    cfg = ctx.config.oidc
    return OidcConfigResponse(enabled=cfg.enabled, button_label=cfg.button_label)


@router.get("/login", summary="Start an OIDC sign-in (browser redirect)")
def oidc_login() -> Response:
    try:
        url, flow = ctx.oidc.start()
    except ServerError as e:
        return _error_page(e)
    response = RedirectResponse(url, status_code=302, headers=NO_STORE)
    response.set_cookie(
        COOKIE,
        flow,
        max_age=FLOW_MINUTES * 60,
        path=COOKIE_PATH,
        secure=ctx.config.server.base_url.startswith("https://"),
        httponly=True,
        samesite="lax",
    )
    return response


@router.get("/callback", summary="Finish an OIDC sign-in (browser redirect)")
def oidc_callback(
    request: Request,
    code: Optional[str] = Query(default=None),
    state: Optional[str] = Query(default=None),
    error: Optional[str] = Query(default=None),
) -> Response:
    try:
        user = ctx.oidc.finish(code, state, error, request.cookies.get(COOKIE))
        response = _handover_page(user)
    except ServerError as e:
        response = _error_page(e)
    response.delete_cookie(COOKIE, path=COOKIE_PATH)
    return response
