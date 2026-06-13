#!/usr/bin/env python3
"""
Finanz MCP Server
DB      : ~/finanz_mcp/finanz.db
Port    : 8006              (via PORT env)
Auth    : OAuth 2.1 PKCE    (PasswordOAuthProvider, identisch mit Obsidian/Mail MCP)
MCP     : /mcp  (streamable-http)
"""

import hmac
import json
import logging
import os
import secrets
import time
from pathlib import Path
from typing import Optional

import yaml
from fastmcp import FastMCP
from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    RefreshToken,
    TokenError,
    construct_redirect_uri,
)
from mcp.server.auth.settings import ClientRegistrationOptions
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from fastmcp.server.auth.providers.in_memory import InMemoryOAuthProvider
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

import database

# ─── Konfiguration ────────────────────────────────────────────────────────────

PORT = int(os.environ.get("PORT", 8006))

_config_path = Path(__file__).parent / "config.yaml"
with open(_config_path, "r", encoding="utf-8") as _f:
    _cfg = yaml.safe_load(_f)

MCP_BASE_URL     = _cfg["mcp"]["base_url"]
MCP_PASSWORD     = _cfg["mcp"]["password"]
TOKEN_STORE_PATH = Path(__file__).parent / "tokens.json"

logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO, format="%(levelname)-9s %(message)s")

_ACCESS_TOKEN_TTL  = 3_600
_REFRESH_TOKEN_TTL = 30 * 86_400

# ─── Login-Seite ──────────────────────────────────────────────────────────────

_LOGIN_TEMPLATE = """\
<!DOCTYPE html>
<html lang="de">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Finanz MCP Anmeldung</title>
  <style>
    *, *::before, *::after { box-sizing: border-box; }
    body {
      font-family: system-ui, -apple-system, sans-serif;
      display: flex; justify-content: center; align-items: center;
      min-height: 100vh; margin: 0; background: #f0f2f5;
    }
    .card {
      background: #fff; padding: 2rem; border-radius: 10px;
      width: 360px; box-shadow: 0 4px 16px rgba(0,0,0,.12);
    }
    h1 { font-size: 1.2rem; margin: 0 0 .4rem; }
    p  { color: #666; font-size: .875rem; margin: 0 0 1.5rem; }
    label { font-size: .875rem; color: #444; display: block; margin-bottom: .25rem; }
    input[type=password] {
      width: 100%; padding: .6rem .75rem; border: 1px solid #ccc;
      border-radius: 5px; font-size: 1rem; margin-bottom: 1rem;
      outline: none; transition: border-color .15s;
    }
    input[type=password]:focus { border-color: #2d7d46; }
    button {
      width: 100%; padding: .7rem; background: #2d7d46; color: #fff;
      border: none; border-radius: 5px; font-size: 1rem; cursor: pointer;
      transition: background .15s;
    }
    button:hover { background: #235f37; }
    .error { color: #c00; font-size: .875rem; margin-bottom: 1rem; }
  </style>
</head>
<body>
<div class="card">
  <h1>Finanz MCP</h1>
  <p>Bitte Passwort eingeben um fortzufahren.</p>
  ERROR_PLACEHOLDER
  <form method="post" action="/login">
    <input type="hidden" name="session" value="SESSION_PLACEHOLDER">
    <label for="pw">Passwort</label>
    <input type="password" id="pw" name="password"
           placeholder="Passwort eingeben" autofocus required>
    <button type="submit">Anmelden</button>
  </form>
</div>
</body>
</html>"""


def _render_login(session_id: str, error: str = "") -> str:
    err_html = f'<p class="error">{error}</p>' if error else ""
    return (
        _LOGIN_TEMPLATE
        .replace("ERROR_PLACEHOLDER", err_html)
        .replace("SESSION_PLACEHOLDER", session_id)
    )


# ─── OAuth 2.1 Provider ───────────────────────────────────────────────────────

class PasswordOAuthProvider(InMemoryOAuthProvider):
    """OAuth 2.1 PKCE-Provider mit einfacher Passwort-Authentifizierung."""

    def __init__(self, base_url: str, password: str) -> None:
        super().__init__(
            base_url=base_url,
            client_registration_options=ClientRegistrationOptions(
                enabled=True,
                valid_scopes=["mcp"],
            ),
            required_scopes=["mcp"],
        )
        self._password = password
        self._pending: dict[str, tuple[OAuthClientInformationFull, AuthorizationParams]] = {}

        if TOKEN_STORE_PATH.exists():
            try:
                stored = json.loads(TOKEN_STORE_PATH.read_text(encoding="utf-8"))
                now = int(time.time())
                expired = 0
                for tok, data in stored.get("access_tokens", {}).items():
                    if (exp := data.get("expires_at")) is not None and exp < now:
                        expired += 1
                        continue
                    self.access_tokens[tok] = AccessToken(**data)
                for tok, data in stored.get("refresh_tokens", {}).items():
                    if (exp := data.get("expires_at")) is not None and exp < now:
                        expired += 1
                        continue
                    self.refresh_tokens[tok] = RefreshToken(**data)
                valid_at = set(self.access_tokens)
                valid_rt = set(self.refresh_tokens)
                for at, rt in stored.get("access_to_refresh", {}).items():
                    if at in valid_at and rt in valid_rt:
                        self._access_to_refresh_map[at] = rt
                for rt, at in stored.get("refresh_to_access", {}).items():
                    if rt in valid_rt and at in valid_at:
                        self._refresh_to_access_map[rt] = at
                logger.info("%d Access- und %d Refresh-Token geladen", len(self.access_tokens), len(self.refresh_tokens))
                if expired:
                    logger.info("%d abgelaufene Token aussortiert", expired)
            except Exception:
                logger.warning("tokens.json nicht lesbar – starte ohne gespeicherte Token")

    def _persist(self) -> None:
        try:
            data = {
                "access_tokens":   {k: v.model_dump() for k, v in self.access_tokens.items()},
                "refresh_tokens":  {k: v.model_dump() for k, v in self.refresh_tokens.items()},
                "access_to_refresh": dict(self._access_to_refresh_map),
                "refresh_to_access": dict(self._refresh_to_access_map),
            }
            tmp = str(TOKEN_STORE_PATH) + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
            os.replace(tmp, str(TOKEN_STORE_PATH))
            os.chmod(str(TOKEN_STORE_PATH), 0o600)
        except Exception as exc:
            logger.error("Token-Store konnte nicht gespeichert werden: %s", exc)

    def _check_password(self, candidate: str) -> bool:
        return hmac.compare_digest(candidate.encode("utf-8"), self._password.encode("utf-8"))

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        session_id = secrets.token_urlsafe(32)
        self._pending[session_id] = (client, params)
        return f"/login?session={session_id}"

    async def complete_authorization(self, session_id: str) -> str:
        entry = self._pending.pop(session_id, None)
        if entry is None:
            raise ValueError("Ungültige oder abgelaufene Sitzung")
        client, params = entry
        code = secrets.token_urlsafe(32)
        scopes: list[str] = list(params.scopes) if params.scopes else ["mcp"]
        if client.scope:
            allowed = set(client.scope.split())
            scopes = [s for s in scopes if s in allowed] or ["mcp"]
        if client.client_id is None:
            raise ValueError("Client-ID fehlt")
        self.auth_codes[code] = AuthorizationCode(
            code=code,
            client_id=client.client_id,
            redirect_uri=params.redirect_uri,
            redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
            scopes=scopes,
            expires_at=time.time() + 300,
            code_challenge=params.code_challenge,
            resource=params.resource,
        )
        return construct_redirect_uri(str(params.redirect_uri), code=code, state=params.state)

    async def exchange_authorization_code(self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode) -> OAuthToken:
        if authorization_code.code not in self.auth_codes:
            raise TokenError("invalid_grant", "Code nicht gefunden oder bereits verwendet.")
        del self.auth_codes[authorization_code.code]
        at = secrets.token_urlsafe(32)
        rt = secrets.token_urlsafe(32)
        now = int(time.time())
        self.access_tokens[at] = AccessToken(token=at, client_id=client.client_id, scopes=authorization_code.scopes, expires_at=now + _ACCESS_TOKEN_TTL)
        self.refresh_tokens[rt] = RefreshToken(token=rt, client_id=client.client_id, scopes=authorization_code.scopes, expires_at=now + _REFRESH_TOKEN_TTL)
        self._access_to_refresh_map[at] = rt
        self._refresh_to_access_map[rt] = at
        self._persist()
        return OAuthToken(access_token=at, token_type="Bearer", expires_in=_ACCESS_TOKEN_TTL, refresh_token=rt, scope=" ".join(authorization_code.scopes))

    async def exchange_refresh_token(self, client: OAuthClientInformationFull, refresh_token: RefreshToken, scopes: list[str]) -> OAuthToken:
        orig = set(refresh_token.scopes)
        req  = set(scopes) if scopes else orig
        if not req.issubset(orig):
            raise TokenError("invalid_scope", "Angeforderte Scopes überschreiten die autorisierten.")
        self._revoke_internal(refresh_token_str=refresh_token.token)
        at = secrets.token_urlsafe(32)
        rt = secrets.token_urlsafe(32)
        now = int(time.time())
        final = list(req)
        self.access_tokens[at] = AccessToken(token=at, client_id=client.client_id, scopes=final, expires_at=now + _ACCESS_TOKEN_TTL)
        self.refresh_tokens[rt] = RefreshToken(token=rt, client_id=client.client_id, scopes=final, expires_at=now + _REFRESH_TOKEN_TTL)
        self._access_to_refresh_map[at] = rt
        self._refresh_to_access_map[rt] = at
        self._persist()
        return OAuthToken(access_token=at, token_type="Bearer", expires_in=_ACCESS_TOKEN_TTL, refresh_token=rt, scope=" ".join(final))

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        await super().revoke_token(token)
        self._persist()

    async def handle_login(self, request: Request) -> Response:
        if request.method == "GET":
            session_id = request.query_params.get("session", "")
            if not session_id or session_id not in self._pending:
                return HTMLResponse("<h2>Ungültige oder abgelaufene Sitzung. Bitte Anmeldung erneut starten.</h2>", status_code=400)
            return HTMLResponse(_render_login(session_id))
        form = await request.form()
        session_id = str(form.get("session", ""))
        password   = str(form.get("password", ""))
        if not self._check_password(password):
            if session_id not in self._pending:
                return HTMLResponse("<h2>Sitzung abgelaufen. Bitte Anmeldung erneut starten.</h2>", status_code=400)
            return HTMLResponse(_render_login(session_id, "Falsches Passwort – bitte erneut versuchen."))
        try:
            redirect_url = await self.complete_authorization(session_id)
        except ValueError as exc:
            return HTMLResponse(f"<h2>Fehler: {exc}</h2>", status_code=400)
        return RedirectResponse(url=redirect_url, status_code=302)


# ─── MCP Tools ────────────────────────────────────────────────────────────────

mcp = FastMCP("Finanz MCP")


@mcp.tool()
def mapping_get(gegenstelle: str) -> dict:
    """Mapping für eine Bankbuchungs-Gegenstelle abrufen. Erst Exact-Match, dann Pattern-Match."""
    result = database.mapping_get(gegenstelle)
    if result is None:
        return {"found": False, "gegenstelle": gegenstelle}
    return {"found": True, **result}


@mcp.tool()
def mapping_set(
    gegenstelle: str,
    kategorie: str,
    typ: str,
    unterkategorie: Optional[str] = None,
    objekt: Optional[str] = None,
    notiz: Optional[str] = None,
    gegenstelle_pattern: Optional[str] = None,
) -> dict:
    """Gegenstellen-Mapping anlegen oder überschreiben. typ: 'fix' | 'variabel' | 'einmalig' | 'transfer' | 'einnahme'."""
    valid_typen = {"fix", "variabel", "einmalig", "transfer", "einnahme"}
    if typ not in valid_typen:
        return {"error": f"Ungültiger typ '{typ}'. Gültig: {sorted(valid_typen)}"}
    return database.mapping_set(gegenstelle, kategorie, typ, unterkategorie, objekt, notiz, gegenstelle_pattern)


@mcp.tool()
def mapping_list(kategorie: Optional[str] = None) -> dict:
    """Alle Gegenstellen-Mappings abrufen, optional nach Kategorie gefiltert."""
    rows = database.mapping_list(kategorie)
    return {"mappings": rows, "count": len(rows)}


@mcp.tool()
def mapping_unmatched(gegenstellen: list[str]) -> dict:
    """Gibt zurück welche Gegenstellen aus der Liste noch kein Mapping haben."""
    unmatched = database.mapping_unmatched(gegenstellen)
    return {
        "unmatched": unmatched,
        "count_unmatched": len(unmatched),
        "count_total": len(gegenstellen),
        "count_matched": len(gegenstellen) - len(unmatched),
    }


@mcp.tool()
def mapping_bulk_set(mappings: list[dict]) -> dict:
    """Mehrere Gegenstellen-Mappings auf einmal anlegen oder aktualisieren. Jedes dict: {gegenstelle, kategorie, typ, unterkategorie?, objekt?, notiz?, gegenstelle_pattern?}."""
    return database.mapping_bulk_set(mappings)


@mcp.tool()
def review_save(
    monat: str,
    einnahmen_michael: Optional[float] = None,
    einnahmen_jule: Optional[float] = None,
    einnahmen_kindergeld: Optional[float] = None,
    einnahmen_miete: Optional[float] = None,
    einnahmen_sonstige: Optional[float] = None,
    ausgaben_gesamt: Optional[float] = None,
    ausgaben_essen: Optional[float] = None,
    ausgaben_kinder: Optional[float] = None,
    ausgaben_lifestyle: Optional[float] = None,
    ausgaben_mobilitaet: Optional[float] = None,
    ausgaben_versicherungen: Optional[float] = None,
    ausgaben_wohnen: Optional[float] = None,
    ausgaben_freizeit: Optional[float] = None,
    ausgaben_sonstige: Optional[float] = None,
    sonderausgaben: Optional[float] = None,
    cashflow_operativ: Optional[float] = None,
    sparquote_prozent: Optional[float] = None,
    tagesgeld_stand: Optional[float] = None,
    notizen: Optional[str] = None,
) -> dict:
    """Monatsreview speichern oder überschreiben. monat im Format '2026-05'."""
    data = {k: v for k, v in {
        "monat": monat,
        "einnahmen_michael": einnahmen_michael,
        "einnahmen_jule": einnahmen_jule,
        "einnahmen_kindergeld": einnahmen_kindergeld,
        "einnahmen_miete": einnahmen_miete,
        "einnahmen_sonstige": einnahmen_sonstige,
        "ausgaben_gesamt": ausgaben_gesamt,
        "ausgaben_essen": ausgaben_essen,
        "ausgaben_kinder": ausgaben_kinder,
        "ausgaben_lifestyle": ausgaben_lifestyle,
        "ausgaben_mobilitaet": ausgaben_mobilitaet,
        "ausgaben_versicherungen": ausgaben_versicherungen,
        "ausgaben_wohnen": ausgaben_wohnen,
        "ausgaben_freizeit": ausgaben_freizeit,
        "ausgaben_sonstige": ausgaben_sonstige,
        "sonderausgaben": sonderausgaben,
        "cashflow_operativ": cashflow_operativ,
        "sparquote_prozent": sparquote_prozent,
        "tagesgeld_stand": tagesgeld_stand,
        "notizen": notizen,
    }.items() if v is not None}
    return database.review_save(data)


@mcp.tool()
def review_get(monat: str) -> dict:
    """Monatsreview abrufen. monat im Format '2026-05'."""
    result = database.review_get(monat)
    if result is None:
        return {"found": False, "monat": monat}
    return {"found": True, **result}


@mcp.tool()
def review_list(limit: int = 12) -> dict:
    """Monatsreviews abrufen, neueste zuerst."""
    rows = database.review_list(limit)
    return {"reviews": rows, "count": len(rows)}


@mcp.tool()
def review_trend(kategorie: str, monate: int = 6) -> dict:
    """Trend einer Kategorie über die letzten N Monate berechnen. kategorie: z.B. 'ausgaben_essen', 'cashflow_operativ', 'sparquote_prozent'."""
    return database.review_trend(kategorie, monate)


@mcp.tool()
def budget_get() -> dict:
    """Alle aktuellen Budgetvorgaben abrufen."""
    rows = database.budget_get()
    return {"budget": rows, "count": len(rows)}


@mcp.tool()
def budget_set(
    kategorie: str,
    betrag: float,
    gueltig_ab: str,
    notiz: Optional[str] = None,
) -> dict:
    """Budgetvorgabe für eine Kategorie setzen. gueltig_ab im Format '2026-06'."""
    return database.budget_set(kategorie, betrag, gueltig_ab, notiz)


@mcp.tool()
def budget_compare(monat: str) -> dict:
    """Ist-Werte eines Monats mit dem Budget vergleichen. monat im Format '2026-05'."""
    return database.budget_compare(monat)


# ─── Start ────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    database.init_db()
    oauth_provider = PasswordOAuthProvider(base_url=MCP_BASE_URL, password=MCP_PASSWORD)
    mcp.auth = oauth_provider
    mcp.custom_route("/login", methods=["GET", "POST"])(oauth_provider.handle_login)
    logger.info("Starte Finanz MCP Server auf Port %d", PORT)
    mcp.run(transport="streamable-http", host="0.0.0.0", port=PORT)
