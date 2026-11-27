from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
import urllib.parse
import uuid
from dataclasses import dataclass
from typing import Any

import aiohttp

from aiospectrum.const import (
    API_BASE_URL,
    DEFAULT_CLIENT_ID,
    DEFAULT_TIMEOUT_SECONDS,
    IDM_BASE_URL,
    LOGOUT_LOCAL_PATH,
    NATIVE_REDIRECT_URI,
    TOKEN_PATH,
    VALIDATE_SESSION_PATH,
    WEB_CLIENT_ID,
    WEB_REDIRECT_URI,
    default_app_headers,
)
from aiospectrum.exceptions import (
    SpectrumAuthError,
    SpectrumConnectionError,
    SpectrumValidationError,
)

_PKCE_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"


@dataclass(frozen=True)
class BrowserAuthChallenge:
    url: str
    code_verifier: str
    code_challenge: str
    nonce: str
    state: str
    xsrf: str
    client_id: str
    redirect_uri: str
    device_uuid: str


@dataclass(frozen=True)
class TokenSet:
    access_token: str
    refresh_token: str
    id_token: str
    device_verifier: str | None = None
    result_code: str | None = None
    selected_acct: str | None = None


@dataclass(frozen=True)
class AccountIdentity:
    unique_id: str
    division_id: str | None = None
    username: str | None = None
    fq_account_id: str | None = None
    subject: str | None = None


def generate_code_verifier(length: int = 64) -> str:
    return "".join(secrets.choice(_PKCE_ALPHABET) for _ in range(length))


def generate_code_challenge(code_verifier: str) -> str:
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def generate_nonce(length: int = 30) -> str:
    return "".join(secrets.choice("0123456789") for _ in range(length))


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + padding)


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _clean_claim(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text if text else None


def generate_state(
    xsrf: str,
    visit_id: str | None = None,
    target_url: str = "https://www.spectrum.net/account-summary",
    *,
    is_dla: bool = False,
    is_auto_auth: bool = False,
) -> str:
    payload = {
        "isDla": is_dla,
        "targetUrl": target_url,
        "visitId": visit_id or str(uuid.uuid4()),
        "xsrf": xsrf,
        "timestamp": int(time.time() * 1000),
        "isAutoAuth": is_auto_auth,
    }
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return _b64url_encode(raw)


def build_browser_login_url(
    *,
    client_id: str = DEFAULT_CLIENT_ID,
    redirect_uri: str | None = None,
    device_uuid: str | None = None,
    visit_id: str | None = None,
    idm_base_url: str = IDM_BASE_URL,
) -> BrowserAuthChallenge:
    verifier = generate_code_verifier()
    challenge = generate_code_challenge(verifier)
    nonce = generate_nonce()
    xsrf = generate_code_verifier(32)
    actual_visit_id = visit_id or str(uuid.uuid4())
    actual_device_uuid = device_uuid or str(uuid.uuid4())
    state = generate_state(xsrf=xsrf, visit_id=actual_visit_id)
    resolved_redirect = redirect_uri or (
        WEB_REDIRECT_URI if client_id == WEB_CLIENT_ID else NATIVE_REDIRECT_URI
    )
    params = {
        "account_type": "RESIDENTIAL",
        "client_id": client_id,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "exVisitID": actual_visit_id,
        "l10n": "en",
        "nonce": nonce,
        "redirect_uri": resolved_redirect,
        "state": state,
        "client_device_id": actual_device_uuid,
    }
    url = f"{idm_base_url.rstrip('/')}/login?{urllib.parse.urlencode(params)}"
    return BrowserAuthChallenge(
        url=url,
        code_verifier=verifier,
        code_challenge=challenge,
        nonce=nonce,
        state=state,
        xsrf=xsrf,
        client_id=client_id,
        redirect_uri=resolved_redirect,
        device_uuid=actual_device_uuid,
    )


def extract_code_from_redirect(value: str) -> tuple[str, str | None]:
    cleaned = value.strip()
    if "://" in cleaned or "?" in cleaned:
        parsed = urllib.parse.urlparse(cleaned)
        params = urllib.parse.parse_qs(parsed.query)
        codes = params.get("code")
        states = params.get("state")
        code = codes[0] if codes else None
        state = states[0] if states else None
        if not code:
            raise SpectrumAuthError("No 'code' query parameter found in the pasted redirect URL.")
        return code, state
    if not cleaned:
        raise SpectrumAuthError("Authorization code cannot be empty.")
    return cleaned, None


def decode_jwt_payload(token: str | None) -> dict[str, Any]:
    if not token:
        return {}
    parts = token.split(".")
    if len(parts) < 2:
        return {}
    try:
        decoded = _b64url_decode(parts[1])
        data = json.loads(decoded.decode("utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def is_token_expired(id_token: str | None, skew_seconds: int = 120) -> bool:
    payload = decode_jwt_payload(id_token)
    exp = payload.get("exp")
    if not isinstance(exp, (int, float)):
        return False
    return time.time() >= (float(exp) - skew_seconds)


def derive_account_unique_id(
    id_token: str | None = None,
    *,
    fallback_account_number: str | None = None,
    fallback_division_id: str | None = None,
    fallback_id: str | None = None,
) -> str:
    claims = decode_jwt_payload(id_token)
    division_id = (
        _clean_claim(claims.get("divisionId"))
        or _clean_claim(claims.get("division_id"))
        or _clean_claim(claims.get("div_id"))
        or _clean_claim(claims.get("division"))
        or _clean_claim(fallback_division_id)
    )
    acct_num = (
        _clean_claim(claims.get("acct_num"))
        or _clean_claim(claims.get("accountNumber"))
        or _clean_claim(claims.get("account_number"))
        or _clean_claim(fallback_account_number)
    )
    if acct_num:
        return _sha256_hex(f"{division_id or ''}:{acct_num}")

    for candidate in (
        _clean_claim(claims.get("acct_uid")),
        _clean_claim(claims.get("fqAccountId")),
        _clean_claim(claims.get("sub")),
        _clean_claim(fallback_id),
    ):
        if candidate:
            return _sha256_hex(candidate)

    raise SpectrumValidationError(
        "Unable to derive Spectrum account unique ID from token claims or fallbacks."
    )


def extract_account_identity(
    id_token: str | None = None,
    *,
    fallback_account_number: str | None = None,
    fallback_division_id: str | None = None,
    fallback_id: str | None = None,
) -> AccountIdentity:
    claims = decode_jwt_payload(id_token)
    unique_id = derive_account_unique_id(
        id_token,
        fallback_account_number=fallback_account_number,
        fallback_division_id=fallback_division_id,
        fallback_id=fallback_id,
    )
    division_id = (
        _clean_claim(claims.get("divisionId"))
        or _clean_claim(claims.get("division_id"))
        or _clean_claim(claims.get("div_id"))
        or _clean_claim(claims.get("division"))
        or _clean_claim(fallback_division_id)
    )
    return AccountIdentity(
        unique_id=unique_id,
        division_id=division_id,
        username=_clean_claim(claims.get("username"))
        or _clean_claim(claims.get("preferred_username")),
        fq_account_id=_clean_claim(claims.get("fqAccountId")),
        subject=_clean_claim(claims.get("sub")),
    )


class SpectrumAuthClient:
    def __init__(
        self,
        session: aiohttp.ClientSession,
        *,
        api_base_url: str = API_BASE_URL,
        idm_base_url: str = IDM_BASE_URL,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        self._session = session
        self.api_base_url = api_base_url.rstrip("/")
        self.idm_base_url = idm_base_url.rstrip("/")
        self._timeout = aiohttp.ClientTimeout(total=timeout)

    def build_browser_login_url(
        self,
        *,
        client_id: str = DEFAULT_CLIENT_ID,
        redirect_uri: str | None = None,
        device_uuid: str | None = None,
        visit_id: str | None = None,
    ) -> BrowserAuthChallenge:
        return build_browser_login_url(
            client_id=client_id,
            redirect_uri=redirect_uri,
            device_uuid=device_uuid,
            visit_id=visit_id,
            idm_base_url=self.idm_base_url,
        )

    async def exchange_code(
        self,
        code: str,
        *,
        code_verifier: str,
        client_id: str = DEFAULT_CLIENT_ID,
        device_uuid: str | None = None,
        scope: str = "",
        overrided_ttl: str = "",
    ) -> TokenSet:
        return await self._post_token(
            grant_type="authorization_code",
            code=code,
            scope=scope,
            client_id=client_id,
            code_verifier=code_verifier,
            refresh_token="",
            overrided_ttl=overrided_ttl,
            device_uuid=device_uuid,
        )

    async def refresh_tokens(
        self,
        refresh_token: str,
        *,
        client_id: str = DEFAULT_CLIENT_ID,
        device_uuid: str | None = None,
    ) -> TokenSet:
        if not refresh_token.strip():
            raise SpectrumAuthError("Refresh token cannot be empty.")
        return await self._post_token(
            grant_type="refresh_token",
            code="",
            scope="",
            client_id=client_id,
            code_verifier="",
            refresh_token=refresh_token,
            overrided_ttl="",
            device_uuid=device_uuid,
        )

    async def _post_token(
        self,
        *,
        grant_type: str,
        code: str,
        scope: str,
        client_id: str,
        code_verifier: str,
        refresh_token: str,
        overrided_ttl: str,
        device_uuid: str | None,
    ) -> TokenSet:
        headers = default_app_headers(device_uuid)
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        form = {
            "grant_type": grant_type,
            "code": code,
            "scope": scope,
            "client_id": client_id,
            "code_verifier": code_verifier,
            "refresh_token": refresh_token,
            "overrided_ttl": overrided_ttl,
        }
        try:
            async with self._session.post(
                f"{self.api_base_url}{TOKEN_PATH}",
                headers=headers,
                data=form,
                timeout=self._timeout,
                allow_redirects=False,
            ) as resp:
                text = await resp.text()
                data = _parse_json_object(text)
                status = resp.status
        except (aiohttp.ClientError, TimeoutError) as exc:
            raise SpectrumConnectionError(
                f"Network error during token exchange ({grant_type}): {exc}"
            ) from exc

        if status >= 400 or not data.get("access_token"):
            result_code = str(data.get("resultCode") or data.get("error") or "")
            raise SpectrumAuthError(
                f"Token exchange ({grant_type}) failed (HTTP {status}"
                f"{f', code={result_code}' if result_code else ''}).",
                status_code=status,
                result_code=result_code or None,
                body=text[:500],
            )
        return TokenSet(
            access_token=str(data["access_token"]),
            refresh_token=str(data.get("refresh_token") or refresh_token),
            id_token=str(data.get("id_token") or ""),
            device_verifier=(str(data["device_verifier"]) if data.get("device_verifier") else None),
            result_code=str(data["resultCode"]) if data.get("resultCode") else None,
            selected_acct=str(data["selected_acct"]) if data.get("selected_acct") else None,
        )

    async def validate_session(
        self,
        tokens: TokenSet,
        *,
        client_id: str = DEFAULT_CLIENT_ID,
        device_uuid: str | None = None,
    ) -> dict[str, Any]:
        if not tokens.access_token or not tokens.refresh_token:
            return {"isValidSession": False}
        headers = default_app_headers(device_uuid)
        headers["x-client-id"] = client_id
        headers["x-access-token"] = tokens.access_token
        headers["x-refresh-token"] = tokens.refresh_token
        id_claims = decode_jwt_payload(tokens.id_token)
        if context_token := id_claims.get("context_token"):
            headers["x-context-token"] = str(context_token)
        if tokens.device_verifier:
            headers["x-device-verifier"] = tokens.device_verifier

        try:
            async with self._session.get(
                f"{self.api_base_url}{VALIDATE_SESSION_PATH}",
                headers=headers,
                timeout=self._timeout,
                allow_redirects=False,
            ) as resp:
                text = await resp.text()
                data = _parse_json_object(text)
                status = resp.status
        except (aiohttp.ClientError, TimeoutError) as exc:
            raise SpectrumConnectionError(f"Network error during validateSession: {exc}") from exc

        if status >= 400 and not data:
            raise SpectrumAuthError(
                f"validateSession failed (HTTP {status}).",
                status_code=status,
                body=text[:500],
            )
        return data

    async def logout_local(
        self,
        access_token: str,
        *,
        device_uuid: str | None = None,
    ) -> bool:
        if not access_token.strip():
            return False
        headers = default_app_headers(device_uuid)
        headers["Authorization"] = f"Bearer {access_token}"
        try:
            async with self._session.post(
                f"{self.api_base_url}{LOGOUT_LOCAL_PATH}",
                headers=headers,
                data="",
                timeout=self._timeout,
                allow_redirects=False,
            ) as resp:
                await resp.read()
                return 200 <= resp.status < 300
        except (aiohttp.ClientError, TimeoutError):
            return False


def _parse_json_object(text: str) -> dict[str, Any]:
    try:
        parsed = json.loads(text)
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}
