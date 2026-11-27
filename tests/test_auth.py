from __future__ import annotations

import base64
import hashlib
import json
import time
import urllib.parse

import aiohttp
import pytest
from aioresponses import aioresponses

from aiospectrum.auth import (
    SpectrumAuthClient,
    TokenSet,
    build_browser_login_url,
    decode_jwt_payload,
    derive_account_unique_id,
    extract_account_identity,
    extract_code_from_redirect,
    generate_code_challenge,
    generate_code_verifier,
    generate_nonce,
    generate_state,
    is_token_expired,
)
from aiospectrum.const import (
    API_BASE_URL,
    DEFAULT_CLIENT_ID,
    LOGOUT_LOCAL_PATH,
    NATIVE_REDIRECT_URI,
    TOKEN_PATH,
    VALIDATE_SESSION_PATH,
    WEB_CLIENT_ID,
    WEB_REDIRECT_URI,
)
from aiospectrum.exceptions import (
    SpectrumAuthError,
    SpectrumConnectionError,
    SpectrumValidationError,
)


def _make_jwt(payload: dict[str, object]) -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"RS256"}').rstrip(b"=").decode("ascii")
    body = (
        base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        .rstrip(b"=")
        .decode("ascii")
    )
    return f"{header}.{body}.signature"


def test_pkce_and_login_url_generation() -> None:
    verifier = generate_code_verifier(64)
    assert len(verifier) == 64
    challenge = generate_code_challenge(verifier)
    expected = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .rstrip(b"=")
        .decode("ascii")
    )
    assert challenge == expected
    nonce = generate_nonce(20)
    assert len(nonce) == 20 and nonce.isdigit()

    state = generate_state("xsrf-token", visit_id="visit-123")
    decoded_state = json.loads(
        base64.urlsafe_b64decode(state + "=" * (-len(state) % 4)).decode("utf-8")
    )
    assert decoded_state["xsrf"] == "xsrf-token"
    assert decoded_state["visitId"] == "visit-123"

    native = build_browser_login_url(device_uuid="dev-uuid-1")
    assert native.device_uuid == "dev-uuid-1"
    assert native.client_id == DEFAULT_CLIENT_ID
    assert native.redirect_uri == NATIVE_REDIRECT_URI
    parsed = urllib.parse.urlparse(native.url)
    qs = urllib.parse.parse_qs(parsed.query)
    assert qs["client_id"] == [DEFAULT_CLIENT_ID]
    assert qs["redirect_uri"] == [NATIVE_REDIRECT_URI]
    assert qs["code_challenge"] == [native.code_challenge]
    assert qs["client_device_id"] == ["dev-uuid-1"]

    web = build_browser_login_url(client_id=WEB_CLIENT_ID)
    assert web.redirect_uri == WEB_REDIRECT_URI


def test_extract_code_from_redirect() -> None:
    code, state = extract_code_from_redirect(
        "msaauth://www.spectrum.net/sign-in-redirect?code=abc123&state=xyz789"
    )
    assert code == "abc123"
    assert state == "xyz789"

    bare_code, bare_state = extract_code_from_redirect("  bare-auth-code  ")
    assert bare_code == "bare-auth-code"
    assert bare_state is None

    with pytest.raises(SpectrumAuthError):
        extract_code_from_redirect("msaauth://www.spectrum.net/sign-in-redirect?state=only")

    with pytest.raises(SpectrumAuthError):
        extract_code_from_redirect("   ")


def test_jwt_decode_and_expiry() -> None:
    future_jwt = _make_jwt({"exp": int(time.time()) + 3600, "sub": "user-1"})
    past_jwt = _make_jwt({"exp": int(time.time()) - 10})
    near_jwt = _make_jwt({"exp": int(time.time()) + 60})
    no_exp_jwt = _make_jwt({"sub": "user-1"})

    assert decode_jwt_payload(future_jwt)["sub"] == "user-1"
    assert decode_jwt_payload(None) == {}
    assert decode_jwt_payload("not-a-jwt") == {}
    assert decode_jwt_payload("a.!!!invalid!!!.c") == {}
    assert decode_jwt_payload("a." + base64.urlsafe_b64encode(b"[]").decode() + ".c") == {}

    assert is_token_expired(future_jwt, skew_seconds=120) is False
    assert is_token_expired(past_jwt, skew_seconds=120) is True
    assert is_token_expired(near_jwt, skew_seconds=120) is True
    assert is_token_expired(no_exp_jwt, skew_seconds=120) is False


def test_derive_account_unique_id_hashes_account_numbers() -> None:
    raw_acct = "8245100000000001"
    division = "DIV.TEST"
    id_token = _make_jwt(
        {
            "division_id": division,
            "acct_num": raw_acct,
            "preferred_username": "example_user",
            "sub": "sub-123",
        }
    )
    unique_id = derive_account_unique_id(id_token)
    expected = hashlib.sha256(f"{division}:{raw_acct}".encode()).hexdigest()
    assert unique_id == expected
    assert raw_acct not in unique_id

    identity = extract_account_identity(id_token)
    assert identity.unique_id == expected
    assert identity.division_id == division
    assert identity.username == "example_user"
    assert identity.subject == "sub-123"

    fallback_uid = derive_account_unique_id(
        None,
        fallback_account_number=raw_acct,
        fallback_division_id=division,
    )
    assert fallback_uid == expected

    sub_only_token = _make_jwt({"sub": "subject-only-id"})
    assert (
        derive_account_unique_id(sub_only_token) == hashlib.sha256(b"subject-only-id").hexdigest()
    )

    fq_token = _make_jwt({"fqAccountId": "fq-acct-id"})
    assert derive_account_unique_id(fq_token) == hashlib.sha256(b"fq-acct-id").hexdigest()

    assert (
        derive_account_unique_id(None, fallback_id="fallback-opaque")
        == hashlib.sha256(b"fallback-opaque").hexdigest()
    )

    with pytest.raises(SpectrumValidationError):
        derive_account_unique_id(None)


async def test_auth_client_exchange_refresh_validate_logout() -> None:
    id_token = _make_jwt({"context_token": "ctx-1", "exp": int(time.time()) + 3600})
    async with aiohttp.ClientSession() as session:
        auth = SpectrumAuthClient(session)
        assert not hasattr(auth, "direct_password_auth")
        challenge = auth.build_browser_login_url(device_uuid="dev-1")
        assert challenge.device_uuid == "dev-1"

        with aioresponses() as mocked:
            mocked.post(
                f"{API_BASE_URL}{TOKEN_PATH}",
                payload={
                    "access_token": "acc-1",
                    "refresh_token": "ref-1",
                    "id_token": id_token,
                    "device_verifier": "ver-1",
                    "resultCode": "OK",
                    "selected_acct": "sel-1",
                },
            )
            tokens = await auth.exchange_code(
                "auth-code", code_verifier="verifier-1", device_uuid="dev-1"
            )
            assert tokens.access_token == "acc-1"
            assert tokens.refresh_token == "ref-1"
            assert tokens.device_verifier == "ver-1"

            mocked.post(
                f"{API_BASE_URL}{TOKEN_PATH}",
                payload={"access_token": "acc-2", "id_token": id_token},
            )
            refreshed = await auth.refresh_tokens("ref-1", device_uuid="dev-1")
            assert refreshed.access_token == "acc-2"
            assert refreshed.refresh_token == "ref-1"

            mocked.get(
                f"{API_BASE_URL}{VALIDATE_SESSION_PATH}",
                payload={"isValidSession": True},
            )
            valid = await auth.validate_session(tokens, device_uuid="dev-1")
            assert valid == {"isValidSession": True}

            mocked.post(f"{API_BASE_URL}{LOGOUT_LOCAL_PATH}", status=204)
            assert await auth.logout_local("acc-2", device_uuid="dev-1") is True

            mocked.post(f"{API_BASE_URL}{LOGOUT_LOCAL_PATH}", status=500)
            assert await auth.logout_local("acc-2", device_uuid="dev-1") is False

            mocked.post(
                f"{API_BASE_URL}{LOGOUT_LOCAL_PATH}",
                exception=aiohttp.ClientConnectionError("offline"),
            )
            assert await auth.logout_local("acc-2", device_uuid="dev-1") is False
            assert await auth.logout_local("   ") is False

        assert await auth.validate_session(TokenSet("", "", "")) == {"isValidSession": False}

        with pytest.raises(SpectrumAuthError):
            await auth.refresh_tokens("  ")


async def test_auth_client_error_paths() -> None:
    async with aiohttp.ClientSession() as session:
        auth = SpectrumAuthClient(session)
        with aioresponses() as mocked:
            mocked.post(
                f"{API_BASE_URL}{TOKEN_PATH}",
                status=401,
                payload={"resultCode": "INVALID_GRANT"},
            )
            with pytest.raises(SpectrumAuthError) as exc_info:
                await auth.exchange_code("bad", code_verifier="v")
            assert exc_info.value.status_code == 401
            assert exc_info.value.result_code == "INVALID_GRANT"

            mocked.post(
                f"{API_BASE_URL}{TOKEN_PATH}",
                exception=aiohttp.ClientConnectionError("dns fail"),
            )
            with pytest.raises(SpectrumConnectionError):
                await auth.refresh_tokens("ref-1")

            mocked.get(
                f"{API_BASE_URL}{VALIDATE_SESSION_PATH}",
                status=500,
                body="plain error",
            )
            with pytest.raises(SpectrumAuthError):
                await auth.validate_session(TokenSet("acc", "ref", "id"))

            mocked.get(
                f"{API_BASE_URL}{VALIDATE_SESSION_PATH}",
                exception=TimeoutError("timed out"),
            )
            with pytest.raises(SpectrumConnectionError):
                await auth.validate_session(TokenSet("acc", "ref", "id"))
