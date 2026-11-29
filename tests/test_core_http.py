import json
from types import SimpleNamespace

import httpx
import pytest

from pullkin.core import PullkinCore
from pullkin.exceptions import PullkinResponseError
from pullkin.models.credentials import (
    AppCredentialsFcm,
    AppCredentialsGcm,
    AppCredentialsKeys,
    FirebaseInstallation,
)


def _sample_installation() -> FirebaseInstallation:
    return FirebaseInstallation(
        name="projects/p/installations/fid123",
        fid="fid123",
        refresh_token="refresh-tok",
        auth_token="auth-tok",
        auth_token_expires_in=604800,
    )


@pytest.mark.asyncio
async def test_do_request_retries_on_5xx_then_succeeds(monkeypatch):
    core = PullkinCore()
    req = httpx.Request("GET", "https://example.test/ping")
    calls = 0
    sleep_delays: list[float] = []

    async def fake_send(request: httpx.Request, follow_redirects: bool = True) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(503, content=b"unavailable", request=request)
        return httpx.Response(200, content=b"ok", request=request)

    async def fake_sleep(delay: float) -> None:
        sleep_delays.append(delay)

    monkeypatch.setattr(core.http_client, "send", fake_send)
    monkeypatch.setattr("pullkin.core.asyncio.sleep", fake_sleep)

    try:
        res = await core._do_request(req, retries=3, retry_delay=0.25)
    finally:
        await core.close()

    assert res == b"ok"
    assert calls == 2
    assert sleep_delays == [0.25]


@pytest.mark.asyncio
async def test_do_request_retries_transport_errors_and_raises(monkeypatch):
    core = PullkinCore()
    req = httpx.Request("GET", "https://example.test/fail")
    calls = 0
    sleep_delays: list[float] = []

    async def fake_send(request: httpx.Request, follow_redirects: bool = True) -> httpx.Response:
        nonlocal calls
        calls += 1
        raise httpx.ConnectError("network down", request=request)

    async def fake_sleep(delay: float) -> None:
        sleep_delays.append(delay)

    monkeypatch.setattr(core.http_client, "send", fake_send)
    monkeypatch.setattr("pullkin.core.asyncio.sleep", fake_sleep)

    try:
        with pytest.raises(PullkinResponseError, match="Failed to get a response after 3 retries"):
            await core._do_request(req, retries=3, retry_delay=0.5)
    finally:
        await core.close()

    assert calls == 3
    assert sleep_delays == [0.5, 0.5]


@pytest.mark.asyncio
async def test_do_request_fails_fast_on_4xx(monkeypatch):
    core = PullkinCore()
    req = httpx.Request("POST", "https://example.test/bad")
    calls = 0
    sleep_called = False

    async def fake_send(request: httpx.Request, follow_redirects: bool = True) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(400, text="bad request", request=request)

    async def fake_sleep(delay: float) -> None:
        nonlocal sleep_called
        sleep_called = True

    monkeypatch.setattr(core.http_client, "send", fake_send)
    monkeypatch.setattr("pullkin.core.asyncio.sleep", fake_sleep)

    try:
        with pytest.raises(PullkinResponseError, match="HTTP 400"):
            await core._do_request(req, retries=5, retry_delay=1.0)
    finally:
        await core.close()

    assert calls == 1
    assert not sleep_called


@pytest.mark.asyncio
async def test_fcm_installation_and_invalid_json(monkeypatch):
    core = PullkinCore()
    payload = {
        "name": "projects/proj/installations/abc",
        "fid": "abc",
        "refreshToken": "rtok",
        "authToken": {"token": "atok", "expiresIn": "604800s"},
    }

    async def fake_do_request(req, **kwargs):
        return json.dumps(payload).encode("utf-8")

    monkeypatch.setattr(core, "_do_request", fake_do_request)
    try:
        inst = await core.fcm_installation("1:1:android:a", "api", "cert", "pkg", "proj")
        assert inst.name == payload["name"]
        assert inst.fid == "abc"
        assert inst.refresh_token == "rtok"
        assert inst.auth_token == "atok"
        assert inst.auth_token_expires_in == 604800

        async def bad_do_request(req, **kwargs):
            return b"{not-valid-json"

        monkeypatch.setattr(core, "_do_request", bad_do_request)
        with pytest.raises(PullkinResponseError, match="Failed to parse Firebase installation"):
            await core.fcm_installation("1:1:android:a", "api", "cert", "pkg", "proj")
    finally:
        await core.close()


@pytest.mark.asyncio
async def test_refresh_fcm_installation_and_invalid_json(monkeypatch):
    core = PullkinCore()
    installation = _sample_installation()
    captured_headers: dict[str, str] = {}

    async def fake_do_request(req: httpx.Request, **kwargs):
        captured_headers.update(dict(req.headers))
        return json.dumps({"token": "new-auth", "expiresIn": "3600s"}).encode("utf-8")

    monkeypatch.setattr(core, "_do_request", fake_do_request)
    try:
        refreshed = await core.refresh_fcm_installation(
            installation,
            api_key="api-123",
            firebase_project_id="proj-1",
            android_cert="cert-1",
            app_package="com.example.app",
        )
        assert refreshed.fid == installation.fid
        assert refreshed.refresh_token == installation.refresh_token
        assert refreshed.auth_token == "new-auth"
        assert refreshed.auth_token_expires_in == 3600
        assert captured_headers["authorization"] == f"FIS_v2 {installation.refresh_token}"
        assert captured_headers["x-android-cert"] == "cert-1"
        assert captured_headers["x-android-package"] == "com.example.app"

        async def bad_do_request(req, **kwargs):
            return b'{"token": "only-token"}'

        monkeypatch.setattr(core, "_do_request", bad_do_request)
        with pytest.raises(PullkinResponseError, match="Failed to parse Firebase token refresh"):
            await core.refresh_fcm_installation(installation, "api-123", "proj-1")
    finally:
        await core.close()


@pytest.mark.asyncio
async def test_gcm_register_omits_cert_when_none_and_parses_errors(monkeypatch):
    core = PullkinCore()
    captured_body = ""

    async def fake_check_in():
        return SimpleNamespace(android_id=111222, security_token=333444)

    async def fake_do_request(req: httpx.Request, retries=5, decode=False, **kwargs):
        nonlocal captured_body
        captured_body = req.content.decode("utf-8")
        return "token=gcm-token-xyz\n"

    monkeypatch.setattr(core, "gcm_check_in", fake_check_in)
    monkeypatch.setattr(core, "_do_request", fake_do_request)

    try:
        gcm = await core.gcm_register(sender_id="999", app_id="1:999:android:1", android_cert=None)
        assert "cert=" not in captured_body
        assert gcm.token == "gcm-token-xyz"
        assert gcm.android_id == "111222"
        assert gcm.security_token == "333444"
        assert gcm.installation is None

        for bad_resp in ("Error=PHONE_REGISTRATION_ERROR", "unexpected=value", "token=   "):
            async def bad_do_request(req, retries=5, decode=False, resp=bad_resp, **kwargs):
                return resp

            monkeypatch.setattr(core, "_do_request", bad_do_request)
            with pytest.raises(PullkinResponseError):
                await core.gcm_register(sender_id="999", app_id="1:999:android:1")
    finally:
        await core.close()


@pytest.mark.asyncio
async def test_fcm_register_parses_error_and_success(monkeypatch):
    core = PullkinCore()
    installation = _sample_installation()
    observed_raise_for_status: list[bool] = []

    async def error_do_request(req, retries=5, decode=False, raise_for_status=True, **kwargs):
        observed_raise_for_status.append(raise_for_status)
        return json.dumps(
            {
                "error": {
                    "code": 400,
                    "message": "Invalid endpoint",
                    "status": "INVALID_ARGUMENT",
                }
            }
        )

    monkeypatch.setattr(core, "_do_request", error_do_request)
    try:
        keys, fcm = await core.fcm_register("gcm-tok", "api", "proj", installation)
        assert observed_raise_for_status == [False]
        assert keys.public and keys.private and keys.secret
        assert isinstance(fcm, AppCredentialsFcm)
        assert fcm.is_success is False
        assert fcm.error is not None
        assert fcm.error.code == 400
        assert fcm.token is None

        async def success_do_request(req, retries=5, decode=False, raise_for_status=True, **kwargs):
            return json.dumps({"name": "reg-name", "token": "fcm-tok-123", "web": {"endpoint": "e"}})

        monkeypatch.setattr(core, "_do_request", success_do_request)
        _, fcm_ok = await core.fcm_register("gcm-tok", "api", "proj", installation)
        assert fcm_ok.is_success is True
        assert fcm_ok.token == "fcm-tok-123"
    finally:
        await core.close()


@pytest.mark.asyncio
async def test_register_web_push_optional_and_firebase_name_alias(monkeypatch):
    core = PullkinCore()
    installation = _sample_installation()
    gcm_calls: list[dict] = []
    fcm_calls: list[dict] = []

    async def fake_gcm_register(**kwargs):
        gcm_calls.append(kwargs)
        return AppCredentialsGcm(
            token="gcm-primary-token",
            app_id=kwargs["app_id"],
            android_id="100",
            security_token="200",
            installation=installation,
        )

    async def fake_fcm_register(**kwargs):
        fcm_calls.append(kwargs)
        return (
            AppCredentialsKeys(public="pub", private="priv", secret="sec"),
            AppCredentialsFcm(name="n", token="fcm-web-token", web={}),
        )

    monkeypatch.setattr(core, "gcm_register", fake_gcm_register)
    monkeypatch.setattr(core, "fcm_register", fake_fcm_register)

    try:
        cred_default = await core.register(
            sender_id=12345,
            app_id="1:12345:android:abc",
            api_key="api-key",
            firebase_project_id="proj-id",
        )
        assert fcm_calls == []
        assert cred_default.fcm is None
        assert cred_default.keys is None
        assert cred_default.token == "gcm-primary-token"

        cred_web = await core.register(
            sender_id="12345",
            app_id="1:12345:android:abc",
            api_key="api-key",
            firebase_name="legacy-proj-alias",
            web_push=True,
        )
        assert gcm_calls[-1]["firebase_project_id"] == "legacy-proj-alias"
        assert len(fcm_calls) == 1
        assert fcm_calls[0]["firebase_project_id"] == "legacy-proj-alias"
        assert cred_web.token == "fcm-web-token"
    finally:
        await core.close()
