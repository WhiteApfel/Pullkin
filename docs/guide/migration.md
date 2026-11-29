---
description: Complete Pullkin migration guide and breaking changelog covering upgrades from 0.14.x and 1.0.0a1 to 1.0.0.
---

# Migration Guide & Breaking Changelog

This page documents all breaking API changes, behavioral shifts, and new capabilities across `pullkin 0.14.x`, `1.0.0a1`, and `1.0.0`, along with step-by-step upgrade instructions.

---

## Upgrade Paths at a Glance

| Upgrading From | Key Breaking Areas | Recommended Action |
| --- | --- | --- |
| **`1.0.0a1`** | Blocking `run()`, `web_push=False` default, `add_app()` raising on timeout/error, handler error isolation | Review [Breaking Changes: 1.0.0a1 → 1.0.0](#breaking-changes-100a1-100) |
| **`0.14.x`** | All of the above + `aioclient`/`client_base` module changes, `close()` → `stop()`, `AppCredentials` / `PullkinAppData` models, legacy `fcm/connect/subscribe` removal | Follow [Upgrading from 0.14.x](#upgrading-from-014x-to-100) |

---

## Breaking Changes: `1.0.0a1` → `1.0.0`

### 1. `Pullkin.run()` Now Blocks; Use `Pullkin.start()` for Background Execution

In `0.14.0` and `1.0.0a1`, `await pullkin.run()` scheduled background tasks and returned immediately, forcing callers to add manual `while True: await asyncio.sleep(...)` loops.

In `1.0.0`:

- **`await pullkin.run(...)` blocks** by awaiting all listener tasks (`asyncio.gather(*tasks)`), and automatically calls `await pullkin.stop()` if cancelled.
- **`await pullkin.start(...)`** is the new non-blocking method returning `list[asyncio.Task]`.

```python
# Before (1.0.0a1) — returned immediately
await pullkin.run()
await do_other_work()

# After (1.0.0) — blocking foreground loop
await pullkin.run()

# After (1.0.0) — non-blocking background listeners
tasks = await pullkin.start()
await do_other_work()
await pullkin.stop()
```

### 2. `register()` Skips Web Push by Default (`web_push=False`)

In `1.0.0a1`, `register()` always called `fcm_register()`, registering a Chrome Web Push endpoint (`https://fcm.googleapis.com/fcm/send/{gcm_token}`) on the same Firebase Installation (`fid`). On modern Firebase projects, this overwrites or invalidates the Android GCM token, causing `404 Device unregistered.` (`UnregisteredError`) when sending pushes.

In `1.0.0`:

- `web_push` defaults to `False`: `fcm_register()` is skipped, and `credentials.fcm` and `credentials.keys` are `None`.
- Reading `credentials.fcm.token` directly when `web_push=False` raises `AttributeError`.
- Always read **`credentials.token`** instead (returns `credentials.fcm.token` when present, otherwise `credentials.gcm.token`).
- `api_key` and `firebase_project_id` are now optional (`None` by default), and `firebase_name` is accepted as a deprecated keyword alias.
- Added `retry_delay: float = 1.0` between registration retry attempts.

```python
# Before (1.0.0a1)
creds = await pullkin.register(SENDER_ID, APP_ID, API_KEY, FIREBASE_PROJECT_ID)
push_token = creds.fcm.token  # AttributeError when web_push=False!

# After (1.0.0)
creds = await pullkin.register(SENDER_ID, APP_ID, API_KEY, FIREBASE_PROJECT_ID)
push_token = creds.token  # Works for both web_push=False and web_push=True

# Opt-in Web Push registration (only if you specifically need Web Push keys)
web_creds = await pullkin.register(SENDER_ID, APP_ID, API_KEY, FIREBASE_PROJECT_ID, web_push=True)
```

### 3. `add_app()` Propagates Errors and Cleans Up on Failure

In `1.0.0a1`, `add_app()` logged `TimeoutError` and silently returned `None` (and returned silently on `CancelledError`), leaving orphaned `PullkinAppData` entries in `self.apps`.

In `1.0.0`:

- `add_app()` accepts `sender_id: str | int`, `persistent_ids: set[str] | None = None`, and `timeout: float | None = 10`.
- On `asyncio.TimeoutError`, `asyncio.CancelledError`, `PullkinStreamError` (e.g. invalid credentials / login rejection), or connection failure, `add_app()` cleans up socket and app state and **re-raises** the exception.
- Passing `credentials=None` when no matching app exists raises `ValueError`.

```python
try:
    await pullkin.add_app(SENDER_ID, creds, persistent_ids=seen_ids, timeout=15)
except (asyncio.TimeoutError, PullkinStreamError) as exc:
    logger.error("Failed to attach app: %s", exc)
```

### 4. Handler Exceptions Are Isolated by Default (`raise_handler_errors=False`)

In `1.0.0a1`, an unhandled exception inside an `@on_notification` callback escaped `_listen_once()` and terminated the listener.

In `1.0.0`:

- Exceptions raised inside `@on_notification`, `@on_persistent_id`, and `@on_deleted_message` handlers are caught and logged by default (`raise_handler_errors=False`) so a buggy callback does not kill the MCS connection.
- Pass `Pullkin(raise_handler_errors=True)` if you want callback exceptions to fail fast.
- `@on_notification()` now preserves original function metadata (`__name__`, `__doc__`, signature).

### 5. `Pullkin.stop()` Is Safe and Accepts `int | str | None`

- Calling `await pullkin.stop()` when no HTTP requests were made previously raised `AttributeError: 'NoneType' object has no attribute 'aclose'`. This is now safe and idempotent.
- Calling `await pullkin.stop("missing_id")` no longer raises `KeyError`.
- `sender_id` now accepts `str | int | None`.

### 6. HTTP Retries & Error Semantics (`PullkinCore`)

- `_do_request()` uses non-blocking `await asyncio.sleep(retry_delay)` instead of blocking `time.sleep(1)`.
- Non-retryable 4xx HTTP errors (anything other than `408` and `429`) fail fast with [`PullkinResponseError`][pullkin.exceptions.PullkinResponseError].
- Exhausting retries raises [`PullkinResponseError`][pullkin.exceptions.PullkinResponseError] instead of returning `None` or raising raw `httpx.HTTPError`.
- `gcm_register()` omits `"cert"` when `android_cert` is `None`/empty and validates `"token="` responses strictly.
- `fcm_register()` passes `raise_for_status=False` so structured JSON error responses populate `AppCredentialsFcm.error` (inspect via `AppCredentialsFcm.is_success`).
- `fcm_installation()` and the new `refresh_fcm_installation()` wrap JSON/key parse errors into `PullkinResponseError`.

### 7. MCS Framing, Heartbeats, ACKs & Reconnect (Protocol Fixes & Additions)

- **MCS version header**: Fixed bug where `MCS_VERSION` byte was sent on every packet instead of only the first packet (`LoginRequest`).
- **EOF handling**: Socket EOF now raises `ConnectionResetError` instead of spinning on empty reads.
- **Unencrypted payloads**: Added support for unencrypted Android `DataMessageStanza` messages (`raw_data` JSON or `app_data` key/value pairs) alongside encrypted `http-ece` payloads.
- **Heartbeats & ACK**: Added client `HeartbeatPing` + `HeartbeatAck` timeout monitoring (`heartbeat_interval=300.0`, `heartbeat_ack_timeout=30.0`), automatic reply to server `HeartbeatPing`, periodic `StreamAck` / `SelectiveAck`, and clean handling of `Close` / `StreamErrorStanza`.
- **Auto-reconnect**: Enabled exponential backoff reconnect in `run()`/`start()` (`reconnect=True`, `reconnect_delay=1.0`, `max_reconnect_delay=60.0`, `max_reconnect_attempts=None`).
- **New hooks & multi-app coroutine**: Added `@pullkin.on_persistent_id()`, `@pullkin.on_deleted_message()`, and `listen_coroutine(None)` for listening across all attached apps.

### 8. Dependency & Python 3.10–3.15 Modernization

- Removed legacy `oscrypto`, `python-dotenv`, and `ujson` from runtime dependencies; EC P-256 key generation now uses `cryptography` directly (`cryptography>=42.0.5,<47.0`).
- Relaxed upper bounds in `requirements.txt` (`pydantic>=2.6.2,<3.0`, `httpx>=0.27.0,<1.0`, `loguru>=0.7.2,<1.0`, `http-ece>=1.2.0,<2.0`, `betterproto>=1.2.5,<2.0`) and added PEP 561 `py.typed` metadata for Python 3.10–3.15 compatibility.

---

## Upgrading from `0.14.x` to `1.0.0`

If you are upgrading directly from `0.14.0` or earlier, apply the changes above **plus** the structural changes introduced in `1.0.0a1`:

### 1. Package & Internal Module Paths

`pullkin/aioclient.py` and `pullkin/client_base.py` were replaced with `pullkin/client.py` and `pullkin/core.py`:

| `0.14.x` | `1.0.0` | Notes |
| --- | --- | --- |
| `from pullkin.aioclient import Pullkin` | `from pullkin import Pullkin` | Top-level export recommended |
| `pullkin.client_base.PullkinBase` | `pullkin.core.PullkinCore` | Base HTTP / check-in / registration class |
| `pullkin.models.credentials.FirebaseInstallationResponse` | `pullkin.models.credentials.FirebaseInstallation` | Renamed model |
| Legacy `pullkin.proto` imports | `pullkin.proto.mcs_proto` | Top-level `pullkin.proto` re-exports proto modules |

### 2. `close()` → `stop()`

In `0.14.x`, `await pullkin.close()` closed MCS socket connections. In `1.0.0`, `PullkinCore.close()` only closes the `httpx.AsyncClient`; shutting down MCS connections, listeners, and the HTTP client is done via **`await pullkin.stop()`**:

```python
# Before (0.14.x)
await pullkin.close()

# After (1.0.0)
await pullkin.stop()
```

### 3. Legacy `FCM_SUBSCRIBE` Endpoint Replaced & `AppCredentials` Schema Changed

In `0.14.x`, `fcm_register(sender_id, token)` posted to the retired `https://fcm.googleapis.com/fcm/connect/subscribe` endpoint (which now returns HTTP 404) and returned `AppCredentialsFcm(token=..., pushSet=...)`, where `fcm` and `keys` were required fields.

In `1.0.0`:

- `fcm_register()` uses Firebase Installations + `fcmregistrations.googleapis.com` with signature `(gcm_token, api_key, firebase_project_id, firebase_installation, retries=5)` and is **disabled by default** (`web_push=False`).
- `AppCredentials.fcm` and `AppCredentials.keys` are optional (`None` by default).
- `AppCredentialsFcm` fields are `name`, `token`, `web`, `error`, plus `is_success`.
- `AppCredentials.gcm.installation` is optional (`FirebaseInstallation | None = None`).

!!! warning "Saved `0.14.x` credential files"
    Existing `0.14.x` JSON files containing `fcm: {"token": "...", "pushSet": "..."}` will still load into `AppCredentials` because Pydantic ignores extra `pushSet` fields if a `token` string is present, **but legacy `pushSet`/Web Push tokens may fail when reused**. Re-registering fresh credentials under `1.0.0` (`web_push=False`) and accessing `credentials.token` is strongly recommended.

### 4. `Pullkin.apps` Changed from `dict` of `TypedDict` to `PullkinAppData` Dataclass

```python
# Before (0.14.x)
creds = pullkin.apps[sender_id]["credentials"]
ids = pullkin.apps[sender_id]["persistent_ids"]

# After (1.0.0)
creds = pullkin.apps[sender_id].credentials
ids = pullkin.apps[sender_id].persistent_ids
```

### 5. `persistent_ids` Changed from `list[str]` to `set[str]` & New Exceptions

- Pass `persistent_ids` as `set[str] | None` to `add_app()` (if omitted, defaults to an empty set).
- Replace manual loops over `apps[sid].persistent_ids` with [`@pullkin.on_persistent_id()`][pullkin.Pullkin.on_persistent_id].
- Catch typed exceptions from [`pullkin.exceptions`][pullkin.exceptions.PullkinError]: `PullkinResponseError`, `PullkinRegistrationRetriesError`, and `PullkinStreamError`.

---

## Complete Before / After Example (`0.14.x` → `1.0.0`)

=== "Before (0.14.x)"

    ```python
    import asyncio
    from pullkin import Pullkin

    pullkin = Pullkin()

    @pullkin.on_notification()
    async def on_msg(msg, data):
        print(msg)

    async def main():
        creds = await pullkin.register(
            sender_id=SENDER_ID,
            app_id=APP_ID,
            api_key=API_KEY,
            firebase_name=FIREBASE_PROJECT_ID,
        )
        send_to_backend(creds.fcm.token)

        await pullkin.add_app(SENDER_ID, creds, [])
        await pullkin.run()
        try:
            while True:
                await asyncio.sleep(3600)
        finally:
            await pullkin.close()

    asyncio.run(main())
    ```

=== "After (1.0.0)"

    ```python
    import asyncio
    from pullkin import Pullkin
    from pullkin.models import Message
    from pullkin.proto.mcs_proto import DataMessageStanza

    pullkin = Pullkin()

    @pullkin.on_notification()
    async def on_msg(msg: Message, data: DataMessageStanza):
        print(msg)

    @pullkin.on_persistent_id()
    async def on_pid(sender_id: str, persistent_id: str):
        save_pid(sender_id, persistent_id)

    async def main():
        creds = await pullkin.register(
            sender_id=SENDER_ID,
            app_id=APP_ID,
            api_key=API_KEY,
            firebase_project_id=FIREBASE_PROJECT_ID,
        )
        send_to_backend(creds.token)

        await pullkin.add_app(SENDER_ID, creds, persistent_ids=load_pids())
        try:
            await pullkin.run()
        finally:
            await pullkin.stop()

    asyncio.run(main())
    ```
