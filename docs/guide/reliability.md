---
description: Configure heartbeats, automatic reconnection, error handling, and troubleshoot common FCM/MCS issues in Pullkin.
---

# Reliability, Reconnect & Error Handling

Pullkin is designed to maintain long-lived MCS connections reliably over unstable networks.

## Client Configuration (`Pullkin(...)`)

All connection resilience and callback error-handling options are configured on [`Pullkin`][pullkin.Pullkin]:

```python
from pullkin import Pullkin

pullkin = Pullkin(
    heartbeat_interval=300.0,
    heartbeat_ack_timeout=30.0,
    reconnect=True,
    reconnect_delay=1.0,
    max_reconnect_delay=60.0,
    max_reconnect_attempts=None,
    raise_handler_errors=False,
)
```

| Parameter | Default | Description |
| --- | --- | --- |
| `heartbeat_interval` | `300.0` | Seconds between client `HeartbeatPing` packets. Set `None` or `<= 0` to disable client pings. |
| `heartbeat_ack_timeout` | `30.0` | Max seconds to wait for `HeartbeatAck` before closing and reconnecting. Set `None` or `<= 0` to disable ACK timeout checks. |
| `reconnect` | `True` | Automatically reconnect on stream/socket errors in `run()` and `start()`. |
| `reconnect_delay` | `1.0` | Initial delay in seconds before the first reconnect attempt. |
| `max_reconnect_delay` | `60.0` | Maximum backoff delay in seconds between reconnect attempts. |
| `max_reconnect_attempts` | `None` | Max consecutive reconnect attempts before raising (`None` = retry indefinitely). |
| `raise_handler_errors` | `False` | Propagate exceptions from user handlers (`True`) instead of isolating and logging them (`False`). |

## How Heartbeats & ACKs Work

- **Client Heartbeats**: Periodically sends `HeartbeatPing` and waits up to `heartbeat_ack_timeout` for `HeartbeatAck`. If the server negotiates a shorter `heartbeat_interval` in `LoginResponse.heartbeat_config`, Pullkin honors it.
- **Server Heartbeats**: Immediately replies with `HeartbeatAck` whenever the server sends `HeartbeatPing`.
- **Stream ACKs**: Automatically acknowledges processed `DataMessageStanza` frames via `SelectiveAck` / `StreamAck` and handles server `Close` and `StreamErrorStanza` packets cleanly.
- **Deduplication Across Reconnects**: Received `persistent_id`s are tracked in `PullkinAppData.persistent_ids` and sent in subsequent `LoginRequest` handshakes.

## Exception Hierarchy

All custom exceptions inherit from [`PullkinError`][pullkin.exceptions.PullkinError]:

| Exception | When it is raised |
| --- | --- |
| [`PullkinError`][pullkin.exceptions.PullkinError] | Base class for all Pullkin exceptions. |
| [`PullkinResponseError`][pullkin.exceptions.PullkinResponseError] | HTTP errors or malformed responses from Check-in, Firebase Installations, or GCM/FCM registration endpoints. |
| [`PullkinRegistrationRetriesError`][pullkin.exceptions.PullkinRegistrationRetriesError] | `register()` exhausted all retry attempts. Inspect `.errors` for the collected `PullkinResponseError` instances. |
| [`PullkinStreamError`][pullkin.exceptions.PullkinStreamError] | MCS protocol errors: login failure, unexpected EOF (`ConnectionResetError`), server `Close`, or `StreamErrorStanza`. |

## Troubleshooting

### `404 Device unregistered.` / `UnregisteredError` when sending pushes

- Ensure you send to **`credentials.token`** (not `credentials.fcm.token`), and keep `web_push=False` unless your project specifically uses Web Push keys. Registering a synthetic Chrome Web Push endpoint on the same Firebase Installation (`web_push=True`) can overwrite or invalidate the Android GCM token.
- If the error happens within milliseconds of a brand-new `register()` call, wait ~1 second or retry once on the sender side — Firebase occasionally needs brief propagation time for newly minted tokens.

### `PullkinResponseError: GCM registration error: Error=PHONE_REGISTRATION_ERROR`

- Usually caused by rate limiting on rapid consecutive registrations or mismatched `app_id` / `api_key` / `firebase_project_id` / `android_cert` / `app_name` metadata. Verify your parameters against `google-services.json`, reuse saved `credentials.json` instead of re-registering on every run, and avoid tightening `retry_delay` below `1.0`.

### Duplicate pushes delivered after restart

- Make sure you capture IDs via [`@pullkin.on_persistent_id()`][pullkin.Pullkin.on_persistent_id], persist them to disk/DB, and pass the saved `set[str]` to `add_app(..., persistent_ids=...)` at startup.

### `PullkinStreamError` / `ConnectionResetError` during long idle periods

- Ensure `reconnect=True` (default) when using `run()` or `start()`. If running behind aggressive NAT/firewalls, lower `heartbeat_interval` (e.g., `60.0` or `120.0`) so idle TCP sockets stay alive.

## Logging

Pullkin uses [`loguru`](https://github.com/Delgan/loguru) and disables its `"pullkin"` logger by default to keep library output silent unless you opt in:

```python
from loguru import logger

logger.enable("pullkin")
```
