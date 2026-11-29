---
description: Asynchronous Python client for receiving Firebase Cloud Messaging (FCM/GCM) push notifications directly over Google's MCS protocol without Chromium or an Android emulator.
---

# Pullkin

**Asynchronous Python client for receiving Firebase Cloud Messaging (FCM / GCM) push notifications directly over Google's MCS protocol.**

Like Alexander Pushkin — except instead of pushing notifications, **Pullkin** pulls them in.

Pullkin communicates directly with Google's Check-in, Registration, Firebase Installations, and Mobile Connection Server (`mtalk.google.com:5228`) endpoints using `asyncio`, without requiring a browser, Android emulator, or Firebase JS SDK runtime.

## Who Is Pullkin For?

Pullkin is built for developers and automation engineers who need to **receive** Firebase/GCM push notifications programmatically from Python on servers, containers, or desktop scripts:

- **End-to-end push testing in CI**: Assert that your backend sends real FCM pushes and verify exact `notification` / `data` payloads without spinning up Android emulators or Appium.
- **Headless 2FA, OTP & banking notifications**: Capture confirmation codes and real-time event alerts from mobile-only services inside pure Python workers.
- **Push delivery monitoring & latency checks**: Periodically send synthetic pushes from your backend and verify live round-trip delivery over Google's MCS network.
- **Lightweight desktop & IoT daemons**: Subscribe to Firebase push channels without bundling Electron or headless Chromium.
- **Multi-tenant notification bridges**: Listen to multiple independent `sender_id`s concurrently in one `asyncio` service and validate payloads with Pydantic.

### When NOT to Use Pullkin

- If you want to **send** push notifications from your server to user devices, use [`firebase-admin`](https://pypi.org/project/firebase-admin/). Pullkin implements the **receiving client** side of FCM/GCM.

## Why Pullkin?

- **End-to-end `asyncio`**: Non-blocking socket streams (`mtalk.google.com:5228`) and `httpx.AsyncClient` HTTP calls across **Python 3.10–3.15**.
- **Multi-app ready**: Manage independent MCS connections for multiple `sender_id`s inside a single client.
- **Built for long-running services**: Automatic MCS heartbeats, ACK tracking, exponential-backoff reconnection, and `persistent_id` deduplication.
- **Typed payloads**: Automatically validate and convert notifications into your own Pydantic [`Message`][pullkin.models.Message] and [`NotificationData`][pullkin.models.NotificationData] subclasses.
- **Android GCM & Web Push compatible**: Uses reliable Android GCM tokens by default (`web_push=False`), with optional Web Push (`http-ece`) decryption support.

## How It Works

```mermaid
flowchart LR
    A["register()"] -->|"1. Check-in + Firebase Install + GCM Register"| B["AppCredentials"]
    B -->|"2. add_app(sender_id, credentials, persistent_ids)"| C["MCS TLS Login"]
    C -->|"3. run() / start() / listen_coroutine()"| D["Receive Stanzas"]
    D -->|DataMessageStanza| E["@on_notification / @on_deleted_message"]
    D -->|persistent_id| F["@on_persistent_id"]
    C <-->|"HeartbeatPing / HeartbeatAck"| G["Auto-Reconnect"]
    D -->|"4. stop()"| H["Graceful Shutdown"]
```

## Attribution

Pullkin is an independent asynchronous redesign inspired by:

- [Francesco149/push_receiver](https://github.com/Francesco149/push_receiver) (Python)
- [MatthieuLemoine/push-receiver](https://github.com/MatthieuLemoine/push-receiver) (JavaScript)

## Next Steps

- [Install Pullkin](guide/install.md)
- [Follow the Quickstart](guide/quickstart.md)
- [Understand Registration & Tokens](guide/registration.md)
- [Migration Guide & Breaking Changelog](guide/migration.md)
- [Explore the API Reference](API/modules.md)
- [Agent / LLM Index (`llms.txt`)](llms.txt)
