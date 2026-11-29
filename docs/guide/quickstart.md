---
description: Step-by-step quickstart for registering a device, persisting credentials and persistent IDs, and receiving FCM push notifications with Pullkin.
---

# Quickstart

This guide walks you through registering a virtual device, saving its credentials, connecting to Google MCS, and receiving push notifications.

## 1. Gather App Parameters

| Parameter | Description | Where to find it |
| --- | --- | --- |
| `sender_id` | Numeric Firebase Cloud Messaging Sender ID | Firebase Console → Project Settings → Cloud Messaging |
| `app_id` | Firebase App ID (e.g. `1:123456:android:abcdef`) | Firebase Console → Project Settings → General (or `google-services.json`) |
| `api_key` | Google API Key (`AIzaSy...`) | `google-services.json` (`api_key.current_key`) or Google Cloud Credentials |
| `firebase_project_id` | Firebase Project ID string | Firebase Console → Project Settings → General (`project_info.project_id`) |
| `android_cert` | 40-char SHA-1 certificate fingerprint (hex) | App signing certificate / APK signature |
| `app_name` | Android package name (e.g. `com.example.app`) | `google-services.json` (`client_info.android_client_info.package_name`) |

!!! tip "Minimal registration"
    Only `sender_id` and `app_id` are strictly required. If `api_key` or `firebase_project_id` are omitted, Pullkin skips the Firebase Installations request and performs pure GCM registration.

## 2. Register and Persist Credentials

Registration creates a virtual device identity (`android_id`, `security_token`, and a push token). Register **once**, save the resulting [`AppCredentials`][pullkin.models.credentials.AppCredentials] JSON, and reuse it across restarts:

```python
import asyncio
from pathlib import Path

from pullkin import Pullkin
from pullkin.models import AppCredentials, Message
from pullkin.proto.mcs_proto import DataMessageStanza

SENDER_ID = "123456789012"
APP_ID = "1:123456789012:android:abcdef1234567890"
API_KEY = "AIzaSyExampleApiKey"
FIREBASE_PROJECT_ID = "my-firebase-project"
ANDROID_CERT = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
APP_NAME = "com.example.app"

CREDS_PATH = Path("credentials.json")
IDS_PATH = Path("persistent_ids.txt")


def load_persistent_ids() -> set[str]:
    if not IDS_PATH.exists():
        return set()
    return {line.strip() for line in IDS_PATH.read_text(encoding="utf-8").splitlines() if line.strip()}


async def main() -> None:
    pullkin = Pullkin()

    @pullkin.on_notification()
    async def on_message(message: Message, data_message: DataMessageStanza) -> None:
        print("Title:", message.notification.title if message.notification else None)
        print("Body:", message.notification.body if message.notification else None)
        print("Data:", message.data)

    @pullkin.on_persistent_id()
    def on_persistent_id(sender_id: str, persistent_id: str) -> None:
        with IDS_PATH.open("a", encoding="utf-8") as fh:
            fh.write(f"{persistent_id}\n")

    if CREDS_PATH.exists():
        creds = AppCredentials.model_validate_json(CREDS_PATH.read_text(encoding="utf-8"))
    else:
        creds = await pullkin.register(
            sender_id=SENDER_ID,
            app_id=APP_ID,
            api_key=API_KEY,
            firebase_project_id=FIREBASE_PROJECT_ID,
            android_cert=ANDROID_CERT,
            app_name=APP_NAME,
        )
        CREDS_PATH.write_text(creds.model_dump_json(indent=2), encoding="utf-8")

    # Always pass creds.token to your backend / Firebase sender
    print("Push token:", creds.token)

    await pullkin.add_app(
        sender_id=SENDER_ID,
        credentials=creds,
        persistent_ids=load_persistent_ids(),
    )

    try:
        await pullkin.run()
    finally:
        await pullkin.stop()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
```

## 3. Send a Test Push

Send a message to `creds.token` using the Firebase Admin SDK or Firebase Console. While `pullkin.run()` is active, incoming notifications trigger `on_message` immediately, and previously delivered `persistent_id`s are skipped on reconnect.
