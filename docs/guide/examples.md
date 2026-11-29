---
description: Production-ready Pullkin examples for persistent credentials, multi-app routing, background services, and bounded coroutine waits.
---

# Usage Examples

All examples below use placeholder values and include proper cleanup with `stop()`.

## Persistent Credentials & Persistent IDs

Register once, persist both credentials and received `persistent_id`s, and reuse them across restarts:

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

CREDS_FILE = Path("credentials.json")
IDS_FILE = Path("persistent_ids.txt")


def load_ids() -> set[str]:
    if not IDS_FILE.exists():
        return set()
    return {line.strip() for line in IDS_FILE.read_text(encoding="utf-8").splitlines() if line.strip()}


async def main() -> None:
    pullkin = Pullkin(reconnect=True, heartbeat_interval=120.0)
    seen_ids = load_ids()

    @pullkin.on_persistent_id()
    def save_id(sender_id: str, persistent_id: str) -> None:
        if persistent_id not in seen_ids:
            seen_ids.add(persistent_id)
            with IDS_FILE.open("a", encoding="utf-8") as fh:
                fh.write(f"{persistent_id}\n")

    @pullkin.on_notification()
    async def on_push(message: Message, data_message: DataMessageStanza) -> None:
        print("Received notification:", message.raw)

    if CREDS_FILE.exists():
        creds = AppCredentials.model_validate_json(CREDS_FILE.read_text(encoding="utf-8"))
    else:
        creds = await pullkin.register(
            sender_id=SENDER_ID,
            app_id=APP_ID,
            api_key=API_KEY,
            firebase_project_id=FIREBASE_PROJECT_ID,
            android_cert=ANDROID_CERT,
            app_name=APP_NAME,
        )
        CREDS_FILE.write_text(creds.model_dump_json(indent=2), encoding="utf-8")

    await pullkin.add_app(SENDER_ID, creds, persistent_ids=seen_ids)
    try:
        await pullkin.run()
    finally:
        await pullkin.stop()


asyncio.run(main())
```

## Multi-App Listener with Per-App Filters

Attach multiple `sender_id`s to a single `Pullkin` instance and route notifications to separate handlers:

```python
import asyncio
from pathlib import Path

from pullkin import Pullkin
from pullkin.models import AppCredentials, Message
from pullkin.proto.mcs_proto import DataMessageStanza

APP1_SENDER_ID = "111111111111"
APP2_SENDER_ID = "222222222222"

pullkin = Pullkin()


@pullkin.on_notification(lambda m, d: m is not None and m.sender_id == APP1_SENDER_ID)
async def handle_app1(message: Message, data_message: DataMessageStanza) -> None:
    print("[App 1]", message.notification or message.data)


@pullkin.on_notification(lambda m, d: m is not None and m.sender_id == APP2_SENDER_ID)
async def handle_app2(message: Message, data_message: DataMessageStanza) -> None:
    print("[App 2]", message.notification or message.data)


async def main() -> None:
    creds1 = AppCredentials.model_validate_json(Path("app1.json").read_text(encoding="utf-8"))
    creds2 = AppCredentials.model_validate_json(Path("app2.json").read_text(encoding="utf-8"))

    await pullkin.add_app(APP1_SENDER_ID, creds1)
    await pullkin.add_app(APP2_SENDER_ID, creds2)

    try:
        await pullkin.run()
    finally:
        await pullkin.stop()


asyncio.run(main())
```

## Non-Blocking Background Service (`start()` / `stop()`)

Embed Pullkin alongside another `asyncio` workflow (e.g. FastAPI lifespan, Telegram bot, or worker loop):

```python
import asyncio
from pathlib import Path

from pullkin import Pullkin
from pullkin.models import AppCredentials, Message
from pullkin.proto.mcs_proto import DataMessageStanza

SENDER_ID = "123456789012"


async def main() -> None:
    pullkin = Pullkin()
    creds = AppCredentials.model_validate_json(Path("credentials.json").read_text(encoding="utf-8"))

    @pullkin.on_notification()
    async def on_push(message: Message, data_message: DataMessageStanza) -> None:
        print("Background push:", message.raw)

    await pullkin.add_app(SENDER_ID, creds)
    tasks = await pullkin.start()
    print(f"Started {len(tasks)} background listener(s)")

    try:
        # Simulate other application work
        await asyncio.sleep(60)
    finally:
        await pullkin.stop()


asyncio.run(main())
```

## Waiting for a Single Notification with `listen_coroutine()`

Useful in tests or short-lived verification scripts where you want a bounded wait for one message:

```python
import asyncio
from pathlib import Path

from pullkin import Pullkin
from pullkin.models import AppCredentials

SENDER_ID = "123456789012"


async def wait_for_one_push(timeout: float = 15.0) -> None:
    pullkin = Pullkin()
    creds = AppCredentials.model_validate_json(Path("credentials.json").read_text(encoding="utf-8"))

    await pullkin.add_app(SENDER_ID, creds)
    coroutine = await pullkin.listen_coroutine(SENDER_ID)

    async def next_message():
        while not (message := await coroutine.asend(None)):
            await asyncio.sleep(0.2)
        return message

    try:
        message = await asyncio.wait_for(next_message(), timeout=timeout)
        print("Got message:", message.raw)
    finally:
        await coroutine.aclose()
        await pullkin.stop()


asyncio.run(wait_for_one_push())
```
