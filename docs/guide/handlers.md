---
description: Register sync and async push notification callbacks with filters, Pydantic typed model conversion, persistent_id hooks, and error isolation.
---

# Handlers & Typed Models

Pullkin uses decorator callbacks with optional filter predicates and Pydantic type-hint auto-conversion.

## Notification Handlers (`@on_notification`)

[`on_notification()`][pullkin.Pullkin.on_notification] registers a synchronous or asynchronous callback triggered whenever a notification arrives and matches `handler_filter`:

```python
from pullkin import Pullkin
from pullkin.models import Message
from pullkin.proto.mcs_proto import DataMessageStanza

pullkin = Pullkin()


@pullkin.on_notification(lambda msg, stanza: msg is not None and msg.sender_id == "123456789012")
async def on_bank_push(message: Message, data_message: DataMessageStanza) -> None:
    print(f"#{data_message.id}: {message.notification}")


@pullkin.on_notification()
def on_any_push(message: Message, data_message: DataMessageStanza) -> None:
    print("Sync callback also works:", message.raw)
```

- Filters receive `(message: Message | None, data_message: DataMessageStanza)` and should return a boolean.
- Filters must be fast and synchronous; callback functions themselves may be `def` or `async def`.
- `@on_notification()` preserves `__name__`, `__doc__`, and original function metadata.

## Typed Pydantic Model Auto-Conversion

Pullkin inspects the first parameter annotation of your `@on_notification` callback and automatically validates `message.raw` into your custom model before calling your function:

```python
from pydantic import BaseModel
from pullkin import Pullkin
from pullkin.models import Message, NotificationData
from pullkin.proto.mcs_proto import DataMessageStanza

pullkin = Pullkin()


class PaymentNotification(NotificationData):
    title: str
    body: str
    amount: str | None = None


class PaymentMessage(Message[PaymentNotification]):
    code: str | None = None


@pullkin.on_notification()
async def on_payment(message: PaymentMessage, data_message: DataMessageStanza) -> None:
    print("Title:", message.notification.title if message.notification else None)
    print("Code:", message.code)
```

Supported type annotations include:

- `Message` or custom subclasses `MyMessage`
- Parameterized generics such as `Message[MyNotificationData]` or `MyMessage[MyNotificationData]`
- `Optional[MyMessage]` and PEP 604 unions (`MyMessage | None`)

You can also convert manually at any time with [`Message.to_another_model()`][pullkin.models.message.Message.to_another_model].

## Encrypted vs. Unencrypted Payloads

Pullkin supports both payload types transparently:

- **Encrypted Web Push (`http-ece`)**: Decrypted using `credentials.keys` (`crypto-key` and `encryption` app data).
- **Unencrypted Android GCM/FCM**: Parsed from `DataMessageStanza.raw_data` (when valid JSON) or constructed from `DataMessageStanza.app_data` key-value pairs (`title`/`body` mapped into `Message.notification`, remaining fields in `Message.data` and `Message.raw`).

## Persistent ID Callbacks (`@on_persistent_id`)

Use [`on_persistent_id()`][pullkin.Pullkin.on_persistent_id] to store each processed `persistent_id` outside memory:

```python
@pullkin.on_persistent_id()
async def persist_id(sender_id: str, persistent_id: str) -> None:
    await store.add_id(sender_id, persistent_id)
```

Passing those IDs back to `add_app(..., persistent_ids=...)` ensures both Pullkin and Google's MCS login handshake (`last_persistent_id`) skip previously acknowledged messages on restart and reconnect.

## Deleted Message Callbacks (`@on_deleted_message`)

When queued messages expire before delivery, Firebase sends a `deleted_messages` stanza. Handle it with [`on_deleted_message()`][pullkin.Pullkin.on_deleted_message]:

```python
@pullkin.on_deleted_message()
async def on_deleted(sender_id: str, data_message: DataMessageStanza) -> None:
    print(f"Messages expired for {sender_id}: {data_message.id}")
```

## Handler Error Isolation

By default (`raise_handler_errors=False`), exceptions raised inside `@on_notification`, `@on_persistent_id`, or `@on_deleted_message` callbacks are logged without crashing the MCS listener loop. Set `Pullkin(raise_handler_errors=True)` if you want callback exceptions to propagate immediately (useful in strict pipelines or tests).
