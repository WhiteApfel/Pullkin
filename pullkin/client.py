import asyncio
import inspect
import json
import ssl
import struct
import types
import uuid
from base64 import urlsafe_b64decode
from binascii import hexlify
from typing import (
    Any,
    AsyncGenerator,
    Awaitable,
    Callable,
    TypeVar,
    Union,
    get_args,
    get_origin,
    get_type_hints,
)

import betterproto
import cryptography.hazmat.primitives.serialization as serialization
import http_ece
from cryptography.hazmat.backends import default_backend
from loguru import logger

from pullkin.core import PullkinAppData, PullkinCore
from pullkin.exceptions import (
    PullkinError,
    PullkinResponseError,
    PullkinStreamError,
)
from pullkin.models import AppCredentials
from pullkin.models.message import Message, NotificationData
from pullkin.proto.mcs_proto import (
    Close,
    DataMessageStanza,
    Extension,
    HeartbeatAck,
    HeartbeatPing,
    IqStanza,
    IqStanzaIqType,
    LoginRequest,
    LoginResponse,
    SelectiveAck,
    Setting,
    StreamAck,
    StreamErrorStanza,
)

logger.disable("pullkin")

T = TypeVar("T", bound=Callable[[Message | None, DataMessageStanza], Awaitable | None])


class Pullkin(PullkinCore):
    """Asynchronous client for receiving FCM/GCM push notifications over Google MCS.

    Manages independent persistent MCS TCP/TLS connections for one or more registered
    apps, supports both encrypted (`cryptography` / `http-ece`) and unencrypted payloads,
    automatically acknowledges messages and server pings, maintains heartbeats, and
    reconnects with exponential backoff.

    Typical lifecycle:
        1. Register (or load saved) credentials via [`register()`][pullkin.core.PullkinCore.register].
        2. Attach one or more apps via [`add_app()`][pullkin.Pullkin.add_app].
        3. Register handlers with [`on_notification()`][pullkin.Pullkin.on_notification],
           [`on_persistent_id()`][pullkin.Pullkin.on_persistent_id], and/or
           [`on_deleted_message()`][pullkin.Pullkin.on_deleted_message].
        4. Listen using [`run()`][pullkin.Pullkin.run], [`start()`][pullkin.Pullkin.start],
           or [`listen_coroutine()`][pullkin.Pullkin.listen_coroutine].
        5. Shut down gracefully with [`stop()`][pullkin.Pullkin.stop].
    """

    STREAM_ACK_INTERVAL = 10

    def __init__(
        self,
        heartbeat_interval: float | None = 300.0,
        heartbeat_ack_timeout: float | None = 30.0,
        reconnect: bool = True,
        reconnect_delay: float = 1.0,
        max_reconnect_delay: float = 60.0,
        max_reconnect_attempts: int | None = None,
        raise_handler_errors: bool = False,
    ):
        """Initialize the Pullkin MCS client.

        Args:
            heartbeat_interval: Interval in seconds between client `HeartbeatPing` packets.
                Set to `None` or `<= 0` to disable client-initiated heartbeats.
            heartbeat_ack_timeout: Maximum seconds to wait for a `HeartbeatAck` after
                sending a ping before triggering a reconnect. Set to `None` or `<= 0` to
                disable the ACK timeout check.
            reconnect: Whether active listener loops ([`run()`][pullkin.Pullkin.run] /
                [`start()`][pullkin.Pullkin.start]) should automatically reconnect on
                transient stream/connection errors.
            reconnect_delay: Initial delay in seconds before the first reconnect attempt.
            max_reconnect_delay: Upper bound in seconds for exponential reconnect backoff.
            max_reconnect_attempts: Maximum consecutive reconnect attempts per app before
                giving up and raising the underlying error. `None` retries indefinitely.
            raise_handler_errors: If `True`, exceptions raised by user notification
                callbacks propagate and fail the listener; if `False` (default), they are
                logged and isolated so the stream keeps running.
        """
        super().__init__()
        self.apps: dict[str, PullkinAppData] = {}

        self.on_notification_handlers: list = []
        self.on_persistent_id_handlers: list[
            Callable[[str, str], Awaitable | None]
        ] = []
        self.on_deleted_message_handlers: list[
            Callable[[str, DataMessageStanza], Awaitable | None]
        ] = []
        self.once: bool = True
        self._started: bool = False

        self.heartbeat_interval = heartbeat_interval
        self.heartbeat_ack_timeout = heartbeat_ack_timeout
        self.reconnect = reconnect
        self.reconnect_delay = reconnect_delay
        self.max_reconnect_delay = max_reconnect_delay
        self.max_reconnect_attempts = max_reconnect_attempts
        self.raise_handler_errors = raise_handler_errors

    def on_notification(
        self,
        handler_filter: Callable[
            [Message | None, DataMessageStanza], bool
        ] = lambda *a, **k: True,
    ) -> Callable[[T], T]:
        """
        Registers a new callback with a filter rule to trigger this callback.

        Args:
            handler_filter: A callable object that filters notifications.
                It takes two parameters: the message and the data message stanza.
                If the callable returns True, the callback will be triggered.

        Returns:
            A decorator that registers the callback.

        Example:
            ```python
            from pullkin import Pullkin, Message, DataMessageStanza
            pullkin = Pullkin()

            @pullkin.on_notification(lambda m, d: m.notification.title == "Moi koleni zamerzli")
            def on_zemfira(message: Message, data_message: DataMessageStanza):
                print(message.notification.body)

            @pullkin.on_notification(lambda m, d: m.priority == "normal")
            async def on_normal(message: Message, data_message: DataMessageStanza):
                print(f"#{data_message.id} @{data_message.sent}")
                print(message.notification)
                await asyncio.sleep(2)
                print("=-)")
            ```
        """

        def decorator(
            callback: T,
        ) -> T:
            self.on_notification_handlers.append(
                {"callback": callback, "filter": handler_filter}
            )
            return callback

        return decorator

    def on_persistent_id(
        self,
    ) -> Callable[
        [Callable[[str, str], Awaitable | None]],
        Callable[[str, str], Awaitable | None],
    ]:
        """Register a callback invoked whenever a new `persistent_id` is received.

        Use this decorator to persist received IDs (for example to a file or database)
        and pass them back to [`add_app()`][pullkin.Pullkin.add_app] on restart to prevent
        re-processing previously delivered messages. Supports both sync and async functions.

        Returns:
            Callable: A decorator accepting `(sender_id: str, persistent_id: str)`.

        Example:
            ```python
            @pullkin.on_persistent_id()
            async def save_id(sender_id: str, persistent_id: str):
                await db.save_persistent_id(sender_id, persistent_id)
            ```
        """

        def decorator(
            callback: Callable[[str, str], Awaitable | None],
        ) -> Callable[[str, str], Awaitable | None]:
            self.on_persistent_id_handlers.append(callback)
            return callback

        return decorator

    def on_deleted_message(
        self,
    ) -> Callable[
        [Callable[[str, DataMessageStanza], Awaitable | None]],
        Callable[[str, DataMessageStanza], Awaitable | None],
    ]:
        """Register a callback invoked when the server sends a `deleted_messages` stanza.

        Firebase emits `deleted_messages` when queued messages expire or are dropped
        before delivery. Supports both sync and async callbacks.

        Returns:
            Callable: A decorator accepting `(sender_id: str, data_message: DataMessageStanza)`.

        Example:
            ```python
            @pullkin.on_deleted_message()
            async def handle_deleted(sender_id: str, data_message: DataMessageStanza):
                print(f"Messages deleted for {sender_id}: {data_message.id}")
            ```
        """

        def decorator(
            callback: Callable[[str, DataMessageStanza], Awaitable | None],
        ) -> Callable[[str, DataMessageStanza], Awaitable | None]:
            self.on_deleted_message_handlers.append(callback)
            return callback

        return decorator

    @staticmethod
    def _unwrap_message_type(annotation: Any) -> type[Message] | None:
        if inspect.isclass(annotation) and issubclass(annotation, Message):
            return annotation
        origin = get_origin(annotation)
        if origin in (Union, types.UnionType):
            for arg in get_args(annotation):
                if inspect.isclass(arg) and issubclass(arg, Message):
                    return arg
        return None

    @classmethod
    def _extract_message_annotation(
        cls, callback: Callable[..., Any]
    ) -> type[Message] | None:
        try:
            hints = get_type_hints(callback)
        except Exception:
            hints = getattr(callback, "__annotations__", {})
        for field, annotation in hints.items():
            if field == "return":
                continue
            target_model = cls._unwrap_message_type(annotation)
            if target_model is not None:
                return target_model
        return None

    @classmethod
    async def _process_handler(
        cls, handler, message: Message | None, data_message: DataMessageStanza
    ) -> None:
        target_model = cls._extract_message_annotation(handler["callback"])
        if target_model is not None and message is not None:
            message = message.to_another_model(target_model)
        if inspect.iscoroutinefunction(handler["callback"]):
            await handler["callback"](message, data_message)
        else:
            handler["callback"](message, data_message)

    async def _run_on_notification_callbacks(
        self, message: Message | None, data_message: DataMessageStanza
    ) -> None:
        called = 0
        for handler in self.on_notification_handlers:
            try:
                matched = handler["filter"](message, data_message)
            except Exception:
                logger.exception("Error in notification handler filter:")
                continue
            if not matched:
                continue
            try:
                await self._process_handler(handler, message, data_message)
            except Exception:
                logger.exception("Error in notification handler:")
                if self.raise_handler_errors:
                    raise
            called += 1
            if self.once:
                break
        if not called:
            logger.debug("No one callback was called")

    async def _run_on_deleted_callbacks(
        self, sender_id: str, data_message: DataMessageStanza
    ) -> None:
        for callback in self.on_deleted_message_handlers:
            try:
                if inspect.iscoroutinefunction(callback):
                    await callback(sender_id, data_message)
                else:
                    callback(sender_id, data_message)
            except Exception:
                logger.exception("Error in deleted_message handler:")
                if self.raise_handler_errors:
                    raise

    async def __open_connection(self, sender_id: str) -> None:
        ssl_ctx = ssl.create_default_context()
        reader, writer = await asyncio.open_connection(
            self.PUSH_HOST, self.PUSH_PORT, ssl=ssl_ctx
        )
        self.apps[sender_id].reader = reader
        self.apps[sender_id].writer = writer

        logger.debug(
            f"Connected to SSL socket {self.PUSH_HOST}:{self.PUSH_PORT} with default"
            " ssl_context"
        )

    async def __read(self, sender_id: str, size: int) -> bytes:
        if size == 0:
            return b""
        buf = bytearray()
        reader = self.apps[sender_id].reader
        while len(buf) < size:
            chunk = await reader.read(size - len(buf))
            if not chunk:
                raise ConnectionResetError(
                    f"Connection closed by peer for sender_id={sender_id}"
                )
            buf.extend(chunk)
        return bytes(buf)

    async def __read_varint32(self, sender_id: str) -> int:
        res = 0
        shift = 0
        while True:
            (b,) = struct.unpack("B", await self.__read(sender_id, 1))
            res |= (b & 0x7F) << shift
            if (b & 0x80) == 0:
                break
            shift += 7
        return res

    async def __send(self, sender_id: str, packet, first: bool = False) -> None:
        app_data = self.apps[sender_id]
        async with app_data.write_lock:
            if app_data.writer is None:
                raise ConnectionResetError(f"Writer is closed for {sender_id}")
            logger.debug(f"Send #{(send_id := str(uuid.uuid4()))}")
            tag = self.PACKET_BY_TAG.index(type(packet))
            header = (
                bytearray([self.MCS_VERSION, tag]) if first else bytearray([tag])
            )
            logger.debug(f"Packet:\n'{packet}' #{send_id}")
            payload = packet.SerializeToString()
            buf = bytes(header) + self._encode_varint32(len(payload)) + payload
            logger.debug(f"HEX buffer:\n`{hexlify(buf)}` #{send_id}")
            app_data.out_stream_id += 1
            last_received = getattr(packet, "last_stream_id_received", 0)
            if last_received > app_data.last_stream_id_sent:
                app_data.last_stream_id_sent = last_received
            app_data.writer.write(buf)
            await app_data.writer.drain()

    async def __recv(
        self, sender_id: str, first: bool = False
    ) -> PullkinCore.packet_union | None:
        logger.debug(f"Receive #{(recv_id := str(uuid.uuid4()))}")
        if first:
            version, tag = struct.unpack("BB", await self.__read(sender_id, 2))
            logger.debug(f"Version {version}")
            if version < self.MCS_VERSION and version != 38:
                logger.error(f"Protocol version {version} unsupported")
                raise RuntimeError(f"Protocol version {version} unsupported")
        else:
            (tag,) = struct.unpack("B", await self.__read(sender_id, 1))
        tag_name = (
            self.PACKET_BY_TAG[tag] if tag < len(self.PACKET_BY_TAG) else "Unknown"
        )
        logger.debug(f"Tag {tag} ({tag_name}) #{recv_id}")
        size = await self.__read_varint32(sender_id)
        logger.debug(f"Size {size} #{recv_id}")
        if size < 0:
            return None
        buf = await self.__read(sender_id, size)
        logger.debug(f"HEX buffer:\n`{hexlify(buf)}` #{recv_id}")
        app_data = self.apps.get(sender_id)
        if app_data is not None:
            app_data.in_stream_id += 1
            app_data.heartbeat_ack_event.set()
        if tag >= len(self.PACKET_BY_TAG) or not isinstance(
            self.PACKET_BY_TAG[tag], type
        ):
            logger.warning(f"Unsupported MCS tag {tag} ({tag_name}), skipping")
            return None
        packet_class = self.PACKET_BY_TAG[tag]
        payload = packet_class()
        payload.parse(buf)
        logger.debug(f"Payload:\n`{payload}` #{recv_id}")
        return payload

    async def _send_heartbeat_ping(self, sender_id: str) -> None:
        app_data = self.apps[sender_id]
        ping = HeartbeatPing(stream_id=app_data.out_stream_id + 1)
        if app_data.in_stream_id > app_data.last_stream_id_sent:
            ping.last_stream_id_received = app_data.in_stream_id
        await self.__send(sender_id, ping)

    async def _send_heartbeat_ack(self, sender_id: str) -> None:
        app_data = self.apps[sender_id]
        ack = HeartbeatAck(stream_id=app_data.out_stream_id + 1)
        if app_data.in_stream_id > app_data.last_stream_id_sent:
            ack.last_stream_id_received = app_data.in_stream_id
        await self.__send(sender_id, ack)

    async def _send_stream_ack(self, sender_id: str) -> None:
        app_data = self.apps[sender_id]
        iq = IqStanza(
            type=IqStanzaIqType.SET,
            id="",
            extension=Extension(id=13, data=StreamAck().SerializeToString()),
            last_stream_id_received=app_data.in_stream_id,
        )
        await self.__send(sender_id, iq)
        app_data.unacked_messages = 0

    async def _handle_control_packet(self, sender_id: str, packet: Any) -> None:
        if isinstance(packet, HeartbeatPing):
            await self._send_heartbeat_ack(sender_id)
        elif isinstance(packet, HeartbeatAck):
            logger.debug(f"HeartbeatAck received for {sender_id}")
        elif isinstance(packet, IqStanza):
            ext_id = packet.extension.id if betterproto.serialized_on_wire(packet.extension) else None
            if ext_id == 12 and packet.extension.data:
                ack = SelectiveAck().parse(packet.extension.data)
                logger.debug(f"SelectiveAck for {sender_id}: {ack.id}")
            else:
                logger.debug(f"IqStanza received for {sender_id}: ext={ext_id}")
        elif isinstance(packet, Close):
            raise PullkinStreamError(f"MCS stream closed by server for {sender_id}")
        elif isinstance(packet, StreamErrorStanza):
            raise PullkinStreamError(
                f"MCS stream error for {sender_id}: {packet.type} ({packet.text})"
            )
        else:
            logger.warning(f"Unhandled MCS packet {type(packet)=}: {packet.to_dict()}")

    async def _record_persistent_id(
        self, sender_id: str, persistent_id: str
    ) -> bool:
        if not persistent_id:
            return False
        app_data = self.apps[sender_id]
        if persistent_id in app_data.persistent_ids:
            logger.debug(f"Skipping duplicate persistent_id {persistent_id}")
            return True
        app_data.persistent_ids.add(persistent_id)
        for callback in self.on_persistent_id_handlers:
            if inspect.iscoroutinefunction(callback):
                await callback(sender_id, persistent_id)
            else:
                callback(sender_id, persistent_id)
        return False

    async def _maybe_ack_data_message(
        self, sender_id: str, packet: DataMessageStanza
    ) -> None:
        app_data = self.apps.get(sender_id)
        if app_data is None or not app_data.is_started:
            return
        app_data.unacked_messages += 1
        if packet.immediate_ack or app_data.unacked_messages >= self.STREAM_ACK_INTERVAL:
            await self._send_stream_ack(sender_id)

    @staticmethod
    def _try_parse_json_dict(raw_data: bytes) -> dict[str, Any] | None:
        if not raw_data:
            return None
        try:
            decoded = json.loads(raw_data.decode("utf-8"))
            return decoded if isinstance(decoded, dict) else None
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None

    def _parse_unencrypted_message(
        self, sender_id: str, p: DataMessageStanza
    ) -> Message:
        json_dict = self._try_parse_json_dict(p.raw_data)
        if json_dict is not None:
            return Message[NotificationData].model_validate(json_dict)

        notification_data: dict[str, Any] = {}
        custom_data: dict[str, Any] = {}
        for item in p.app_data:
            if item.key.startswith("gcm.notification."):
                sub_key = item.key.removeprefix("gcm.notification.")
                if sub_key != "e":
                    notification_data[sub_key] = item.value
            elif not item.key.startswith(("gcm.", "google.")):
                custom_data[item.key] = item.value

        payload: dict[str, Any] = {"from": p.from_ or sender_id}
        if p.id:
            payload["fcmMessageId"] = p.id
        if custom_data:
            payload["data"] = custom_data
        if notification_data:
            payload["notification"] = notification_data
        return Message[NotificationData].model_validate(payload)

    def _decrypt_message(
        self, sender_id: str, p: DataMessageStanza, crypto_key: str, salt: str
    ) -> Message:
        app_data = self.apps.get(sender_id) or self.apps.get(p.from_)
        credentials = app_data.credentials if app_data else None
        if credentials is None or credentials.keys is None:
            raise PullkinError(
                f"Cannot decrypt message for sender_id={sender_id}: keys are missing"
            )
        crypto_key_bytes = self._decode_b64url(crypto_key.removeprefix("dh="))
        salt_bytes = self._decode_b64url(salt.removeprefix("salt="))
        der_data = self._decode_b64url(credentials.keys.private)
        secret = self._decode_b64url(credentials.keys.secret)
        privkey = serialization.load_der_private_key(
            der_data, password=None, backend=default_backend()
        )
        decrypted = http_ece.decrypt(
            p.raw_data,  # noqa
            salt=salt_bytes,  # noqa
            private_key=privkey,  # noqa
            dh=crypto_key_bytes,  # noqa
            version="aesgcm",
            auth_secret=secret,  # noqa
        )
        data: dict[str, Any] = json.loads(decrypted.decode("utf-8"))
        return Message[NotificationData].model_validate(data)

    async def __listen_once(self, sender_id: str) -> Message | None:
        p = await self.__recv(sender_id)
        if p is None:
            return None
        if not isinstance(p, DataMessageStanza):
            await self._handle_control_packet(sender_id, p)
            return None
        if await self._record_persistent_id(sender_id, p.persistent_id):
            await self._maybe_ack_data_message(sender_id, p)
            return None
        if self._is_deleted_message(p):
            await self._run_on_deleted_callbacks(sender_id, p)
            await self._maybe_ack_data_message(sender_id, p)
            return None

        crypto_key = self._app_data_by_key(p, "crypto-key", False)
        salt = self._app_data_by_key(p, "encryption", False)
        logger.debug(f"crypto-key: {crypto_key}, salt: {salt}")
        if salt and crypto_key:
            message = self._decrypt_message(sender_id, p, crypto_key, salt)
        else:
            message = self._parse_unencrypted_message(sender_id, p)
        await self._run_on_notification_callbacks(message, p)
        await self._maybe_ack_data_message(sender_id, p)
        return message

    async def _listen_start(
        self,
        sender_id: int | str | None = None,
        credentials: AppCredentials | None = None,
        persistent_ids: set[str] | None = None,
    ) -> None:
        """
        Connect "device" to "app" cloud messages.
        After this method, messages will be delivered to this app.

        Args:
            sender_id:
            credentials:
            persistent_ids:

        Returns:

        """
        app_data = self.apps[sender_id]
        app_data.in_stream_id = 0
        app_data.out_stream_id = 0
        app_data.last_stream_id_sent = 0
        app_data.unacked_messages = 0
        app_data.heartbeat_ack_event.clear()

        if not (app_data.reader or app_data.writer):
            await self.__open_connection(sender_id)

        await self.gcm_check_in(credentials.gcm)
        req = LoginRequest()
        req.adaptive_heartbeat = False
        req.auth_service = 2
        req.auth_token = credentials.gcm.security_token
        req.id = "fcm-23.1.1"
        req.domain = "mcs.android.com"
        req.device_id = f"android-{credentials.gcm.android_id}"
        req.network_type = 1
        req.resource = credentials.gcm.android_id
        req.user = credentials.gcm.android_id
        req.use_rmq2 = True
        req.setting.append(Setting(name="new_vc", value="1"))
        req.received_persistent_id.extend(persistent_ids or ())
        try:
            await self.__send(sender_id, packet=req, first=True)
            login_resp = await self.__recv(sender_id, first=True)
        except:  # noqa
            logger.exception("Error during send login request")
            raise

        if isinstance(login_resp, LoginResponse):
            if betterproto.serialized_on_wire(login_resp.error) and (
                login_resp.error.code != 0
                or login_resp.error.message
                or login_resp.error.type
            ):
                raise PullkinResponseError(
                    f"MCS login failed ({login_resp.error.code}): "
                    f"{login_resp.error.type} {login_resp.error.message}"
                )
            if (
                betterproto.serialized_on_wire(login_resp.heartbeat_config)
                and login_resp.heartbeat_config.interval_ms > 0
            ):
                app_data.heartbeat_interval = (
                    login_resp.heartbeat_config.interval_ms / 1000
                )
        app_data.is_started = True

    async def __listen_coroutine(
        self, sender_id: str
    ) -> AsyncGenerator[Message | None, None]:
        while True:
            yield await self.__listen_once(sender_id)
            app_data = self.apps.get(sender_id)
            if app_data is None or not app_data.is_started:
                return

    def _schedule_listen_tasks(self, pending: dict[asyncio.Task, str]) -> None:
        active_sids = set(pending.values())
        for sid, app in list(self.apps.items()):
            if app.is_started and sid not in active_sids:
                task = asyncio.create_task(self.__listen_once(sid))
                pending[task] = sid

    async def __listen_all_coroutine(self) -> AsyncGenerator[Message | None, None]:
        pending: dict[asyncio.Task, str] = {}
        try:
            while self.apps:
                self._schedule_listen_tasks(pending)
                if not pending:
                    return
                done, _ = await asyncio.wait(
                    pending.keys(), return_when=asyncio.FIRST_COMPLETED
                )
                for task in done:
                    pending.pop(task)
                    yield task.result()
        finally:
            for task in pending:
                if not task.done():
                    task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)

    async def listen_coroutine(
        self,
        sender_id: int | str | None = None,
    ) -> AsyncGenerator[Message | None, None]:
        """Create an async generator that yields incoming push notifications.

        Each `await coroutine.asend(None)` reads from the MCS stream and either returns
        a parsed [`Message`][pullkin.models.Message] (and dispatches registered
        `@on_notification` handlers) or yields `None` when a control/duplicate packet
        was handled. Call `await coroutine.aclose()` when finished.

        Args:
            sender_id: Sender ID of a registered app to listen to. If `None`, listens
                to all apps added via [`add_app()`][pullkin.Pullkin.add_app].

        Returns:
            AsyncGenerator[Message | None, None]: Generator yielding a parsed `Message`
                or `None` for non-notification/duplicate frames.

        Raises:
            ValueError: If `sender_id` was not added via `add_app()`, or if `sender_id`
                is `None` and no apps have been added yet.

        Example:
            ```python
            coroutine = await pullkin.listen_coroutine()
            try:
                while True:
                    message = await coroutine.asend(None)
                    if message is not None:
                        print(message)
            finally:
                await coroutine.aclose()
            ```
        """
        if sender_id is not None:
            normalized = self._normalize_sender_id(sender_id)
            if normalized not in self.apps:
                raise ValueError(f"App {normalized} is not registered")
            return self.__listen_coroutine(normalized)
        if not self.apps:
            raise ValueError("No apps registered; call add_app() first")
        if len(self.apps) == 1:
            return self.__listen_coroutine(next(iter(self.apps)))
        return self.__listen_all_coroutine()

    async def _stop_heartbeat(
        self, sender_id: str, app_data: PullkinAppData | None = None
    ) -> None:
        app_data = app_data or self.apps.get(sender_id)
        if app_data is None:
            return
        task = app_data.heartbeat_task
        app_data.heartbeat_task = None
        if task and task is not asyncio.current_task() and not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    def _start_heartbeat(self, sender_id: str) -> None:
        app_data = self.apps.get(sender_id)
        if app_data is None:
            return
        interval = app_data.heartbeat_interval or self.heartbeat_interval
        if not interval or interval <= 0:
            return
        if app_data.heartbeat_task is None or app_data.heartbeat_task.done():
            app_data.heartbeat_task = asyncio.create_task(
                self._heartbeat_loop(sender_id, interval)
            )

    async def _heartbeat_loop(self, sender_id: str, interval: float) -> None:
        try:
            while (
                (app_data := self.apps.get(sender_id))
                and app_data.is_started
                and app_data.writer
            ):
                await asyncio.sleep(interval)
                app_data = self.apps.get(sender_id)
                if not (app_data and app_data.is_started and app_data.writer):
                    break
                app_data.heartbeat_ack_event.clear()
                await self._send_heartbeat_ping(sender_id)
                if self.heartbeat_ack_timeout:
                    await asyncio.wait_for(
                        app_data.heartbeat_ack_event.wait(),
                        timeout=self.heartbeat_ack_timeout,
                    )
        except asyncio.CancelledError:
            return
        except (asyncio.TimeoutError, ConnectionError, OSError, ssl.SSLError) as err:
            logger.warning(f"Heartbeat failed for {sender_id}: {err}")
            app_data = self.apps.get(sender_id)
            if app_data and app_data.writer:
                app_data.writer.close()

    async def _consume_stream(
        self, sender_id: str, timer: int | float, on_packet: Callable[[], None]
    ) -> bool:
        coroutine = self.__listen_coroutine(sender_id)
        try:
            while (
                (app_data := self.apps.get(sender_id))
                and app_data.is_started
                and app_data.reader
                and app_data.writer
            ):
                await coroutine.asend(None)
                on_packet()
                if timer:
                    await asyncio.sleep(timer)
            return True
        except StopAsyncIteration:
            return True
        finally:
            await coroutine.aclose()

    async def _handle_reconnect_error(
        self, sender_id: str, attempt: int, err: Exception
    ) -> int:
        await self._close_socket(sender_id)
        if sender_id not in self.apps:
            raise asyncio.CancelledError from err
        if not self.reconnect:
            await self._close_app(sender_id)
            raise err
        next_attempt = attempt + 1
        if (
            self.max_reconnect_attempts is not None
            and next_attempt > self.max_reconnect_attempts
        ):
            await self._close_app(sender_id)
            raise err
        delay = min(
            self.reconnect_delay * (2 ** (next_attempt - 1)),
            self.max_reconnect_delay,
        )
        logger.warning(
            f"Connection lost for {sender_id} ({err}), "
            f"reconnecting in {delay}s (attempt {next_attempt})"
        )
        await asyncio.sleep(delay)
        return next_attempt

    async def _run_listener(
        self,
        sender_id: str,
        timer: int | float = 0,
    ) -> None:
        attempt = 0

        def reset_attempt() -> None:
            nonlocal attempt
            attempt = 0

        while self.apps.get(sender_id) is not None:
            try:
                app_data = self.apps[sender_id]
                if not (app_data.is_started and app_data.reader and app_data.writer):
                    await self._listen_start(
                        sender_id, app_data.credentials, app_data.persistent_ids
                    )
                self._start_heartbeat(sender_id)
                if await self._consume_stream(sender_id, timer, reset_attempt):
                    return
            except asyncio.CancelledError:
                if sender_id in self.apps:
                    await self._close_app(sender_id)
                return
            except (
                ConnectionError,
                OSError,
                ssl.SSLError,
                PullkinStreamError,
                asyncio.TimeoutError,
            ) as err:
                await self._stop_heartbeat(sender_id)
                attempt = await self._handle_reconnect_error(sender_id, attempt, err)
            except:  # noqa: E722
                logger.exception("Error while listen:")
                await self._close_app(sender_id)
                raise
            finally:
                await self._stop_heartbeat(sender_id)

    async def add_app(
        self,
        sender_id: str | int,
        credentials: AppCredentials,
        persistent_ids: set[str] | None = None,
        timeout: float | None = 10,
    ) -> None:
        """Attach an app, connect to Google MCS, and perform login handshake.

        Performs a GCM check-in (using existing credentials), opens a TLS socket to
        `mtalk.google.com:5228`, and sends an MCS `LoginRequest` with the known
        `persistent_ids` so previously received messages are skipped.

        Args:
            sender_id: Sender ID of the app (normalized to `str`).
            credentials: Credentials previously obtained via
                [`register()`][pullkin.core.PullkinCore.register].
            persistent_ids: Set of already-processed `persistent_id` strings for
                deduplication across restarts. Defaults to an empty set.
            timeout: Connection and login timeout in seconds. Defaults to `10`.

        Raises:
            ValueError: If `credentials` is `None` and cannot be resolved from
                already-attached apps.
            asyncio.TimeoutError: If connection or login exceeds `timeout`.
            PullkinStreamError: If the server rejects login or closes the stream.
        """
        sender_id = self._normalize_sender_id(sender_id)
        credentials = self._get_or_validate_credentials(sender_id, credentials)
        if credentials is None:
            raise ValueError("Credentials cannot be None when attaching a new app")
        persistent_ids = self._normalize_persistent_ids(persistent_ids)

        self._setup_app_data(sender_id, credentials, persistent_ids)

        try:
            await asyncio.wait_for(
                self._listen_start(sender_id, credentials, persistent_ids),
                timeout=timeout,
            )
        except asyncio.TimeoutError:
            logger.error(f"Timeout subscribe device to app {timeout}s")
            await self._close_app(sender_id)
            raise
        except asyncio.CancelledError:
            await self._close_app(sender_id)
            raise
        except:  # noqa: E722
            logger.exception("Wait start error:")
            await self._close_app(sender_id)
            raise

    @staticmethod
    def _decode_b64url(value: str) -> bytes:
        raw = value.encode("ascii")
        return urlsafe_b64decode(raw + b"=" * (-len(raw) % 4))

    @staticmethod
    def _normalize_sender_id(sender_id: str | int) -> str:
        return str(sender_id)

    @staticmethod
    def _normalize_persistent_ids(persistent_ids: set[str] | None) -> set[str]:
        return set(persistent_ids) if persistent_ids else set()

    def _get_or_validate_credentials(
        self, sender_id: str, credentials: AppCredentials | None
    ) -> AppCredentials | None:
        if credentials is None:
            if sender_id in self.apps:
                return self.apps[sender_id].credentials
            elif len(self.apps) == 1:
                return self.apps.get(list(self.apps.keys())[0]).credentials
        return credentials

    def _setup_app_data(
        self, sender_id: str, credentials: AppCredentials, persistent_ids: set[str]
    ) -> None:
        if sender_id not in self.apps:
            self.apps[sender_id] = PullkinAppData(
                credentials=credentials,
                persistent_ids=persistent_ids,
                is_started=False,
                reader=None,
                writer=None,
                listener=None,
            )
        else:
            self.apps[sender_id].credentials = credentials
            self.apps[sender_id].persistent_ids = persistent_ids

    async def start(
        self,
        sender_ids: list[str | int] | None = None,
        timer: int | float = 0,
    ) -> list[asyncio.Task]:
        """
        Starts background listener tasks without blocking.

        Args:
            sender_ids: A list of sender IDs to listen for notifications from.
                If `None`, all registered via `add_app()` sender IDs will be listened to.
            timer: Optional delay in seconds between receive iterations.
                Defaults to 0.

        Returns:
            list[asyncio.Task]: Started or active listener tasks.
        """
        target_ids = (
            {self._normalize_sender_id(sid) for sid in sender_ids}
            if sender_ids is not None
            else None
        )
        tasks: list[asyncio.Task] = []
        for sender_id, app_data in self.apps.items():
            if target_ids is None or sender_id in target_ids:
                if app_data.listener is None or app_data.listener.done():
                    app_data.listener = asyncio.create_task(
                        self._run_listener(sender_id, timer)
                    )
                tasks.append(app_data.listener)
        return tasks

    async def run(
        self,
        sender_ids: list[str | int] | None = None,
        timer: int | float = 0,
    ) -> None:
        """Run listener loops for attached apps until stopped or cancelled.

        Starts background listeners via [`start()`][pullkin.Pullkin.start] and awaits
        them with `asyncio.gather()`. If the awaiting task is cancelled, calls
        [`stop()`][pullkin.Pullkin.stop] before re-raising `CancelledError`.

        Args:
            sender_ids: Specific sender IDs to listen to. If `None`, listens to all
                apps added via [`add_app()`][pullkin.Pullkin.add_app].
            timer: Optional pause in seconds between receive iterations. Defaults to `0`.
        """
        tasks = await self.start(sender_ids=sender_ids, timer=timer)
        if not tasks:
            return
        try:
            await asyncio.gather(*tasks)
        except asyncio.CancelledError:
            await self.stop()
            raise

    async def _close_socket(
        self, sender_id: str, app_data: PullkinAppData | None = None
    ) -> None:
        app_data = app_data or self.apps.get(sender_id)
        if app_data is None:
            return
        app_data.is_started = False
        if app_data.writer:
            try:
                app_data.writer.close()
                try:
                    await asyncio.wait_for(app_data.writer.wait_closed(), 5)
                except asyncio.TimeoutError:  # noqa
                    ...  # noqa
            except (
                ConnectionResetError,
                ssl.SSLError,
            ):
                pass
            except:  # noqa: E722
                logger.exception("Error during close Pullkin:")
                raise
            finally:
                app_data.writer = None
                app_data.reader = None

    async def _close_app(self, sender_id: str) -> None:
        app_data = self.apps.pop(sender_id, None)
        if app_data is None:
            return

        listener = app_data.listener
        app_data.listener = None
        app_data.is_started = False
        current_task = asyncio.current_task()

        if listener and listener is not current_task and not listener.done():
            listener.cancel()
            try:
                await listener
            except asyncio.CancelledError:
                pass

        await self._stop_heartbeat(sender_id, app_data=app_data)
        await self._close_socket(sender_id, app_data=app_data)

    async def stop(self, sender_id: str | int | None = None) -> None:
        """
        Closes the connection for the specified sender ID or all sender IDs if `None` is provided.

        Args:
            sender_id (str | int | None): The sender ID to close the connection for. `None` for all.

        Returns:
            None

        """
        if sender_id is None:
            for sid in list(self.apps.keys()):
                await self._close_app(sid)
        else:
            await self._close_app(self._normalize_sender_id(sender_id))

        if len(self.apps) == 0:
            await self.close()
