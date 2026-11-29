from __future__ import annotations

import asyncio
import json
from typing import Optional
from unittest.mock import AsyncMock

import pytest

from pullkin import Pullkin
from pullkin.core import PullkinCore
from pullkin.exceptions import PullkinError
from pullkin.models import AppCredentials, AppCredentialsGcm, Message, NotificationData
from pullkin.proto.mcs_proto import DataMessageStanza, LoginResponse, Setting


class CustomNotification(NotificationData):
    title: str
    body: str


class CustomMessage(Message[CustomNotification]):
    pass


class _FakeStreamWriter:
    def __init__(self, reader: asyncio.StreamReader | None = None):
        self.buffer = bytearray()
        self.closed = False
        self.reader = reader

    def write(self, data: bytes) -> None:
        self.buffer.extend(data)

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True
        if self.reader is not None:
            self.reader.feed_eof()

    async def wait_closed(self) -> None:
        return None


def _make_creds_without_keys() -> AppCredentials:
    return AppCredentials(
        gcm=AppCredentialsGcm(
            token="gcm-token",
            app_id="1:797293934120:android:abc",
            android_id="123456789",
            security_token="987654321",
        ),
        keys=None,
    )


def _build_mcs_frame(packet, *, include_version: bool = False) -> bytes:
    tag = PullkinCore.PACKET_BY_TAG.index(type(packet))
    payload = packet.SerializeToString()
    header = bytes([PullkinCore.MCS_VERSION, tag]) if include_version else bytes([tag])
    return header + PullkinCore._encode_varint32(len(payload)) + payload


@pytest.mark.asyncio
async def test_unencrypted_gcm_app_data_parsed_to_message(monkeypatch):
    client = Pullkin(heartbeat_interval=None, reconnect=False)
    creds = _make_creds_without_keys()
    reader = asyncio.StreamReader()
    writer = _FakeStreamWriter(reader)

    async def fake_open(sender_id: str) -> None:
        client.apps[sender_id].reader = reader
        client.apps[sender_id].writer = writer

    monkeypatch.setattr(client, "_Pullkin__open_connection", fake_open)
    monkeypatch.setattr(client, "gcm_check_in", AsyncMock())

    reader.feed_data(
        _build_mcs_frame(LoginResponse(id="fcm-23.1.1"), include_version=True)
    )
    stanza = DataMessageStanza(
        id="97D9C5C4",
        from_="797293934120",
        category="org.chromium.linux",
        persistent_id="0:1729020195",
        app_data=[
            Setting(name="gcm.notification.e", value="1"),
            Setting(name="google.c.a.e", value="1"),
            Setting(name="google.c.sender.id", value="797293934120"),
            Setting(name="gcm.notification.title", value="Header"),
            Setting(name="gcm.notification.body", value="Body"),
            Setting(name="hello", value="world"),
        ],
    )
    reader.feed_data(_build_mcs_frame(stanza))
    await client.add_app("797293934120", creds)

    received: list[Message] = []

    @client.on_notification()
    async def on_msg(message: Message, data_message: DataMessageStanza):
        received.append(message)
        await client.stop()

    await asyncio.wait_for(client.run(), timeout=2)

    assert len(received) == 1
    msg = received[0]
    assert msg.sender_id == "797293934120"
    assert msg.fcm_message_id == "97D9C5C4"
    assert msg.notification.title == "Header"
    assert msg.notification.body == "Body"
    assert msg.data == {"hello": "world"}


@pytest.mark.asyncio
async def test_unencrypted_raw_json_and_missing_keys_error(monkeypatch):
    client = Pullkin(heartbeat_interval=None, reconnect=False)
    creds = _make_creds_without_keys()
    reader = asyncio.StreamReader()
    writer = _FakeStreamWriter(reader)

    async def fake_open(sender_id: str) -> None:
        client.apps[sender_id].reader = reader
        client.apps[sender_id].writer = writer

    monkeypatch.setattr(client, "_Pullkin__open_connection", fake_open)
    monkeypatch.setattr(client, "gcm_check_in", AsyncMock())

    reader.feed_data(
        _build_mcs_frame(LoginResponse(id="fcm-23.1.1"), include_version=True)
    )
    raw_json_stanza = DataMessageStanza(
        from_="100",
        category="cat",
        raw_data=json.dumps(
            {"from": "100", "notification": {"title": "Raw", "body": "Json"}}
        ).encode("utf-8"),
    )
    reader.feed_data(_build_mcs_frame(raw_json_stanza))
    await client.add_app("100", creds)

    coro = await client.listen_coroutine("100")
    msg = await coro.asend(None)
    assert msg is not None
    assert msg.notification.title == "Raw"
    assert msg.notification.body == "Json"

    # Encrypted stanza without keys raises PullkinError instead of AttributeError
    encrypted_stanza = DataMessageStanza(
        from_="other-sender",
        category="cat",
        raw_data=b"cipher",
        app_data=[
            Setting(name="crypto-key", value="dh=AAAA"),
            Setting(name="encryption", value="salt=AAAA"),
        ],
    )
    reader.feed_data(_build_mcs_frame(encrypted_stanza))
    with pytest.raises(PullkinError, match="keys are missing"):
        await coro.asend(None)
    await coro.aclose()


@pytest.mark.asyncio
async def test_deleted_message_callback_and_union_type_annotations(monkeypatch):
    client = Pullkin(heartbeat_interval=None, reconnect=False)
    creds = _make_creds_without_keys()
    reader = asyncio.StreamReader()
    writer = _FakeStreamWriter(reader)

    async def fake_open(sender_id: str) -> None:
        client.apps[sender_id].reader = reader
        client.apps[sender_id].writer = writer

    monkeypatch.setattr(client, "_Pullkin__open_connection", fake_open)
    monkeypatch.setattr(client, "gcm_check_in", AsyncMock())

    reader.feed_data(
        _build_mcs_frame(LoginResponse(id="fcm-23.1.1"), include_version=True)
    )
    deleted_stanza = DataMessageStanza(
        from_="100",
        category="cat",
        persistent_id="del-1",
        app_data=[Setting(name="message_type", value="deleted_messages")],
    )
    normal_stanza = DataMessageStanza(
        from_="100",
        category="cat",
        persistent_id="msg-1",
        app_data=[
            Setting(name="gcm.notification.title", value="Hi"),
            Setting(name="gcm.notification.body", value="There"),
        ],
    )
    reader.feed_data(_build_mcs_frame(deleted_stanza))
    reader.feed_data(_build_mcs_frame(normal_stanza))
    await client.add_app("100", creds)

    deleted_events: list[tuple[str, str]] = []
    received_models: list[Message] = []

    @client.on_deleted_message()
    async def on_deleted(sid: str, data_message: DataMessageStanza):
        deleted_events.append((sid, data_message.persistent_id))

    @client.on_notification(lambda m, d: m.nonexistent_attr == "boom")
    async def broken_filter_handler(
        message: Optional[CustomMessage], data_message: DataMessageStanza
    ):
        raise AssertionError("Should not be called")

    @client.on_notification()
    async def valid_handler(
        message: CustomMessage | None, data_message: DataMessageStanza
    ):
        received_models.append(message)
        await client.stop()

    await asyncio.wait_for(client.run(), timeout=2)

    assert deleted_events == [("100", "del-1")]
    assert len(received_models) == 1
    assert isinstance(received_models[0], CustomMessage)
    assert received_models[0].notification.title == "Hi"


@pytest.mark.asyncio
async def test_handler_error_isolation_flag(monkeypatch):
    client_safe = Pullkin(raise_handler_errors=False)
    client_strict = Pullkin(raise_handler_errors=True)

    @client_safe.on_notification()
    async def fail_safe(message: Message, data_message: DataMessageStanza):
        raise ValueError("handler boom")

    @client_strict.on_notification()
    async def fail_strict(message: Message, data_message: DataMessageStanza):
        raise ValueError("handler boom")

    msg = Message[NotificationData].model_validate({"from": "100"})
    stanza = DataMessageStanza(from_="100", category="cat")

    await client_safe._run_on_notification_callbacks(msg, stanza)
    with pytest.raises(ValueError, match="handler boom"):
        await client_strict._run_on_notification_callbacks(msg, stanza)


@pytest.mark.asyncio
async def test_listen_coroutine_none_single_and_multi_app(monkeypatch):
    client = Pullkin()
    with pytest.raises(ValueError, match="No apps registered"):
        await client.listen_coroutine()

    creds = _make_creds_without_keys()
    readers = {"101": asyncio.StreamReader(), "102": asyncio.StreamReader()}
    writers = {
        "101": _FakeStreamWriter(readers["101"]),
        "102": _FakeStreamWriter(readers["102"]),
    }

    async def fake_open(sender_id: str) -> None:
        client.apps[sender_id].reader = readers[sender_id]
        client.apps[sender_id].writer = writers[sender_id]

    monkeypatch.setattr(client, "_Pullkin__open_connection", fake_open)
    monkeypatch.setattr(client, "gcm_check_in", AsyncMock())

    for sid in ("101", "102"):
        readers[sid].feed_data(
            _build_mcs_frame(LoginResponse(id="fcm-23.1.1"), include_version=True)
        )
        await client.add_app(sid, creds)

    coro = await client.listen_coroutine(None)
    readers["102"].feed_data(
        _build_mcs_frame(
            DataMessageStanza(
                from_="102",
                category="cat",
                app_data=[Setting(name="gcm.notification.title", value="From102")],
            )
        )
    )
    msg1 = await asyncio.wait_for(coro.asend(None), timeout=1)
    assert msg1 is not None
    assert msg1.sender_id == "102"
    assert msg1.notification.title == "From102"

    readers["101"].feed_data(
        _build_mcs_frame(
            DataMessageStanza(
                from_="101",
                category="cat",
                app_data=[Setting(name="gcm.notification.title", value="From101")],
            )
        )
    )
    msg2 = await asyncio.wait_for(coro.asend(None), timeout=1)
    assert msg2 is not None
    assert msg2.sender_id == "101"
    assert msg2.notification.title == "From101"

    await coro.aclose()
    await client.stop()
