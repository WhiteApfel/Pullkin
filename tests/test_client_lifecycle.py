import asyncio
import base64
import json
import os
from unittest.mock import AsyncMock

import cryptography.hazmat.primitives.serialization as serialization
import http_ece
import pytest
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import ec

from pullkin import Pullkin
from pullkin.core import PullkinCore
from pullkin.models import (
    AppCredentials,
    AppCredentialsGcm,
    AppCredentialsKeys,
    Message,
    NotificationData,
)
from pullkin.proto.mcs_proto import DataMessageStanza, LoginResponse, Setting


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


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _generate_credentials() -> tuple[AppCredentials, bytes]:
    private_key = ec.generate_private_key(ec.SECP256R1(), default_backend())
    raw_public = private_key.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    raw_private = private_key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    keys = AppCredentialsKeys(
        public=_b64url(raw_public),
        private=_b64url(raw_private),
        secret=_b64url(os.urandom(16)),
    )
    creds = AppCredentials(
        gcm=AppCredentialsGcm(
            token="gcm-token",
            app_id="1:100:android:abc",
            android_id="123456789",
            security_token="987654321",
        ),
        keys=keys,
    )
    return creds, raw_public


def _build_mcs_frame(packet, *, include_version: bool = False) -> bytes:
    tag = PullkinCore.PACKET_BY_TAG.index(type(packet))
    payload = packet.SerializeToString()
    header = bytes([PullkinCore.MCS_VERSION, tag]) if include_version else bytes([tag])
    return header + PullkinCore._encode_varint32(len(payload)) + payload


def _encrypt_notification(
    creds: AppCredentials, sender_id: str, payload: dict
) -> DataMessageStanza:
    salt = os.urandom(16)
    ephemeral_priv = ec.generate_private_key(ec.SECP256R1(), default_backend())
    ephemeral_pub_bytes = ephemeral_priv.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    receiver_pub_bytes = base64.urlsafe_b64decode(creds.keys.public + "========")
    receiver_pub = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(), receiver_pub_bytes
    )
    auth_secret = base64.urlsafe_b64decode(creds.keys.secret + "========")

    ciphertext = http_ece.encrypt(
        json.dumps(payload).encode("utf-8"),
        salt=salt,
        private_key=ephemeral_priv,
        dh=receiver_pub,
        auth_secret=auth_secret,
        version="aesgcm",
    )

    return DataMessageStanza(
        from_=sender_id,
        to=sender_id,
        category="com.example.app",
        persistent_id="persist-1",
        raw_data=ciphertext,
        app_data=[
            Setting(name="crypto-key", value=f"dh={_b64url(ephemeral_pub_bytes)}"),
            Setting(name="encryption", value=f"salt={_b64url(salt)}"),
        ],
    )


@pytest.mark.asyncio
async def test_on_notification_registers_and_preserves_metadata():
    client = Pullkin()
    received = []

    @client.on_notification(lambda m, d: m is not None and m.priority == "high")
    async def handle_high(message: Message, data_message: DataMessageStanza):
        received.append(("high", message, data_message))

    @client.on_notification()
    def handle_any(message: Message, data_message: DataMessageStanza):
        received.append(("any", message, data_message))

    assert len(client.on_notification_handlers) == 2
    assert handle_high.__name__ == "handle_high"
    assert handle_any.__name__ == "handle_any"

    msg_normal = Message[NotificationData].model_validate(
        {"priority": "normal", "notification": {"title": "T", "body": "B"}}
    )
    stanza = DataMessageStanza(from_="100", category="cat")

    await client._run_on_notification_callbacks(msg_normal, stanza)
    assert len(received) == 1
    assert received[0][0] == "any"

    client.once = False
    msg_high = Message[NotificationData].model_validate(
        {"priority": "high", "notification": {"title": "T2", "body": "B2"}}
    )
    await client._run_on_notification_callbacks(msg_high, stanza)
    assert len(received) == 3
    assert received[1][0] == "high"
    assert received[2][0] == "any"


@pytest.mark.asyncio
async def test_add_app_validates_credentials_and_cleans_up_on_failure(monkeypatch):
    client = Pullkin()

    with pytest.raises(ValueError):
        await client.add_app("100", None)  # type: ignore[arg-type]
    assert client.apps == {}

    creds, _ = _generate_credentials()

    async def slow_listen_start(*args, **kwargs):
        await asyncio.sleep(1)

    monkeypatch.setattr(client, "_listen_start", slow_listen_start)
    with pytest.raises(asyncio.TimeoutError):
        await client.add_app("100", creds, timeout=0.05)
    assert "100" not in client.apps

    async def failing_listen_start(sender_id, *args, **kwargs):
        client.apps[sender_id].reader = asyncio.StreamReader()
        client.apps[sender_id].writer = _FakeStreamWriter()
        raise ConnectionError("network down")

    monkeypatch.setattr(client, "_listen_start", failing_listen_start)
    with pytest.raises(ConnectionError, match="network down"):
        await client.add_app("100", creds, timeout=1)
    assert "100" not in client.apps


@pytest.mark.asyncio
async def test_stop_when_no_apps_and_repeated_stop():
    client = Pullkin()
    await client.stop()
    await client.stop("non-existent")
    assert client.apps == {}


@pytest.mark.asyncio
async def test_run_blocks_receives_encrypted_push_and_stops_from_handler(monkeypatch):
    client = Pullkin()
    creds, _ = _generate_credentials()
    reader = asyncio.StreamReader()
    writer = _FakeStreamWriter()

    async def fake_open_connection(sender_id: str) -> None:
        client.apps[sender_id].reader = reader
        client.apps[sender_id].writer = writer

    monkeypatch.setattr(client, "_Pullkin__open_connection", fake_open_connection)
    monkeypatch.setattr(client, "gcm_check_in", AsyncMock())

    # Feed LoginResponse (with MCS version) followed by encrypted DataMessageStanza
    reader.feed_data(
        _build_mcs_frame(LoginResponse(id="fcm-23.1.1"), include_version=True)
    )
    stanza = _encrypt_notification(
        creds,
        "100",
        {
            "from": "100",
            "priority": "high",
            "notification": {"title": "Hello", "body": "World"},
        },
    )
    reader.feed_data(_build_mcs_frame(stanza))

    await client.add_app("100", creds, persistent_ids=None)
    assert client.apps["100"].is_started is True

    delivered: list[Message] = []

    @client.on_notification()
    async def on_msg(message: Message, data_message: DataMessageStanza):
        delivered.append(message)
        await client.stop()

    await asyncio.wait_for(client.run(timer=0.01), timeout=2)

    assert len(delivered) == 1
    assert delivered[0].notification.title == "Hello"
    assert delivered[0].notification.body == "World"
    assert client.apps == {}
    assert writer.closed is True


@pytest.mark.asyncio
async def test_multi_app_independent_stop_and_external_cancel(monkeypatch):
    client = Pullkin()
    creds1, _ = _generate_credentials()
    creds2, _ = _generate_credentials()

    readers = {"101": asyncio.StreamReader(), "102": asyncio.StreamReader()}
    writers = {
        "101": _FakeStreamWriter(readers["101"]),
        "102": _FakeStreamWriter(readers["102"]),
    }

    async def fake_open_connection(sender_id: str) -> None:
        client.apps[sender_id].reader = readers[sender_id]
        client.apps[sender_id].writer = writers[sender_id]

    monkeypatch.setattr(client, "_Pullkin__open_connection", fake_open_connection)
    monkeypatch.setattr(client, "gcm_check_in", AsyncMock())

    for sid in ("101", "102"):
        readers[sid].feed_data(
            _build_mcs_frame(LoginResponse(id="fcm-23.1.1"), include_version=True)
        )
        await client.add_app(sid, creds1 if sid == "101" else creds2)

    run_task = asyncio.create_task(client.run(timer=0.01))
    await asyncio.sleep(0.05)
    assert not run_task.done()

    # Stop only app 101; app 102 and run_task should stay alive
    await client.stop("101")
    await asyncio.sleep(0.05)
    assert "101" not in client.apps
    assert "102" in client.apps
    assert writers["101"].closed is True
    assert writers["102"].closed is False
    assert not run_task.done()

    # Cancel run_task externally; app 102 should be cleaned up and CancelledError raised
    run_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await run_task

    assert client.apps == {}
    assert writers["102"].closed is True


@pytest.mark.asyncio
async def test_start_returns_tasks_and_listener_error_isolates_app(monkeypatch):
    client = Pullkin()
    creds1, _ = _generate_credentials()
    creds2, _ = _generate_credentials()

    readers = {"101": asyncio.StreamReader(), "102": asyncio.StreamReader()}
    writers = {
        "101": _FakeStreamWriter(readers["101"]),
        "102": _FakeStreamWriter(readers["102"]),
    }

    async def fake_open_connection(sender_id: str) -> None:
        client.apps[sender_id].reader = readers[sender_id]
        client.apps[sender_id].writer = writers[sender_id]

    monkeypatch.setattr(client, "_Pullkin__open_connection", fake_open_connection)
    monkeypatch.setattr(client, "gcm_check_in", AsyncMock())

    for sid in ("101", "102"):
        readers[sid].feed_data(
            _build_mcs_frame(LoginResponse(id="fcm-23.1.1"), include_version=True)
        )
        await client.add_app(sid, creds1 if sid == "101" else creds2)

    async def fake_listen_once(sender_id: str):
        if sender_id == "101":
            raise RuntimeError("boom on 101")
        await asyncio.sleep(0.2)
        return None

    monkeypatch.setattr(client, "_Pullkin__listen_once", fake_listen_once)

    tasks = await client.start(timer=0.01)
    assert len(tasks) == 2

    with pytest.raises(RuntimeError, match="boom on 101"):
        await tasks[0]

    assert "101" not in client.apps
    assert writers["101"].closed is True
    assert "102" in client.apps
    assert writers["102"].closed is False

    await client.stop()
    assert client.apps == {}
    assert writers["102"].closed is True
