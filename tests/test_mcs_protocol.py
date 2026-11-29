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
from pullkin.exceptions import PullkinResponseError, PullkinStreamError
from pullkin.models import AppCredentials, AppCredentialsGcm, AppCredentialsKeys, Message
from pullkin.proto.mcs_proto import (
    Close,
    DataMessageStanza,
    ErrorInfo,
    Extension,
    HeartbeatAck,
    HeartbeatConfig,
    HeartbeatPing,
    IqStanza,
    IqStanzaIqType,
    LoginRequest,
    LoginResponse,
    SelectiveAck,
    Setting,
    StreamErrorStanza,
)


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


def _generate_credentials() -> AppCredentials:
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
    return AppCredentials(
        gcm=AppCredentialsGcm(
            token="gcm-token",
            app_id="1:100:android:abc",
            android_id="123456789",
            security_token="987654321",
        ),
        keys=keys,
    )


def _build_mcs_frame(packet, *, include_version: bool = False) -> bytes:
    tag = PullkinCore.PACKET_BY_TAG.index(type(packet))
    payload = packet.SerializeToString()
    header = bytes([PullkinCore.MCS_VERSION, tag]) if include_version else bytes([tag])
    return header + PullkinCore._encode_varint32(len(payload)) + payload


def _decode_outbound_frames(raw: bytes) -> list[object]:
    packets = []
    idx = 0
    first = True
    while idx < len(raw):
        if first:
            version = raw[idx]
            assert version == PullkinCore.MCS_VERSION
            idx += 1
            first = False
        tag = raw[idx]
        idx += 1
        size = 0
        shift = 0
        while True:
            b = raw[idx]
            idx += 1
            size |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
        payload = raw[idx:idx + size]
        idx += size
        packets.append(PullkinCore.PACKET_BY_TAG[tag]().parse(payload))
    return packets


def _encrypt_notification(
    creds: AppCredentials,
    sender_id: str,
    payload: dict,
    persistent_id: str = "persist-1",
    immediate_ack: bool = False,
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
        persistent_id=persistent_id,
        immediate_ack=immediate_ack,
        raw_data=ciphertext,
        app_data=[
            Setting(name="crypto-key", value=f"dh={_b64url(ephemeral_pub_bytes)}"),
            Setting(name="encryption", value=f"salt={_b64url(salt)}"),
        ],
    )


@pytest.mark.asyncio
async def test_login_error_response_raises_and_cleans_up(monkeypatch):
    client = Pullkin()
    creds = _generate_credentials()
    reader = asyncio.StreamReader()
    writer = _FakeStreamWriter(reader)

    async def fake_open(sender_id: str) -> None:
        client.apps[sender_id].reader = reader
        client.apps[sender_id].writer = writer

    monkeypatch.setattr(client, "_Pullkin__open_connection", fake_open)
    monkeypatch.setattr(client, "gcm_check_in", AsyncMock())

    err_login = LoginResponse(
        id="fcm-23.1.1",
        error=ErrorInfo(code=401, type="auth", message="invalid token"),
    )
    reader.feed_data(_build_mcs_frame(err_login, include_version=True))

    with pytest.raises(PullkinResponseError, match="401"):
        await client.add_app("100", creds)

    assert "100" not in client.apps
    assert writer.closed is True


@pytest.mark.asyncio
async def test_server_heartbeat_ping_selective_ack_and_stream_ack(monkeypatch):
    client = Pullkin(heartbeat_interval=None, reconnect=False)
    creds = _generate_credentials()
    reader = asyncio.StreamReader()
    writer = _FakeStreamWriter(reader)

    async def fake_open(sender_id: str) -> None:
        client.apps[sender_id].reader = reader
        client.apps[sender_id].writer = writer

    monkeypatch.setattr(client, "_Pullkin__open_connection", fake_open)
    monkeypatch.setattr(client, "gcm_check_in", AsyncMock())

    login_resp = LoginResponse(
        id="fcm-23.1.1",
        last_stream_id_received=1,
        heartbeat_config=HeartbeatConfig(interval_ms=0),
    )
    reader.feed_data(_build_mcs_frame(login_resp, include_version=True))
    await client.add_app("100", creds)

    # Server sends SelectiveAck (empty and populated), HeartbeatPing, and immediate_ack DataMessage
    reader.feed_data(
        _build_mcs_frame(
            IqStanza(
                type=IqStanzaIqType.SET,
                id="",
                extension=Extension(
                    id=12, data=SelectiveAck(id=["old-1"]).SerializeToString()
                ),
            )
        )
    )
    reader.feed_data(_build_mcs_frame(HeartbeatPing(stream_id=2)))
    stanza = _encrypt_notification(
        creds,
        "100",
        {"from": "100", "notification": {"title": "Pinged", "body": "Ok"}},
        persistent_id="p-100",
        immediate_ack=True,
    )
    reader.feed_data(_build_mcs_frame(stanza))
    # Duplicate persistent_id should be ignored by notification handlers
    reader.feed_data(_build_mcs_frame(stanza))
    # Final message triggers stop()
    stanza2 = _encrypt_notification(
        creds,
        "100",
        {"from": "100", "notification": {"title": "Second", "body": "Stop"}},
        persistent_id="p-101",
    )
    reader.feed_data(_build_mcs_frame(stanza2))

    recorded_ids: list[tuple[str, str]] = []
    delivered: list[str] = []

    @client.on_persistent_id()
    async def on_pid(sender_id: str, pid: str):
        recorded_ids.append((sender_id, pid))

    @client.on_notification()
    async def on_msg(message: Message, data_message: DataMessageStanza):
        delivered.append(message.notification.title)
        if len(delivered) == 2:
            await client.stop()

    await asyncio.wait_for(client.run(), timeout=2)

    assert delivered == ["Pinged", "Second"]
    assert recorded_ids == [("100", "p-100"), ("100", "p-101")]

    outbound = _decode_outbound_frames(bytes(writer.buffer))
    assert isinstance(outbound[0], LoginRequest)
    assert isinstance(outbound[1], HeartbeatAck)
    assert outbound[1].last_stream_id_received == 3
    assert isinstance(outbound[2], IqStanza)
    assert outbound[2].extension.id == 13
    assert outbound[2].last_stream_id_received == 4


@pytest.mark.asyncio
async def test_client_heartbeat_timeout_triggers_reconnect_with_persistent_ids(
    monkeypatch,
):
    client = Pullkin(
        heartbeat_interval=0.05,
        heartbeat_ack_timeout=0.05,
        reconnect=True,
        reconnect_delay=0.01,
        max_reconnect_delay=0.02,
        max_reconnect_attempts=2,
    )
    creds = _generate_credentials()

    connections: list[tuple[asyncio.StreamReader, _FakeStreamWriter]] = []

    async def fake_open(sender_id: str) -> None:
        r = asyncio.StreamReader()
        w = _FakeStreamWriter(r)
        connections.append((r, w))
        if len(connections) == 1:
            # First connection: login succeeds, delivers one push, then ignores heartbeat ping -> times out
            r.feed_data(
                _build_mcs_frame(
                    LoginResponse(
                        id="fcm-23.1.1",
                        heartbeat_config=HeartbeatConfig(interval_ms=40),
                    ),
                    include_version=True,
                )
            )
            r.feed_data(
                _build_mcs_frame(
                    _encrypt_notification(
                        creds,
                        "100",
                        {"from": "100", "notification": {"title": "First", "body": "1"}},
                        persistent_id="pid-before-drop",
                    )
                )
            )
        else:
            # Second connection: login succeeds, delivers second push -> handler stops client
            r.feed_data(
                _build_mcs_frame(LoginResponse(id="fcm-23.1.1"), include_version=True)
            )
            r.feed_data(
                _build_mcs_frame(
                    _encrypt_notification(
                        creds,
                        "100",
                        {
                            "from": "100",
                            "notification": {"title": "AfterReconnect", "body": "2"},
                        },
                        persistent_id="pid-after-reconnect",
                    )
                )
            )
        client.apps[sender_id].reader = r
        client.apps[sender_id].writer = w

    monkeypatch.setattr(client, "_Pullkin__open_connection", fake_open)
    monkeypatch.setattr(client, "gcm_check_in", AsyncMock())

    await client.add_app("100", creds, persistent_ids={"initial-pid"})

    titles: list[str] = []

    @client.on_notification()
    async def on_msg(message: Message, data_message: DataMessageStanza):
        titles.append(message.notification.title)
        if len(titles) == 2:
            await client.stop()

    await asyncio.wait_for(client.run(), timeout=3)

    assert titles == ["First", "AfterReconnect"]
    assert len(connections) == 2

    first_outbound = _decode_outbound_frames(bytes(connections[0][1].buffer))
    assert any(isinstance(p, HeartbeatPing) for p in first_outbound)

    second_outbound = _decode_outbound_frames(bytes(connections[1][1].buffer))
    assert isinstance(second_outbound[0], LoginRequest)
    assert set(second_outbound[0].received_persistent_id) == {
        "initial-pid",
        "pid-before-drop",
    }


@pytest.mark.asyncio
async def test_stream_close_and_error_without_reconnect_isolate_app(monkeypatch):
    client = Pullkin(heartbeat_interval=None, reconnect=False)
    creds = _generate_credentials()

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

    tasks = await client.start()
    readers["101"].feed_data(
        _build_mcs_frame(StreamErrorStanza(type="conflict", text="replaced"))
    )

    with pytest.raises(PullkinStreamError, match="conflict"):
        await tasks[0]

    assert "101" not in client.apps
    assert writers["101"].closed is True
    assert "102" in client.apps
    assert writers["102"].closed is False

    # Close packet on 102 also raises PullkinStreamError when reconnect=False
    readers["102"].feed_data(_build_mcs_frame(Close()))
    with pytest.raises(PullkinStreamError, match="closed by server"):
        await tasks[1]

    assert client.apps == {}
    await client.stop()
