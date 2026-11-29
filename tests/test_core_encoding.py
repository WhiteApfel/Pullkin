import asyncio

import pytest

from pullkin import Pullkin
from pullkin.core import PullkinAppData, PullkinCore
from pullkin.models import AppCredentials, AppCredentialsGcm
from pullkin.proto.mcs_proto import Close, HeartbeatAck, LoginRequest, LoginResponse


class _FakeStreamWriter:
    def __init__(self):
        self.buffer = bytearray()
        self.closed = False

    def write(self, data: bytes) -> None:
        self.buffer.extend(data)

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        return None


def _make_dummy_credentials() -> AppCredentials:
    return AppCredentials(
        gcm=AppCredentialsGcm(
            token="gcm-token",
            app_id="1:123456:android:abcdef",
            android_id="1234567890",
            security_token="9876543210",
        )
    )


@pytest.mark.parametrize(
    "value,expected",
    [
        (0, b"\x00"),
        (1, b"\x01"),
        (127, b"\x7f"),
        (128, b"\x80\x01"),
        (300, b"\xac\x02"),
        (16384, b"\x80\x80\x01"),
    ],
)
def test_encode_varint32(value: int, expected: bytes):
    assert PullkinCore._encode_varint32(value) == expected


def test_encode_varint32_negative_raises():
    with pytest.raises(ValueError):
        PullkinCore._encode_varint32(-1)


@pytest.mark.asyncio
async def test_send_and_recv_zero_length_packet():
    client = Pullkin()
    reader = asyncio.StreamReader()
    writer = _FakeStreamWriter()
    client.apps["123"] = PullkinAppData(
        credentials=_make_dummy_credentials(),
        reader=reader,
        writer=writer,
        is_started=True,
    )

    # First packet received sets MCS version byte (41), e.g., LoginResponse
    login_resp = LoginResponse(id="fcm-23.1.1")
    login_payload = login_resp.SerializeToString()
    login_frame = (
        bytes([PullkinCore.MCS_VERSION, PullkinCore.PACKET_BY_TAG.index(LoginResponse)])
        + PullkinCore._encode_varint32(len(login_payload))
        + login_payload
    )
    reader.feed_data(login_frame)

    parsed_login = await client._Pullkin__recv("123", first=True)
    assert isinstance(parsed_login, LoginResponse)
    assert parsed_login.id == "fcm-23.1.1"

    # First packet sent on stream (LoginRequest) includes MCS_VERSION
    login_req = LoginRequest(id="fcm-23.1.1")
    await client._Pullkin__send("123", login_req, first=True)
    req_payload = login_req.SerializeToString()
    assert bytes(writer.buffer) == (
        bytes([PullkinCore.MCS_VERSION, PullkinCore.PACKET_BY_TAG.index(LoginRequest)])
        + PullkinCore._encode_varint32(len(req_payload))
        + req_payload
    )
    writer.buffer.clear()

    # Subsequent zero-length packet (HeartbeatAck) MUST NOT include MCS_VERSION
    await client._Pullkin__send("123", HeartbeatAck())
    sent_bytes = bytes(writer.buffer)
    assert sent_bytes == bytes([PullkinCore.PACKET_BY_TAG.index(HeartbeatAck), 0])

    # Feed serialized Close frame (without version byte since first=False)
    close_tag = PullkinCore.PACKET_BY_TAG.index(Close)
    reader.feed_data(bytes([close_tag, 0]))
    parsed_close = await client._Pullkin__recv("123", first=False)
    assert isinstance(parsed_close, Close)

    # Unsupported / string-mapped tag (e.g. tag 5 = "MessageStanza") is skipped cleanly
    reader.feed_data(bytes([5, 3]) + b"abc")
    assert await client._Pullkin__recv("123", first=False) is None

    # EOF raises ConnectionResetError instead of looping forever
    reader.feed_eof()
    with pytest.raises(ConnectionResetError):
        await client._Pullkin__recv("123", first=False)
