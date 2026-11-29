import asyncio
import base64
import hashlib
import json
import os
import secrets
from asyncio import StreamReader, StreamWriter, Task
from base64 import b64encode, urlsafe_b64encode
from dataclasses import dataclass, field
from urllib.parse import urlencode

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from httpx import AsyncClient, HTTPError, Request
from loguru import logger
from pydantic import ValidationError

from pullkin.exceptions import PullkinRegistrationRetriesError, PullkinResponseError
from pullkin.models import AppCredentials, AppCredentialsGcm
from pullkin.models.credentials import (
    AppCredentialsFcm,
    AppCredentialsKeys,
    FirebaseInstallation,
)
from pullkin.proto.android_checkin_proto import AndroidCheckinProto, ChromeBuildProto
from pullkin.proto.checkin_proto import AndroidCheckinRequest, AndroidCheckinResponse
from pullkin.proto.mcs_proto import (
    Close,
    DataMessageStanza,
    HeartbeatAck,
    HeartbeatPing,
    IqStanza,
    LoginRequest,
    LoginResponse,
    StreamErrorStanza,
)

logger.disable("pullkin")


@dataclass
class PullkinAppData:
    """Runtime connection and stream state for a single registered sender app."""

    credentials: AppCredentials | None = None
    persistent_ids: set[str] = field(default_factory=set)
    is_started: bool = False
    reader: StreamReader | None = None
    writer: StreamWriter | None = None
    listener: Task | None = None
    in_stream_id: int = 0
    out_stream_id: int = 0
    last_stream_id_sent: int = 0
    unacked_messages: int = 0
    heartbeat_interval: float | None = None
    heartbeat_task: Task | None = None
    heartbeat_ack_event: asyncio.Event = field(default_factory=asyncio.Event)
    write_lock: asyncio.Lock = field(default_factory=asyncio.Lock)


class PullkinCore:
    """
    Core methods for GCM and FCM registration.

    This class contains all the underlying methods for GCM and FCM registration.
    However, users should usually only care about the Pullkin.register() method.
    """

    SERVER_KEY = (
        b"\x04\x33\x94\xf7\xdf\xa1\xeb\xb1\xdc\x03\xa2\x5e\x15\x71\xdb\x48\xd3"
        b"\x2e\xed\xed\xb2\x34\xdb\xb7\x47\x3a\x0c\x8f\xc4\xcc\xe1\x6f\x3c"
        b"\x8c\x84\xdf\xab\xb6\x66\x3e\xf2\x0c\xd4\x8b\xfe\xe3\xf9\x76\x2f"
        b"\x14\x1c\x63\x08\x6a\x6f\x2d\xb1\x1a\x95\xb0\xce\x37\xc0\x9c\x6e"
    )

    REGISTER_URL = "https://android.apis.google.com/c2dm/register3"
    CHECKIN_URL = "https://android.clients.google.com/checkin"
    FCM_SUBSCRIBE = "https://fcm.googleapis.com/fcm/connect/subscribe"
    FCM_ENDPOINT = "https://fcm.googleapis.com/fcm/send"
    FCM_INSTALLATION_ENDPOINT_PATTERN = (
        "https://firebaseinstallations.googleapis.com/v1/projects/{}/installations"
    )
    FCM_REGISTER_ENDPOINT_PATTERN = (
        "https://fcmregistrations.googleapis.com/v1/projects/{}/registrations"
    )

    PUSH_HOST = "mtalk.google.com"
    PUSH_PORT = 5228

    MCS_VERSION = 41

    PACKET_BY_TAG = [
        HeartbeatPing,
        HeartbeatAck,
        LoginRequest,
        LoginResponse,
        Close,
        "MessageStanza",
        "PresenceStanza",
        IqStanza,
        DataMessageStanza,
        "BatchPresenceStanza",
        StreamErrorStanza,
        "HttpRequest",
        "HttpResponse",
        "BindAccountRequest",
        "BindAccountResponse",
        "TalkMetadata",
    ]
    packet_union = (
        HeartbeatPing
        | HeartbeatAck
        | LoginRequest
        | LoginResponse
        | Close
        | IqStanza
        | DataMessageStanza
        | StreamErrorStanza
    )

    def __init__(self):
        self._http_client = None

    @property
    def http_client(self):
        if not self._http_client:
            self._http_client = AsyncClient()
        return self._http_client

    async def close(self):
        if self._http_client:
            await self._http_client.aclose()
            self._http_client = None

    @classmethod
    def _urlsafe_base64(cls, data):
        """
        base64-encodes data with -_ instead of +/ and removes all = padding.
        also strips newlines

        returns a string
        """
        res = urlsafe_b64encode(data).replace(b"=", b"")
        return res.replace(b"\n", b"").decode("ascii")

    @classmethod
    def generate_fid(cls) -> str:
        fid_byte_array = bytearray(17)
        fid_byte_array[:] = secrets.token_bytes(17)

        # Replace the first 4 random bits with the constant FID header of 0b0111.
        fid_byte_array[0] = 0b01110000 + (fid_byte_array[0] % 0b00010000)

        b64 = base64.b64encode(fid_byte_array).decode("utf-8")
        b64_safe = b64.replace("+", "-").replace("/", "_")
        fid = b64_safe[:22]

        if "+" in fid or "/" in fid:
            fid = cls.generate_fid()
        return fid

    async def _do_request(
        self,
        req: Request,
        retries: int = 5,
        decode: bool = False,
        retry_delay: float = 1.0,
        raise_for_status: bool = True,
    ) -> bytes | str:
        last_error: Exception | None = None
        for attempt in range(retries):
            try:
                resp = await self.http_client.send(req, follow_redirects=True)
                if raise_for_status and resp.status_code >= 400:
                    if resp.status_code not in (408, 429) and resp.status_code < 500:
                        raise PullkinResponseError(
                            f"HTTP {resp.status_code} from {req.url}: {resp.text}"
                        )
                    raise HTTPError(f"HTTP {resp.status_code} from {req.url}")
                resp_data = resp.content
                logger.debug(f"Response:\n{resp_data}")
                return resp_data.decode("utf-8") if decode else resp_data
            except (KeyboardInterrupt, asyncio.CancelledError, PullkinResponseError):
                raise
            except Exception as exc:
                last_error = exc
                logger.exception("Error during request:")
                if attempt + 1 < retries and retry_delay > 0:
                    await asyncio.sleep(retry_delay)
        raise PullkinResponseError(
            f"Failed to get a response after {retries} retries: {last_error}"
        ) from last_error

    async def fcm_installation(
        self,
        app_id: str,
        api_key: str,
        android_cert: str,
        app_package: str,
        firebase_project_id: str,
    ) -> FirebaseInstallation:
        """
        Performs FCM installation.

        Args:
            app_id (str): App ID of the Firebase app.
            api_key (str): API key of the Firebase app.
            android_cert (str): Android certificate of the Firebase app.
            app_package (str): Package name of the app.
            firebase_project_id (str): Firebase project ID of the app.

        Returns:
            The device installation data of the firebase app.
        """
        data = {
            "fid": self.generate_fid(),
            "authVersion": "FIS_v2",
            "appId": app_id,
            "sdkVersion": "a:18.0.0",
        }
        headers = {
            "x-goog-api-key": api_key,
            "x-android-cert": android_cert,
            "x-android-package": app_package,
        }

        req = self.http_client.build_request(
            method="POST",
            url=self.FCM_INSTALLATION_ENDPOINT_PATTERN.format(firebase_project_id),
            headers=headers,
            json=data,
            timeout=8,
        )
        resp = await self._do_request(req)

        try:
            resp_data = json.loads(resp.decode("utf-8"))
            return FirebaseInstallation(
                name=resp_data["name"],
                fid=resp_data["fid"],
                refresh_token=resp_data["refreshToken"],
                auth_token=resp_data["authToken"]["token"],
                auth_token_expires_in=int(resp_data["authToken"]["expiresIn"][:-1]),
            )
        except (UnicodeDecodeError, json.JSONDecodeError, KeyError, ValueError) as exc:
            raise PullkinResponseError(
                f"Failed to parse Firebase installation response: {resp!r}"
            ) from exc

    async def refresh_fcm_installation(
        self,
        installation: FirebaseInstallation,
        api_key: str,
        firebase_project_id: str,
        android_cert: str | None = None,
        app_package: str | None = None,
    ) -> FirebaseInstallation:
        """Refreshes an expired Firebase Installation auth token."""
        headers = {
            "x-goog-api-key": api_key,
            "Authorization": f"FIS_v2 {installation.refresh_token}",
        }
        if android_cert:
            headers["x-android-cert"] = android_cert
        if app_package:
            headers["x-android-package"] = app_package

        url = (
            f"{self.FCM_INSTALLATION_ENDPOINT_PATTERN.format(firebase_project_id)}"
            f"/{installation.fid}/authTokens:generate"
        )
        req = self.http_client.build_request(
            method="POST",
            url=url,
            headers=headers,
            json={"installation": {"sdkVersion": "a:18.0.0"}},
            timeout=8,
        )
        resp = await self._do_request(req)
        try:
            resp_data = json.loads(resp.decode("utf-8"))
            return FirebaseInstallation(
                name=installation.name,
                fid=installation.fid,
                refresh_token=installation.refresh_token,
                auth_token=resp_data["token"],
                auth_token_expires_in=int(resp_data["expiresIn"][:-1]),
            )
        except (UnicodeDecodeError, json.JSONDecodeError, KeyError, ValueError) as exc:
            raise PullkinResponseError(
                f"Failed to parse Firebase token refresh response: {resp!r}"
            ) from exc

    async def fcm_register(
        self,
        gcm_token: str,
        api_key: str,
        firebase_project_id: str,
        firebase_installation: FirebaseInstallation,
        retries: int = 5,
    ) -> tuple[AppCredentialsKeys, AppCredentialsFcm]:
        """
        Generates a key pair and registers a GCM token for Web Push.

        This method may return an error in the `AppCredentialsFcm.error` field.
        To validate the success of the registration, check the `AppCredentialsFcm.is_success` field.
        For more details about the error, if any, check the `AppCredentialsFcm.error` field.

        Args:
            gcm_token (str): The subscription GCM token returned by `Pullkin.gcm_register(...)`.
            api_key (str): The API key for the Firebase project.
            firebase_project_id (str): The ID of the Firebase project.
            firebase_installation (FirebaseInstallation): The Firebase installation data.
            retries (int, optional): The number of retries for the registration.

        Returns:
            A tuple containing the generated key pair and the FCM registration data.
        """
        private_key = ec.generate_private_key(ec.SECP256R1(), default_backend())
        public_bytes = private_key.public_key().public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )
        private_bytes = private_key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

        logger.debug(f"# Public key {b64encode(public_bytes)}")
        logger.debug(f"# Private key {b64encode(private_bytes)}")

        keys = AppCredentialsKeys(
            public=self._urlsafe_base64(public_bytes),
            private=self._urlsafe_base64(private_bytes),
            secret=self._urlsafe_base64(os.urandom(16)),
        )

        body = {
            "web": {
                "applicationPubKey": "",
                "auth": keys.secret,
                "endpoint": f"{self.FCM_ENDPOINT}/{gcm_token}",
                "p256dh": keys.public,
            },
        }
        headers = {
            "x-goog-api-key": api_key,
            "x-goog-firebase-installations-auth": firebase_installation.auth_token,
        }
        logger.debug(f"Data: {body}")

        req = Request(
            method="POST",
            url=self.FCM_REGISTER_ENDPOINT_PATTERN.format(firebase_project_id),
            headers=headers,
            json=body,
        )
        resp_data = await self._do_request(
            req, retries, decode=True, raise_for_status=False
        )

        try:
            fcm = AppCredentialsFcm.model_validate_json(resp_data)
        except ValidationError as e:
            logger.exception(e)
            raise PullkinResponseError(
                f"Failed to parse FCM response: {resp_data}"
            ) from e

        return keys, fcm

    async def gcm_check_in(
        self, credentials: AppCredentialsGcm | None = None
    ) -> AndroidCheckinResponse:
        """Perform a GCM check-in request to obtain or refresh `android_id` and `security_token`.

        Args:
            credentials: Existing GCM credentials to check in with. When `None`,
                performs a new device check-in and returns fresh device identifiers.

        Returns:
            AndroidCheckinResponse: Protobuf response containing `android_id`,
                `security_token`, and check-in metadata.
        """
        chrome = ChromeBuildProto()
        chrome.platform = 3
        chrome.chrome_version = "111.0.5563.0"
        chrome.channel = 1

        checkin = AndroidCheckinProto()
        checkin.type = 3
        checkin.chrome_build.from_dict(chrome.to_dict())

        payload = AndroidCheckinRequest()
        payload.user_serial_number = 0
        payload.checkin.from_dict(checkin.to_dict())
        payload.version = 3
        if credentials:
            payload.id = int(credentials.android_id)
            payload.security_token = int(credentials.security_token)

        logger.debug(f"Payload: \n{payload}")
        req = self.http_client.build_request(
            method="POST",
            url=self.CHECKIN_URL,
            headers={"Content-Type": "application/x-protobuf"},
            content=payload.SerializeToString(),
            timeout=5,
        )
        resp_data = await self._do_request(req)
        resp = AndroidCheckinResponse()
        resp.parse(resp_data)
        logger.debug(f"Response: \n{resp}")
        return resp

    async def gcm_register(
        self,
        sender_id: str,
        app_id: str,
        api_key: str | None = None,
        firebase_project_id: str | None = None,
        android_cert: str | None = None,
        app_name: str = "org.chromium.linux",
        retries: int = 5,
        current_retry: int = 0,
        **_,
    ) -> AppCredentialsGcm:
        """
        Registers a device to GCM.

        This method performs the GCM device registration, which is a mandatory step
        before a device can receive push notifications.
        The method performs the following steps:

        1. Performs a Chrome build check-in to obtain the Android ID and
           security token.
        2. Registers the device to GCM using the obtained Android ID and
           security token.

        The registration to Firebase is optional and can be skipped if the
        required parameters are not provided.

        Args:
            sender_id (str): The Sender ID of the app.
            app_id (str): The app ID in the form of "1:123123:android".
            api_key (str): The API key in the form of "AIzaSy...".
            firebase_project_id (str): The project ID of the Firebase project.
            android_cert (str): The Android signing certificate SHA-1 hex string.
            app_name (str): The package name of the app.
            retries (int): The number of failed requests before giving up.
            current_retry (int): Unused legacy parameter kept for compatibility.

        Returns:
            The GCM registration data.
        """
        # contains android_id, security_token and more
        checkin_result = await self.gcm_check_in()
        logger.debug(f"Check_in: \n{checkin_result}")

        installation_result: FirebaseInstallation | None = None
        if all((api_key, android_cert, app_name, firebase_project_id)):
            installation_result = await self.fcm_installation(
                app_id, api_key, android_cert, app_name, firebase_project_id
            )
        else:
            logger.warning("Not all credentials provided, skip FCM installation")

        body = {
            "X-subtype": sender_id,
            "sender": sender_id,
            "X-app_ver": "1111",
            "X-osv": "25",
            "X-cliv": "fcm-23.1.1",
            "X-gmsv": "231114044",
            "X-scope": "*",
            "X-gmp_app_id": app_id,
            "X-app_ver_name": "1.1.1.1",
            "app": app_name,
            "device": checkin_result.android_id,
            "app_ver": "1111",
            "gcm_ver": "231114044",
            "plat": "0",
            "target_ver": "28",
        }
        if android_cert:
            body["cert"] = android_cert

        if installation_result is not None:
            body |= {
                "X-Goog-Firebase-Installations-Auth": installation_result.auth_token,
                "X-appid": installation_result.fid,
                "X-firebase-app-name-hash": (
                    base64.b64encode(hashlib.sha1(app_name.encode()).digest())
                    .decode("utf-8")
                    .rstrip("=")
                ),
            }

        headers = {
            "app": app_name,
            "app_ver": "111",
            "gcm_ver": "231114044",
            "user-agent": "Android-GCM/1.5 (Pullkin WhiteApfel)",
            "authorization": (
                f"AidLogin {checkin_result.android_id}:{checkin_result.security_token}"
            ),
        }

        logger.debug(f"Data:\n{urlencode(body)}")

        req = Request(
            method="POST",
            url=self.REGISTER_URL,
            headers=headers,
            data=body,
        )

        resp_data = await self._do_request(req, retries, decode=True)

        if "Error" in resp_data or not resp_data.startswith("token="):
            logger.error(f"Register request has failed with {resp_data}")
            raise PullkinResponseError(f"GCM registration error: {resp_data}")

        token = resp_data.split("=", 1)[1].strip()
        if not token:
            raise PullkinResponseError(f"Empty GCM token in response: {resp_data}")

        gcm_credentials = AppCredentialsGcm(
            token=token,
            app_id=app_id,
            android_id=checkin_result.android_id,
            security_token=checkin_result.security_token,
            installation=installation_result,
        )

        logger.debug(f"Gcm register return data {gcm_credentials}")

        return gcm_credentials

    async def register(
        self,
        sender_id: str | int,
        app_id: str,
        api_key: str | None = None,
        firebase_project_id: str | None = None,
        android_cert: str = "da39a3ee5e6b4b0d3255bfef95601890afd80709",
        app_name: str = "org.chromium.linux",
        retries: int = 5,
        web_push: bool = False,
        firebase_name: str | None = None,
        retry_delay: float = 1.0,
    ) -> AppCredentials:
        """
        Registers a device in GCM (and optionally Web Push FCM).

        Firebase installation is optional and can be skipped if parameters are not provided.

        Args:
            sender_id (int | str): sender_id, required
            app_id (str): app_id in the form of "1:123123:android"
            api_key (str | None): api_key in the form of "AIzaSy..."
            firebase_project_id (str | None): firebase project ID
            android_cert (str): android cert SHA-1 hex string
            app_name (str): package name, "org.chromium.linux" by default
            retries (int): number of failed requests before giving up
            web_push (bool): if True, also performs Web Push registration via `fcm_register()`
                (disabled by default because it overwrites Android `gcm.token` on the same FID).
            firebase_name (str | None): deprecated alias for `firebase_project_id`.
            retry_delay (float): delay in seconds between `register()` retry attempts.

        Returns:
            AppCredentials: GCM (and optional FCM/keys) registration data.
        """
        project_id = firebase_project_id or firebase_name
        current_retry = 0
        errors: list[PullkinResponseError] = []

        while current_retry < retries:
            try:
                gcm = await self.gcm_register(
                    sender_id=str(sender_id),
                    app_id=app_id,
                    api_key=api_key,
                    firebase_project_id=project_id,
                    android_cert=android_cert,
                    app_name=app_name,
                    retries=retries,
                )
                logger.debug(f"GCM subscription data: {gcm}")

                if web_push and gcm.installation is not None and api_key and project_id:
                    keys, fcm = await self.fcm_register(
                        gcm_token=gcm.token,
                        api_key=api_key,
                        firebase_project_id=project_id,
                        firebase_installation=gcm.installation,
                        retries=retries,
                    )
                else:
                    keys = fcm = None

                logger.debug(f"FCM subscription data: {fcm}")

                return AppCredentials(
                    gcm=gcm,
                    fcm=fcm,
                    keys=keys,
                )
            except PullkinResponseError as e:
                current_retry += 1
                logger.error(f"Failed to register: {e}")
                errors.append(e)
                if current_retry < retries and retry_delay > 0:
                    await asyncio.sleep(retry_delay)
                continue

        raise PullkinRegistrationRetriesError(
            f"Failed to register after {retries} retries", errors
        )

    @classmethod
    def _encode_varint32(cls, x: int) -> bytes:
        if x < 0:
            raise ValueError("varint32 value must be non-negative")
        res = bytearray()
        while True:
            b = x & 0x7F
            x >>= 7
            if x != 0:
                b |= 0x80
            res.append(b)
            if x == 0:
                break
        return bytes(res)

    @classmethod
    def _app_data_by_key(cls, p, key, blow_shit_up=True):
        for x in p.app_data:
            if x.key == key:
                return x.value
        if blow_shit_up:
            raise RuntimeError("couldn't find in app_data {}".format(key))
        return None

    @classmethod
    def _is_deleted_message(cls, p):
        for x in p.app_data:
            if x.key == "message_type" and x.value == "deleted_messages":
                return True
        return False
