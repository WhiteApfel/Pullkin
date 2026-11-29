from typing import Annotated

from pydantic import BaseModel, BeforeValidator


class FirebaseInstallation(BaseModel):
    """Firebase Installations API record linked to a registered device."""

    name: str
    fid: str
    refresh_token: str
    auth_token: str
    auth_token_expires_in: int


class CheckInResponse(BaseModel):
    """Subset of GCM check-in status fields."""

    stats_ok: bool


class AppCredentialsGcm(BaseModel):
    """Android GCM registration credentials and device identity."""

    token: str
    app_id: str
    android_id: Annotated[str, BeforeValidator(lambda x: str(x))]  # type: ignore
    security_token: Annotated[str, BeforeValidator(lambda x: str(x))]  # type: ignore
    installation: FirebaseInstallation | None = None


class AppCredentialsFcmError(BaseModel):
    """Structured error returned by the Firebase Web Push registration endpoint."""

    code: int
    message: str
    status: str


class AppCredentialsFcm(BaseModel):
    """Optional Web Push FCM registration result returned when `web_push=True`."""

    name: str | None = None
    token: str | None = None
    web: dict[str, str] | None = None
    error: AppCredentialsFcmError | None = None

    @property
    def is_success(self) -> bool:
        """Whether the Web Push registration succeeded and yielded a token."""
        return self.error is None and bool(self.token)


class AppCredentialsKeys(BaseModel):
    """ECDH / Web Push encryption key pair used for encrypted payloads."""

    public: str
    private: str
    secret: str


class AppCredentials(BaseModel):
    """Top-level serializable credentials returned by `Pullkin.register()`."""

    gcm: AppCredentialsGcm
    fcm: AppCredentialsFcm | None = None
    keys: AppCredentialsKeys | None = None

    @property
    def token(self) -> str:
        """Primary registration token to pass to FCM send APIs.

        Returns `self.fcm.token` when Web Push registration succeeded, otherwise
        falls back to `self.gcm.token`.
        """
        if self.fcm is not None and self.fcm.token:
            return self.fcm.token
        return self.gcm.token
