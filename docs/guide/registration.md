---
description: Learn how Pullkin registers Android GCM and optional Web Push tokens, why web_push=False is the default, and how to use credentials.token safely.
---

# Registration & Tokens

Understanding how Pullkin registers a device helps avoid common token delivery pitfalls (such as `404 Device unregistered`).

## How `register()` Works

When you call [`PullkinCore.register()`][pullkin.core.PullkinCore.register], Pullkin executes up to three steps:

1. **GCM Check-in** (`gcm_check_in()`): Contacts `android.clients.google.com/checkin` to obtain an `android_id` and `security_token`.
2. **Firebase Installation** (`fcm_installation()`, optional): If `api_key`, `firebase_project_id`, `android_cert`, and `app_name` are provided, creates a Firebase Installation ID (`fid`) and auth token via `firebaseinstallations.googleapis.com`.
3. **GCM Registration** (`gcm_register()`): Calls `android.apis.google.com/c2dm/register3` to obtain the Android `gcm.token` bound to that device and installation.

## Why `web_push=False` Is the Default

[`register()`][pullkin.core.PullkinCore.register] exposes a `web_push: bool = False` option:

- **Default (`web_push=False`)**: Skips `fcm_register()` and returns the Android `gcm.token` (`credentials.fcm` is `None`, `credentials.keys` is `None`). This matches real Android FCM client behavior and avoids `UNREGISTERED` errors caused by Chrome Web Push registrations overwriting Android tokens on the same FID.
- **Web Push mode (`web_push=True`)**: Also generates an ECDH key pair (`credentials.keys`) and calls `fcmregistrations.googleapis.com` (`fcm_register()`) with an `https://fcm.googleapis.com/fcm/send/{gcm_token}` Web Push endpoint, populating `credentials.fcm`.

!!! warning "Only use `web_push=True` when you explicitly need Web Push (`http-ece`) registration"
    In modern Firebase projects, registering a synthetic Web Push endpoint on the same Firebase Installation overwrites or invalidates the Android GCM token. Keep `web_push=False` unless your target app specifically requires Web Push keys (`credentials.keys`).

## Always Use `credentials.token`

[`AppCredentials`][pullkin.models.credentials.AppCredentials] provides a unified [`token`][pullkin.models.credentials.AppCredentials.token] property:

```python
token = credentials.token
```

It returns `credentials.fcm.token` if Web Push registration succeeded, and automatically falls back to `credentials.gcm.token` otherwise.

## Inspecting Web Push Errors (`web_push=True`)

When `web_push=True`, `fcm_register()` does not raise on HTTP 4xx JSON error responses; instead it populates `credentials.fcm.error`:

```python
creds = await pullkin.register(..., web_push=True)
if creds.fcm and not creds.fcm.is_success:
    print("Web Push registration failed:", creds.fcm.error)
```

## Refreshing Firebase Installation Tokens

If you store `AppCredentials` long-term and need a fresh Firebase Installations auth token for custom API calls, use [`refresh_fcm_installation()`][pullkin.core.PullkinCore.refresh_fcm_installation]:

```python
if creds.gcm.installation is not None:
    creds.gcm.installation = await pullkin.refresh_fcm_installation(
        installation=creds.gcm.installation,
        api_key=API_KEY,
        firebase_project_id=FIREBASE_PROJECT_ID,
        android_cert=ANDROID_CERT,
        app_package=APP_NAME,
    )
```

## Optional Parameters & Legacy Alias

- `api_key` and `firebase_project_id` default to `None` — when omitted, Pullkin skips Firebase Installations and performs pure GCM registration.
- `android_cert` is omitted from the GCM registration request if explicitly passed as `None` or `""`.
- `firebase_name` is accepted as a deprecated alias for `firebase_project_id`.
- `retry_delay` (default `1.0`) controls the pause in seconds between `register()` retry attempts on transient `PullkinResponseError`s.
