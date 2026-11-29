import json
from os import getenv

from dotenv import find_dotenv, load_dotenv

load_dotenv(find_dotenv())

SENDER_ID = getenv("FIREBASE_SENDER_ID")
APP_ID = getenv("FIREBASE_APP_ID")
_service_account_raw = getenv("FIREBASE_SERVICE_ACCOUNT")
SERVICE_ACCOUNT_CRED = (
    json.loads(_service_account_raw) if _service_account_raw else None
)
SERVER_KEY = getenv("FIREBASE_SERVER_KEY")
API_KEY = getenv("FIREBASE_API_KEY")
ANDROID_CERT = getenv("FIREBASE_ANDROID_CERT")
FIREBASE_NAME = getenv("FIREBASE_NAME")
APP_NAME = getenv("FIREBASE_APP_NAME")
