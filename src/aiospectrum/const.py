from __future__ import annotations

from typing import Any

API_BASE_URL = "https://apis.spectrum.net"
IDM_BASE_URL = "https://id.spectrum.net"
GRAPHQL_PATH = "/selfservice/graph"
GRAPHQL_URL = f"{API_BASE_URL}{GRAPHQL_PATH}"
TOKEN_PATH = "/auth/oauth/v2/token"
VALIDATE_SESSION_PATH = "/auth/oauth/v2/validateSession"
LOGOUT_LOCAL_PATH = "/auth/oauth/v2/logout/local"

DEFAULT_CLIENT_ID = "convergedmsa"
WEB_CLIENT_ID = "consumer_portal"
NATIVE_REDIRECT_URI = "msaauth://www.spectrum.net/sign-in-redirect"
WEB_REDIRECT_URI = "https://www.spectrum.net/sign-in-redirect"
SOURCE_CLIENT_HEADER = "MySpectrumApp@26.23.0-rc.6"
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36 CT-Android"
)
DEFAULT_TIMEOUT_SECONDS = 30.0

PROTOCOLS: tuple[str, ...] = ("TCP", "UDP", "TCP_AND_UDP")
DAYS_OF_WEEK: tuple[str, ...] = ("SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT")
ACCESS_POLICY_STATES: tuple[str, ...] = ("PAUSED", "UNPAUSED")
TARGET_TYPES: tuple[str, ...] = ("DEVICE", "DEVICE_GROUP")
LED_MODES: tuple[str, ...] = ("LOCATE", "NORMAL")
SPEED_TEST_OPERATIONS: tuple[str, ...] = ("ROUTER", "MODEM_DOWNLOAD", "MODEM_UPLOAD")

INTERNET_EQUIPMENT_FILTER: dict[str, Any] = {
    "linesOfBusiness": {"includesAny": ["INTERNET"]},
}

UNASSOCIATED_NETWORK_FILTER: dict[str, Any] = {
    "networkId": {"includesAny": ["UNKNOWN"]},
    "linesOfBusiness": {"includesAny": ["INTERNET"]},
}

DEFAULT_NETWORK_EQUIPMENT_VARIABLES: dict[str, Any] = {
    "filter": UNASSOCIATED_NETWORK_FILTER,
    "additionalNetworkEnabled": True,
    "smartSteeringEnabled": True,
    "wifiCompleteBatteryBackupEnabled": True,
    "isSelfInstallWifi7BackupEnabled": True,
    "isThreadNetworkEnabled": True,
    "isWifiCoverageEnabled": True,
}

DEFAULT_NETWORK_DEVICES_VARIABLES: dict[str, Any] = {
    "threatsToggle": True,
    "scheduleEnabled": True,
    "includeWifiCoverage": True,
    "includeExtenderCoverage": True,
}


def default_app_headers(device_uuid: str | None = None) -> dict[str, str]:
    headers = {
        "Accept": "application/json",
        "Accept-Language": "en-US",
        "User-Agent": DEFAULT_USER_AGENT,
        "XC-PORTAL-SOURCE-CLIENT": SOURCE_CLIENT_HEADER,
        "x-msa-bridge": "ONEAPP-MSA",
        "baggage": "client-source-page=https://www.spectrum.net/account-summary",
    }
    if device_uuid:
        headers["X-Device-UUID"] = device_uuid
    return headers
