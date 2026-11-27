# aiospectrum

Pure-async Python client library (`aiohttp`) for Spectrum residential **Account**, **Network**, **Router**, **Modem**, **Pod**, **Set-Top Box**, **Client**, **Client Group**, **Outage**, **Service Appointment**, **Billing Summary**, and **Plan** APIs.

## Installation

```bash
pip install aiospectrum
```

## Features

- Pure async `aiohttp` transport with `asyncio.Lock`-protected OAuth2/PKCE token refresh and rotation callback (`on_token_update`).
- Browser OAuth2/PKCE login helpers (`build_browser_login_url`, `extract_code_from_redirect`, `SpectrumAuthClient.exchange_code`, `SpectrumAuthClient.refresh_tokens`, `SpectrumAuthClient.validate_session`, `SpectrumAuthClient.logout_local`).
- Privacy-preserving `derive_account_unique_id` (SHA-256 digest; raw account numbers are never exposed as identifiers).
- Strictly typed dataclasses for **Equipment**, **Networks**, **Clients**, **Client Groups**, **Access Schedules**, **IP Reservations**, **Port Forwards**, **Wi-Fi Coverage**, **Security Shield**, **Outages**, **Service Appointments**, **Billing Summary**, and **Account Plan**.
- Deliberately excludes direct password login and destructive factory reset operations.

## Quick Start

```python
import asyncio
import aiohttp
from aiospectrum import SpectrumClient, TokenSet


async def main() -> None:
    tokens = TokenSet(
        access_token="...",
        refresh_token="...",
        id_token="...",
    )
    async with aiohttp.ClientSession() as session:
        client = SpectrumClient(
            session,
            tokens,
            device_uuid="00000000-0000-0000-0000-000000000000",
        )
        equipment = await client.async_get_equipment_state()
        network = await client.async_get_network_state()
        outages = await client.async_get_outages()
        account = await client.async_get_account_state()
        print(len(equipment.routers), len(network.clients), len(outages), account.unique_id)


asyncio.run(main())
```

## License

MIT — see [LICENSE](LICENSE).
