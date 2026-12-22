"""Bridge aioresponses 0.7.9 to aiohttp 3.14's response constructor."""

from types import SimpleNamespace
from typing import Any

import aiohttp
import pytest
from aioresponses import core


class _MockResponse(aiohttp.ClientResponse):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        kwargs.setdefault("stream_writer", SimpleNamespace(output_size=0))
        super().__init__(*args, **kwargs)


@pytest.fixture(autouse=True)
def mock_response_constructor(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(core, "ClientResponse", _MockResponse)
