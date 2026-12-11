import asyncio
import socket
from unittest.mock import Mock

import aiohttp
import pytest
from aiohttp.abc import AbstractResolver

from sentriqai.services import outbound_http
from sentriqai.services.outbound_http import (
    OutboundHTTPClient,
    OutboundResponseTooLargeError,
)


class FakeContent:
    def __init__(self, chunks):
        self.chunks = chunks

    async def iter_chunked(self, size):
        for chunk in self.chunks:
            yield chunk


class FakeResponse:
    def __init__(
        self,
        *,
        status=200,
        headers=None,
        chunks=None,
        content_length=None,
        url="https://api.example.com/events",
    ):
        self.status = status
        self.headers = headers or {}
        self.content = FakeContent(chunks or [])
        self.content_length = content_length
        self.url = url

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc_value, traceback):
        return None


class FakeSession:
    def __init__(self, response):
        self.response = response
        self.request = Mock(return_value=response)
        self.closed = False

    async def close(self):
        self.closed = True


@pytest.mark.asyncio
async def test_client_returns_response(monkeypatch):
    response = FakeResponse(
        status=200,
        headers={"Content-Type": "application/json"},
        chunks=[b'{"events":', b"[]}"],
    )
    session = FakeSession(response)

    monkeypatch.setattr(
        outbound_http,
        "create_safe_session",
        lambda: session,
    )

    async with OutboundHTTPClient() as client:
        result = await client.request(
            "GET",
            "https://api.example.com/events",
        )

    assert result.status == 200
    assert result.body == b'{"events":[]}'
    assert result.headers["Content-Type"] == "application/json"
    assert session.closed is True


@pytest.mark.asyncio
async def test_client_disables_redirects(monkeypatch):
    response = FakeResponse(status=302)
    session = FakeSession(response)

    monkeypatch.setattr(
        outbound_http,
        "create_safe_session",
        lambda: session,
    )

    async with OutboundHTTPClient() as client:
        result = await client.request(
            "GET",
            "https://api.example.com/events",
        )

    assert result.status == 302
    assert session.request.call_args.kwargs["allow_redirects"] is False


@pytest.mark.asyncio
async def test_client_rejects_unsafe_url_before_request(monkeypatch):
    session = FakeSession(FakeResponse())

    monkeypatch.setattr(
        outbound_http,
        "create_safe_session",
        lambda: session,
    )

    async with OutboundHTTPClient() as client:
        with pytest.raises(outbound_http.OutboundURLValidationError):
            await client.request("GET", "https://127.0.0.1/events")

    session.request.assert_not_called()


@pytest.mark.asyncio
async def test_client_rejects_content_length_over_limit(monkeypatch):
    session = FakeSession(FakeResponse(content_length=11))

    monkeypatch.setattr(
        outbound_http,
        "create_safe_session",
        lambda: session,
    )

    async with OutboundHTTPClient(max_response_bytes=10) as client:
        with pytest.raises(OutboundResponseTooLargeError):
            await client.request(
                "GET",
                "https://api.example.com/events",
            )


@pytest.mark.asyncio
async def test_client_rejects_streamed_response_over_limit(monkeypatch):
    session = FakeSession(FakeResponse(chunks=[b"123456", b"78901"]))

    monkeypatch.setattr(
        outbound_http,
        "create_safe_session",
        lambda: session,
    )

    async with OutboundHTTPClient(max_response_bytes=10) as client:
        with pytest.raises(OutboundResponseTooLargeError):
            await client.request(
                "GET",
                "https://api.example.com/events",
            )


@pytest.mark.asyncio
async def test_client_accepts_response_at_exact_limit(monkeypatch):
    session = FakeSession(FakeResponse(chunks=[b"12345", b"67890"]))

    monkeypatch.setattr(
        outbound_http,
        "create_safe_session",
        lambda: session,
    )

    async with OutboundHTTPClient(max_response_bytes=10) as client:
        result = await client.request(
            "GET",
            "https://api.example.com/events",
        )

    assert result.body == b"1234567890"


@pytest.mark.asyncio
async def test_client_requires_context_manager():
    client = OutboundHTTPClient()

    with pytest.raises(RuntimeError, match="async with"):
        await client.request(
            "GET",
            "https://api.example.com/events",
        )


@pytest.mark.asyncio
async def test_client_closes_session_on_exit(monkeypatch):
    session = FakeSession(FakeResponse())

    monkeypatch.setattr(
        outbound_http,
        "create_safe_session",
        lambda: session,
    )

    client = OutboundHTTPClient()

    async with client:
        assert client._session is session

    assert session.closed is True
    assert client._session is None


def test_client_rejects_nonpositive_response_limit():
    with pytest.raises(ValueError, match="positive"):
        OutboundHTTPClient(max_response_bytes=0)


@pytest.mark.asyncio
async def test_client_rejects_json_and_data_together(monkeypatch):
    session = FakeSession(FakeResponse())

    monkeypatch.setattr(
        outbound_http,
        "create_safe_session",
        lambda: session,
    )

    async with OutboundHTTPClient() as client:
        with pytest.raises(ValueError, match="either json_body or data"):
            await client.request(
                "POST",
                "https://api.example.com/events",
                json_body={"event": "test"},
                data=b"payload",
            )

    session.request.assert_not_called()


@pytest.mark.asyncio
async def test_aiohttp_connects_using_resolver_returned_ip():
    """Verify aiohttp connects to the IP supplied by its custom resolver."""
    resolver_calls = []

    class TestResolver(AbstractResolver):
        async def resolve(self, host, port=0, family=socket.AF_INET):
            resolver_calls.append((host, port))

            # Test-only mapping. Production resolver still rejects loopback.
            return [
                {
                    "hostname": host,
                    "host": "127.0.0.1",
                    "port": port,
                    "family": socket.AF_INET,
                    "proto": socket.IPPROTO_TCP,
                    "flags": socket.AI_NUMERICHOST,
                }
            ]

        async def close(self):
            pass

    async def handle_request(reader, writer):
        await reader.read(1024)
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
        )
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(
        handle_request,
        host="127.0.0.1",
        port=0,
    )

    port = server.sockets[0].getsockname()[1]

    try:
        connector = aiohttp.TCPConnector(
            resolver=TestResolver(),
            use_dns_cache=False,
        )

        async with (
            aiohttp.ClientSession(
                connector=connector,
                trust_env=False,
            ) as session,
            session.get(f"http://example.test:{port}") as response,
        ):
            assert response.status == 200
            assert await response.text() == "ok"

        assert resolver_calls == [("example.test", port)]

    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_request_rejects_host_header() -> None:
    async with OutboundHTTPClient() as client:
        with pytest.raises(ValueError, match="Host header"):
            await client.request(
                "GET",
                "https://api.example.com",
                headers={"Host": "127.0.0.1"},
            )
