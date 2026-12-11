import socket

import pytest

from sentriqai.services.outbound_http import (
    OutboundURLValidationError,
    SafeDNSResolver,
    _is_safe_ip,
    validate_outbound_url,
)


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "fc00::1",
        "fe80::1",
        "ff02::1",
        "2001:db8::1",
    ],
)
def test_unsafe_ip_addresses_are_rejected(address):
    assert _is_safe_ip(address) is False


@pytest.mark.parametrize(
    "address",
    [
        "8.8.8.8",
        "1.1.1.1",
        "2606:4700:4700::1111",
    ],
)
def test_public_ip_addresses_are_allowed(address):
    assert _is_safe_ip(address) is True


@pytest.mark.parametrize(
    "url",
    [
        "http://api.example.com",
        "https://localhost",
        "https://internal.local",
        "https://service.localhost",
        "https://127.0.0.1",
        "https://10.0.0.1",
        "https://169.254.169.254",
        "https://user:password@api.example.com",
        "https://api.example.com:8443",
        "https://api.example.com/path#fragment",
    ],
)
def test_unsafe_urls_are_rejected(url):
    with pytest.raises(OutboundURLValidationError):
        validate_outbound_url(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://api.example.com",
        "https://api.example.com/v1/events",
        "https://8.8.8.8",
    ],
)
def test_valid_urls_are_accepted(url):
    assert validate_outbound_url(url).scheme == "https"


class FakeResolverLoop:
    def __init__(self, addresses):
        self.addresses = addresses

    async def getaddrinfo(self, *args, **kwargs):
        return self.addresses


def dns_result(address, family=socket.AF_INET):
    return (
        family,
        socket.SOCK_STREAM,
        socket.IPPROTO_TCP,
        "",
        (address, 443),
    )


@pytest.mark.asyncio
async def test_dns_resolver_accepts_public_ip(monkeypatch):
    import asyncio

    monkeypatch.setattr(
        asyncio,
        "get_running_loop",
        lambda: FakeResolverLoop([dns_result("8.8.8.8")]),
    )

    resolver = SafeDNSResolver()

    results = await resolver.resolve(
        "api.example.com",
        443,
        socket.AF_UNSPEC,
    )

    assert len(results) == 1
    assert results[0]["host"] == "8.8.8.8"


@pytest.mark.asyncio
async def test_dns_resolver_rejects_private_ip(monkeypatch):
    import asyncio

    monkeypatch.setattr(
        asyncio,
        "get_running_loop",
        lambda: FakeResolverLoop([dns_result("192.168.1.10")]),
    )

    resolver = SafeDNSResolver()

    with pytest.raises(OSError, match="unsafe IP"):
        await resolver.resolve(
            "api.example.com",
            443,
            socket.AF_UNSPEC,
        )


@pytest.mark.asyncio
async def test_dns_resolver_rejects_mixed_public_and_private_ips(monkeypatch):
    import asyncio

    monkeypatch.setattr(
        asyncio,
        "get_running_loop",
        lambda: FakeResolverLoop(
            [
                dns_result("8.8.8.8"),
                dns_result("192.168.1.10"),
            ]
        ),
    )

    resolver = SafeDNSResolver()

    with pytest.raises(OSError, match="unsafe IP"):
        await resolver.resolve(
            "api.example.com",
            443,
            socket.AF_UNSPEC,
        )


@pytest.mark.asyncio
async def test_dns_resolver_rejects_local_hostname():
    resolver = SafeDNSResolver()

    with pytest.raises(OSError, match="Local hostnames"):
        await resolver.resolve("localhost", 443)


@pytest.mark.asyncio
async def test_dns_resolver_rejects_unsafe_ip_literal():
    resolver = SafeDNSResolver()

    with pytest.raises(OSError, match="Unsafe destination IP"):
        await resolver.resolve("127.0.0.1", 443)


@pytest.mark.asyncio
async def test_dns_resolver_accepts_public_ip_literal():
    resolver = SafeDNSResolver()

    results = await resolver.resolve("8.8.8.8", 443)

    assert len(results) == 1
    assert results[0]["host"] == "8.8.8.8"
