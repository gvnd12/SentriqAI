import asyncio
import ipaddress
import socket
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Self

import aiohttp
from aiohttp.abc import AbstractResolver
from yarl import URL


class OutboundURLValidationError(ValueError): ...


def _is_safe_ip(address: str) -> bool:

    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False

    if (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return False

    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return _is_safe_ip(str(ip.ipv4_mapped))

    return True


def validate_outbound_url(value: str) -> URL:
    try:
        url = URL(value)
    except (TypeError, ValueError) as exc:
        raise OutboundURLValidationError("Invalid outbound URL.") from exc

    if not url.is_absolute() or url.scheme != "https":
        raise OutboundURLValidationError("Only absolute HTTPS URLs are allowed.")

    if not url.host:
        raise OutboundURLValidationError("URL hostname is required.")

    if url.user is not None or url.password is not None:
        raise OutboundURLValidationError("Credentials must not be embedded in URLs.")

    if url.fragment:
        raise OutboundURLValidationError("URL fragments are not allowed.")

    if url.port != 443:
        raise OutboundURLValidationError("Only HTTPS port 443 is allowed.")

    hostname = url.raw_host.lower().rstrip(".")

    if hostname == "localhost" or hostname.endswith((".localhost", ".local")):
        raise OutboundURLValidationError("Local hostnames are not allowed.")

    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        if not _is_safe_ip(hostname):
            raise OutboundURLValidationError(
                "The destination IP address is not publicly routable."
            )

    return url


class SafeDNSResolver(AbstractResolver):
    async def resolve(
        self, host: str, port: int = 0, family: int = socket.AF_INET
    ) -> list[dict[str, object]]:
        hostname = host.lower().rstrip(".")

        if hostname == "localhost" or hostname.endswith((".localhost", ".local")):
            raise OSError("Local hostnames are not allowed.")

        try:
            literal_ip = ipaddress.ip_address(hostname)
        except ValueError:
            literal_ip = None

        if literal_ip is not None:
            if not _is_safe_ip(str(literal_ip)):
                raise OSError("Unsafe destination IP address.")
            return [
                {
                    "hostname": host,
                    "host": str(literal_ip),
                    "port": port,
                    "family": socket.AF_INET6
                    if literal_ip.version == 6
                    else socket.AF_INET,
                    "proto": 0,
                    "flags": 0,
                }
            ]
        loop = asyncio.get_running_loop()

        addresses = await loop.getaddrinfo(
            host,
            port,
            family=family,
            type=socket.SOCK_STREAM,
        )

        if not addresses:
            raise OSError("Hostname did not resolve to any IP addresses.")

        resolved = []
        seen = set()

        for address_info in addresses:
            address_family, _, proto, _, sockaddr = address_info
            address = sockaddr[0]

            if not _is_safe_ip(address):
                raise OSError("Hostname resolved to an unsafe IP address.")

            key = (address_family, address)

            if key in seen:
                continue
            seen.add(key)

            resolved.append(
                {
                    "hostname": host,
                    "host": address,
                    "port": port,
                    "family": address_family,
                    "proto": proto,
                    "flags": 0,
                }
            )

        return resolved

    async def close(self) -> None: ...


def create_safe_session() -> aiohttp.ClientSession:

    connector = aiohttp.TCPConnector(
        resolver=SafeDNSResolver(), use_dns_cache=False, ssl=True
    )

    timeout = aiohttp.ClientTimeout(total=30, connect=10, sock_read=20)

    return aiohttp.ClientSession(
        connector=connector, timeout=timeout, trust_env=False, raise_for_status=False
    )


DEFAULT_MAX_RESPONSE_BYTES = 5 * 1024 * 1024


class OutboundResponseTooLargeError(Exception): ...


@dataclass(frozen=True)
class OutboundHTTPResponse:
    status: int
    headers: dict[str, str]
    body: bytes
    url: str


class OutboundHTTPClient:
    def __init__(
        self,
        *,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    ) -> None:
        if max_response_bytes <= 0:
            raise ValueError("max_response_bytes must be positive.")

        self._max_response_bytes = max_response_bytes
        self._session: aiohttp.ClientSession | None = None

    async def __aenter__(self) -> Self:
        if self._session is not None:
            raise RuntimeError("HTTP client is already initialized.")

        self._session = create_safe_session()
        return self

    async def __aexit__(self, exc_type, exc_value, traceback) -> None:
        if self._session is not None:
            await self._session.close()
            self._session = None

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, str | int | float] | None = None,
        json_body: Any = None,
        data: bytes | str | None = None,
    ) -> OutboundHTTPResponse:

        if self._session is None:
            raise RuntimeError("Use OutboundHTTPClient inside an async with block.")

        if json_body is not None and data is not None:
            raise ValueError("Specify either json_body or data, not both.")

        validated_url = validate_outbound_url(url)

        if headers and any(name.lower() == "host" for name in headers):
            raise ValueError("Overriding the Host header is not allowed.")

        async with self._session.request(
            method=method.upper(),
            url=validated_url,
            headers=headers,
            params=params,
            json=json_body,
            data=data,
            allow_redirects=False,
        ) as response:
            content_length = response.content_length

            if content_length is not None and content_length > self._max_response_bytes:
                raise OutboundResponseTooLargeError(
                    "Response exceeds the configured size limit."
                )

            body = bytearray()

            async for chunk in response.content.iter_chunked(64 * 1024):
                if len(body) + len(chunk) > self._max_response_bytes:
                    raise OutboundResponseTooLargeError(
                        "Response exceeds the configured size limit."
                    )

                body.extend(chunk)

            return OutboundHTTPResponse(
                status=response.status,
                headers=dict(response.headers),
                body=bytes(body),
                url=str(response.url),
            )
