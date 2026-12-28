"""Offline syntax checks for the Linux preview; no resolution or networking."""
import ipaddress
import re
from dataclasses import dataclass, field

_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
_PIN = re.compile(r"[0-9A-Fa-f]{64}")


class ProfileError(ValueError):
    """Fixed user-facing errors, never echoing field contents."""


@dataclass(frozen=True)
class ConnectionProfile:
    host: str = field(repr=False)
    tcp: int
    udp: int | None
    spa: int | None
    gatekeeper: bytes = field(repr=False)
    executor: bytes = field(repr=False)

    @classmethod
    def parse(cls, host, tcp, udp, spa, gatekeeper, executor):
        return cls(_host(host), _port(tcp, "TCP"), _port(udp, "UDP", optional=True),
                   _port(spa, "SPA", optional=True),
                   _pin(gatekeeper, "Gatekeeper"), _pin(executor, "Executor"))


def _host(raw):
    host = raw.strip()
    if host.startswith("[") and host.endswith("]") and ":" in host:
        host = host[1:-1]
    if "%" not in host:
        try:
            return str(ipaddress.ip_address(host))
        except ValueError:
            pass
    labels = host.removesuffix(".").split(".")
    if (len(host.removesuffix(".")) <= 253 and all(_LABEL.fullmatch(s) for s in labels)
            and not all(s.isdigit() for s in labels)):
        return host.lower()
    raise ProfileError("Enter a host name or IP address, without a scheme, port or path.")


def _port(raw, name, optional=False):
    value = raw.strip()
    if optional and not value:
        return None
    if not re.fullmatch(r"[0-9]{1,5}", value) or not 1 <= int(value) <= 65535:
        raise ProfileError(f"{name} port must be from 1 to 65535.")
    return int(value)


def _pin(raw, name):
    value = raw.strip()
    if not _PIN.fullmatch(value):
        raise ProfileError(f"{name} public key must have exactly 64 hexadecimal digits.")
    return bytes.fromhex(value)
