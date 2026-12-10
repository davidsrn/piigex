from __future__ import annotations

import re

from piigex.detectors import register
from piigex.detectors.base import Detector

_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]\d|\d)"


def _names_no_host(n: int) -> bool:
    # 0.0.0.0, 127.0.0.0/8, 224.0.0.0/4 (multicast), 240.0.0.0/4 (reserved,
    # 255.255.255.255 included) and every contiguous netmask such as
    # 255.255.255.0 or 128.0.0.0. Written out: the ipaddress flags changed
    # between Python versions.
    if n == 0 or n >> 24 == 127 or n >> 28 in (0xE, 0xF):
        return True
    inv = n ^ 0xFFFFFFFF
    return inv & (inv + 1) == 0


class Ipv4Detector(Detector):
    # IPv4 addresses per RFC 791. https://tools.ietf.org/html/rfc791
    name = "intl_ipv4"
    token = "IPV4"
    region = "intl"
    feasibility = "high"
    default_enabled = True

    pattern = re.compile(
        rf"(?<![.\d]){_OCTET}\.{_OCTET}\.{_OCTET}\.{_OCTET}(?!\d|\.[A-Za-z0-9_\-.])",
        re.ASCII,
    )

    def validate(self, candidate: str) -> bool:
        parts = candidate.split(".")
        if len(parts) != 4:
            return False
        try:
            octets = [int(p) for p in parts]
        except ValueError:
            return False
        if not all(0 <= o <= 255 for o in octets):
            return False
        n = octets[0] << 24 | octets[1] << 16 | octets[2] << 8 | octets[3]
        return not _names_no_host(n)

    def normalize(self, candidate: str) -> str:
        return candidate


register(Ipv4Detector())
