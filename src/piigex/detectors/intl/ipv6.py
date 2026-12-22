from __future__ import annotations

import ipaddress
import re

from piigex.detectors import register
from piigex.detectors.base import Detector

_H = r"[0-9A-Fa-f]{1,4}"
_V4 = r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}"
# What may come before an IPv4 tail: six groups, or up to five around one ::
_V4_HEAD = "|".join(
    [rf"(?:{_H}:){{6}}", rf"::(?:{_H}:){{0,5}}"]
    + [rf"(?:{_H}:){{{n}}}:(?:{_H}:){{0,{5 - n}}}" for n in range(1, 6)]
)
_V4_TAIL = re.compile(rf"(?<=:){_V4}\Z")


class Ipv6Detector(Detector):
    # IPv6 addresses per RFC 4291. https://tools.ietf.org/html/rfc4291
    # Covers full form, :: compressed forms, ::1 loopback, and an IPv4 address in
    # place of the last two groups (::ffff:192.0.2.1, 64:ff9b::192.0.2.1).
    name = "intl_ipv6"
    token = "IPV6"
    region = "intl"
    feasibility = "high"
    default_enabled = True

    pattern = re.compile(
        r"(?<![:\w])"
        r"(?=[0-9A-Fa-f]{0,4}:)"  # what every form below starts with, to fail fast
        r"(?:"
        # IPv4 tail, which nothing but a digit can extend: a port may follow it
        rf"(?:{_V4_HEAD}){_V4}(?![0-9])"
        r"|(?:"
        rf"(?:{_H}:){{7}}{_H}"  # full: 8 groups
        rf"|(?:{_H}:){{1,7}}:"  # ends with ::
        rf"|(?:{_H}:){{1,6}}:{_H}"  # one :: gap
        rf"|(?:{_H}:){{1,5}}(?::{_H}){{2}}"
        rf"|(?:{_H}:){{1,4}}(?::{_H}){{3}}"
        rf"|(?:{_H}:){{1,3}}(?::{_H}){{4}}"
        rf"|(?:{_H}:){{1,2}}(?::{_H}){{5}}"
        rf"|{_H}:(?::{_H}){{6}}"
        rf"|::(?:{_H}:){{0,6}}{_H}"  # starts with ::
        r"|::"  # all-zeros
        r")"
        r"(?![:\w])"
        r")",
    )

    def validate(self, candidate: str) -> bool:
        # An octet out of range (::ffff:203.0.113.999) still counts, because the
        # head alone is an address and the rest of the tail would stay in clear.
        candidate = _V4_TAIL.sub("0:0", candidate)
        try:
            ipaddress.IPv6Address(candidate)
            return True
        except ValueError:
            return False

    def normalize(self, candidate: str) -> str:
        try:
            return str(ipaddress.IPv6Address(candidate).compressed)
        except ValueError:
            return candidate


register(Ipv6Detector())
