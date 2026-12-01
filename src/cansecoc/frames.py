"""CAN FD frame decoding and SecOC authenticator verification.

A frame is four identifier bytes (bit 31 marks an extended identifier), one
DLC byte and the payload.  A secured PDU carries a four byte freshness value,
the user payload and an eight byte truncated HMAC-SHA256 authenticator.  The
monitor keeps the last accepted freshness per identifier and only advances it
after the authenticator matched.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field

EXTENDED_BIT = 0x80000000
STANDARD_MASK = 0x7FF
EXTENDED_MASK = 0x1FFFFFFF
MAX_DLC = 64
FRESHNESS_BYTES = 4
MAC_BYTES = 8
MIN_PAYLOAD_BYTES = 1


class CanError(ValueError):
    """Raised when a CAN frame cannot be decoded."""


class SecocError(ValueError):
    """Raised when a secured PDU is malformed."""


@dataclass(frozen=True)
class CanFrame:
    identifier: int
    extended: bool
    dlc: int
    data: bytes


@dataclass(frozen=True)
class Secured:
    freshness: int
    payload: bytes
    mac: bytes


@dataclass(frozen=True)
class Result:
    ok: bool
    identifier: int
    reason: str
    freshness: int = 0


@dataclass
class Monitor:
    identifiers: tuple
    window: int
    freshness: dict = field(default_factory=dict)
    valid: int = 0
    invalid: int = 0

    def allows(self, identifier):
        """Only identifiers explicitly listed in the monitor may be used."""
        return identifier in self.identifiers

    def accept(self, identifier, value):
        """Check and advance the freshness value for one identifier.

        The value must be strictly greater than the last accepted value and
        may not advance by more than ``window``.  A rejected value leaves the
        stored state untouched.
        """
        last = self.freshness.get(identifier)
        if last is None:
            self.freshness[identifier] = value
            return True
        if value <= last:
            return False
        if self.window is not None and value - last > self.window:
            return False
        self.freshness[identifier] = value
        return True


def _as_bytes(data):
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    raise CanError("value must be bytes")


def parse_can_frame(raw):
    """Decode one CAN FD frame."""
    data = _as_bytes(raw)
    if len(data) < 5:
        raise CanError("frame shorter than the header")
    header = int.from_bytes(data[0:4], "big")
    extended = bool(header & EXTENDED_BIT)
    identifier = header & (EXTENDED_MASK if extended else STANDARD_MASK)
    dlc = data[4]
    if dlc > MAX_DLC:
        raise CanError("dlc exceeds the maximum frame length")
    if len(data) != 5 + dlc:
        raise CanError("payload length does not match the dlc")
    return CanFrame(
        identifier=identifier, extended=extended, dlc=dlc, data=data[5:]
    )


def parse_secured(frame):
    """Split a secured PDU into freshness, payload and authenticator.

    Layout: four byte freshness, at least one payload byte, eight byte
    truncated authenticator.
    """
    if not isinstance(frame, CanFrame):
        raise SecocError("parse_secured needs a frame")
    data = frame.data
    if len(data) < FRESHNESS_BYTES + MIN_PAYLOAD_BYTES + MAC_BYTES:
        raise SecocError("secured pdu is too short")
    freshness = int.from_bytes(data[:FRESHNESS_BYTES], "big")
    mac = data[-MAC_BYTES:]
    payload = data[FRESHNESS_BYTES:-MAC_BYTES]
    return Secured(freshness=freshness, payload=payload, mac=mac)


def compute_mac(key, identifier, payload, freshness):
    """Return the truncated authenticator of one secured PDU.

    The authenticator is the first eight bytes of
    ``HMAC-SHA256(identifier || payload || freshness)`` where the identifier
    and freshness are four byte big-endian values.
    """
    if not isinstance(key, (bytes, bytearray)) or not key:
        raise SecocError("key must be non empty bytes")
    identifier = int(identifier)
    freshness = int(freshness)
    if not 0 <= identifier <= EXTENDED_MASK:
        raise SecocError("identifier does not fit in four bytes")
    if not 0 <= freshness <= 0xFFFFFFFF:
        raise SecocError("freshness does not fit in four bytes")
    message = (
        identifier.to_bytes(FRESHNESS_BYTES, "big")
        + bytes(payload)
        + freshness.to_bytes(FRESHNESS_BYTES, "big")
    )
    return hmac.new(bytes(key), message, hashlib.sha256).digest()[:MAC_BYTES]


def new_monitor(identifiers=None, window=15):
    """Create a monitor for the given identifiers and freshness window."""
    if window is not None and window < 1:
        raise SecocError("window must be positive")
    return Monitor(identifiers=tuple(identifiers or ()), window=window)


def verify_frame(frame, monitor, key):
    """Verify one frame: identifier, authenticator, then freshness.

    The authenticator is checked before the monitor is allowed to advance, so
    a forged frame cannot move the freshness state and a later legitimate
    frame is still accepted.
    """
    if not isinstance(frame, CanFrame):
        raise SecocError("verify_frame needs a frame")
    if not isinstance(monitor, Monitor):
        raise SecocError("verify_frame needs a monitor")
    if not monitor.allows(frame.identifier):
        monitor.invalid += 1
        return Result(False, frame.identifier, "unknown can identifier")
    try:
        secured = parse_secured(frame)
    except SecocError as error:
        monitor.invalid += 1
        return Result(False, frame.identifier, str(error))
    expected = compute_mac(key, frame.identifier, secured.payload, secured.freshness)
    if not hmac.compare_digest(expected, secured.mac):
        monitor.invalid += 1
        return Result(False, frame.identifier, "bad authenticator", secured.freshness)
    if not monitor.accept(frame.identifier, secured.freshness):
        monitor.invalid += 1
        return Result(False, frame.identifier, "freshness rejected", secured.freshness)
    monitor.valid += 1
    return Result(True, frame.identifier, "verified", secured.freshness)


def run_bus(frames, monitor, key):
    """Verify a whole capture, returning one result per decodable frame."""
    results = []
    for raw in frames:
        try:
            frame = parse_can_frame(raw)
        except CanError as error:
            monitor.invalid += 1
            results.append(Result(False, 0, str(error)))
            continue
        results.append(verify_frame(frame, monitor, key))
    return results


def format_results(results):
    """Render results as one stable line each."""
    return "\n".join(
        "%s id=0x%08x freshness=%d %s"
        % ("ok" if item.ok else "reject", item.identifier, item.freshness, item.reason)
        for item in results
    )
