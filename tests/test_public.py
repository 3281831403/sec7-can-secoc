"""Public contract tests for CAN FD decoding and SecOC verification."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from cansecoc import (
    compute_mac,
    new_monitor,
    parse_can_frame,
    verify_frame,
)

KEY = b"ecu-secret-key"


def reference_mac(key, identifier, payload, freshness):
    message = identifier.to_bytes(4, "big") + payload + freshness.to_bytes(4, "big")
    return hmac.new(key, message, hashlib.sha256).digest()[:8]


def can(identifier, data, extended=False, dlc=None):
    header = identifier | (0x80000000 if extended else 0)
    dlc = len(data) if dlc is None else dlc
    return header.to_bytes(4, "big") + bytes([dlc]) + data


def secured(identifier, payload, freshness, key=KEY, mac=None):
    mac = reference_mac(key, identifier, payload, freshness) if mac is None else mac
    return freshness.to_bytes(4, "big") + payload + mac


def test_frames_are_decoded_and_dlc_is_bounded() -> None:
    frame = parse_can_frame(can(0x123, b"payload!"))
    assert (frame.identifier, frame.extended, frame.dlc) == (0x123, False, 8)
    assert frame.data == b"payload!"
    with pytest.raises(ValueError):
        parse_can_frame(can(0x123, b"x" * 65, dlc=65))


def test_extended_identifiers_keep_all_bits() -> None:
    frame = parse_can_frame(can(0x1ABCDEF, b"x", extended=True))
    assert frame.extended is True
    assert frame.identifier == 0x1ABCDEF
    assert parse_can_frame(can(0x7FF, b"x")).identifier == 0x7FF


def test_authenticator_covers_identifier_payload_and_freshness() -> None:
    payload = b"\x01\x02\x03"
    assert compute_mac(KEY, 0x123, payload, 9) == reference_mac(KEY, 0x123, payload, 9)
    assert len(compute_mac(KEY, 0x123, payload, 9)) == 8


def test_repeated_freshness_is_rejected() -> None:
    monitor = new_monitor([0x123])
    frame = parse_can_frame(can(0x123, secured(0x123, b"abc", 7)))
    assert verify_frame(frame, monitor, KEY).ok is True
    assert verify_frame(frame, monitor, KEY).ok is False


def test_unknown_identifiers_are_rejected() -> None:
    monitor = new_monitor([0x123])
    frame = parse_can_frame(can(0x456, secured(0x456, b"abc", 1)))
    result = verify_frame(frame, monitor, KEY)
    assert result.ok is False
    assert result.reason == "unknown can identifier"