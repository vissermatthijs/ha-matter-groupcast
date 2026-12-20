"""Builds encrypted Matter group messages.

Pure Python (standard library plus `cryptography`), no Home Assistant imports,
so it can be tested on its own. Written against the Matter specification and
byte-for-byte checked against groupcast.mjs, which was proven on the bulbs.
"""

from __future__ import annotations

import os
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MATTER_PORT = 5540

CLUSTER_ONOFF = 0x0006
CLUSTER_LEVEL = 0x0008
CLUSTER_COLOR = 0x0300

# ColorControl option bit 0: act on the command even while the light is off.
EXECUTE_IF_OFF = 0x01


# ------------------------------------------------------------------ TLV ----


def _uint(tag: int, value: int) -> bytes:
    if value <= 0xFF:
        return bytes([0x24, tag, value])
    if value <= 0xFFFF:
        return bytes([0x25, tag]) + struct.pack("<H", value)
    return bytes([0x26, tag]) + struct.pack("<I", value)


def _bool(tag: int, value: bool) -> bytes:
    return bytes([0x29 if value else 0x28, tag])


def _container(control: int, tag: int | None, *items: bytes) -> bytes:
    head = bytes([control]) if tag is None else bytes([control, tag])
    return head + b"".join(items) + b"\x18"


def encode_invoke(cluster_id: int, command_id: int, fields: tuple[bytes, ...] = ()) -> bytes:
    """InvokeRequestMessage with one command.

    A group command has no endpoint in its path: each bulb's own group table
    decides which of its endpoints the command reaches.
    """
    command_path = _container(0x37, 0, _uint(1, cluster_id), _uint(2, command_id))
    command_data = _container(0x15, None, command_path, _container(0x35, 1, *fields))
    return _container(
        0x15,
        None,
        _bool(0, True),  # SuppressResponse: nobody answers a group message
        _bool(1, False),  # TimedRequest
        _container(0x36, 2, command_data),
        _uint(0xFF, 11),  # InteractionModelRevision
    )


def _tenths(seconds: float) -> int:
    return max(0, min(0xFFFF, round(seconds * 10)))


def command_off() -> bytes:
    return encode_invoke(CLUSTER_ONOFF, 0x00)


def command_on() -> bytes:
    return encode_invoke(CLUSTER_ONOFF, 0x01)


def command_level(level: int, transition: float = 0) -> bytes:
    """MoveToLevelWithOnOff. Level 1-254; also switches the light on."""
    return encode_invoke(
        CLUSTER_LEVEL,
        0x04,
        (
            _uint(0, max(1, min(254, round(level)))),
            _uint(1, _tenths(transition)),
            _uint(2, 0),  # OptionsMask
            _uint(3, 0),  # OptionsOverride
        ),
    )


def command_color_temp(mireds: int, transition: float = 0) -> bytes:
    """MoveToColorTemperature, also applied while the light is off."""
    return encode_invoke(
        CLUSTER_COLOR,
        0x0A,
        (
            _uint(0, max(1, min(0xFEFF, round(mireds)))),
            _uint(1, _tenths(transition)),
            _uint(2, EXECUTE_IF_OFF),
            _uint(3, EXECUTE_IF_OFF),
        ),
    )


def command_hue_sat(hue: int, saturation: int, transition: float = 0) -> bytes:
    """MoveToHueAndSaturation, both 0-254, also applied while the light is off."""
    return encode_invoke(
        CLUSTER_COLOR,
        0x06,
        (
            _uint(0, max(0, min(254, round(hue)))),
            _uint(1, max(0, min(254, round(saturation)))),
            _uint(2, _tenths(transition)),
            _uint(3, EXECUTE_IF_OFF),
            _uint(4, EXECUTE_IF_OFF),
        ),
    )


# -------------------------------------------------------------- session ----


def _hkdf(key: bytes, salt: bytes | None, info: bytes, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(key)


class GroupSession:
    """Everything needed to address one Matter group on one fabric."""

    def __init__(
        self,
        *,
        epoch_key: bytes,
        fabric_id: int,
        compressed_fabric_id: int,
        group_id: int,
        source_node_id: int,
    ) -> None:
        if len(epoch_key) != 16:
            raise ValueError("The group epoch key must be 16 bytes")
        if not 0x0001 <= group_id <= 0xFEFF:
            raise ValueError("Group id out of range")
        self.group_id = group_id
        self.source_node_id = source_node_id
        # Operational key = HKDF(epoch key, salt = compressed fabric id, "GroupKey v1.0").
        self._key = _hkdf(epoch_key, struct.pack(">Q", compressed_fabric_id), b"GroupKey v1.0", 16)
        # Session id = HKDF(operational key, no salt, "GroupKeyHash"), big-endian.
        self.session_id = struct.unpack(">H", _hkdf(self._key, None, b"GroupKeyHash", 2))[0]
        self._aead = AESCCM(self._key, tag_length=16)
        # Per-group multicast address: FF35:0040:FD<fabric id>00:<group id>.
        raw = b"\xff\x35\x00\x40\xfd" + struct.pack(">Q", fabric_id) + b"\x00" + struct.pack(">H", group_id)
        self.multicast_address = ":".join(f"{struct.unpack('>H', raw[i:i + 2])[0]:x}" for i in range(0, 16, 2))

    def build(self, counter: int, payload: bytes, exchange_id: int | None = None) -> bytes:
        """One complete datagram: header, encrypted payload, 16-byte tag."""
        security_flags = 0x01  # session type: group; no privacy, no extensions
        source = struct.pack("<Q", self.source_node_id)
        counter_bytes = struct.pack("<I", counter & 0xFFFFFFFF)
        header = (
            b"\x06"  # version 0, source node id present, destination is a group id
            + struct.pack("<H", self.session_id)
            + bytes([security_flags])
            + counter_bytes
            + source
            + struct.pack("<H", self.group_id)
        )
        if exchange_id is None:
            exchange_id = struct.unpack("<H", os.urandom(2))[0]
        protocol_header = (
            b"\x01"  # exchange flags: initiator, no acknowledgement requested
            + b"\x08"  # opcode: InvokeRequest
            + struct.pack("<H", exchange_id)
            + struct.pack("<H", 0x0001)  # protocol: Interaction Model
        )
        nonce = bytes([security_flags]) + counter_bytes + source
        return header + self._aead.encrypt(nonce, protocol_header + payload, header)
