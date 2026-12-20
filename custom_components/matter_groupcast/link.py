"""Sends a UDP datagram as a hand-built Ethernet frame (Linux only).

A normal UDP socket always maps an IPv6 multicast destination to its multicast
MAC address. Switches, hypervisor bridges and access points that filter
multicast ("MLD snooping") may then not pass the frame on to the Thread border
router. Writing the frame ourselves lets us choose the link-layer destination,
for example the broadcast address, which every bridge has to flood.

Pure Python, no Home Assistant imports.
"""

from __future__ import annotations

import socket
import struct

ETHERTYPE_IPV6 = 0x86DD
BROADCAST = b"\xff" * 6


def parse_mac(text: str) -> bytes:
    """'broadcast', 'multicast' (returns b'') or aa:bb:cc:dd:ee:ff."""
    text = text.strip().lower()
    if text == "broadcast":
        return BROADCAST
    if text == "multicast":
        return b""
    raw = bytes.fromhex(text.replace(":", "").replace("-", ""))
    if len(raw) != 6:
        raise ValueError("a MAC address has 6 bytes")
    return raw


def multicast_mac(address: bytes) -> bytes:
    """The standard mapping: 33:33 followed by the last four address bytes."""
    return b"\x33\x33" + address[12:]


def _ones_complement_sum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total


def udp_checksum(source: bytes, destination: bytes, udp: bytes) -> int:
    pseudo = source + destination + struct.pack(">I3xB", len(udp), socket.IPPROTO_UDP)
    return (~_ones_complement_sum(pseudo + udp) & 0xFFFF) or 0xFFFF


def build_frame(
    *,
    source_mac: bytes,
    destination_mac: bytes,
    source_ip: bytes,
    destination_ip: bytes,
    source_port: int,
    destination_port: int,
    payload: bytes,
    hop_limit: int = 64,
) -> bytes:
    length = 8 + len(payload)
    udp = struct.pack(">HHHH", source_port, destination_port, length, 0) + payload
    udp = udp[:6] + struct.pack(">H", udp_checksum(source_ip, destination_ip, udp)) + payload
    ipv6 = struct.pack(">IHBB", 0x60000000, length, socket.IPPROTO_UDP, hop_limit) + source_ip + destination_ip
    return destination_mac + source_mac + struct.pack(">H", ETHERTYPE_IPV6) + ipv6 + udp


class FrameSender:
    """Writes frames on one network interface. Needs raw-socket rights."""

    def __init__(self, interface: str, interface_index: int) -> None:
        self._index = interface_index
        self._sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)  # type: ignore[attr-defined]
        self._sock.bind((interface, 0))
        self._sock.setblocking(False)
        self._mac: bytes = self._sock.getsockname()[4]

    def close(self) -> None:
        self._sock.close()

    def _source(self, address: str, port: int) -> tuple[bytes, int]:
        """The source address and port the kernel itself would use."""
        probe = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        try:
            probe.connect((address, port, 0, self._index))
            name = probe.getsockname()
            return socket.inet_pton(socket.AF_INET6, name[0].split("%")[0]), name[1]
        finally:
            probe.close()

    def send(self, payload: bytes, address: str, port: int, destination_mac: bytes = b"") -> None:
        destination_ip = socket.inet_pton(socket.AF_INET6, address)
        source_ip, source_port = self._source(address, port)
        self._sock.send(
            build_frame(
                source_mac=self._mac,
                destination_mac=destination_mac or multicast_mac(destination_ip),
                source_ip=source_ip,
                destination_ip=destination_ip,
                source_port=source_port,
                destination_port=port,
                payload=payload,
            )
        )
