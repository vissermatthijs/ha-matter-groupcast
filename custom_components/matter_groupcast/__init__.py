"""Matter group commands for Home Assistant.

Sends one encrypted Matter group message to a group's IPv6 multicast address,
so every bulb in the group acts on the same packet instead of being addressed
one after the other. Group messages are not acknowledged, so a moment later the
member lights are compared with what was asked and any that missed the message
are corrected through the normal (acknowledged) Matter integration.

The bulbs must already hold the group key, the group membership and an access
entry for the group; groupcast.mjs "provision" does that.

configuration.yaml (example values; `groupcast.mjs info` prints your own):

    matter_groupcast:
      fabric_id: 1
      compressed_fabric_id: "0123456789ABCDEF"
      group_id: 1
      epoch_key: !secret matter_groupcast_epoch_key
      verify_entity: light.example_spots
"""

from __future__ import annotations

import logging
import socket
import time

import voluptuous as vol

from homeassistant.components import network
from homeassistant.const import EVENT_HOMEASSISTANT_STOP
from homeassistant.core import HomeAssistant, ServiceCall, callback
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers.event import async_call_later
from homeassistant.helpers.storage import Store
from homeassistant.helpers.typing import ConfigType
from homeassistant.util import dt as dt_util

from . import link, protocol

_LOGGER = logging.getLogger(__name__)

DOMAIN = "matter_groupcast"
EVENT_VERIFIED = "matter_groupcast_verified"

CONF_FABRIC_ID = "fabric_id"
CONF_COMPRESSED_FABRIC_ID = "compressed_fabric_id"
CONF_GROUP_ID = "group_id"
CONF_EPOCH_KEY = "epoch_key"
CONF_SOURCE_NODE_ID = "source_node_id"
CONF_INTERFACE = "interface"
CONF_LINK_LAYER = "link_layer"
CONF_REPEAT = "repeat"
CONF_VERIFY_ENTITY = "verify_entity"
CONF_VERIFY_DELAY = "verify_delay"

ATTR_BRIGHTNESS = "brightness"
ATTR_KELVIN = "color_temp_kelvin"
ATTR_HS = "hs_color"
ATTR_TRANSITION = "transition"
ATTR_VERIFY = "verify"


def _hex_bytes(length: int):
    def validate(value) -> bytes:
        try:
            raw = bytes.fromhex(str(value).strip())
        except ValueError as err:
            raise vol.Invalid("not a hexadecimal value") from err
        if len(raw) != length:
            raise vol.Invalid(f"must be {length} bytes ({length * 2} hex digits)")
        return raw

    return validate


def _link_layer(value) -> str:
    value = str(value).strip().lower()
    if value != "udp":
        try:
            link.parse_mac(value)
        except ValueError as err:
            raise vol.Invalid("use udp, multicast, broadcast or a MAC address") from err
    return value


CONFIG_SCHEMA = vol.Schema(
    {
        DOMAIN: vol.Schema(
            {
                vol.Required(CONF_FABRIC_ID): cv.positive_int,
                vol.Required(CONF_COMPRESSED_FABRIC_ID): _hex_bytes(8),
                vol.Required(CONF_GROUP_ID): vol.All(vol.Coerce(int), vol.Range(min=1, max=0xFEFF)),
                vol.Required(CONF_EPOCH_KEY): _hex_bytes(16),
                # A node id of our own, so this counter never collides with
                # anybody else's (groupcast.mjs uses 990001 by default).
                vol.Optional(CONF_SOURCE_NODE_ID, default=990002): cv.positive_int,
                vol.Optional(CONF_INTERFACE): cv.string,
                # How the packet is put on the network: "udp" (a normal socket),
                # or a hand-built frame addressed to "multicast", "broadcast"
                # or one MAC address. See link.py.
                vol.Optional(CONF_LINK_LAYER, default="udp"): _link_layer,
                # Extra copies of every packet. Off by default: single packets
                # proved reliable, and bulbs on older firmware stopped accepting
                # group messages after a few hundred of them (cause not proven;
                # fewer packets is the safe side).
                vol.Optional(CONF_REPEAT, default=0): vol.All(vol.Coerce(int), vol.Range(min=0, max=3)),
                vol.Optional(CONF_VERIFY_ENTITY): cv.entity_id,
                vol.Optional(CONF_VERIFY_DELAY, default=2.5): vol.All(vol.Coerce(float), vol.Range(min=0.5, max=30)),
            }
        )
    },
    extra=vol.ALLOW_EXTRA,
)

TURN_ON_SCHEMA = vol.Schema(
    {
        vol.Optional(ATTR_BRIGHTNESS): vol.All(vol.Coerce(int), vol.Range(min=1, max=255)),
        vol.Optional(ATTR_KELVIN): vol.All(vol.Coerce(int), vol.Range(min=1000, max=20000)),
        vol.Optional(ATTR_HS): vol.All(
            vol.Coerce(tuple),
            vol.ExactSequence(
                (
                    vol.All(vol.Coerce(float), vol.Range(min=0, max=360)),
                    vol.All(vol.Coerce(float), vol.Range(min=0, max=100)),
                )
            ),
        ),
        vol.Optional(ATTR_TRANSITION, default=0): vol.All(vol.Coerce(float), vol.Range(min=0, max=6000)),
        # False for effects that change the lights every few seconds: the
        # per-bulb check afterwards would only add traffic there.
        vol.Optional(ATTR_VERIFY, default=True): cv.boolean,
    }
)

# Message counters must never repeat or go back. The counter starts from the
# clock (16 steps per second since 2026) or from the block reserved on disk,
# whichever is higher, so it stays ahead even if the stored value is lost.
_COUNTER_EPOCH = 1767225600
_COUNTER_BLOCK = 1000
_REPEAT_GAP = 0.12
# A small pause between two different commands (colour, then brightness).
# Measured on the bulbs, both arrive even 30 ms apart; this is just margin.
_COMMAND_GAP = 0.1
# A bulb that ignored this many checked commands in a row is treated as not
# listening to group messages (not provisioned, or its firmware has stopped
# accepting them). It then gets every command directly as well, at once
# instead of only after the check. Every _PROBATION seconds it is left out
# once, to see whether it listens again.
_DEAF_AFTER = 2
_PROBATION = 600


class Groupcast:
    """Sends group commands and repairs bulbs that missed one."""

    def __init__(
        self, hass: HomeAssistant, conf: dict, interface: tuple[str, int], counter: int, store: Store, deaf: list[str]
    ) -> None:
        self.hass = hass
        self._deaf: set[str] = set(deaf)
        self._strikes: dict[str, int] = {}
        self._direct: set[str] = set()  # bulbs that also got the last command directly
        self._next_probation = time.monotonic() + _PROBATION
        self._interface = interface
        interface_index = interface[1]
        self.link_layer: str = conf[CONF_LINK_LAYER]
        self._frames: link.FrameSender | None = None
        self.session = protocol.GroupSession(
            epoch_key=conf[CONF_EPOCH_KEY],
            fabric_id=conf[CONF_FABRIC_ID],
            compressed_fabric_id=int.from_bytes(conf[CONF_COMPRESSED_FABRIC_ID], "big"),
            group_id=conf[CONF_GROUP_ID],
            source_node_id=conf[CONF_SOURCE_NODE_ID],
        )
        self.repeat: int = conf[CONF_REPEAT]
        self.verify_entity: str | None = conf.get(CONF_VERIFY_ENTITY)
        self.verify_delay: float = conf[CONF_VERIFY_DELAY]
        self._destination = (self.session.multicast_address, protocol.MATTER_PORT, 0, interface_index)
        self._store = store
        self._counter = counter
        self._reserved = counter + _COUNTER_BLOCK
        self._expect: dict = {}
        self._sent_at = dt_util.utcnow()
        self._final_check = False
        self._cancel_verify = None

        self._sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        self._sock.setblocking(False)
        self._sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 64)
        self._sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, interface_index)
        self._sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP, 0)
        if self.link_layer != "udp":
            self._frame_sender()

    def close(self) -> None:
        if self._cancel_verify:
            self._cancel_verify()
            self._cancel_verify = None
        self._sock.close()
        if self._frames:
            self._frames.close()

    def _frame_sender(self) -> link.FrameSender:
        if self._frames is None:
            self._frames = link.FrameSender(*self._interface)
        return self._frames

    def _wire(self, packet: bytes, via: str | None = None) -> None:
        """Put one datagram for the group on the network. Raises OSError on failure."""
        via = via or self.link_layer
        if via == "udp":
            self._sock.sendto(packet, self._destination)
        else:
            self._frame_sender().send(packet, self.session.multicast_address, protocol.MATTER_PORT, link.parse_mac(via))

    # ---------------------------------------------------------- sending ----

    def _next_counter(self) -> int:
        self._counter = (self._counter + 1) & 0xFFFFFFFF
        if self._counter + 100 >= self._reserved:
            self._reserved = self._counter + _COUNTER_BLOCK
            self._store.async_delay_save(self._stored, 0)
        return self._counter

    def _stored(self) -> dict:
        return {"reserved": self._reserved, "deaf": sorted(self._deaf)}

    def _members(self) -> list[str]:
        group = self.hass.states.get(self.verify_entity) if self.verify_entity else None
        if group is None:
            return []
        return list(group.attributes.get("entity_id") or [self.verify_entity])

    def _transmit(self, packet: bytes) -> None:
        try:
            self._wire(packet)
        except OSError as err:
            _LOGGER.warning("A group message could not be sent: %s", err)

    def _send(self, payloads: list[bytes]) -> None:
        """Send each payload as its own group message. Raises OSError on failure."""
        for index, payload in enumerate(payloads):
            packet = self.session.build(self._next_counter(), payload)
            start = _COMMAND_GAP * index
            if index == 0:
                self._wire(packet)
            else:
                self.hass.loop.call_later(start, self._transmit, packet)
            # The identical packet again: a bulb that already has it drops the
            # duplicate (same counter), one that missed it gets a second chance.
            for n in range(self.repeat):
                self.hass.loop.call_later(start + _REPEAT_GAP * (n + 1), self._transmit, packet)

    async def async_turn_on(self, call: ServiceCall) -> None:
        data = call.data
        transition: float = data[ATTR_TRANSITION]
        payloads: list[bytes] = []
        expect = {**self._expect, "on": True}
        if ATTR_KELVIN in data:
            payloads.append(protocol.command_color_temp(round(1_000_000 / data[ATTR_KELVIN]), transition))
            expect.pop(ATTR_HS, None)
            expect[ATTR_KELVIN] = data[ATTR_KELVIN]
        elif ATTR_HS in data:
            hue, sat = data[ATTR_HS]
            payloads.append(protocol.command_hue_sat(round(hue / 360 * 254), round(sat / 100 * 254), transition))
            expect.pop(ATTR_KELVIN, None)
            expect[ATTR_HS] = (hue, sat)
        group = self.hass.states.get(self.verify_entity) if self.verify_entity else None
        if ATTR_BRIGHTNESS in data:
            # Same scaling as Home Assistant's Matter integration (level 1-254).
            payloads.append(protocol.command_level(round(data[ATTR_BRIGHTNESS] / 255 * 253 + 1), transition))
            expect[ATTR_BRIGHTNESS] = data[ATTR_BRIGHTNESS]
        elif not payloads or group is None or group.state != "on":
            # A colour change while the lights are on needs no "on" as well.
            payloads.append(protocol.command_on())
        extra = transition + _COMMAND_GAP * (len(payloads) - 1)
        fallback = {k: v for k, v in data.items() if k != ATTR_VERIFY and (k != ATTR_TRANSITION or v)}
        await self._dispatch(payloads, expect, "turn_on", fallback, extra, data[ATTR_VERIFY])

    async def async_turn_off(self, call: ServiceCall) -> None:
        await self._dispatch([protocol.command_off()], {"on": False}, "turn_off", {}, 0)

    async def _dispatch(
        self, payloads: list[bytes], expect: dict, service: str, data: dict, transition: float, verify: bool = True
    ) -> None:
        if ATTR_HS in data:
            data = {**data, ATTR_HS: list(data[ATTR_HS])}
        try:
            self._send(payloads)
        except OSError as err:
            # No group message went out: use the ordinary path instead.
            self._expect = {}
            if not self.verify_entity:
                raise
            _LOGGER.warning("Group message could not be sent (%s); using %s directly", err, self.verify_entity)
            await self.hass.services.async_call("light", service, {"entity_id": self.verify_entity, **data})
            return
        if not self.verify_entity:
            return
        self._direct = set()
        if self._deaf:
            if verify and time.monotonic() >= self._next_probation:
                # Leave them out this once, so the check shows whether they listen again.
                self._next_probation = time.monotonic() + _PROBATION
            else:
                targets = [
                    entity_id
                    for entity_id in self._members()
                    if entity_id in self._deaf
                    and (state := self.hass.states.get(entity_id)) is not None
                    and state.state not in ("unavailable", "unknown")
                ]
                if targets:
                    self._direct = set(targets)
                    self.hass.async_create_task(
                        self.hass.services.async_call("light", service, {"entity_id": targets, **data})
                    )
        if self._cancel_verify:
            self._cancel_verify()
            self._cancel_verify = None
        if not verify:
            # Whatever was still waiting to be checked is out of date now.
            self._expect = {}
            return
        self._expect = expect
        self._sent_at = dt_util.utcnow()
        self._final_check = False
        self._cancel_verify = async_call_later(self.hass, self.verify_delay + transition, self._async_verify)

    async def async_debug_send(self, call: ServiceCall) -> None:
        """Diagnosis only: one datagram to the group address over a chosen
        link layer, with no follow-up check. Without a brightness it is a
        harmless marker that a listener on the network can look for."""
        data = call.data
        if ATTR_BRIGHTNESS in data:
            packet = self.session.build(self._next_counter(), protocol.command_level(round(data[ATTR_BRIGHTNESS] / 255 * 253 + 1), 0))
        else:
            packet = b"groupcast-probe " + data["via"].encode()
        self._wire(packet, data["via"])

    # -------------------------------------------------------- verifying ----

    @staticmethod
    def _differs(state, expect: dict) -> bool:
        if state.state != "on":
            return True
        attrs = state.attributes
        if ATTR_BRIGHTNESS in expect:
            if abs((attrs.get(ATTR_BRIGHTNESS) or 0) - expect[ATTR_BRIGHTNESS]) > 3:
                return True
        if ATTR_KELVIN in expect:
            kelvin = attrs.get(ATTR_KELVIN)
            if attrs.get("color_mode") != "color_temp" or not kelvin:
                return True
            if abs(1_000_000 / kelvin - 1_000_000 / expect[ATTR_KELVIN]) > 8:
                return True
        if ATTR_HS in expect:
            hs = attrs.get(ATTR_HS)
            if attrs.get("color_mode") not in ("hs", "xy") or not hs:
                return True
            hue_gap = abs(hs[0] - expect[ATTR_HS][0])
            if min(hue_gap, 360 - hue_gap) > 10 or abs(hs[1] - expect[ATTR_HS][1]) > 10:
                return True
        return False

    async def _async_verify(self, _now) -> None:
        """Compare the member lights with what was asked and correct the rest.

        A bulb that has reported nothing since the command most likely missed
        it and is corrected now. One that has reported but is not there yet is
        probably still fading or reporting, so it gets one later, final check.
        """
        self._cancel_verify = None
        expect = self._expect
        group = self.hass.states.get(self.verify_entity)
        if not expect or group is None:
            self._expect = {}
            return
        members = group.attributes.get("entity_id") or [self.verify_entity]
        checked = 0
        missed: list[str] = []
        pending: list[str] = []
        deaf_before = set(self._deaf)
        for entity_id in members:
            state = self.hass.states.get(entity_id)
            if state is None or state.state in ("unavailable", "unknown"):
                continue
            checked += 1
            if (state.state != "off") if not expect["on"] else self._differs(state, expect):
                if not self._final_check and state.last_updated > self._sent_at:
                    pending.append(entity_id)
                    continue
                missed.append(entity_id)
                if entity_id not in self._direct:
                    self._strikes[entity_id] = self._strikes.get(entity_id, 0) + 1
                    if self._strikes[entity_id] >= _DEAF_AFTER and entity_id not in self._deaf:
                        self._deaf.add(entity_id)
                        self._next_probation = time.monotonic() + _PROBATION
                        _LOGGER.warning("%s does not follow group commands; it is now also commanded directly", entity_id)
            elif entity_id not in self._direct:
                # It followed the group message on its own.
                self._strikes.pop(entity_id, None)
                if entity_id in self._deaf:
                    self._deaf.discard(entity_id)
                    _LOGGER.info("%s follows group commands again", entity_id)
        if self._deaf != deaf_before:
            self._store.async_delay_save(self._stored, 1)
        self.hass.bus.async_fire(
            EVENT_VERIFIED,
            {
                "checked": checked,
                "missed": missed,
                "still_changing": pending,
                "expected": _plain(expect),
                "sent_directly_too": sorted(self._direct),
                "not_listening": sorted(self._deaf),
            },
        )
        # Whatever is corrected below has been told directly; a later check of
        # this same command proves nothing about it.
        self._direct.update(missed)
        if pending:
            self._final_check = True
            self._cancel_verify = async_call_later(self.hass, self.verify_delay, self._async_verify)
        else:
            self._expect = {}
        if not missed:
            return
        _LOGGER.info("Group command missed by %s; correcting directly", ", ".join(missed))
        if not expect["on"]:
            await self.hass.services.async_call("light", "turn_off", {"entity_id": missed})
            return
        data: dict = {"entity_id": missed}
        if ATTR_BRIGHTNESS in expect:
            data[ATTR_BRIGHTNESS] = expect[ATTR_BRIGHTNESS]
        if ATTR_KELVIN in expect:
            data[ATTR_KELVIN] = expect[ATTR_KELVIN]
        if ATTR_HS in expect:
            data[ATTR_HS] = list(expect[ATTR_HS])
        await self.hass.services.async_call("light", "turn_on", data)


def _plain(expect: dict) -> dict:
    return {k: list(v) if isinstance(v, tuple) else v for k, v in expect.items()}


async def _interface(hass: HomeAssistant, name: str | None) -> tuple[str, int]:
    if name:
        return name, await hass.async_add_executor_job(socket.if_nametoindex, name)
    for adapter in await network.async_get_adapters(hass):
        if adapter["default"] and adapter["index"] is not None:
            return adapter["name"], adapter["index"]
    raise OSError("no default network adapter found; set 'interface'")


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    conf = config.get(DOMAIN)
    if conf is None:
        return True

    try:
        interface = await _interface(hass, conf.get(CONF_INTERFACE))
    except OSError as err:
        _LOGGER.error("Matter groupcast is not available: %s", err)
        return False

    store: Store = Store(hass, 1, DOMAIN)
    stored = await store.async_load() or {}
    by_clock = int((time.time() - _COUNTER_EPOCH) * 16) & 0xFFFFFFFF
    counter = max(int(stored.get("reserved", 0)), by_clock)
    deaf = [e for e in stored.get("deaf", []) if isinstance(e, str)]
    await store.async_save({"reserved": counter + _COUNTER_BLOCK, "deaf": deaf})

    try:
        groupcast = Groupcast(hass, conf, interface, counter, store, deaf)
    except (OSError, ValueError) as err:
        _LOGGER.error("Matter groupcast is not available: %s", err)
        return False

    hass.services.async_register(DOMAIN, "turn_on", groupcast.async_turn_on, schema=TURN_ON_SCHEMA)
    hass.services.async_register(DOMAIN, "turn_off", groupcast.async_turn_off, schema=vol.Schema({}))
    hass.services.async_register(
        DOMAIN,
        "debug_send",
        groupcast.async_debug_send,
        schema=vol.Schema(
            {
                vol.Required("via"): _link_layer,
                vol.Optional(ATTR_BRIGHTNESS): vol.All(vol.Coerce(int), vol.Range(min=1, max=255)),
            }
        ),
    )

    @callback
    def _stop(_event) -> None:
        groupcast.close()

    hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STOP, _stop)
    _LOGGER.info(
        "Matter groupcast ready: group %s to %s on %s, link layer %s",
        conf[CONF_GROUP_ID],
        groupcast.session.multicast_address,
        interface[0],
        groupcast.link_layer,
    )
    return True
