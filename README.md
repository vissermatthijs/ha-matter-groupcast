# Matter Groupcast for Home Assistant

Matter group (multicast) commands for Home Assistant: all lights in a group react at the same moment, with no "popcorn effect".

- `custom_components/matter_groupcast/` is a Home Assistant custom component with the services `matter_groupcast.turn_on` and `matter_groupcast.turn_off`. Each call sends one encrypted Matter group message.
- `groupcast.mjs` is a command-line tool (Node.js) that prepares the bulbs for this: it writes a group key, the group membership and an access rule to each bulb, and it can remove them again.

## Status and limits

**This is experimental. Read this section before you use it.**

- **Tested in exactly one home.** 12 Philips Hue Essential spots on Matter over Thread, a Google Nest border router, Home Assistant OS 2026.12 and the Matter Server add-on 9.3.0. Nothing else has been tried: no other bulbs, no other border routers, no Matter-over-Wi-Fi bulbs, no other Home Assistant installation types.
- **Provisioning writes security settings to your bulbs.** The tool writes a group key, a key mapping, a group membership and an access rule to every bulb you provision. It keeps Home Assistant's own access entries as they are and refuses to continue if it cannot find them, and `unprovision` removes what was written. It is still a change to the access control of your devices, made by unofficial software. Read [What provisioning writes](#what-provisioning-writes) first.
- **Bulb firmware matters.** In the test home, bulbs on firmware 1.126.9 stopped accepting group messages after a few hundred of them. The same bulbs worked again on firmware 1.164.2. The cause was not established.
- **No config flow.** Configuration is YAML only, and a change needs a restart of Home Assistant.
- **One group per Home Assistant.** The component handles a single group. It creates no light entity; it only offers services.
- **Lights only.** On, off, brightness, colour temperature, and hue and saturation.
- **No automated tests.** `groupcast.mjs selftest` builds one message and decrypts it again, and `groupcast.mjs vectors` prints fixed test vectors. That is all.
- **The tool was only run on Windows**, with Node.js 22. The interface selection for Linux and macOS follows the Node.js documentation but was not run. The `matterServerUrl` setting was not run either.
- **A stopgap.** Official support is on its way; see [Official support](#official-support). Once Home Assistant can create and command Matter groups itself, use that instead.
- **Not affiliated** with Home Assistant, the Connectivity Standards Alliance, Signify or Google.

## The problem

Home Assistant's Matter integration commands lights one at a time. A light group of 12 Matter bulbs gets 12 separate commands, each of which is sent, routed through the Thread network and acknowledged on its own. The bulbs switch one after another, like popcorn.

Matter has an answer to this in the specification: group messages. One message is addressed to a group instead of a device, and every member acts on it. Home Assistant does not offer them yet.

### Official support

This is the state in December 2026, checked on Home Assistant OS 2026.12 with the Matter Server add-on 9.3.0 (Matter Server 1.5.5):

- **The Matter Server can send a group message.** Since version 1.5, `device_command` and `write_attribute` multicast to a group when they are given a Group Node ID instead of a node id.
- **It cannot set a group up.** The server has no command to put a group key on the controller, so such a command fails with `No group key set found for groupId ...`. Creating and managing groups is tracked in [matter-js/matterjs-server#635](https://github.com/matter-js/matterjs-server/issues/635).
- **Home Assistant does not expose groups.** The Matter integration has no group entity and no group service.
- **Matter 1.6.1 adds a Groupcast cluster** for managing group membership on the device. The official work ([OpenHomeFoundation/roadmap#216](https://github.com/OpenHomeFoundation/roadmap/issues/216)) is built around it. The bulbs in the test home report Matter 1.4.1 and do not have that cluster. They do accept the group messages that have been in the specification since Matter 1.0, which is what this project sends.

Until those pieces are in place, this project does the whole job itself: it provisions the bulbs, builds the message and puts it on the network.

## How it works

1. Each bulb is given a shared **group key**, is made a **member of a group**, and gets an **access rule** that lets that group operate its light endpoint. This is the provisioning step, done once per bulb through the Matter Server's own websocket API.
2. To switch the lights, the component builds one Matter group message itself: an Invoke Request (for example "move to level 128") encrypted with AES-CCM using a key derived from the group key and the fabric's compressed fabric id.
3. It sends that message as a single UDP datagram to port 5540 of the group's IPv6 multicast address, which the Matter specification derives from the fabric id and the group id (`FF35:0040:FD<fabric id>00:<group id>`).
4. The Thread border router forwards the datagram into the Thread network, and every bulb in the group decrypts and executes the same packet.

Group messages are never acknowledged. The component therefore checks afterwards whether every bulb did what was asked, and corrects the ones that did not through the normal Matter integration. See [Fallback behaviour](#fallback-behaviour).

## Requirements

- Home Assistant OS with the official **Matter Server add-on**. The tool reaches the Matter Server through the Supervisor, so it needs a long-lived access token of an administrator.
- Matter lights that are already added to Home Assistant, and a border router that forwards IPv6 multicast to them.
- Working IPv6 on the network between Home Assistant and the border router.
- A computer on the same network with **Node.js 22 or newer** for the tool. It has no npm dependencies.
- A **light group** in Home Assistant with the same bulbs (Settings > Devices & services > Helpers > Group > Light group). The component uses it to check the result.

## Setup

### 1. Install the custom component

With HACS: add `https://github.com/vissermatthijs/ha-matter-groupcast` as a custom repository of type *Integration*, then install *Matter Groupcast*.

By hand: copy the folder `custom_components/matter_groupcast` into the `custom_components` folder of your Home Assistant configuration.

Do not restart yet; the component needs the configuration from step 5.

### 2. Configure the tool

Clone or download this repository on your computer. Copy `groupcast.config.example.json` to `groupcast.config.json` and edit it:

| Setting | Environment variable | Default | Meaning |
| --- | --- | --- | --- |
| `haUrl` | `HA_URL` | `http://homeassistant.local:8123` | Address of Home Assistant. |
| `groupId` | `GROUPCAST_GROUP_ID` | none, required | The Matter group id, any number from 1 to 65279. Pick one and use the same number as `group_id` in Home Assistant. |
| `groupName` | `GROUPCAST_GROUP_NAME` | `Groupcast` | Name stored in the bulb's group table, at most 16 bytes. |
| `keysetId` | `GROUPCAST_KEYSET_ID` | `1` | Id of the group key set on the bulb. |
| `lightEndpoint` | `GROUPCAST_LIGHT_ENDPOINT` | `1` | The Matter endpoint of the light on the bulb. |
| `sourceNodeId` | `GROUPCAST_SOURCE_NODE_ID` | `990001` | The node id the tool sends from. It must differ from the component's `source_node_id`. |
| `interface` | `GROUPCAST_INTERFACE` | automatic | Name of the network interface to send from. By default the tool takes the interface that shares the first three numbers of its IPv4 address with Home Assistant. |
| `controllerNodeId` | `GROUPCAST_CONTROLLER_NODE_ID` | `112233` | Node id of the Matter Server's controller, used only if the server does not report it. The default is the value the Matter Server normally uses. The tool looks for this id in the bulb's access list before it changes anything. |
| `matterAddon` | `GROUPCAST_MATTER_ADDON` | `core_matter_server` | Slug of the Matter Server add-on. |
| `matterServerUrl` | `MATTER_SERVER_URL` | not set | Websocket address of a Matter Server to connect to directly, without Home Assistant. Not tested. |
| `stateFile` | `GROUPCAST_STATE_FILE` | `state.json` | Where the group key and the tool's message counter are kept. |

An environment variable wins over the config file. `groupcast.config.json` and `state.json` are in `.gitignore`.

Create a long-lived access token in Home Assistant (your profile > Security) and put it in the `HA_TOKEN` environment variable. It is only read from there and never printed or stored.

```powershell
$env:HA_TOKEN = "<your long-lived access token>"
```

```bash
export HA_TOKEN="<your long-lived access token>"
```

Check the tool and the connection:

```bash
node groupcast.mjs selftest
```

```bash
node groupcast.mjs info
```

`selftest` needs no Home Assistant. `info` prints `fabricId`, `compressedFabricId`, `groupId` and the multicast address. You need the first two in step 5.

### 3. Provision the bulbs

You need the Matter node id of every bulb. The web interface of the Matter Server add-on lists all nodes with their ids.

Look at a bulb first. This only reads:

```bash
node groupcast.mjs status 5
```

Then provision it. Start with a single bulb:

```bash
node groupcast.mjs provision 5
```

The first run creates `state.json` with a new random group key. **Keep that file private and make a backup**: every other bulb must get the same key.

Test the bulb. This sends a brightness change as a group message, once to the multicast address and once straight to the bulb, reads back whether the bulb followed, and restores it:

```bash
node groupcast.mjs test 5
```

If `multicast` reports `"worked":true`, provision the other bulbs the same way, then test them together with one packet per step:

```bash
node groupcast.mjs grouptest 5 6 7
```

Other commands:

| Command | What it does |
| --- | --- |
| `send on`, `send off` | One group message to all provisioned bulbs. |
| `send level <1-254> [seconds]` | Brightness, with an optional fade time. |
| `send ct <mireds> [seconds]` | Colour temperature. |
| `send hs <hue 0-254> <saturation 0-254> [seconds]` | Colour. |
| `vectors` | Fixed test vectors made with a dummy key. |

Set `GROUPCAST_TO` to the IPv6 address of one bulb to send to that bulb instead of the multicast address.

#### What provisioning writes

For one bulb, `provision` does four things, all through the Matter Server:

1. `KeySetWrite` on the Group Key Management cluster: stores the group key as key set `keysetId`.
2. Writes the `GroupKeyMap` attribute: ties the group id to that key set. **This replaces the whole key map of Home Assistant's fabric on that bulb.** Other controllers (for example the Hue or Google Home app) have their own fabric and are not touched.
3. `AddGroup` on the light endpoint: makes the light a member of the group.
4. Adds one entry to the access control list: the group may *operate* the light endpoint. The existing entries of Home Assistant's fabric are sent back unchanged. If the tool cannot find Home Assistant's own administrator entry among them, it stops without writing.

Anyone who has the group key and access to your network can switch these lights. They cannot do anything else with the bulbs.

### 4. Add the key to `secrets.yaml`

Open `state.json` on your computer and copy the value of `epochKeyHex` (32 hexadecimal digits) into Home Assistant's `secrets.yaml`:

```yaml
matter_groupcast_epoch_key: "<the 32 hexadecimal digits from state.json>"
```

### 5. Add the configuration

In `configuration.yaml`, with your own values from `groupcast.mjs info`:

```yaml
matter_groupcast:
  fabric_id: 1
  compressed_fabric_id: "0123456789ABCDEF"
  group_id: 1
  epoch_key: !secret matter_groupcast_epoch_key
  verify_entity: light.example_spots
```

| Option | Required | Default | Meaning |
| --- | --- | --- | --- |
| `fabric_id` | yes | | `fabricId` from `groupcast.mjs info`. Part of the multicast address. |
| `compressed_fabric_id` | yes | | `compressedFabricId` from `groupcast.mjs info`: 16 hexadecimal digits. Put it in quotes. Part of the key derivation, so a wrong value means the bulbs silently ignore every message. |
| `group_id` | yes | | The group id you chose for the tool, 1 to 65279. |
| `epoch_key` | yes | | The group key, 32 hexadecimal digits. Use `!secret`. |
| `verify_entity` | no | | A light group with the same bulbs. Without it there is no check and no fallback: a bulb that misses a message stays as it was. |
| `verify_delay` | no | `2.5` | Seconds to wait after a command (plus its transition) before checking the bulbs. 0.5 to 30. |
| `link_layer` | no | `udp` | How the packet is put on the network. See below. |
| `interface` | no | Home Assistant's default adapter | Name of the network interface to send from, for example `enp1s0`. |
| `repeat` | no | `0` | Extra copies of every packet, 0 to 3, sent 0.12 seconds apart. A bulb that already has the packet drops the copy. Leave it at 0 unless single packets get lost. |
| `source_node_id` | no | `990002` | The node id the component sends from. Every sender needs its own, because bulbs remember the last message counter per sender. |

`link_layer` values:

- `udp`: a normal UDP socket. The operating system addresses the Ethernet frame to the multicast MAC address that belongs to the IPv6 address. Try this first.
- `multicast`: the component builds the Ethernet frame itself, with that same multicast MAC address. Useful only for comparison.
- `broadcast`: the same hand-built frame, addressed to the Ethernet broadcast address. Switches, virtual bridges and access points must pass broadcast frames on, even when they filter multicast.
- a MAC address such as `aa:bb:cc:dd:ee:ff`: the frame is addressed to that one device, for example the border router.

In the test home, Home Assistant runs as a KVM virtual machine. There, frames to the group's multicast MAC address never reached the Wi-Fi network, while the same packet in a broadcast frame did. `link_layer: broadcast` exists for that case. Everything except `udp` needs Linux and the right to open raw sockets, which Home Assistant OS has.

### 6. Restart Home Assistant

After the restart the log holds a line such as `Matter groupcast ready: group 1 to ... on enp1s0, link layer udp`. Then try the service from Developer tools > Actions.

## Services

### `matter_groupcast.turn_on`

```yaml
action: matter_groupcast.turn_on
data:
  brightness: 180
  color_temp_kelvin: 2700
  transition: 1
```

| Field | Meaning |
| --- | --- |
| `brightness` | 1 to 255. Also switches the lights on. |
| `color_temp_kelvin` | Colour temperature in kelvin. |
| `hs_color` | Hue (0 to 360) and saturation (0 to 100), for example `[30, 80]`. Ignored when `color_temp_kelvin` is given too. |
| `transition` | Fade time in seconds. Default 0. |
| `verify` | Default `true`. Set it to `false` for effects that change the lights every few seconds, where the check afterwards would only add traffic. |

A colour and a brightness travel as two group messages, 0.1 seconds apart. Without a brightness the lights get a plain "on" command, unless the call only changes the colour of lights that are already on.

### `matter_groupcast.turn_off`

Switches every bulb in the group off. No fields.

### `matter_groupcast.debug_send`

For troubleshooting only. Sends one datagram to the group address over a link layer of your choice, without any check afterwards.

| Field | Meaning |
| --- | --- |
| `via` | `udp`, `multicast`, `broadcast` or a MAC address. Required. |
| `brightness` | 1 to 255. With it, a real brightness command is sent. Without it, the datagram holds only the text `groupcast-probe` and the value of `via`, which no bulb acts on but which you can look for in a packet capture. |

## Fallback behaviour

All of this needs `verify_entity`.

- **Verification.** `verify_delay` seconds after a command (plus its transition time), the component compares every available member of the light group with what was asked: on or off, brightness, colour temperature, or hue and saturation, each with a small tolerance.
- **Correction.** A bulb that differs and has reported nothing since the command has most likely missed it. It gets the same command directly, through `light.turn_on` or `light.turn_off`. A bulb that has reported something but is not there yet is probably still fading; it gets one more check `verify_delay` seconds later, and is corrected then if needed.
- **Bulbs that do not follow.** A bulb that misses two checked commands in a row is marked as not listening. From then on it gets every command directly as well, at the same moment as the group message instead of seconds later. The list is kept across restarts.
- **Probation.** Every 10 minutes, on the next checked command, the bulbs on that list are left out of the direct commands once. Any bulb that followed the group message on its own comes off the list.
- **Send failure.** If the group message cannot be sent at all, the command goes to `verify_entity` through the normal light service.

After every check the component fires the event `matter_groupcast_verified` with the fields `checked`, `missed`, `still_changing`, `expected`, `sent_directly_too` and `not_listening`. Listen to it in Developer tools > Events to see what happens.

## Troubleshooting

**See what the component does.** Listen to the `matter_groupcast_verified` event, and raise the log level:

```yaml
logger:
  logs:
    custom_components.matter_groupcast: info
```

**The tool works from the computer, Home Assistant does not.** Run `groupcast.mjs test <node>` first. If `multicast` works there, the bulbs, the key and the border router are fine, and the packet from Home Assistant does not reach the network. Check `fabric_id`, `compressed_fabric_id`, `group_id` and the key against `groupcast.mjs info` and `state.json`. Then try `link_layer: broadcast`, and `interface` if Home Assistant has more than one network adapter. To see where a packet gets lost, call `debug_send` with each `via` value in turn and capture UDP port 5540 on another computer on the network, looking for `groupcast-probe`.

**`test` reports that `direct` works and `multicast` does not.** The bulb accepts group messages, but the multicast packet does not arrive. The border router may not forward it, or the computer sends it from the wrong network interface; set `interface` in `groupcast.config.json`.

**`test` reports that neither works.** Run `groupcast.mjs status <node>` and check that `groupKeyMap` and `groupTable` hold your group id and that `ownAccessEntries` has an entry with `auth_mode` 3 for it. If not, provision again.

**Some bulbs react late.** They missed the group message and were corrected directly. The event shows which ones.

**It worked and then stopped.** Check the firmware of the bulbs; see [Status and limits](#status-and-limits). The affected bulbs are marked as not listening and are commanded directly, so the lights keep working, only not together.

**Find Matter devices on the network.** `node mdns.mjs` lists the Matter devices that announce themselves. The names are `<compressed fabric id>-<node id>` in hexadecimal, which lets you check `compressed_fabric_id` and find node ids.

## Undo

1. Remove the `matter_groupcast:` block from `configuration.yaml` and the key from `secrets.yaml`, and restart Home Assistant.
2. For every bulb, with the same `groupcast.config.json` you provisioned with:

   ```bash
   node groupcast.mjs unprovision 5
   ```

   This removes the access entry, the group membership, the key mapping and the group key, in that order, and prints the bulb's state afterwards. Like `provision`, it writes the key map of Home Assistant's fabric as a whole: it leaves it empty.
3. Delete `state.json`, the access token you created, and the `custom_components/matter_groupcast` folder (or remove the integration in HACS).

## License

[MIT](LICENSE)
