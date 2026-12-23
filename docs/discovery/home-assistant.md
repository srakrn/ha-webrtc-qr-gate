# Home Assistant gate controls

Verified 2026-12-23 against the running `hassstack` stack on `eich-portainer`.
No state-changing or actuation actions were performed.

## Environment

- Home Assistant 2026.12.2 in `hassstack-hass-1`, host networking,
  `http://10.1.2.96:8123`.
- Config volume: `/var/lib/docker/volumes/hassstack_hass/_data`.
- MQTT broker: `hassstack-mosquitto-1` (Mosquitto 2.0.18) with Zigbee2MQTT.
- Existing gate-related integration: Tuya cloud and Zigbee2MQTT. No API token
  or credential was created or extracted during discovery.

## Gate control and state

### State signals

| Entity | Type/source | Notes |
|---|---|---|
| `binary_sensor.carport_gate_contact_sensor_contact` | `mqtt` / Zigbee2MQTT, device "Carport Gate Contact Sensor" (Tuya door/window sensor, Zigbee `0xa4c138dbd7015b19`) | `device_class: door`; observed `on` (= open) at 2026-12-23 14:04 UTC; battery 87%, tamper off, battery-low off |
| `cover.carport_gate` | `template` helper, name "Carport Gate" | State derived from contact sensor: `open` if contact `on`, `closed` if `off`, otherwise `unknown`. Defines guarded commands (below). **Use this entity for both gate commands and gate state.** |
| `cover.carport_gate_controller` | `tuya`, device "Carport Gate Controller" (Smart Garage Door Opener, class `garage`, entity orig "Door 1") | **Unavailable** currently. HA log at 14:03 UTC: Tuya integration could not authenticate (`Authentication failed. Please re-authenticate`). Likely supports open/close when working; not verified. |

### Template cover commands (selected interface)

`cover.carport_gate` config entry actions:

- `open_cover`: only runs if
  `binary_sensor.carport_gate_contact_sensor_contact` is `off` (closed); then
  turns on `script.carport_gate_toggle_once_with_cooldown`.
- `close_cover`: only runs if
  `binary_sensor.carport_gate_contact_sensor_contact` is `on` (open); then
  turns on the same script.
- `state`: maps contact `on` → `open`, `off` → `closed`, otherwise `unknown`.

The owner confirmed the entity reports accurate status. Known limitation:
there is no gradual position feedback; opening reports 0 → 100% immediately
and closing may not show gradual percent change. Treat the state as binary
(`open` / `closed` / `unknown`). See
[ADR 0004](../../DECISIONS/0004-use-carport-gate-cover-for-gate-control.md).

### Existing actuation script

Script `script.carport_gate_toggle_once_with_cooldown` (alias "Carport gate -
toggle once with cooldown"), mode `single`:

1. Requires `timer.carport_gate_toggle_cooldown` to be `idle`; starts a 30 s
   cooldown timer.
2. Chooses based on `input_select.carport_controller_strategy` (options
   `Tuya`, `Remote`; currently **Remote**):
   - `Remote`: presses `button.rf_emitter_start4` (Zigbee2MQTT device "RF
     Emitter", Tuya Zigbee RF cloner with 8 slots; entity "Button 4 Code
     Transmit").
   - `Tuya`: calls `cover.toggle` on `cover.carport_gate_controller`.
3. Turns on `light.carport_wall_light`, waits for the cooldown timer, then
   turns it off.

At the script level this is a toggle with a cooldown and it does not itself
check the gate contact sensor; the explicit open/close semantics and
contact-sensor guards are provided by the `cover.carport_gate` template above.

### Other observations

- `event.carport_gate_scene_switch_action` (Gate Scene Switch) and
  `event.doorbell_switch_action` (Doorbell Switch) exist via Zigbee2MQTT, but no
  automation, script or Node-RED flow referencing them was found.
- The existing `SIP 402 - Home IVR` automation calls `cover.open_cover` /
  `cover.close_cover` on `cover.carport_gate`, so it uses the same guarded
  template-cover interface (subject to the script's 30 s cooldown).
- The `garage-remote` ESPHome repository/config exists on the development
  machine, but no matching ESPHome config entry/device was found in this Home
  Assistant instance (existing ESPHome entries are Living Room Panel and
  Petoneer Feeder). The ESP32 device is not currently integrated here.

## Implementation notes

- Use `cover.carport_gate` as both command entity (`cover.open_cover`) and state
  entity. Pass it in `SCHIMUDTACCESS_HA_GATE_ENTITY_ID` and
  `SCHIMUDTACCESS_HA_GATE_STATE_ENTITY_ID`.
- The explicit open requirement is satisfied at the interface level by the
  guarded template cover; the application must still never automatically close
  the gate and must do its own duplicate-scan suppression.
- State is binary; do not rely on gradual position/percentage changes. Opening
  can report 0 → 100% immediately, and closing may not show gradual movement.
  Distinguish command submission from confirmed physical state.
- The `Tuya` strategy path (`cover.toggle` on `cover.carport_gate_controller`)
  is currently unavailable because of Tuya authentication failure; current
  strategy is `Remote`.
- No HA safety interlocks were found beyond the template cover's contact-state
  guards and the script's 30 s cooldown. Do not modify existing HA
  scripts/automations or Tuya configuration without approval.
