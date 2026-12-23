# Infrastructure and deployment conventions

Verified 2026-12-23. No changes were made to existing infrastructure.

## Hosts

| Role | Host | Address | Key facts |
|---|---|---|---|
| Proxmox host | `eich` (`eich-proxmox`) | 10.1.2.90 | Proxmox VE 9.2.2, kernel 7.0.2-6-pve, 6 vCPU (i5-9500T), 15 GiB RAM; host has Intel UHD Graphics 630 iGPU and `/dev/dri` |
| Docker VM | `eich-portainer` (VM 100) | 10.1.2.96 | Debian 12 (Bookworm), 4 vCPU, 8 GiB RAM, kernel 6.1.0-52-amd64; **no `/dev/dri`**, no `hostpci` passthrough in `qm config 100` |
| Identity/IdP CT | `eich-auth` (CT 110) | 10.1.2.3 | Debian 13 (trixie); Authelia, OpenLDAP (`slapd`), FreeRADIUS, LAM active |
| Monitoring CT | `eich-monitor` (CT 106) | 10.1.2.2 | Zabbix 7.0 LTS (documented separately) |

Timezone on the stack is `Asia/Bangkok`.

## Deployment conventions

Existing applications use Docker Compose through Portainer on
`eich-portainer`:

- Existing `hassstack` project lives under
  `/var/lib/docker/volumes/portainer_data/_data/compose/7/docker-compose.yml`
  (also mounted at `/data/compose/7` in the HA container) with named volumes
  under `/var/lib/docker/volumes/...`.
- Containers include `hassstack-hass-1` (Home Assistant 2026.12.2),
  `hassstack-go2rtc-1` (custom `go2rtc-d235:1.11.0`),
  `hassstack-mosquitto-1` (Eclipse Mosquitto 2.0.18),
  `hassstack-zigbee2mqtt-1`, `hassstack-node-red-1`, `hassstack-esphome-1`,
  `hassstack-music-assistant-server-1`, `hassstack-ha-screenshot-1`.
- `hassstack` uses host networking for Home Assistant, go2rtc and ESPHome;
  Mosquitto publishes 1883/9001; go2rtc uses ports 1984 (API), 8554 (RTSP) and
  8555 (WebRTC).
- Other self-hosted apps follow the same pattern (Portainer stack + named
  volumes, reverse-proxied by Zoraxy when public). Example:
  `schimudtnet-guest-onboard` uses Portainer Repository deployment with
  `compose.yaml`, a named SQLite volume, and a reverse proxy for HTTPS.
- Network policy: keep administration interfaces LAN/VPN-only by default.
  Public endpoints are terminated by Zoraxy; do not expose Portainer, Proxmox,
  databases or device management UIs publicly. Use firewalls as layers, not as a
  replacement for authentication.
- Do not modify existing go2rtc, Home Assistant, identity provider or network
  configurations without approval.

## Identity provider and authentication

mySchimudt IdP (Authelia + OpenLDAP on `eich-auth`):

- Public issuer: `https://my.schimudt.com`
- OIDC discovery: `https://my.schimudt.com/.well-known/openid-configuration`
- JWKS: `https://my.schimudt.com/jwks.json`
- Scopes used by existing apps: `openid profile email groups`
- OIDC flow: Authorization Code; confidential clients use `client_secret_basic`
  and PKCE S256. Existing helper on `eich-auth`:
  `/usr/local/sbin/myschimudt-oidc-client-template` (must run as root; requires
  explicit redirect URI, access group, MFA level and client type).
- Authorization policy per app uses `default_policy: deny` and allows the
  matching LDAP POSIX group `app_<client-id>` via `subject: group:app_...`.
  Group membership is stored as `memberUid` in `ou=Groups`; LAM is used to
  manage group membership. Admin checks should additionally verify signed-in
  group membership against the app's admin group (see guest-wifi example).
- MFA policy is chosen per client (`two_factor` for admin apps, `one_factor`
  where appropriate). PKCE S256 should be enforced.
- Zoraxy terminates public TLS and proxies to the local service; the issuer
  must remain the public URL. Authelia signing/private keys and client secret
  hashes are managed on `eich-auth`; plaintext client secrets belong only in
  the application's secret store (Portainer environment file / `.env`), never
  in git or logs.
- Reference implementation/conventions:
  `schimudtnet-guest-onboard/README.md` and the Notion page "mySchimudt IdP".

## Implications for SchimudtACCESS

- Deploy as a modular monolith via Docker Compose/Portainer on
  `eich-portainer`, with a named SQLite volume, non-root container and no
  direct camera access (all video from go2rtc).
- Keep the admin UI LAN/VPN-only; add an OIDC client later following the
  mySchimudt helper workflow (admin access restricted to an app-specific group).
- Access to Home Assistant and MQTT should use least-privilege credentials;
  none were created during Phase 0.
