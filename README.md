# NetPanel

A small web panel for the home OPNsense firewall. It covers the everyday jobs and nothing else, and it talks to OPNsense with an API key so you never type the OPNsense password in a browser.

- **Clients**: every device on the network, refreshed every 3 seconds, with live download/upload per device. It merges the ARP table, DHCP leases, DHCP reservations and devices it has seen before. The ARP table alone misses idle devices.
- **Per device**: rename it, block a group of websites, pause its internet, reserve its IP, see the websites it looked up, reset its connections.
- **Blocking**: DNS block rules (Unbound blocklists) with one-click sets for YouTube, TikTok, Facebook, Instagram, and more, plus OPNsense's ready-made lists.
- **Access**: let only known devices use the internet, choose who can reach a device (such as a camera), and choose which servers a device can reach. Lists take devices, IP addresses and CIDR ranges.
- **Firewall**: your rules as plain sentences ("Block from Mukta-s-A36 to anywhere"), switch on/off, reorder, and a guided editor.
- **Aliases**: create and edit device, host, network, port and URL aliases.
- **DNS**: live lookup log, statistics, local names (host overrides), DNS cache controls.

## How blocking a device works

Blocking a website for one device needs three things in OPNsense. The device toggle in NetPanel does all three, and the device page warns you if any are missing:

1. The device's IP is in the Unbound blocklist's **Source nets**. This is what actually blocks the sites.
2. The device's IP is **reserved** in DHCP (dnsmasq), so the IP in step 1 keeps pointing at it.
3. The device's MAC is in the **`Restricted_Devices`** alias. Three firewall rules use this alias to force the device's DNS through the firewall and block DNS-over-TLS and public DNS-over-HTTPS, so the device can't get around the block.

### Known limit: OPNsense's DNS cache

OPNsense answers names that are already in Unbound's cache **without checking per-device block rules**, and it keeps that cache across restarts unless *Flush DNS cache during reload* is on. So if another device opened YouTube a minute ago, a blocked phone can get the cached answer.

NetPanel shows this on the Blocking page and offers a switch to turn flushing on. With flushing on, NetPanel restarts Unbound after every block change, so new blocks apply immediately. Sites another device opened in the last few minutes can still get through until their cache entry expires. For a block with no gaps, blocked devices need their own DNS resolver. That isn't built yet.

## How access rules work

| On the Access page | Firewall rule NetPanel makes |
| --- | --- |
| Only known devices can use the internet | block from anything *except* the `NetPanel_KnownDevices` MAC alias to anything *except* local addresses |
| Protect a device | block from anything *except* the allowed list to the device |
| Limit a device | block from the device to anything *except* the allowed list |

- These rules only ever block, and new ones go to the top of the rule list, so an "allow" rule below them can't undo them.
- Lists take devices, single IPs and CIDR ranges (`192.168.1.64/28`). The servers a device may reach can also be host names. Chosen devices get their IP reserved, so the rule keeps matching them.
- "Protect" and "Limit" cover IPv4 only. "Only known devices" covers IPv4 and IPv6.
- Known devices are recognised by MAC address, which can be copied. It keeps casual guests off the internet, but it doesn't replace a strong Wi-Fi password. A newly allowed device can take up to a minute to get online.

### Protecting a camera needs a separate network

A firewall can only filter traffic that passes through it. Devices on the same network (for example all of `192.168.1.0/24`) talk to each other directly through the switch or Wi-Fi, so **no OPNsense rule can keep one of them away from another**. NetPanel marks such a rule **No effect**.

To protect a camera from other devices at home, put it on its own network: a VLAN (needs a switch and access point that support VLANs) or a separate OPNsense port. Then reserve its new IP on its device page. The rule follows the new IP and starts working.

"Limit a device" works on a single network for everything on the internet, but the device can still reach its own network.

## Install on the home server (Docker)

```bash
# copy this folder to the server, then:
cd netpanel
cp .env.example .env
nano .env            # set OPNSENSE_KEY / OPNSENSE_SECRET and APP_PASSWORD
docker compose up -d --build
docker compose logs -f   # look for "NetPanel on http://0.0.0.0:8080" (the port inside the container)
```

Open `http://<server-ip>:4646` (for example `http://192.168.1.10:4646`) and sign in with `APP_PASSWORD`. Each browser stays signed in for a year (`SESSION_DAYS`). On a phone, use *Add to Home screen*. Use **⋮ → Sign out other devices** if a device you signed in on is lost.

To update: copy the new files over, then run `docker compose up -d --build`. Device names are kept in the `netpanel-data` volume.

## The API key

Create a dedicated OPNsense user for NetPanel (**System → Access → Users**), give it only the privileges below, and create an API key for it. The download is an `apikey.txt` with `key=` and `secret=` lines. Paste those values into `.env`, or save the file as `secrets/apikey.txt` (next to `docker-compose.yml`, which mounts that folder into the container) and set `OPNSENSE_APIKEY_FILE=./secrets/apikey.txt`.

NetPanel uses these parts of the API. Grant the matching privileges. The names in the list differ a little between OPNsense versions, so search for these words:

| Area | Used for |
| --- | --- |
| Diagnostics: ARP table | who is online |
| Diagnostics: States (show + reset) | resetting a device's connections |
| Reporting / Diagnostics: Traffic | live bandwidth per device and for the WAN |
| Status: Interfaces, Gateways | network list, WAN status |
| Firewall: Aliases | aliases, restricted / paused / known device lists, access rules |
| Firewall: Rules (filter) | firewall page, access rules, pause-internet rule |
| Services: Unbound DNS (settings, blocklist, overrides, reporting) | blocking, DNS log, local names |
| Services: Dnsmasq DNS/DHCP (settings, leases) | DHCP leases and reservations |

It does **not** need System: User Manager, Administration, Firmware, Configuration/Backups, or Shell. If a privilege is missing, NetPanel shows a red banner naming the API path OPNsense refused.

NetPanel has no generic pass-through to OPNsense. The browser can only reach the specific actions listed in `server/routes.js`.

## Security notes

- The login is one shared password. Wrong guesses are limited to 5 per 15 minutes per IP. The session cookie is `HttpOnly` and `SameSite=Strict`, and every change also needs a custom request header.
- Traffic is plain HTTP on your LAN. For HTTPS, put it behind a reverse proxy (Caddy, Nginx Proxy Manager, etc.) and set `TRUST_PROXY=true` and `COOKIE_SECURE=true`.
- OPNsense's automatic anti-lockout rules come before any rule made in NetPanel, so a NetPanel rule can't cut LAN access to the firewall's web UI or API.
- Changes made in NetPanel appear in OPNsense's audit log under the API key's user.

## Settings (`.env`)

| Variable | Default | |
| --- | --- | --- |
| `OPNSENSE_URL` | `https://192.168.1.1` | |
| `OPNSENSE_KEY`, `OPNSENSE_SECRET` | – | or `OPNSENSE_APIKEY_FILE` |
| `OPNSENSE_VERIFY_TLS` | `false` | OPNsense uses a self-signed certificate by default (`OPNSENSE_CA_FILE` to pin one) |
| `APP_PASSWORD` | – | required, at least 8 characters |
| `SESSION_DAYS` | `365` | |
| `HOST_PORT` | `4646` | port you open in the browser with Docker; change it here, not in `docker-compose.yml` |
| `PORT` | `8080` | port the app listens on; keep `8080` under Docker, since the port mapping and healthcheck expect it |
| `LAN_INTERFACES` | auto | OPNsense interface ids holding devices, e.g. `lan,opt3` |
| `ENFORCE_ALIAS` | `Restricted_Devices` | MAC alias used by the force-DNS rules |
| `NO_INTERNET_ALIAS` | `NetPanel_NoInternet` | created, together with its rule, the first time you pause a device |
| `KNOWN_ALIAS` | `NetPanel_KnownDevices` | MAC alias listing the devices that may use the internet when "Only known devices" is on |
| `POLL_MS` | `4000` | ARP/DHCP refresh while the app is open (it slows down when nobody is watching) |

## Development

```bash
npm install
cp .env.example .env   # fill it in
npm run dev            # http://localhost:8080, restarts on changes
```

Node 18.17+. Backend: Express (`server/`). Frontend: Preact + htm served as plain ES modules, with no build step (`public/`).
