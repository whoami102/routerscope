# RouterScope
Local network auditing for Linux. Use it only on networks you own or may assess.

## What it does
RouterScope gives you a local, evidence-based view of your own network from a Linux machine. It identifies the gateway and LAN devices, checks common TCP services and TLS certificates, maps Wi-Fi access points and signal coverage, flags privacy and security weaknesses, matches observed product/version information against NVD/CISA KEV data, and writes private reports to `~/routerscope-reports/`.

It is designed to be read-only and conservative:
- Active checks are confirmed first, and LAN scanning is limited to private IPv4 ranges.
- RouterScope does not ask for router passwords, SSH keys or SNMP strings.
- Optional online lookups are described in the relevant command and README sections.
- Reports and history stay on this computer.

## Requirements
- Linux with Python 3.13 or newer
- `ip` and `ping` from `iproute2`/`iproute` and `iputils`
- Optional: `iw`, `nmcli` (NetworkManager), `avahi-browse`, `hwdata`, and `tracepath`
- Optional browser support: Playwright + Chromium for `router-login`

## Install
`install.sh` creates a project-local `.venv`, installs RouterScope and its test dependencies, and links `routerscope` into `~/.local/bin`.

### Fedora
    sudo dnf install python3 python3-pip iproute iputils iw avahi-tools hwdata NetworkManager
    ./install.sh
    routerscope

### Debian / Ubuntu
    sudo apt update
    sudo apt install python3 python3-venv python3-pip iproute2 iputils-ping
    # optional: iw, NetworkManager, mDNS and vendor names
    sudo apt install iw network-manager avahi-daemon avahi-utils hwdata
    ./install.sh
    routerscope

### Arch Linux
    sudo pacman -S python python-pip iproute2 iputils
    # optional: iw, NetworkManager, mDNS and vendor names
    sudo pacman -S iw networkmanager avahi hwdata
    ./install.sh
    routerscope

Python **3.13 or newer** is required; check with `python3 --version` before installing. If `routerscope` is not found after installation, run `.venv/bin/routerscope` or add `~/.local/bin` to your `PATH`. `routerscope doctor` lists optional tools and what they enable.

Remove with `./uninstall.sh`. Reports in `~/routerscope-reports/` are kept.

## Use
Run `routerscope` for the menu (options 1-13). Commands: `audit-network`, `router`, `network`, `history`, `certificate HOST`, `wifi-add`, `wifi-map`, `configure`, `vulnerabilities-update`, `wireless-scan`, `wifi-survey`, `wan-check ADDRESS`. Use `--help` for arguments.
Reports: `~/routerscope-reports/` (PDF, HTML, JSON, topology SVG/HTML). They contain your inventory; do not publish them.
Wi-Fi heatmaps need `iw`. CVE matching needs your exact router CPE with firmware version (`configure router_cpe ...`), taken from the NVD product list.

## Develop
    .venv/bin/pytest -q

Layout: `routerscope/` cli, core, discovery, router, devices, security, privacy, history, reporting, utils.
Dependencies: Typer and Rich (MIT), cryptography (Apache-2.0 or BSD), ReportLab (BSD).

## New in 2.2.0
`routerscope doctor` lists missing tools and what each one disables. `routerscope --version` shows the version. The report opens with actions and findings, CVEs that do not apply are summarised in their own table, and the HTML copy has a filter box.

## Master audit (option 1)
Runs every module once on one authorised network and writes one PDF (plus HTML and JSON). Each module is recorded as completed, partial, failed, skipped or unavailable; one failure does not stop the others. CVE lookup, router login and a fresh Wi-Fi scan are each asked first.

## Wi-Fi survey (option 5 or `routerscope wifi-survey`)
1. Name a survey; a new one is created after you confirm.
2. Give the path of a PNG, JPG or WebP floor plan (Enter cancels).
3. Choose "Measure by clicking", walk to a spot, click it. The page is served only on 127.0.0.1.
4. Press Finish, then "Generate heatmap". One PNG per access point goes to `~/routerscope-reports/`.

Readings are dBm from `iw`. Without a wireless adapter, type values read from another device. Outlined dots are measured, hatched shading is estimated, blank is not measured. Options: `wifi-map NAME --weak -70 --reach 0.12 --power 2 --method idw|nearest`.

## No router login
Hardware and firmware recognition reads what a device states without a login: UPnP description, labelled versions on its web page, Server headers and the SSH banner. Nothing is verified. If your router exposes nothing, copy the values from its label or admin page:

    routerscope configure --key router_model --value MODEL
    routerscope configure --key router_hardware --value V2
    routerscope configure --key router_firmware --value 1.0.4

RouterScope never asks for or uses SSH keys, SNMP strings or router passwords. Firmware version, DHCP leases, client lists, firewall rules and internal WAN settings are therefore usually unavailable, and the report says so.

## Access points and repeaters
Found from the wired side using UPnP device descriptions, web page titles, TLS certificates, hostnames, mDNS, vendor OUIs and (with a Wi-Fi adapter) matching BSSIDs. A silent bridge-mode access point looks like any host; one on another subnet cannot be seen. Declare yours: `routerscope ap-add 192.168.1.3`.

## Vulnerability results
CVEs whose NVD version range includes the observed version are each classified per service: Potentially applicable, Configuration-dependent, Version match only, Insufficient evidence, Patched locally or Not applicable. "Confirmed applicable" is never assigned automatically. Client-only, platform and configuration rules read the NVD description and configurations, so check important results yourself. For services on this computer, CVE IDs in the installed RPM changelog are marked Patched locally, only when the installed version matches the advertised one. Distribution advisory feeds are not downloaded.

## TLS and history
A server without secure renegotiation is retried with legacy compatibility and reported as a finding; certificate verification stays on for the verdict. History reports new, unseen, likely offline, potentially sleeping, changed IP or MAC and uncertain identity. An unseen device is not proof it disconnected.

## Limits
Private /24 or smaller; a fixed list of common TCP ports; no UDP port scan. `wan-check` tests one public IPv4 address you retype. The topology is logical; cabling is not detected. Manufacturer advisories are only those NVD links. Wi-Fi signal from NetworkManager is a percentage; heatmaps use dBm from `iw`. Readings from nearby (not connected) access points come from recent scans and may be missing.

## Contributing
Read `CONTRIBUTING.md` before opening a pull request. Do not include reports, databases, real network details (MAC addresses, SSIDs, public IPs, serial numbers) or credentials in issues or commits. Add tests with fictional or scrubbed data and run `.venv/bin/pytest -q`.

## License
GPL-3.0-or-later. See LICENSE.

## Router firmware and hardware version

Log in to the router in your browser, open its Device Information page, save it (or paste its text into a .txt file), then run `routerscope router-import FILE`. RouterScope never sees your password. Delete the saved page afterwards; it may contain private details.

## Read versions after logging in

In the project folder run `.venv/bin/pip install playwright` and `sudo dnf install chromium`, then `.venv/bin/routerscope router-login http://192.168.1.1`.

## Latest published firmware (not the installed version)

Once a model is identified, RouterScope checks the vendor's own public support
page for the newest version THEY have published, and marks it clearly as
unverified against your router. Currently covers TP-Link. Carrier-supplied
gateways (ONTs issued by your ISP, including many ZTE models) are usually not
published anywhere, so you will see "not found" there — that is the router,
not a gap in RouterScope.
