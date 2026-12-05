# upnp_audit

A zero-dependency Python CLI utility for auditing UPnP Internet Gateway Device (IGD) port mappings, IPv6 firewall pinholing, WAN NAT posture, and NAT-PMP / PCP exposure across home and small-office networks.

## Features

- **Zero External Dependencies:** Built exclusively on the Python 3 standard library (`socket`, `struct`, `urllib`, `xml.etree`, `ipaddress`, `json`). Runs out of the box on Linux, Windows, and macOS.
- **Multi-Homed Interface Binding:** Automatically detects and binds SSDP multicast discovery (`239.255.255.250:1900`) to your active physical LAN interface, preventing packets from leaking onto VPN tunnels, WSL, Hyper-V, or Docker virtual adapters.
- **UPnP IGDv1 & IGDv2 Enumeration:** Discovers `WANIPConnection` and `WANPPPConnection` services, lists all active port forwards, resolves internal client hostnames via reverse DNS, and decodes lease durations (`0` seconds = `Permanent`).
- **WAN IP & NAT Topology Detection:** Queries `GetExternalIPAddress` and automatically flags RFC 1918 private WAN addresses (**Double NAT**) or `100.64.0.0/10` shared address space (**CGNAT**).
- **IPv6 Firewall & Pinholing Check:** Detects `WANIPv6FirewallControl:1` on dual-stack gateways and queries `GetFirewallStatus` to verify whether inbound IPv6 pinholes are permitted.
- **NAT-PMP & PCP Probing:** Sends raw binary UDP probes to `<gateway>:5351` to detect active **NAT-PMP (RFC 6886)** and **PCP (RFC 6887)** daemons and report gateway uptime.
- **Active Security Probing (`--test-map`):** Safely tests whether your router enforces `secure_mode` (blocking one LAN host from forwarding ports to another) and whether it allows permanent (`0`s) leases, automatically removing the temporary probe rule immediately afterward.
- **Targeted & Bulk Remediation (`--delete`, `--purge`):** Remove individual mappings with UPnP SOAP fault decoding (`714 NoSuchEntryInArray`, `606 Action Not Authorized`) or interactively purge all active rules in one pass.
- **Automation-Ready JSON Export (`--json`):** Outputs clean, structured JSON suitable for cron jobs, scheduled tasks, `jq`, or PowerShell monitoring scripts.

## Requirements

- **Python 3.6+** (no `pip install` required)
- Direct Layer-2 LAN connectivity to the gateway router (multicast UDP `1900` and unicast TCP/UDP to the gateway must not be blocked by host firewalls or client isolation)

## Usage

```bash
# Run a full UPnP, WAN IP, IPv6 pinhole, and NAT-PMP/PCP audit
python3 upnp_audit.py

# Probe cross-device port mapping (secure_mode) and permanent lease restrictions safely
python3 upnp_audit.py --test-map
python3 upnp_audit.py --test-map 192.168.1.50

# Delete a specific UPnP port mapping
python3 upnp_audit.py --delete UDP 51820
python3 upnp_audit.py --delete TCP 8080 203.0.113.10

# Interactively review and delete all active UPnP port mappings
python3 upnp_audit.py --purge

# Export structured JSON for logging or automated alerting
python3 upnp_audit.py --json
```

## Example Output

```text
Scanning from local LAN IP: 192.168.1.25...

===============================================================================================
Router:       HomeGateway (RouterOS)
UPnP Spec:    IGDv1 (WANIPConnection:1)
Descriptor:   [http://192.168.1.1:1900/igd.xml](http://192.168.1.1:1900/igd.xml)
WAN IP:       203.0.113.42  [Public IP (Direct internet reachability)]
IPv6 UPnP:    Not advertised (no WANIPv6FirewallControl service)
===============================================================================================
PROTO  EXT PORT  INTERNAL CLIENT:PORT               REMOTE    LEASE        DESCRIPTION
-----------------------------------------------------------------------------------------------
UDP    51820     192.168.1.10:51820 (nas-box)       *         2h 0m 0s     WireGuard
TCP    3074      192.168.1.25:3074 (desktop-pc)     *         Permanent    GameClient

===============================================================================================
NAT-PMP / PCP Probe -> Gateway 192.168.1.1:5351
===============================================================================================
NAT-PMP (RFC 6886): Disabled / Filtered (No response)
PCP     (RFC 6887): Disabled / Filtered (No response)
Note: NAT-PMP/PCP do not expose a mapping table by protocol design (privacy restriction).
```

## Interpreting the Security Checks

- **Cross-Device Mapping (`secure_mode`):** Under strict IGD `secure_mode`, a router only allows a host to create or delete port mappings pointing to its own IP address, returning **UPnP Error 606 (`Action Not Authorized`)** for third-party requests. If `--test-map` reports `[OPEN] Cross-device mapping ALLOWED`, any device or malware on the LAN can open or hijack external port forwards targeting other LAN hosts.
- **Permanent (`0`s) Leases:** Mappings with a `0`-second lease never expire automatically and remain open indefinitely unless explicitly deleted or cleared by a router reboot.
- **NAT-PMP / PCP (`UDP 5351`):** Many consumer routers expose Apple's NAT-PMP or IETF Port Control Protocol alongside (or instead of) UPnP. Neither protocol allows clients to enumerate existing mappings by design, so an enabled daemon can hold active forwards invisible to UPnP inspection.

## Troubleshooting

- **`No UPnP Internet Gateway found` on Windows:** Windows blocks inbound SSDP multicast responses when the active network profile is set to **Public**. Switch the network profile to **Private** under **Settings > Network & internet** and re-run.
- **Active VPN Client:** Full-tunnel VPN clients may override the default route used to detect the physical LAN adapter. Disconnect the VPN or configure split tunneling for local LAN traffic (`192.168.0.0/16`, `10.0.0.0/8`, `172.16.0.0/12`) and multicast `239.255.255.250`.
- **UPnP Disabled on Router:** If UPnP is disabled in your gateway settings, `upnp_audit.py` will still fall back to probing `<subnet>.1:5351` for NAT-PMP and PCP.