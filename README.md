# upnp_audit

A zero-dependency Python CLI utility for auditing UPnP Internet Gateway Device (IGD) port mappings, IPv6 firewall pinholing, WAN NAT posture, and NAT-PMP / PCP exposure across home and small-office networks.

## Features

- **Zero External Dependencies:** Built exclusively on the Python 3 standard library (`socket`, `struct`, `urllib`, `xml.etree`, `ipaddress`, `json`). Runs out of the box on Linux, Windows, and macOS (with a standalone `upnp_audit.exe` binary also available under **Releases** for Windows systems without Python installed).
- **Multi-Homed Interface Binding:** Automatically detects and binds SSDP multicast discovery (`239.255.255.250:1900`) to your active physical LAN interface, preventing packets from leaking onto VPN tunnels, WSL, Hyper-V, or Docker virtual adapters.
- **UPnP IGDv1 & IGDv2 Enumeration:** Discovers `WANIPConnection` and `WANPPPConnection` services (deduplicating shared endpoints in favor of IGDv2), lists all active port forwards, resolves internal client hostnames via reverse DNS, and decodes lease durations (`0` seconds = `Permanent`).
- **Resilient SOAP Handling & Fault Isolation:** Enforces `Connection: close` headers, retries transient disconnects with backoff, and distinguishes normal end-of-table responses (**UPnP Error 713**) from connection drops (`RemoteDisconnected`) or authorization blocks (**UPnP Error 606**), printing a `[WARNING]` instead of falsely reporting an empty table.
- **Single-Port Lookup (`--check-port`):** Queries individual port mappings via `GetSpecificPortMappingEntry`, providing a targeted fallback on ISP routers that block or crash during full table enumeration.
- **WAN IP & NAT Topology Detection:** Queries `GetExternalIPAddress` and automatically flags RFC 1918 private WAN addresses (**Double NAT**) or `100.64.0.0/10` shared address space (**CGNAT**).
- **IPv6 Firewall & Pinholing Check:** Detects `WANIPv6FirewallControl:1` on dual-stack gateways and queries `GetFirewallStatus` to verify whether inbound IPv6 pinholes are permitted.
- **NAT-PMP & PCP Probing:** Sends raw binary UDP probes to `<gateway>:5351` to detect active **NAT-PMP (RFC 6886)** and **PCP (RFC 6887)** daemons and report gateway uptime.
- **Active Security Probing (`--test-map`):** Safely tests whether your router enforces `secure_mode` (blocking one LAN host from forwarding ports to another) and whether it allows permanent (`0`s) leases, automatically removing the temporary probe rule immediately afterward.
- **Targeted & Bulk Remediation (`--delete`, `--purge`):** Remove individual mappings with UPnP SOAP fault decoding (`714 NoSuchEntryInArray`, `606 Action Not Authorized`) or interactively purge all active rules in one pass.
- **Automation-Ready JSON Export (`--json`):** Outputs clean, structured JSON (including an `enumeration_error` field per gateway) suitable for cron jobs, scheduled tasks, `jq`, or PowerShell monitoring scripts.
- **Resilient SOAP Handling & Fault Isolation:** Enforces `Connection: close` headers, detects embedded SOAP faults returned inside `HTTP 200 OK` responses, retries transient disconnects with backoff, and distinguishes normal end-of-table responses (**UPnP Error 713**) from connection drops (`RemoteDisconnected`) or authorization blocks (**UPnP Error 606**), printing a `[WARNING]` instead of falsely reporting an empty table.

## Requirements

- **Python 3.6+** (no `pip install` required) — or the standalone `upnp_audit.exe` executable on Windows
- Direct Layer-2 LAN connectivity to the gateway router (multicast UDP `1900` and unicast TCP/UDP to the gateway must not be blocked by host firewalls or client isolation)

## Usage

All flags and arguments are identical whether you run the standalone Windows executable (`upnp_audit.exe`) or the Python script (`upnp_audit.py`). Simply substitute whichever command prefix matches your environment:

| Environment | Command Prefix | Notes |
| :--- | :--- | :--- |
| **Windows (Standalone `.exe`)** | `upnp_audit.exe` | No Python installation required; double-click in Explorer for a standard audit or run in Command Prompt / PowerShell |
| **Windows (Python installed)** | `python upnp_audit.py` | On Windows, `python` is standard (`python3` often triggers the Microsoft Store alias instead) |
| **Linux / macOS / NAS (Direct)** | `./upnp_audit.py` | Runs directly via the `#!/usr/bin/env python3` shebang once marked executable (`chmod +x upnp_audit.py`) |
| **Linux / macOS / NAS (Explicit)** | `python3 upnp_audit.py` | Explicit Python 3 invocation |

```bash
# Run a full UPnP, WAN IP, IPv6 pinhole, and NAT-PMP/PCP audit
upnp_audit.exe
python3 upnp_audit.py

# Display the active executable or script version
upnp_audit.exe --version
python3 upnp_audit.py --version

# Query a single UPnP port mapping via GetSpecificPortMappingEntry
python3 upnp_audit.py --check-port TCP 443
python3 upnp_audit.py --check-port UDP 51820 203.0.113.10

# Probe cross-device port mapping (secure_mode) and permanent lease restrictions safely
python3 upnp_audit.py --test-map
python3 upnp_audit.py --test-map 192.168.1.50
python3 upnp_audit.py --gateway 192.168.222.1 --test-map
python3 upnp_audit.py --gateway 192.168.222.1 --test-map 192.168.222.50

# Delete a specific UPnP port mapping
python3 upnp_audit.py --delete UDP 51820
python3 upnp_audit.py --delete TCP 8080 203.0.113.10

# Interactively review and delete all active UPnP port mappings
python3 upnp_audit.py --purge

# Export structured JSON for logging or automated alerting
python3 upnp_audit.py --json

# Bypass SSDP multicast and query a gateway IP or descriptor URL directly
python3 upnp_audit.py --gateway 192.168.1.1
python3 upnp_audit.py --gateway [http://192.168.1.1:1900/igd.xml](http://192.168.1.1:1900/igd.xml)

# Combine --gateway with other modes (e.g., JSON export, single-port lookup, or security probing)
python3 upnp_audit.py --gateway 192.168.1.1 --json
python3 upnp_audit.py --gateway 192.168.1.1 --check-port TCP 443
python3 upnp_audit.py --gateway 192.168.1.1 --test-map
```

## Example Output

```text
upnp_audit.py v1.0.5 | Scanning from local LAN IP: 192.168.1.25...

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

### Direct Gateway Mode (`--gateway`)

By default, `upnp_audit.py` discovers routers by sending a UDP multicast `M-SEARCH` packet (`239.255.255.250:1900`) and listening for unicast UDP replies. Passing `--gateway` bypasses multicast discovery and fetches the router's UPnP descriptor directly over standard outbound TCP.

**When to use `--gateway`:**
- **Strict Host Firewalls (NAS & Hardened Servers):** Stateful firewalls (`iptables`, `pf`, Windows Firewall) frequently drop a router's unicast UDP reply to an outbound multicast packet unless inbound ephemeral UDP ports (`1024–65535`) are opened. Outbound TCP works automatically with zero firewall changes.
- **VLANs & Routed Subnets:** Layer-2 multicast traffic does not cross subnet boundaries, whereas direct HTTP access to the gateway IP often works across segmented networks.
- **Faster Automated Audits:** Skips the 3-second SSDP multicast listening window during scheduled cron jobs or monitoring checks.

**How to use it:**
- Supply a bare gateway IP (`--gateway 192.168.1.1`) to automatically probe common UPnP IGD descriptor ports and paths across major router vendors, or pass an explicit descriptor URL (`--gateway http://192.168.1.1:5000/rootDesc.xml`).
- Because `--gateway` only controls how the router is located, it can be combined with any action or output flag (`--json`, `--check-port`, `--test-map`, `--delete`, or `--purge`).

**Combined usage examples:**

```bash
# 1. Direct gateway + structured JSON output (ideal for cron jobs / NAS logging)
python3 upnp_audit.py --gateway 192.168.1.1 --json

# 2. Direct gateway + single-port lookup
python3 upnp_audit.py --gateway 192.168.1.1 --check-port TCP 443
python3 upnp_audit.py --gateway 192.168.1.1 --check-port UDP 51820 203.0.113.10

# 3. Direct gateway + active security probe (tests secure_mode & 0s leases)
python3 upnp_audit.py --gateway 192.168.1.1 --test-map
python3 upnp_audit.py --gateway 192.168.1.1 --test-map 192.168.1.50

# 4. Direct gateway + targeted rule deletion
python3 upnp_audit.py --gateway 192.168.1.1 --delete UDP 51820
python3 upnp_audit.py --gateway 192.168.1.1 --delete TCP 8080 203.0.113.10

# 5. Direct gateway + interactive bulk purge
python3 upnp_audit.py --gateway 192.168.1.1 --purge

# Using an explicit descriptor URL works identically with any flag
python3 upnp_audit.py --gateway [http://192.168.1.1:1900/igd.xml](http://192.168.1.1:1900/igd.xml) --json
```

**Notes on flag behavior:**
- **Flag order doesn't matter:** `upnp_audit.py --json --gateway 192.168.1.1` and `upnp_audit.py --gateway 192.168.1.1 --json` work identically.
- **One mode per run:** `--gateway` pairs with any single mode flag (`--json`, `--check-port`, `--test-map`, `--delete`, or `--purge`), while those five modes remain mutually exclusive with one another.

## Interpreting the Security Checks

- **Cross-Device Mapping (`secure_mode`):** Under strict IGD `secure_mode`, a router only allows a host to create or delete port mappings pointing to its own IP address, returning **UPnP Error 606 (`Action Not Authorized`)** for third-party requests. If `--test-map` reports `[OPEN] Cross-device mapping ALLOWED`, any device or malware on the LAN can open or hijack external port forwards targeting other LAN hosts.
- **Permanent (`0`s) Leases:** Mappings with a `0`-second lease never expire automatically and remain open indefinitely unless explicitly deleted or cleared by a router reboot.
- **Mapping Enumeration Warnings:** Only **UPnP Error 713 (`SpecifiedArrayIndexInvalid`)** indicates the true end of a router's mapping table. If a gateway drops the socket (`RemoteDisconnected`), refuses connections, or returns **UPnP Error 606**, `upnp_audit.py` prints a `[WARNING]` (and populates `enumeration_error` in `--json` mode) so incomplete or blocked queries are never mistaken for an empty table.
- **NAT-PMP / PCP (`UDP 5351`):** Many consumer routers expose Apple's NAT-PMP or IETF Port Control Protocol alongside (or instead of) UPnP. Neither protocol allows clients to enumerate existing mappings by design, so an enabled daemon can hold active forwards invisible to UPnP inspection.
- **Cross-Device Mapping (`secure_mode`):** Under strict IGD `secure_mode`, a router only allows a host to create or delete port mappings pointing to its own IP address, returning **UPnP Error 606 (`Action Not Authorized`)** or **402 (`Invalid Args`)** for third-party requests. If `--test-map` reports `[OPEN] Cross-device mapping ALLOWED`, any device or malware on the LAN can open or hijack external port forwards targeting other LAN hosts.

## Troubleshooting

- **`No UPnP Internet Gateway found` on Windows:** Windows blocks inbound SSDP multicast responses when the active network profile is set to **Public**. Switch the network profile to **Private** under **Settings > Network & internet** and re-run.
- **`No UPnP Internet Gateway found` on Android (Termux / Pydroid 3):** Android's Wi-Fi driver drops incoming SSDP multicast replies (`239.255.255.250:1900`) unless an app explicitly requests an Android `MulticastLock` via Java APIs. Because `upnp_audit.py` uses only the standard Python library, running it with no arguments on Android may return `No UPnP Internet Gateway found.` Passing `--gateway 192.168.1.1` (your router's LAN IP) bypasses multicast over standard outbound TCP and works reliably over Wi-Fi.
- **Active VPN Client:** Full-tunnel VPN clients may override the default route used to detect the physical LAN adapter. Disconnect the VPN or configure split tunneling for local LAN traffic (`192.168.0.0/16`, `10.0.0.0/8`, `172.16.0.0/12`) and multicast `239.255.255.250`.
- **`Mapping enumeration interrupted` at index 0:** Some ISP-customized router firmwares block or crash their UPnP daemon when `GetGenericPortMappingEntry` is called. Use `--check-port PROTO PORT` to query specific ports individually or `--test-map` to verify whether mapping creation is permitted.
- **UPnP Disabled on Router:** If UPnP is disabled in your gateway settings, `upnp_audit.py` will still fall back to probing `<subnet>.1:5351` for NAT-PMP and PCP.
- **SSDP Replies Blocked by Host Firewall:** If a host firewall drops inbound unicast UDP replies from the gateway, the script will report `"No UPnP Internet Gateway found."` Either add the scoped firewall rule below or pass `--gateway ROUTER_IP` to query the router directly over TCP.

### Firewall Requirements for Automatic SSDP Discovery (Without `--gateway`)

If you prefer to run `upnp_audit.py` using automatic multicast discovery instead of passing `--gateway`, any active host firewall on the machine running the script must permit the router's unicast SSDP reply.

#### Why Stateful Firewalls Block SSDP Replies
1. `upnp_audit.py` binds to a random ephemeral UDP port (`1024–65535`) and sends an `M-SEARCH` packet to the multicast address `239.255.255.250:1900`.
2. Your gateway router responds with a **unicast** UDP packet from its LAN IP directly back to that ephemeral port.
3. Because stateful firewalls (`iptables`, `nftables`, `pf`, Windows Firewall) cannot associate a unicast reply with an outbound multicast packet, they classify the response as unsolicited inbound traffic and drop it.

#### Required Inbound Firewall Rule
Create an inbound rule scoped strictly to your gateway router's LAN IP (for example, `192.168.1.1`) so that other arbitrary devices on the network cannot reach ephemeral ports:

| Parameter | Value |
| :--- | :--- |
| **Direction** | Inbound |
| **Protocol** | UDP |
| **Destination Ports** | `1024–65535` *(or `32768–60999` on Linux hosts using default `ip_local_port_range`)* |
| **Source IP** | Your gateway router's LAN IP (e.g., `192.168.1.1`) |
| **Action** | Allow *(must sit above any catch-all Deny/Drop rule)* |

#### Platform Examples

- **Linux (`ufw`):**
  ```bash
  sudo ufw allow from 192.168.1.1 proto udp to any port 1024:65535
  ```
- **Linux (`iptables`):**
  ```bash
  sudo iptables -I INPUT -p udp -s 192.168.1.1 --dport 1024:65535 -j ACCEPT
  ```
- **NAS & Appliance Firewalls (Synology DSM, QNAP, etc.):**
  Add a custom inbound **Allow** rule for **UDP** destination ports `1024–65535`, restrict **Source IP** to your gateway's specific IP address, and place the rule above the bottom **Deny** rule.
- **Windows Defender Firewall:**
  Set the active network adapter profile to **Private** (**Settings > Network & internet**), which allows local SSDP multicast replies by default.