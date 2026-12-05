#!/usr/bin/env python3
import argparse
import base64
import ipaddress
import os
import socket
import struct
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

SOAP_B64 = (
    "PD94bWwgdmVyc2lvbj0iMS4wIj8+PHM6RW52ZWxvcGUgeG1sbnM6cz0iaHR0cDovL3NjaGVtYXMu"
    "eG1sc29hcC5vcmcvc29hcC9lbnZlbG9wZS8iIHM6ZW5jb2RpbmdTdHlsZT0iaHR0cDovL3NjaGVt"
    "YXMueG1sc29hcC5vcmcvc29hcC9lbmNvZGluZy8iPjxzOkJvZHk+PHU6e0FDVElPTn0geG1sbnM6"
    "dT0ie1NFUlZJQ0V9Ij57Qk9EWX08L3U6e0FDVElPTn0+PC9zOkJvZHk+PC9zOkVudmVsb3BlPg=="
)
IDX_B64 = "PE5ld1BvcnRNYXBwaW5nSW5kZXg+e0lEWH08L05ld1BvcnRNYXBwaW5nSW5kZXg+"
DEL_B64 = (
    "PE5ld1JlbW90ZUhvc3Q+e1JFTU9URX08L05ld1JlbW90ZUhvc3Q+PE5ld0V4dGVybmFsUG9ydD57"
    "UE9SVH08L05ld0V4dGVybmFsUG9ydD48TmV3UHJvdG9jb2w+e1BST1RPfTwvTmV3UHJvdG9jb2w+"
)


def b64d(s):
    return base64.b64decode(s).decode("utf-8")


def strip_ns(elem):
    for el in elem.iter():
        if "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]
    return elem


def get_lan_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    finally:
        s.close()


def resolve_hostname(ip_str):
    try:
        host = socket.gethostbyaddr(ip_str)[0]
        return f" ({host.split('.')[0]})"
    except Exception:
        return ""


def format_lease(seconds_str):
    try:
        sec = int(seconds_str)
        if sec == 0:
            return "Permanent"
        hrs, rem = divmod(sec, 3600)
        mins, s = divmod(rem, 60)
        return f"{hrs}h {mins}m {s}s" if hrs else f"{mins}m {s}s"
    except ValueError:
        return seconds_str


def check_cgnat(ip_str):
    try:
        ip = ipaddress.ip_address(ip_str)
        if ip.is_private:
            return "WARNING: Private IP (Double NAT detected)"
        if ip in ipaddress.ip_network("100.64.0.0/10"):
            return "WARNING: CGNAT IP (ISP blocks inbound traffic)"
        return "Public IP (Direct internet reachability)"
    except ValueError:
        return ""


def soap_call(control_url, service_type, action, body_xml=""):
    soap = b64d(SOAP_B64).format(ACTION=action, SERVICE=service_type, BODY=body_xml).encode()
    req = urllib.request.Request(control_url, data=soap, headers={
        "Content-Type": 'text/xml; charset="utf-8"',
        "SOAPAction": f'"{service_type}#{action}"',
    })
    res = urllib.request.urlopen(req, timeout=2).read()
    return strip_ns(ET.fromstring(res))


def delete_mapping(control_url, service_type, protocol, ext_port, remote_host=""):
    proto = protocol.upper()
    body = b64d(DEL_B64).format(REMOTE=remote_host, PORT=ext_port, PROTO=proto)
    try:
        soap_call(control_url, service_type, "DeletePortMapping", body)
        print(f"[SUCCESS] Deleted UPnP mapping: {proto} external port {ext_port}")
    except urllib.error.HTTPError as e:
        err_body = e.read().decode(errors="ignore")
        print(f"[FAILED] Router rejected deletion of {proto} {ext_port} (HTTP {e.code}).")
        if "714" in err_body:
            print("         Reason: Error 714 (NoSuchEntryInArray - mapping does not exist).")
        elif "606" in err_body:
            print("         Reason: Error 606 (Action Not Authorized - router restricts deletion to requesting IP).")
    except Exception as e:
        print(f"[FAILED] Error deleting mapping: {e}")


def probe_natpmp_pcp(gateway_ip, local_ip):
    print("=" * 95)
    print(f"NAT-PMP / PCP Probe -> Gateway {gateway_ip}:5351")
    print("=" * 95)
    natpmp_status = "Disabled / Filtered (No response)"
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((local_ip, 0))
    sock.settimeout(1.5)
    try:
        sock.sendto(b"\x00\x00", (gateway_ip, 5351))
        data, _ = sock.recvfrom(64)
        if len(data) >= 12 and data[0] == 0 and data[1] == 128:
            res_code, epoch, ip_bytes = struct.unpack("!HI4s", data[2:12])
            if res_code == 0:
                wan_ip = socket.inet_ntoa(ip_bytes)
                natpmp_status = f"ENABLED (WAN IP: {wan_ip}, Uptime: {format_lease(str(epoch))})"
            else:
                natpmp_status = f"ENABLED (Error code {res_code})"
    except Exception:
        pass
    finally:
        sock.close()

    pcp_status = "Disabled / Filtered (No response)"
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((local_ip, 0))
    sock.settimeout(1.5)
    try:
        client_ipv6 = b"\x00" * 10 + b"\xff\xff" + socket.inet_aton(local_ip)
        pcp_pkt = struct.pack("!BBHI16s", 2, 0, 0, 0, client_ipv6)
        sock.sendto(pcp_pkt, (gateway_ip, 5351))
        data, _ = sock.recvfrom(64)
        if len(data) >= 24 and data[0] == 2 and data[1] == 128:
            res_code = data[3]
            epoch = struct.unpack("!I", data[8:12])[0]
            if res_code == 0:
                pcp_status = f"ENABLED (RFC 6887 supported, Uptime: {format_lease(str(epoch))})"
            else:
                pcp_status = f"ENABLED (Error code {res_code})"
    except Exception:
        pass
    finally:
        sock.close()

    print(f"NAT-PMP (RFC 6886): {natpmp_status}")
    print(f"PCP     (RFC 6887): {pcp_status}")
    print("Note: NAT-PMP/PCP do not expose a mapping table by protocol design (privacy restriction).\n")


def discover_igds(local_ip):
    msg = (
        'M-SEARCH * HTTP/1.1\r\n'
        'HOST: 239.255.255.250:1900\r\n'
        'ST: ssdp:all\r\n'
        'MAN: "ssdp:discover"\r\n'
        'MX: 2\r\n\r\n'
    ).encode()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((local_ip, 0))
    sock.settimeout(3)
    sock.sendto(msg, ("239.255.255.250", 1900))

    locations = set()
    try:
        while True:
            data, _ = sock.recvfrom(4096)
            for line in data.decode(errors="ignore").splitlines():
                if line.lower().startswith("location:"):
                    locations.add(line.split(":", 1)[1].strip())
    except socket.timeout:
        pass
    finally:
        sock.close()

    gateways = []
    gateway_ips = set()

    for location in sorted(locations):
        try:
            xml_data = urllib.request.urlopen(location, timeout=2).read()
            root = strip_ns(ET.fromstring(xml_data))
            base_url = "/".join(location.split("/")[:3])
            gw_host = location.split("/")[2].split(":")[0]

            for service in root.findall(".//service"):
                st = (service.findtext("serviceType") or "").strip()
                if "WANIPConnection" in st or "WANPPPConnection" in st:
                    gateway_ips.add(gw_host)
                    cu = (service.findtext("controlURL") or "").strip()
                    if not cu:
                        continue
                    control_url = cu if cu.startswith("http") else f"{base_url.rstrip('/')}/{cu.lstrip('/')}"
                    dev_name = (root.findtext(".//friendlyName") or "Unknown").strip()
                    model = (root.findtext(".//modelDescription") or root.findtext(".//modelName") or "").strip()
                    igd_ver = "IGDv2" if st.endswith(":2") else "IGDv1"

                    gateways.append({
                        "friendly_name": dev_name,
                        "model": model,
                        "location": location,
                        "gateway_ip": gw_host,
                        "service_type": st,
                        "control_url": control_url,
                        "igd_version": igd_ver,
                    })
        except Exception:
            continue

    return gateways, gateway_ips


def get_port_mappings(control_url, service_type):
    mappings = []
    idx = 0
    while True:
        try:
            body = b64d(IDX_B64).format(IDX=idx)
            tree = soap_call(control_url, service_type, "GetGenericPortMappingEntry", body)
            get = lambda tag: (tree.findtext(f".//{tag}") or "").strip()
            client_ip = get("NewInternalClient")
            lease_raw = get("NewLeaseDuration")
            mappings.append({
                "protocol": get("NewProtocol"),
                "external_port": get("NewExternalPort"),
                "internal_client": client_ip,
                "internal_port": get("NewInternalPort"),
                "hostname": resolve_hostname(client_ip),
                "remote_host": get("NewRemoteHost") or "*",
                "lease_seconds": lease_raw,
                "lease_formatted": format_lease(lease_raw),
                "description": get("NewPortMappingDescription"),
            })
            idx += 1
        except Exception:
            break
    return mappings


def main():
    parser = argparse.ArgumentParser(
        description="Audit UPnP IGD port mappings, WAN IP/CGNAT status, and NAT-PMP/PCP support."
    )
    parser.add_argument(
        "--delete",
        nargs="+",
        metavar=("PROTO", "PORT"),
        help="Delete a UPnP mapping: --delete PROTO EXT_PORT [REMOTE_HOST]",
    )
    args = parser.parse_args()

    if args.delete and len(args.delete) not in (2, 3):
        parser.error("--delete requires 2 or 3 arguments: PROTO EXT_PORT [REMOTE_HOST]")

    local_ip = get_lan_ip()
    print(f"Scanning from local LAN IP: {local_ip}...\n")

    gateways, gateway_ips = discover_igds(local_ip)

    if args.delete:
        proto = args.delete[0]
        port = args.delete[1]
        remote = args.delete[2] if len(args.delete) == 3 else ""
        for gw in gateways:
            delete_mapping(gw["control_url"], gw["service_type"], proto, port, remote)
    else:
        for gw in gateways:
            st = gw["service_type"]
            control_url = gw["control_url"]
            dev_name = gw["friendly_name"]
            model = gw["model"]

            print("=" * 95)
            print(f"Router:       {dev_name} ({model})" if model else f"Router:       {dev_name}")
            print(f"UPnP Spec:    {gw['igd_version']} ({st.split(':')[-2]}:{st.split(':')[-1]})")
            print(f"Descriptor:   {gw['location']}")

            try:
                ip_tree = soap_call(control_url, st, "GetExternalIPAddress")
                ext_ip = ip_tree.findtext(".//NewExternalIPAddress") or "Unavailable"
                print(f"WAN IP:       {ext_ip}  [{check_cgnat(ext_ip)}]")
            except Exception:
                print("WAN IP:       Could not query")

            print("=" * 95)
            print(f"{'PROTO':<6} {'EXT PORT':<9} {'INTERNAL CLIENT:PORT':<34} {'REMOTE':<9} {'LEASE':<12} DESCRIPTION")
            print("-" * 95)

            mappings = get_port_mappings(control_url, st)
            for m in mappings:
                int_target = f"{m['internal_client']}:{m['internal_port']}{m['hostname']}"
                print(
                    f"{m['protocol']:<6} {m['external_port']:<9} {int_target:<34} "
                    f"{m['remote_host']:<9} {m['lease_formatted']:<12} {m['description']}"
                )

            if not mappings:
                print("No active UPnP port mappings found.")
            print()

    if not gateways:
        print("No UPnP Internet Gateway found.")
        print("Possible causes: UPnP is disabled, Windows network is set to 'Public', or a VPN is active.\n")
        gateway_ips.add(".".join(local_ip.split(".")[:3]) + ".1")

    if not args.delete:
        for gw in sorted(gateway_ips):
            probe_natpmp_pcp(gw, local_ip)

    script_name = os.path.basename(__file__)
    print("-" * 95)
    print("Commands:")
    print(f"  Delete a mapping:  python {script_name} --delete PROTO EXT_PORT [REMOTE_HOST]")
    print(f"  Show help:         python {script_name} --help")
    print("-" * 95)


if __name__ == "__main__":
    main()