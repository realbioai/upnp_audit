#!/usr/bin/env python3
import argparse
import base64
from datetime import datetime, timezone
import http.client
import io
import ipaddress
import json
import os
import re
import socket
import struct
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

__version__ = "1.0.5"

SEP_EQ = "".ljust(95, "=")
SEP_DASH = "".ljust(95, "-")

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
ADD_B64 = (
    "PE5ld1JlbW90ZUhvc3Q+PC9OZXdSZW1vdGVIb3N0PjxOZXdFeHRlcm5hbFBvcnQ+e1BPUlR9PC9O"
    "ZXdFeHRlcm5hbFBvcnQ+PE5ld1Byb3RvY29sPntQUk9UT308L05ld1Byb3RvY29sPjxOZXdJbnRl"
    "cm5hbFBvcnQ+e1BPUlR9PC9OZXdJbnRlcm5hbFBvcnQ+PE5ld0ludGVybmFsQ2xpZW50PntDTElF"
    "TlR9PC9OZXdJbnRlcm5hbENsaWVudD48TmV3RW5hYmxlZD4xPC9OZXdFbmFibGVkPjxOZXdQb3J0"
    "TWFwcGluZ0Rlc2NyaXB0aW9uPntERVNDfTwvTmV3UG9ydE1hcHBpbmdEZXNjcmlwdGlvbj48TmV3"
    "TGVhc2VEdXJhdGlvbj57TEVBU0V9PC9OZXdMZWFzZUR1cmF0aW9uPg=="
)


def b64d(s):
    return base64.b64decode(s).decode("utf-8")


def strip_ns(elem):
    for el in elem.iter():
        if "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]
    return elem


def extract_upnp_error(err_body):
    match = re.search(r"errorCode\x3e(\d+)\x3c", err_body)
    return match.group(1) if match else "Unknown"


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
        return host.split(".")[0]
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


def _is_connection_refused(exc):
    if isinstance(exc, ConnectionRefusedError):
        return True
    if isinstance(exc, urllib.error.URLError):
        if isinstance(exc.reason, ConnectionRefusedError):
            return True
        if getattr(exc.reason, "errno", None) in (61, 111, 10061):
            return True
    return getattr(exc, "errno", None) in (61, 111, 10061)


def _is_transient_disconnect(exc):
    transient = (http.client.RemoteDisconnected, ConnectionResetError, TimeoutError, socket.timeout)
    if isinstance(exc, transient):
        return True
    if isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, transient):
        return True
    return False


def soap_call(control_url, service_type, action, body_xml="", retries=3):
    soap = b64d(SOAP_B64).format(ACTION=action, SERVICE=service_type, BODY=body_xml).encode()
    first_exc = None
    for attempt in range(retries):
        req = urllib.request.Request(control_url, data=soap, headers={
            "Content-Type": 'text/xml; charset="utf-8"',
            "SOAPAction": f'"{service_type}#{action}"',
            "Connection": "close",
        })
        try:
            with urllib.request.urlopen(req, timeout=3) as resp:
                res = resp.read()
                hdrs = resp.headers
            tree = strip_ns(ET.fromstring(res))
            if tree.find(".//Fault") is not None or tree.find(".//UPnPError") is not None:
                raise urllib.error.HTTPError(
                    control_url, 500, "SOAP Fault in HTTP 200 response", hdrs, io.BytesIO(res)
                )
            return tree
        except Exception as exc:
            if first_exc is None:
                first_exc = exc
            elif _is_connection_refused(exc) and not _is_connection_refused(first_exc):
                raise first_exc
            if attempt < retries - 1 and _is_transient_disconnect(exc):
                time.sleep(0.25 * (attempt + 1))
                continue
            raise


def verify_mapping_exists(control_url, service_type, protocol, ext_port, remote_host=""):
    proto = protocol.upper()
    body = b64d(DEL_B64).format(REMOTE=remote_host, PORT=ext_port, PROTO=proto)
    try:
        tree = soap_call(control_url, service_type, "GetSpecificPortMappingEntry", body)
        client_ip = (tree.findtext(".//NewInternalClient") or "").strip()
        int_port = (tree.findtext(".//NewInternalPort") or "").strip()
        return bool(client_ip), client_ip, int_port
    except Exception:
        return False, "", ""


def check_specific_mapping(control_url, service_type, protocol, ext_port, remote_host=""):
    proto = protocol.upper()
    body = b64d(DEL_B64).format(REMOTE=remote_host, PORT=ext_port, PROTO=proto)
    try:
        tree = soap_call(control_url, service_type, "GetSpecificPortMappingEntry", body)
        get = lambda tag: (tree.findtext(f".//{tag}") or "").strip()
        client_ip = get("NewInternalClient")
        int_port = get("NewInternalPort")
        enabled = get("NewEnabled")
        lease_raw = get("NewLeaseDuration")
        desc = get("NewPortMappingDescription")
        host = resolve_hostname(client_ip)
        host_suffix = f" ({host})" if host else ""
        remote_disp = remote_host if remote_host else "*"
        print(
            f"[FOUND] {proto} {ext_port} -> {client_ip}:{int_port}{host_suffix} "
            f"(Remote: {remote_disp}, Enabled: {enabled}, Lease: {format_lease(lease_raw)}, Desc: {desc})"
        )
    except urllib.error.HTTPError as e:
        err_body = e.read().decode(errors="ignore")
        upnp_code = extract_upnp_error(err_body)
        if upnp_code == "714":
            print(f"[NOT MAPPED] {proto} external port {ext_port} has no active UPnP mapping (Error 714).")
        else:
            print(f"[FAILED] Router rejected query for {proto} {ext_port} (HTTP {e.code}, UPnP Error {upnp_code}).")
    except Exception as e:
        print(f"[FAILED] Error querying {proto} {ext_port}: {type(e).__name__}: {e}")


def delete_mapping(control_url, service_type, protocol, ext_port, remote_host="", quiet=False):
    proto = protocol.upper()
    body = b64d(DEL_B64).format(REMOTE=remote_host, PORT=ext_port, PROTO=proto)
    try:
        soap_call(control_url, service_type, "DeletePortMapping", body)
        if not quiet:
            print(f"[SUCCESS] Deleted UPnP mapping: {proto} external port {ext_port}")
        return True
    except urllib.error.HTTPError as e:
        err_body = e.read().decode(errors="ignore")
        if not quiet:
            print(f"[FAILED] Router rejected deletion of {proto} {ext_port} (HTTP {e.code}).")
            if "714" in err_body:
                print("         Reason: Error 714 (NoSuchEntryInArray - mapping does not exist).")
            elif "606" in err_body:
                print("         Reason: Error 606 (Action Not Authorized - router restricts deletion to requesting IP).")
        return False
    except Exception as e:
        if not quiet:
            print(f"[FAILED] Error deleting mapping: {e}")
        return False
# --- END OF PART 1 ---

def test_port_mapping(gw, local_ip, target_ip=None):
    control_url = gw["control_url"]
    st = gw["service_type"]

    if not target_ip:
        prefix = ".".join(local_ip.split(".")[:3])
        target_ip = f"{prefix}.253" if local_ip.endswith(".254") else f"{prefix}.254"

    mappings, enum_err = get_port_mappings(control_url, st)
    if enum_err:
        print(f"[WARNING] Port mapping enumeration error: {enum_err}")
        time.sleep(0.5)

    used_ports = {
        (m["protocol"].upper(), m["external_port"])
        for m in mappings
        if isinstance(m["external_port"], int)
    }
    probe_port = 54321
    while ("UDP", probe_port) in used_ports:
        probe_port += 1

    print(SEP_EQ)
    print(f"UPnP Security Probe -> {gw['friendly_name']} ({gw['gateway_ip']})")
    print(SEP_EQ)
    print(f"Source LAN IP:  {local_ip}")
    print(f"Target LAN IP:  {target_ip}")
    print(f"Probe Port:     UDP {probe_port} (temporary; auto-deleted immediately)\n")

    def try_add(client, lease_sec):
        body = b64d(ADD_B64).format(
            PORT=probe_port,
            PROTO="UDP",
            CLIENT=client,
            DESC="upnp_audit_probe",
            LEASE=lease_sec,
        )
        created = False
        try:
            soap_call(control_url, st, "AddPortMapping", body)
            created = True
            verified, _, _ = verify_mapping_exists(control_url, st, "UDP", probe_port)
            if not verified:
                return False, (200, "Unverified (router returned OK but mapping was not created)")
            return True, None
        except urllib.error.HTTPError as e:
            err_body = e.read().decode(errors="ignore")
            return False, (e.code, extract_upnp_error(err_body))
        except Exception as e:
            return False, (0, f"{type(e).__name__}: {e}")
        finally:
            if created:
                cleaned = delete_mapping(control_url, st, "UDP", probe_port, quiet=True)
                if cleaned:
                    print(f"[CLEANUP] Removed temporary mapping UDP {probe_port}.")
                else:
                    print(f"[WARNING] Failed to auto-remove UDP {probe_port}; delete manually!")

    ok, err = try_add(target_ip, 0)
    if ok:
        print(f"[OPEN] Cross-device mapping ALLOWED: {local_ip} mapped UDP {probe_port} -> {target_ip}:{probe_port} (secure_mode is OFF).")
        print("[OPEN] Permanent (0s) lease duration ALLOWED.\n")
        return

    http_code, upnp_code = err
    if http_code == 0:
        print(f"[ERROR] UPnP service unreachable or dropped connection during probe ({upnp_code}).\n")
        return

    if upnp_code in ("606", "402"):
        reason = (
            "Action Not Authorized - secure_mode is ON"
            if upnp_code == "606"
            else "Invalid Args - router rejected third-party target IP"
        )
        print(f"[SECURE] Cross-device mapping BLOCKED (HTTP {http_code}, UPnP Error {upnp_code}: {reason}).")
        ok_self, err_self = try_add(local_ip, 0)
        if ok_self:
            print(f"[OPEN] Self-mapping with Permanent (0s) lease ALLOWED for {local_ip}.")
        elif err_self[0] == 0:
            print(f"[ERROR] Self-mapping probe interrupted ({err_self[1]}).")
        else:
            print(f"[INFO] Self-mapping with 0s lease also rejected (HTTP {err_self[0]}, UPnP Error {err_self[1]}).")
    else:
        print(f"[INFO] Cross-device + 0s lease rejected (HTTP {http_code}, UPnP Error {upnp_code}).")
        ok_timed, err_timed = try_add(target_ip, 60)
        if ok_timed:
            print(f"[OPEN] Cross-device mapping ALLOWED with finite (60s) lease (secure_mode is OFF; 0s leases blocked).")
        elif err_timed[0] == 0:
            print(f"[ERROR] Timed-lease probe interrupted ({err_timed[1]}).")
        else:
            print(f"[SECURE] Cross-device mapping with 60s lease also rejected (HTTP {err_timed[0]}, UPnP Error {err_timed[1]}).")
    print()


def purge_mappings(gateways):
    targets = []
    for gw in gateways:
        mappings, enum_err = get_port_mappings(gw["control_url"], gw["service_type"])
        if enum_err:
            print(f"[WARNING] {gw['friendly_name']}: incomplete mapping enumeration ({enum_err})")
        for m in mappings:
            targets.append((gw, m))

    if not targets:
        print("No active UPnP port mappings found to purge.\n")
        return

    print(SEP_EQ)
    print(f"Found {len(targets)} active UPnP port mapping(s) queued for deletion:")
    print(SEP_EQ)
    print(f"{'ROUTER':<14} {'PROTO':<6} {'EXT PORT':<9} {'INTERNAL CLIENT:PORT':<30} {'REMOTE':<9} DESCRIPTION")
    print(SEP_DASH)
    for gw, m in targets:
        host_suffix = f" ({m['hostname']})" if m["hostname"] else ""
        int_target = f"{m['internal_client']}:{m['internal_port']}{host_suffix}"
        print(
            f"{gw['friendly_name'][:13]:<14} {m['protocol']:<6} {m['external_port']:<9} "
            f"{int_target:<30} {m['remote_host']:<9} {m['description']}"
        )
    print(SEP_DASH)

    try:
        ans = input(f"Delete all {len(targets)} mapping(s)? [y/N]: ").strip().lower()
    except (KeyboardInterrupt, EOFError):
        print("\nPurge aborted.\n")
        return

    if ans not in ("y", "yes"):
        print("Purge cancelled. No mappings were modified.\n")
        return

    print()
    deleted = 0
    for gw, m in targets:
        remote = "" if m["remote_host"] == chr(42) else m["remote_host"]
        if delete_mapping(gw["control_url"], gw["service_type"], m["protocol"], m["external_port"], remote):
            deleted += 1
    print(f"\nPurge complete: {deleted}/{len(targets)} mapping(s) removed.\n")
# --- END OF PART 2 ---

def probe_natpmp_pcp(gateway_ip, local_ip, quiet=False):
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
        client_ipv6 = bytes(10) + b"\xff\xff" + socket.inet_aton(local_ip)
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

    if not quiet:
        print(SEP_EQ)
        print(f"NAT-PMP / PCP Probe -> Gateway {gateway_ip}:5351")
        print(SEP_EQ)
        print(f"NAT-PMP (RFC 6886): {natpmp_status}")
        print(f"PCP     (RFC 6887): {pcp_status}")
        print("Note: NAT-PMP/PCP do not expose a mapping table by protocol design (privacy restriction).\n")

    return {
        "gateway_ip": gateway_ip,
        "natpmp": natpmp_status,
        "pcp": pcp_status,
    }


def get_ipv6_firewall_status(control_url, service_type):
    try:
        tree = soap_call(control_url, service_type, "GetFirewallStatus")
        fw_en = (tree.findtext(".//FirewallEnabled") or "").strip()
        ph_ok = (tree.findtext(".//InboundPinholeAllowed") or "").strip()
        fw_str = "Enabled" if fw_en in ("1", "true", "True") else f"Disabled ({fw_en or 'unknown'})"
        ph_str = "Allowed" if ph_ok in ("1", "true", "True") else f"Blocked ({ph_ok or 'unknown'})"
        return f"Firewall: {fw_str}, Inbound Pinholes: {ph_str}"
    except Exception as e:
        return f"Advertised, but status query failed ({e})"


def _parse_igd_descriptor(location, timeout=2.0):
    xml_data = urllib.request.urlopen(location, timeout=timeout).read()
    root = strip_ns(ET.fromstring(xml_data))
    base_url = "/".join(location.split("/")[:3])
    gw_host = location.split("/")[2].split(":")[0]

    by_control = {}
    v6_info = None
    for service in root.findall(".//service"):
        st = (service.findtext("serviceType") or "").strip()
        cu = (service.findtext("controlURL") or "").strip()
        if not cu:
            continue
        control_url = cu if cu.startswith("http") else f"{base_url.rstrip('/')}/{cu.lstrip('/')}"

        if "WANIPv6FirewallControl" in st:
            v6_info = (st, control_url)
        elif "WANIPConnection" in st or "WANPPPConnection" in st:
            dev_name = (root.findtext(".//friendlyName") or "Unknown").strip()
            model = (root.findtext(".//modelDescription") or root.findtext(".//modelName") or "").strip()
            igd_ver = "IGDv2" if st.endswith(":2") else "IGDv1"
            existing = by_control.get(control_url)
            if not existing or (igd_ver == "IGDv2" and existing["igd_version"] != "IGDv2"):
                by_control[control_url] = {
                    "friendly_name": dev_name,
                    "model": model,
                    "location": location,
                    "gateway_ip": gw_host,
                    "service_type": st,
                    "control_url": control_url,
                    "igd_version": igd_ver,
                }
    return gw_host, list(by_control.values()), v6_info


def discover_igds(local_ip, target_gateway=None):
    gateways = []
    gateway_ips = set()
    ipv6_services = {}

    if target_gateway:
        gw_clean = target_gateway.strip()
        if gw_clean.startswith(("http://", "https://")):
            candidates = [gw_clean]
            gateway_ips.add(gw_clean.split("/")[2].split(":")[0])
            stop_on_first = False
        else:
            gateway_ips.add(gw_clean)
            candidates = [
                f"http://{gw_clean}:1900/igd.xml",
                f"http://{gw_clean}:5000/rootDesc.xml",
                f"http://{gw_clean}:49152/gatedesc.xml",
                f"http://{gw_clean}:49000/igddesc.xml",
                f"http://{gw_clean}:80/igd.xml",
                f"http://{gw_clean}:52869/gatedesc.xml",
                f"http://{gw_clean}:37215/upnpdev.xml",
            ]
            stop_on_first = True

        for url in candidates:
            try:
                gw_host, found, v6_info = _parse_igd_descriptor(url, timeout=0.8)
                if v6_info:
                    ipv6_services[gw_host] = v6_info
                if found:
                    gateways.extend(found)
                    if stop_on_first:
                        break
            except Exception:
                continue
    else:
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

        for location in sorted(locations):
            try:
                gw_host, found, v6_info = _parse_igd_descriptor(location, timeout=2.0)
                if v6_info:
                    ipv6_services[gw_host] = v6_info
                if found:
                    gateway_ips.add(gw_host)
                    gateways.extend(found)
            except Exception:
                continue

    for gw in gateways:
        v6_info = ipv6_services.get(gw["gateway_ip"])
        if v6_info:
            gw["ipv6_service_type"], gw["ipv6_control_url"] = v6_info

    return gateways, gateway_ips


def get_port_mappings(control_url, service_type):
    mappings = []
    enum_error = None
    idx = 0
    while True:
        try:
            body = b64d(IDX_B64).format(IDX=idx)
            tree = soap_call(control_url, service_type, "GetGenericPortMappingEntry", body)
            get = lambda tag: (tree.findtext(f".//{tag}") or "").strip()
            client_ip = get("NewInternalClient")
            ext_raw = get("NewExternalPort")
            int_raw = get("NewInternalPort")
            lease_raw = get("NewLeaseDuration")
            mappings.append({
                "protocol": get("NewProtocol"),
                "external_port": int(ext_raw) if ext_raw.isdigit() else ext_raw,
                "internal_client": client_ip,
                "internal_port": int(int_raw) if int_raw.isdigit() else int_raw,
                "hostname": resolve_hostname(client_ip) or None,
                "remote_host": get("NewRemoteHost") or chr(42),
                "lease_seconds": int(lease_raw) if lease_raw.isdigit() else lease_raw,
                "lease_formatted": format_lease(lease_raw),
                "description": get("NewPortMappingDescription"),
            })
            idx += 1
        except urllib.error.HTTPError as e:
            err_body = e.read().decode(errors="ignore")
            upnp_code = extract_upnp_error(err_body)
            if upnp_code != "713":
                enum_error = f"HTTP {e.code} (UPnP Error {upnp_code}) at index {idx}"
            break
        except Exception as e:
            enum_error = f"{type(e).__name__}: {e} at index {idx}"
            break
    return mappings, enum_error
# --- END OF PART 3 ---

def pause_if_standalone_console():
    if os.name != "nt" or not sys.stdout.isatty():
        return
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        arr = ctypes.ARRAY(ctypes.c_uint, 16)()
        count = kernel32.GetConsoleProcessList(arr, 16)
        if count > 16:
            arr = ctypes.ARRAY(ctypes.c_uint, count)()
            count = kernel32.GetConsoleProcessList(arr, count)

        shells = {
            "cmd.exe", "powershell.exe", "pwsh.exe", "bash.exe",
            "sh.exe", "zsh.exe", "fish.exe", "mintty.exe",
            "conemu.exe", "conemu64.exe", "cmder.exe",
        }
        for i in range(count):
            h = kernel32.OpenProcess(0x1000, False, arr[i])
            if h:
                try:
                    buf = ctypes.create_unicode_buffer(260)
                    size = ctypes.c_uint(260)
                    if kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                        if os.path.basename(buf.value).lower() in shells:
                            return
                finally:
                    kernel32.CloseHandle(h)

        input("\nPress Enter to exit...")
    except Exception:
        pass


def main():
    parser = argparse.ArgumentParser(
        description="Audit UPnP IGD port mappings, WAN IP/CGNAT status, and NAT-PMP/PCP support."
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s v{__version__}",
    )
    parser.add_argument(
        "--gateway",
        metavar="IP_OR_URL",
        help="Bypass SSDP multicast and query a gateway IP or descriptor URL directly",
    )
    parser.add_argument(
        "--check-port",
        nargs="+",
        metavar=("PROTO", "PORT"),
        help="Query a single mapping via GetSpecificPortMappingEntry: --check-port PROTO EXT_PORT [REMOTE_HOST]",
    )
    parser.add_argument(
        "--delete",
        nargs="+",
        metavar=("PROTO", "PORT"),
        help="Delete a UPnP mapping: --delete PROTO EXT_PORT [REMOTE_HOST]",
    )
    parser.add_argument(
        "--purge",
        action="store_true",
        help="Interactively review and delete all active UPnP mappings",
    )
    parser.add_argument(
        "--test-map",
        nargs="?",
        const="AUTO",
        metavar="TARGET_IP",
        help="Probe cross-device mapping (secure_mode) and permanent lease behavior safely",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output audit results as structured JSON",
    )
    args = parser.parse_args()

    if sum(bool(x) for x in (args.delete, args.check_port, args.test_map, args.purge, args.json)) > 1:
        parser.error("Use only one mode flag at a time: --check-port, --delete, --purge, --test-map, or --json")

    if args.delete and len(args.delete) not in (2, 3):
        parser.error("--delete requires 2 or 3 arguments: PROTO EXT_PORT [REMOTE_HOST]")

    if args.check_port and len(args.check_port) not in (2, 3):
        parser.error("--check-port requires 2 or 3 arguments: PROTO EXT_PORT [REMOTE_HOST]")

    if getattr(sys, "frozen", False):
        prog_name = os.path.basename(sys.executable)
        cmd_prefix = prog_name
    else:
        prog_name = os.path.basename(__file__)
        cmd_prefix = f"python {prog_name}"

    local_ip = get_lan_ip()
    if not args.json:
        mode_note = f" (direct gateway: {args.gateway})" if args.gateway else ""
        print(f"{prog_name} v{__version__} | Scanning from local LAN IP: {local_ip}{mode_note}...\n")

    gateways, gateway_ips = discover_igds(local_ip, target_gateway=args.gateway)

    if args.check_port:
        proto = args.check_port[0]
        port = args.check_port[1]
        remote = args.check_port[2] if len(args.check_port) == 3 else ""
        for gw in gateways:
            check_specific_mapping(gw["control_url"], gw["service_type"], proto, port, remote)
    elif args.delete:
        proto = args.delete[0]
        port = args.delete[1]
        remote = args.delete[2] if len(args.delete) == 3 else ""
        for gw in gateways:
            delete_mapping(gw["control_url"], gw["service_type"], proto, port, remote)
    elif args.test_map:
        target = None if args.test_map == "AUTO" else args.test_map
        for gw in gateways:
            test_port_mapping(gw, local_ip, target)
    elif args.purge:
        purge_mappings(gateways)
    else:
        json_gateways = []
        for gw in gateways:
            st = gw["service_type"]
            control_url = gw["control_url"]
            dev_name = gw["friendly_name"]
            model = gw["model"]

            try:
                ip_tree = soap_call(control_url, st, "GetExternalIPAddress")
                ext_ip = ip_tree.findtext(".//NewExternalIPAddress") or ""
                wan_status = check_cgnat(ext_ip) if ext_ip else "Unavailable"
            except Exception:
                ext_ip = ""
                wan_status = "Could not query"

            if gw.get("ipv6_control_url"):
                v6_status = get_ipv6_firewall_status(gw["ipv6_control_url"], gw["ipv6_service_type"])
            else:
                v6_status = "Not advertised (no WANIPv6FirewallControl service)"

            mappings, enum_error = get_port_mappings(control_url, st)

            if args.json:
                json_gateways.append({
                    "friendly_name": dev_name,
                    "model": model,
                    "gateway_ip": gw["gateway_ip"],
                    "upnp_spec": gw["igd_version"],
                    "service_type": st,
                    "descriptor_url": gw["location"],
                    "wan_ip": ext_ip or None,
                    "wan_status": wan_status,
                    "ipv6_upnp": v6_status,
                    "port_mappings": mappings,
                    "enumeration_error": enum_error,
                })
            else:
                print(SEP_EQ)
                print(f"Router:       {dev_name} ({model})" if model else f"Router:       {dev_name}")
                print(f"UPnP Spec:    {gw['igd_version']} ({st.split(':')[-2]}:{st.split(':')[-1]})")
                print(f"Descriptor:   {gw['location']}")
                if ext_ip:
                    print(f"WAN IP:       {ext_ip}  [{wan_status}]")
                else:
                    print(f"WAN IP:       {wan_status}")
                print(f"IPv6 UPnP:    {v6_status}")
                print(SEP_EQ)
                print(f"{'PROTO':<6} {'EXT PORT':<9} {'INTERNAL CLIENT:PORT':<34} {'REMOTE':<9} {'LEASE':<12} DESCRIPTION")
                print(SEP_DASH)

                for m in mappings:
                    host_suffix = f" ({m['hostname']})" if m["hostname"] else ""
                    int_target = f"{m['internal_client']}:{m['internal_port']}{host_suffix}"
                    print(
                        f"{m['protocol']:<6} {m['external_port']:<9} {int_target:<34} "
                        f"{m['remote_host']:<9} {m['lease_formatted']:<12} {m['description']}"
                    )

                if enum_error:
                    print(f"[WARNING] Mapping enumeration interrupted: {enum_error}")
                    if "at index 0" in enum_error and any(
                        k in enum_error for k in ("RemoteDisconnected", "10061", "ConnectionRefusedError", "606")
                    ):
                        print("          Hint: Some ISP routers block or crash on port-table listing in firmware. Try --test-map or --check-port.")
                elif not mappings:
                    print("No active UPnP port mappings found.")
                print()

    if not gateways:
        if not args.json:
            if args.gateway:
                print(f"No UPnP Internet Gateway descriptor found at {args.gateway}.\n")
            else:
                print("No UPnP Internet Gateway found.")
                print("Possible causes: UPnP is disabled, host firewall blocks SSDP replies (try --gateway ROUTER_IP), or a VPN is active.\n")
        if args.gateway:
            gw_only = args.gateway.split("/")[2].split(":")[0] if "://" in args.gateway else args.gateway
            gateway_ips.add(gw_only)
        else:
            gateway_ips.add(".".join(local_ip.split(".")[:3]) + ".1")

    if not args.delete and not args.check_port and not args.test_map and not args.purge:
        probe_results = []
        for gw in sorted(gateway_ips):
            probe_results.append(probe_natpmp_pcp(gw, local_ip, quiet=args.json))

        if args.json:
            report = {
                "tool": "upnp_audit",
                "version": __version__,
                "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "local_ip": local_ip,
                "gateways": json_gateways,
                "natpmp_pcp": probe_results,
            }
            print(json.dumps(report, indent=2))
            return

    print(SEP_DASH)
    print("Commands:")
    print(f"  Direct gateway:    {cmd_prefix} --gateway ROUTER_IP")
    print(f"  Check a port:      {cmd_prefix} --check-port PROTO EXT_PORT")
    print(f"  Delete a mapping:  {cmd_prefix} --delete PROTO EXT_PORT [REMOTE_HOST]")
    print(f"  Purge all rules:   {cmd_prefix} --purge")
    print(f"  Test security:     {cmd_prefix} --test-map [TARGET_IP]")
    print(f"  JSON export:       {cmd_prefix} --json")
    print(f"  Show version:      {cmd_prefix} --version")
    print(f"  Show help:         {cmd_prefix} --help")
    print(SEP_DASH)


if __name__ == "__main__":
    json_mode = "--json" in sys.argv[1:]
    try:
        main()
    finally:
        if not json_mode:
            pause_if_standalone_console()