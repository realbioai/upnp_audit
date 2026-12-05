import socket, urllib.request, xml.etree.ElementTree as ET, ipaddress

def get_lan_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    finally:
        s.close()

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
            return "WARNING: Private IP (Double NAT detected - port forwards won't reach internet)"
        if ip in ipaddress.ip_network("100.64.0.0/10"):
            return "WARNING: CGNAT IP (ISP blocks inbound connections)"
        return "Public IP (Direct internet reachability)"
    except ValueError:
        return ""

def soap_call(control_url, service_type, action, body_xml=""):
    soap = f'''<?xml version="1.0"?>
    <s:Envelope xmlns:s="http://xmlsoap.org" s:encodingStyle="http://xmlsoap.org">
      <s:Body>
        <u:{action} xmlns:u="{service_type}">
          {body_xml}
        </u:{action}>
      </s:Body>
    </s:Envelope>'''.encode()
    req = urllib.request.Request(control_url, data=soap, headers={
        'Content-Type': 'text/xml; charset="utf-8"',
        'SOAPAction': f'"{service_type}#{action}"'
    })
    res = urllib.request.urlopen(req, timeout=2).read()
    return ET.fromstring(res)

local_ip = get_lan_ip()
print(f"Scanning from local LAN IP: {local_ip}...\n")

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
sock.sendto(msg, ('239.255.255.250', 1900))

locations = set()
try:
    while True:
        data, _ = sock.recvfrom(4096)
        for line in data.decode(errors='ignore').splitlines():
            if line.lower().startswith('location:'):
                locations.add(line.split(':', 1)[1].strip())
except socket.timeout:
    pass

found_gateway = False

for location in sorted(locations):
    try:
        xml_data = urllib.request.urlopen(location, timeout=2).read()
        root = ET.fromstring(xml_data)
        base_url = '/'.join(location.split('/')[:3])

        for service in root.findall('.//{*}service'):
            st = service.find('{*}serviceType').text
            if 'WANIPConnection' in st or 'WANPPPConnection' in st:
                found_gateway = True
                cu = service.find('{*}controlURL').text
                control_url = cu if cu.startswith('http') else base_url + cu

                # Router device info
                dev_name = (root.findtext('.//{*}friendlyName') or 'Unknown').strip()
                model = (root.findtext('.//{*}modelDescription') or root.findtext('.//{*}modelName') or '').strip()
                igd_ver = "IGDv2" if st.endswith(":2") else "IGDv1"

                print("=" * 85)
                print(f"Router:       {dev_name} ({model})" if model else f"Router:       {dev_name}")
                print(f"UPnP Spec:    {igd_ver} ({st.split(':')[-2]}:{st.split(':')[-1]})")
                print(f"Descriptor:   {location}")

                # External WAN IP & CGNAT check
                try:
                    ip_tree = soap_call(control_url, st, "GetExternalIPAddress")
                    ext_ip = ip_tree.findtext('.//{*}NewExternalIPAddress') or 'Unavailable'
                    print(f"WAN IP:       {ext_ip}  [{check_cgnat(ext_ip)}]")
                except Exception:
                    print("WAN IP:       Could not query")

                print("=" * 85)
                print(f"{'PROTO':<6} {'EXT PORT':<9} {'INTERNAL CLIENT:PORT':<23} {'REMOTE':<10} {'LEASE':<12} DESCRIPTION")
                print("-" * 85)

                idx = 0
                while True:
                    try:
                        tree = soap_call(control_url, st, "GetGenericPortMappingEntry", f"<NewPortMappingIndex>{idx}</NewPortMappingIndex>")
                        get = lambda tag: (tree.findtext(f'.//{{*}}{tag}') or '').strip()
                        proto = get('NewProtocol')
                        ext_p = get('NewExternalPort')
                        int_target = f"{get('NewInternalClient')}:{get('NewInternalPort')}"
                        remote = get('NewRemoteHost') or '*'
                        lease = format_lease(get('NewLeaseDuration'))
                        desc = get('NewPortMappingDescription')
                        print(f"{proto:<6} {ext_p:<9} {int_target:<23} {remote:<10} {lease:<12} {desc}")
                        idx += 1
                    except Exception:
                        break

                if idx == 0:
                    print("No active UPnP port mappings found.")
                print()
    except Exception:
        continue

if not found_gateway:
    print("No UPnP Internet Gateway found.")
    print("Possible causes: UPnP is disabled on the router, Windows network profile is set to 'Public', or a VPN is active.")
