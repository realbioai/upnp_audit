import socket, urllib.request, xml.etree.ElementTree as ET

# Detect the local IP address used to reach the internet/router
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.connect(("192.168.4.1", 80))
local_ip = s.getsockname()[0]
s.close()
print(f"Binding to local LAN IP: {local_ip}")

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
        data, addr = sock.recvfrom(4096)
        for line in data.decode(errors='ignore').splitlines():
            if line.lower().startswith('location:'):
                locations.add(line.split(':', 1)[1].strip())
except socket.timeout:
    pass

print(f"Discovered {len(locations)} UPnP location(s): {locations}\n")

for location in locations:
    try:
        xml_data = urllib.request.urlopen(location, timeout=2).read()
        root = ET.fromstring(xml_data)
        base_url = '/'.join(location.split('/')[:3])

        for service in root.findall('.//{*}service'):
            st = service.find('{*}serviceType').text
            if 'WANIPConnection' in st or 'WANPPPConnection' in st:
                cu = service.find('{*}controlURL').text
                control_url = cu if cu.startswith('http') else base_url + cu
                print(f"Gateway: {location}\nService: {st}\n")
                print(f"{'PROTO':<6} {'EXT':<7} {'INTERNAL CLIENT:PORT':<24} {'LEASE(s)':<10} DESCRIPTION")
                print("-" * 75)

                idx = 0
                while True:
                    soap = f'''<?xml version="1.0"?>
                    <s:Envelope xmlns:s="http://xmlsoap.org" s:encodingStyle="http://xmlsoap.org">
                      <s:Body>
                        <u:GetGenericPortMappingEntry xmlns:u="{st}">
                          <NewPortMappingIndex>{idx}</NewPortMappingIndex>
                        </u:GetGenericPortMappingEntry>
                      </s:Body>
                    </s:Envelope>'''.encode()

                    req = urllib.request.Request(control_url, data=soap, headers={
                        'Content-Type': 'text/xml; charset="utf-8"',
                        'SOAPAction': f'"{st}#GetGenericPortMappingEntry"'
                    })
                    try:
                        res = urllib.request.urlopen(req, timeout=2).read()
                        tree = ET.fromstring(res)
                        get = lambda tag: (tree.find(f'.//{{*}}{tag}').text or '')
                        print(f"{get('NewProtocol'):<6} {get('NewExternalPort'):<7} {get('NewInternalClient')+':'+get('NewInternalPort'):<24} {get('NewLeaseDuration'):<10} {get('NewPortMappingDescription')}")
                        idx += 1
                    except Exception:
                        break
                if idx == 0:
                    print("No active UPnP port mappings found.")
    except Exception:
        continue
