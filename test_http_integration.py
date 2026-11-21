
from scapy.all import IP, TCP, Raw
from analyzer import analyze_packets

packets = []

payload = (
    b"GET / HTTP/1.1\r\n"
    b"Host: example.com\r\n"
    b"User-Agent: PacketLens\r\n"
    b"\r\n"
)

packet = (
    IP(src="192.168.1.10", dst="93.184.216.34")
    / TCP(sport=50001, dport=80, flags="PA", seq=1001, ack=5001)
    / Raw(load=payload)
)

packets.append(packet)

results = analyze_packets(packets)

print("========== HTTP Integration Test ==========")

print("HTTP Requests:", results["http_request_count"])

print("HTTP Methods:", results["http_method_counts"])

print("HTTP Hosts:", results["http_host_counts"])

print("HTTP Details:")

for request in results["http_requests"]:
    print(request)

assert results["http_request_count"] == 1
assert results["http_method_counts"]["GET"] == 1
assert results["http_host_counts"]["example.com"] == 1

print("\nHTTP Integration Test Passed!")
