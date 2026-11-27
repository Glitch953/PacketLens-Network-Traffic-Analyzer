# PacketLens

![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Scapy](https://img.shields.io/badge/Scapy-Network_Analysis-green?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge)

PacketLens is a tool made with python it use scapy. it help digital forensic investigator to see the packets in Wireshark.

## Why I made it

I make PacketLens to help digital forensic investigator to see the packets and read the pcap files sometimes
Analyzing thousands of packets manually takes a lot of time it helps him to know the important data he need to know about the case 
The investigator can understand what happened faster and know where to look next.

It is an early version (about 20 hours of work so far).

## What it does

- Reads PCAP and PCAPNG files using Scapy
- DNS: matches each query with its response and shows failed or unanswered lookups
- TCP: tracks connections (handshake, close, and reset), finds retransmissions, and works even when the capture starts in the middle of a connection
- HTTP: rebuilds requests from TCP segments and extracts the method, path, host, and user agent
- Shows a list of things to check, such as possible port scans or passwords sent over plain HTTP
- Saves a text report and a JSON file using `--json`

## How to run it
PacketLens works on Windows and Linux (including Kali Linux).

```bash
pip install -r requirements.txt
python main.py captures/demo_incident.pcap
```

No capture of your own? This makes a fake one to test with:

```bash
python generate_sample_capture.py
```

Run the tests:

```bash
python -m pytest -q
```

Reports are saved in the `reports/` folder.

## What was hard

TCP has many edge cases. I wrote tests for these cases: simultaneous open, reused ports, duplicate FINs, overlapping segments, and more (the `test_*.py` files).

Real captures also behave differently from the ones I made by hand. A real capture can start in the middle of a connection, and network cards add padding to short packets. My own test files never had either of those.

## What I learned

I learned how TCP works at the packet level, including sequence numbers, ACKs, and connection states. I also learned that test data made by hand can hide bugs that appear when testing with real captures.

I also improved my Python coding skills, learned how to use Python libraries, and learned how to build a useful cybersecurity tool.

## Limitations

- Only HTTP requests are analyzed, not HTTP responses
- Encrypted traffic (TLS) is counted but not inspected
- The whole PCAP file is loaded into memory, so large captures may be slow to analyze
- Port scan and DNS checks use simple rules, so their results should be treated as possible indicators, not proof

## What's next

- Show the body of POST requests
- Read HTTP responses
- Add TLS server name information (SNI)
- Show top talkers and a connection timeline

## Author

Created by Ahmad Alhalawani

## License

This project is licensed under the MIT License. See the LICENSE file for details.


![Scapy](https://img.shields.io/badge/Scapy-Network_Analysis-green?style=for-the-badge)
