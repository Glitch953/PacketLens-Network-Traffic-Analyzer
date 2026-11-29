# PacketLens

![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Scapy](https://img.shields.io/badge/Scapy-Network_Analysis-green?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge)

PacketLens is a Python tool that uses Scapy to analyze network traffic from PCAP and PCAPNG files. It helps digital forensic investigators find important information without manually checking every packet.

## Why I made it

I made PacketLens to help digital forensic investigators analyze PCAP files more easily.
Analyzing thousands of packets its takes a lot of time. PacketLens helps find important information about network activity, so investigators can understand what happened faster and know where to look next.

It is an early version (about 24 hours of work so far).

## What it does

- Reads PCAP and PCAPNG files using Scapy
- DNS: matches each query with its response and shows failed or unanswered lookups
- TCP: tracks connections (handshake, close, and reset), finds retransmissions, and works even when the capture starts in the middle of a connection
- HTTP: rebuilds requests from TCP segments, extracts the method, path, host, and user agent, and records the TCP packet numbers that contributed new data to each request in the JSON report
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
Another challenge was tracking which TCP packets contributed to each HTTP request. Requests can be split across multiple TCP segments, and packets may arrive out of order or contain rsend data. I had to make sure PacketLens records only the packets that actually added new data to the request.

## What I learned

I learned how TCP works at the packet level, including sequence numbers, ACKs, and connection states. I also learned that test data made by hand can hide bugs that appear when testing with real captures.
I also improved my Python coding skills, learned how to use Python libraries, and learned how to build a useful cybersecurity tool.

## Limitations

- Only HTTP requests are analyzed, not HTTP responses
- TLS traffic is not analyzed, so encrypted communication details such as SNI are not extracted
- The whole PCAP file is loaded into memory, so large captures may be slow to analyze
- Port scan and DNS checks use simple rules, so their results should be fixed as possible indicators, not proof

## What's next

- Read HTTP responses
- Add TLS server name information (SNI)
- Show top talkers and a connection timeline

## Author

Created by Ahmad Alhalawani

## License

This project is licensed under the MIT License. See the LICENSE file for details.