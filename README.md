# PacketLens

A Python tool that reads a pcap file and writes a report about what happened on the network.

## Why I made it

When you open a capture in Wireshark, you have to scroll through thousands of packets just to answer simple questions: who talked to who, which domains were looked up, did anything fail. I wanted a tool that answers those first, so someone doing digital forensics knows where to start looking.

It is an early version (about 20 hours of work so far).

## What it does

- Reads pcap and pcapng files (using Scapy)
- DNS: matches each query with its response and shows failed and unanswered lookups
- TCP: tracks connections (handshake, close, reset), finds retransmissions, and also works when the capture starts in the middle of a connection
- HTTP: rebuilds requests from TCP segments (method, path, host, user agent)
- Shows a short list of things to check first, like a possible port scan or a password sent over plain HTTP
- Saves a text report, and a JSON file with `--json`

## How to run it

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

TCP has the most edge cases. I wrote a test for each one: simultaneous open, reused ports, duplicate FINs, overlapping segments, and more (the `test_*.py` files).

Real captures also behave differently from the ones I made by hand. A real capture can start in the middle of a connection, and network cards add padding to short packets. My own test files never had either of those.

## What I learned

How TCP works at the packet level: sequence numbers, ACKs and connection states. And that test data made by hand can hide bugs that a real capture shows right away.

## Limitations

- Only HTTP requests are read, not responses
- Encrypted traffic (TLS) is counted but not inspected
- The whole file is loaded into memory, so very large captures are slow
- The port scan and DNS checks are simple rules, so treat them as leads, not proof

## What's next

- Show the body of POST requests
- Read HTTP responses
- TLS server names (SNI)
- Top talkers and a connection timeline

## Author

Ahmad Alhalwany
