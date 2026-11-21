
from collections import Counter, defaultdict, deque

from scapy.all import (
    IP,
    IPv6,
    TCP,
    UDP,
    ICMP,
    DNS,
    DNSQR,
    DNSRR,
)

from http_analyzer import analyze_http_payload
from packet_utils import get_tcp_payload
from tcp_sequence_tracker import TCPSequenceTracker


tcp_flags = {
    "SYN": 0x02,
    "ACK": 0x10,
    "FIN": 0x01,
    "RST": 0x04,
    "PSH": 0x08,
    "URG": 0x20
}


# ==========================================
# DNS TYPE NAMES
# ==========================================

DNS_TYPE_NAMES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    29: "LOC",
    33: "SRV",
    35: "NAPTR",
    39: "DNAME",
    41: "OPT",
    43: "DS",
    46: "RRSIG",
    47: "NSEC",
    48: "DNSKEY",
    50: "NSEC3",
    52: "TLSA",
    64: "SVCB",
    65: "HTTPS",
    255: "ANY"
}


# ==========================================
# DNS RESPONSE CODE NAMES
# ==========================================

DNS_RESPONSE_CODES = {
    0: "ok",
    1: "formerr",
    2: "servfail",
    3: "nxdomain",
    4: "notimp",
    5: "refused",
    6: "yxdomain",
    7: "xrrset",
    8: "notauth",
    9: "notzone"
}


# ==========================================
# HELPER FUNCTIONS
# ==========================================

def decode_value(value):

    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")

    if isinstance(value, list):
        return [decode_value(item) for item in value]

    if isinstance(value, tuple):
        return tuple(decode_value(item) for item in value)

    return value


def get_dns_type_name(type_number):

    return DNS_TYPE_NAMES.get(type_number, str(type_number))


def first_dns_item(section):
    """
    Return the first record of a DNS section (qd, an, ...) or None.

    New Scapy versions store each section as a list, older versions as a
    single packet. An empty list (a DNS packet with no question) used to
    crash the whole analysis with an IndexError.
    """

    if section is None:
        return None

    if isinstance(section, (list, tuple)):
        return section[0] if len(section) > 0 else None

    return section


def get_domain(dns):

    question = first_dns_item(dns.qd)

    if question is None:
        return None

    return decode_value(question.qname).rstrip(".") + "."


def get_query_type(dns):

    question = first_dns_item(dns.qd)

    if question is None:
        return None

    return int(question.qtype)


def get_response_code(dns):

    code = int(dns.rcode)

    return DNS_RESPONSE_CODES.get(code, f"unknown_{code}")


def get_packet_endpoints(packet):

    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

    elif IPv6 in packet:
        src_ip = packet[IPv6].src
        dst_ip = packet[IPv6].dst

    else:
        return None

    if UDP in packet:
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport

    elif TCP in packet:
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport

    else:
        return None

    return src_ip, dst_ip, src_port, dst_port


# ==========================================
# TCP CONNECTION HELPERS
# ==========================================

def get_tcp_connection_key(packet):

    endpoints = get_packet_endpoints(packet)

    if endpoints is None:
        return None

    src_ip, dst_ip, src_port, dst_port = endpoints

    source = (src_ip, src_port)
    destination = (dst_ip, dst_port)

    return tuple(sorted((source, destination)))


def get_packet_timestamp(packet):

    try:
        return float(packet.time)

    except (AttributeError, TypeError, ValueError):
        return None


def get_packet_size(packet):

    try:
        return len(packet)

    except (TypeError, ValueError):
        return 0


def sequence_ge(first, second):

    difference = (int(first) - int(second)) & 0xFFFFFFFF

    return difference < 0x80000000


def get_fin_sequence_end(tcp, payload_size=None):

    if payload_size is None:
        payload_size = len(tcp.payload)

    return (
        int(tcp.seq) + payload_size + 1
    ) & 0xFFFFFFFF


# ==========================================
# HTTP STREAM REASSEMBLY
# ==========================================

def create_http_stream():

    return {
        "next_seq": None,
        "pending": {},
        "buffer": bytearray()
    }


def add_tcp_payload(stream, tcp, payload=None):

    if payload is None:
        payload = bytes(tcp.payload)

    if not payload:
        return

    sequence = int(tcp.seq)

    # Initialize expected sequence number
    if stream["next_seq"] is None:

        stream["next_seq"] = sequence

    expected = stream["next_seq"]

    # --------------------------------------
    # Handle duplicate / overlapping data
    # --------------------------------------

    if sequence_ge(expected, sequence):

        overlap = (
            expected - sequence
        ) & 0xFFFFFFFF

        if overlap >= len(payload):
            return

        payload = payload[overlap:]

        sequence = expected

    # --------------------------------------
    # Out-of-order TCP segments
    # --------------------------------------

    if sequence != expected:

        existing = stream["pending"].get(sequence)

        if existing is None or len(payload) > len(existing):

            stream["pending"][sequence] = payload

        return

    # --------------------------------------
    # Append contiguous data
    # --------------------------------------

    stream["buffer"].extend(payload)

    stream["next_seq"] = (
        stream["next_seq"] + len(payload)
    ) & 0xFFFFFFFF

    # --------------------------------------
    # Process pending segments
    # --------------------------------------

    while True:

        found = False

        for pending_seq, pending_data in list(
            stream["pending"].items()
        ):

            expected = stream["next_seq"]

            if sequence_ge(expected, pending_seq):

                overlap = (
                    expected - pending_seq
                ) & 0xFFFFFFFF

                del stream["pending"][pending_seq]

                if overlap >= len(pending_data):
                    continue

                pending_data = pending_data[overlap:]

                stream["buffer"].extend(pending_data)

                stream["next_seq"] = (
                    expected + len(pending_data)
                ) & 0xFFFFFFFF

                found = True

                break

        if not found:
            break


# ==========================================
# HTTP CONTENT LENGTH
# ==========================================

def get_http_content_length(headers):

    for line in headers.split(b"\r\n")[1:]:

        if b":" not in line:
            continue

        name, value = line.split(b":", 1)

        if name.strip().lower() == b"content-length":

            try:
                return int(value.strip())

            except ValueError:
                return 0

    return 0


# ==========================================
# EXTRACT COMPLETE HTTP REQUESTS
# ==========================================

HTTP_START_TOKENS = (
    b"GET ", b"POST ", b"PUT ", b"DELETE ", b"PATCH ",
    b"HEAD ", b"OPTIONS ", b"TRACE ", b"CONNECT ", b"HTTP/"
)

# A TCP stream that is not HTTP (TLS, SSH, ...) never contains a header
# terminator. Without a limit its buffer would grow forever.
MAX_HTTP_HEADER_BYTES = 65536


def resync_http_buffer(buffer):
    """
    Drop leading bytes that cannot be the start of an HTTP message.

    Leftover bytes (a chunked body, binary data, a truncated capture)
    would otherwise block every later request in the same stream.
    """

    if not buffer:
        return

    head = bytes(buffer[:9])

    # Valid start of a message, or a token still arriving in pieces
    for token in HTTP_START_TOKENS:
        if head.startswith(token) or token.startswith(head):
            return

    positions = [
        buffer.find(token)
        for token in HTTP_START_TOKENS
    ]

    positions = [pos for pos in positions if pos > 0]

    if positions:
        del buffer[:min(positions)]

    elif len(buffer) > 9:
        # Keep the tail: a token may be split across two packets
        del buffer[:-9]


def extract_http_requests(stream):

    requests = []

    buffer = stream["buffer"]

    while True:

        resync_http_buffer(buffer)

        header_end = buffer.find(b"\r\n\r\n")

        # Headers are incomplete
        if header_end == -1:

            if len(buffer) > MAX_HTTP_HEADER_BYTES:
                del buffer[:]

            break

        headers = bytes(buffer[:header_end])

        content_length = get_http_content_length(headers)

        message_length = (
            header_end + 4 + content_length
        )

        # Wait for the complete body
        if len(buffer) < message_length:
            break

        complete_message = bytes(
            buffer[:message_length]
        )

        result = analyze_http_payload(complete_message)

        # Remove processed message
        del buffer[:message_length]

        if result is not None:
            requests.append(result)

    return requests


# ==========================================
# CREATE TCP CONNECTION
# ==========================================

# Ports that almost always belong to the server side of a connection.
# Used to guess who is the client when a capture starts in the middle of
# a connection and the handshake was never seen.
COMMON_SERVER_PORTS = {
    80, 443, 8000, 8080, 8081, 8443, 8888,
    3306, 5432, 6379, 27017, 3389, 5900
}


def looks_like_server_port(port):

    return port < 1024 or port in COMMON_SERVER_PORTS


def sender_is_probably_client(src_port, dst_port, flags):

    # A SYN-ACK is always sent by the server
    if (
        (flags & tcp_flags["SYN"])
        and (flags & tcp_flags["ACK"])
    ):
        return False

    src_is_server = looks_like_server_port(src_port)
    dst_is_server = looks_like_server_port(dst_port)

    if dst_is_server and not src_is_server:
        return True

    if src_is_server and not dst_is_server:
        return False

    # No clue: assume the first packet we saw came from the client
    return True


def create_tcp_connection(
    src_ip,
    dst_ip,
    src_port,
    dst_port,
    timestamp,
    midstream=False
):

    # When the handshake was not captured we cannot know the real state,
    # so the connection is assumed to be already established.
    initial_state = "ESTABLISHED" if midstream else "SYN_SENT"

    return {

        "midstream": midstream,

        "states": {
            "client": initial_state,
            "server": initial_state if midstream else "UNKNOWN"
        },

        "endpoints": {
            "client_ip": src_ip,
            "client_port": src_port,
            "server_ip": dst_ip,
            "server_port": dst_port
        },

        "source_ip": src_ip,
        "destination_ip": dst_ip,
        "source_port": src_port,
        "destination_port": dst_port,

        "protocol": "TCP",

        "packets": 0,
        "bytes": 0,

        "first_seen": timestamp,
        "last_seen": timestamp,
        "duration": 0.0,

        "flags": {
            key: 0 for key in tcp_flags
        },

        "syn_sequence_numbers": {
            "client": None,
            "server": None
        },

        "syn_ack_sent": {
            "client": False,
            "server": False
        },

        "syn_acknowledged": {
            "client": False,
            "server": False
        },

        "simultaneous_open": False,

        "fin_sequence_numbers": {
            "client": None,
            "server": None
        },

        "fin_acknowledged": {
            "client": False,
            "server": False
        },

        "peer_fin_received": {
            "client": False,
            "server": False
        },

        "termination": None
    }


# ==========================================
# TCP STATE TRACKING
# ==========================================

def update_tcp_state(connection, tcp, is_client_packet, payload_size=None):

    flags = tcp.flags

    states = connection["states"]

    sender = "client" if is_client_packet else "server"

    receiver = "server" if is_client_packet else "client"

    has_syn = bool(flags & tcp_flags["SYN"])
    has_ack = bool(flags & tcp_flags["ACK"])
    has_fin = bool(flags & tcp_flags["FIN"])
    has_rst = bool(flags & tcp_flags["RST"])

    # --------------------------------------
    # RST
    # --------------------------------------

    if has_rst:

        states["client"] = "CLOSED"
        states["server"] = "CLOSED"

        connection["termination"] = "RST"

        return

    # ======================================
    # SYN PROCESSING
    # ======================================

    if has_syn:

        syn_sequence = int(tcp.seq)

        previous_syn = connection["syn_sequence_numbers"][sender]

        if previous_syn is None:

            connection["syn_sequence_numbers"][sender] = syn_sequence

        # ----------------------------------
        # Bare SYN
        # ----------------------------------

        if not has_ack:

            if (
                states[sender] in ("SYN_SENT", "SYN_RECEIVED")
                and states[receiver] == "SYN_SENT"
            ):

                connection["simultaneous_open"] = True

                states[sender] = "SYN_SENT"
                states[receiver] = "SYN_RECEIVED"

            elif states[sender] == "UNKNOWN":

                states[sender] = "SYN_SENT"

            return

        # ----------------------------------
        # SYN-ACK
        # ----------------------------------

        receiver_syn = connection["syn_sequence_numbers"][receiver]

        if receiver_syn is None:
            return

        expected_ack = (receiver_syn + 1) & 0xFFFFFFFF

        acknowledgment = int(tcp.ack)

        if acknowledgment != expected_ack:
            return

        connection["syn_ack_sent"][sender] = True

        connection["syn_acknowledged"][receiver] = True

        if connection["simultaneous_open"]:

            states[sender] = "SYN_RECEIVED"

            both_sent_syn_ack = all(
                connection["syn_ack_sent"].values()
            )

            both_syns_acknowledged = all(
                connection["syn_acknowledged"].values()
            )

            if both_sent_syn_ack and both_syns_acknowledged:

                states["client"] = "ESTABLISHED"
                states["server"] = "ESTABLISHED"

        else:

            states[sender] = "SYN_RECEIVED"

        return

    # ======================================
    # ACK PROCESSING
    # ======================================

    if has_ack:

        # ----------------------------------
        # Handshake ACK
        # ----------------------------------

        if states[sender] in ("SYN_SENT", "SYN_RECEIVED"):

            receiver_syn = connection["syn_sequence_numbers"][receiver]

            if receiver_syn is not None:

                expected_ack = (receiver_syn + 1) & 0xFFFFFFFF

                acknowledgment = int(tcp.ack)

                if acknowledgment == expected_ack:

                    connection["syn_acknowledged"][receiver] = True

                    if connection["simultaneous_open"]:

                        both_sent_syn_ack = all(
                            connection["syn_ack_sent"].values()
                        )

                        both_syns_acknowledged = all(
                            connection["syn_acknowledged"].values()
                        )

                        if both_sent_syn_ack and both_syns_acknowledged:

                            states["client"] = "ESTABLISHED"
                            states["server"] = "ESTABLISHED"

                    else:

                        if connection["syn_ack_sent"][receiver]:

                            states["client"] = "ESTABLISHED"
                            states["server"] = "ESTABLISHED"

        # ----------------------------------
        # FIN acknowledgment
        # ----------------------------------

        fin_end = connection["fin_sequence_numbers"][receiver]

        if fin_end is not None:

            acknowledgment = int(tcp.ack)

            if sequence_ge(acknowledgment, fin_end):

                connection["fin_acknowledged"][receiver] = True

                if states[receiver] == "FIN_WAIT_1":

                    if connection["peer_fin_received"][receiver]:

                        states[receiver] = "TIME_WAIT"

                    else:

                        states[receiver] = "FIN_WAIT_2"

                elif states[receiver] == "CLOSING":

                    states[receiver] = "TIME_WAIT"

                elif states[receiver] == "LAST_ACK":

                    states[receiver] = "CLOSED"

                    connection["termination"] = "FIN"

    # ======================================
    # FIN PROCESSING
    # ======================================

    if has_fin:

        if connection["fin_sequence_numbers"][sender] is not None:
            return

        connection["fin_sequence_numbers"][sender] = (
            get_fin_sequence_end(tcp, payload_size)
        )

        if states[sender] == "ESTABLISHED":

            states[sender] = "FIN_WAIT_1"

        elif states[sender] == "CLOSE_WAIT":

            states[sender] = "LAST_ACK"

        connection["peer_fin_received"][receiver] = True

        if states[receiver] == "ESTABLISHED":

            states[receiver] = "CLOSE_WAIT"

        elif states[receiver] == "FIN_WAIT_1":

            states[receiver] = "CLOSING"

        elif states[receiver] == "FIN_WAIT_2":

            states[receiver] = "TIME_WAIT"


# ==========================================
# DNS ANSWER EXTRACTION
# ==========================================

def extract_dns_answers(dns):

    answers = []

    if dns.an is None:
        return answers

    record = dns.an

    if isinstance(record, (list, tuple)):

        if len(record) == 0:
            return answers

        records = record

    else:

        records = [record]

    for first_record in records:

        record = first_record

        while isinstance(record, DNSRR):

            record_type = int(record.type)

            answer = {

                "domain": decode_value(record.rrname),

                "type": get_dns_type_name(record_type),

                "data": decode_value(record.rdata),

                "ttl": int(record.ttl)

            }

            answers.append(answer)

            record = record.payload

    return answers


# ==========================================
# MAIN ANALYZER
# ==========================================

def analyze_packets(packets):

    # --------------------------------------
    # Protocol Statistics
    # --------------------------------------

    protocol_stats = {

        "TCP": 0,
        "UDP": 0,
        "ICMP": 0,
        "Other": 0,
        "Total": 0

    }

    # --------------------------------------
    # DNS Statistics
    # --------------------------------------

    dns_queries = Counter()
    dns_query_types = Counter()
    dns_response_types = Counter()
    dns_response_code_stats = Counter()

    dns_answers = []

    dns_ip_mapping = defaultdict(set)

    dns_transactions = {}

    pending_transactions = defaultdict(deque)

    transaction_counters = Counter()

    total_dns_packets = 0
    dns_query_count = 0
    dns_response_count = 0
    unmatched_responses = 0

    # --------------------------------------
    # TCP Statistics
    # --------------------------------------

    tcp_connections = {}

    active_tcp_connections = {}

    tcp_connection_generations = Counter()

    tcp_total_bytes = 0
    tcp_packet_count = 0

    tcp_flag_counts = {

        "SYN": 0,
        "ACK": 0,
        "FIN": 0,
        "RST": 0,
        "PSH": 0,
        "URG": 0

    }

    # --------------------------------------
    # HTTP Statistics
    # --------------------------------------

    http_requests = []

    http_method_counts = Counter()

    http_host_counts = Counter()

    http_request_count = 0

    # One stream per TCP connection and direction
    http_streams = {}

    # --------------------------------------
    # TCP Sequence Tracking (retransmissions)
    # --------------------------------------

    sequence_tracker = TCPSequenceTracker(verbose=False)

    # ======================================
    # PROCESS PACKETS
    # ======================================

    for packet_number, packet in enumerate(packets, start=1):

        protocol_stats["Total"] += 1

        # ----------------------------------
        # Protocol Detection
        # ----------------------------------

        if TCP in packet:

            protocol_stats["TCP"] += 1

        elif UDP in packet:

            protocol_stats["UDP"] += 1

        elif ICMP in packet:

            protocol_stats["ICMP"] += 1

        else:

            protocol_stats["Other"] += 1

        # ==================================
        # TCP CONNECTION ANALYSIS
        # ==================================

        if TCP in packet:

            flags = packet[TCP].flags

            # Real TCP payload (Ethernet padding removed)
            tcp_payload = get_tcp_payload(packet)

            sequence_tracker.process_packet(
                packet,
                packet_number,
                payload=tcp_payload
            )

            # ==================================
            # Update Global TCP Flags
            # ==================================

            for flag_name, flag_value in tcp_flags.items():
             if flags & flag_value:
              tcp_flag_counts[flag_name] += 1

            endpoints = get_packet_endpoints(packet)

            # ==================================
            # TCP CONNECTION TRACKING
            # ==================================

            if endpoints is not None:

                src_ip, dst_ip, src_port, dst_port = endpoints

                connection_key = get_tcp_connection_key(packet)

                if connection_key is not None:

                    timestamp = get_packet_timestamp(packet)

                    packet_size = get_packet_size(packet)

                    is_new_syn = (
                        (flags & tcp_flags["SYN"])
                        and not (flags & tcp_flags["ACK"])
                    )

                    active_key = active_tcp_connections.get(
                        connection_key
                    )

                    existing_connection = (
                        tcp_connections.get(active_key)
                        if active_key is not None
                        else None
                    )

                    # ------------------------------
                    # Create a new connection
                    # ------------------------------

                    if (
                        is_new_syn
                        and (
                            existing_connection is None
                            or existing_connection["termination"] in ("FIN", "RST")
                        )
                    ):

                        tcp_connection_generations[connection_key] += 1

                        generation = tcp_connection_generations[connection_key]

                        unique_key = (
                            connection_key,
                            generation
                        )

                        tcp_connections[unique_key] = create_tcp_connection(
                            src_ip,
                            dst_ip,
                            src_port,
                            dst_port,
                            timestamp
                        )

                        active_tcp_connections[connection_key] = unique_key

                    # ------------------------------
                    # Capture started mid-connection
                    # ------------------------------

                    elif existing_connection is None:

                        tcp_connection_generations[connection_key] += 1

                        generation = tcp_connection_generations[connection_key]

                        unique_key = (
                            connection_key,
                            generation
                        )

                        if sender_is_probably_client(
                            src_port, dst_port, flags
                        ):
                            first_ip, first_port = src_ip, src_port
                            second_ip, second_port = dst_ip, dst_port
                        else:
                            first_ip, first_port = dst_ip, dst_port
                            second_ip, second_port = src_ip, src_port

                        tcp_connections[unique_key] = create_tcp_connection(
                            first_ip,
                            second_ip,
                            first_port,
                            second_port,
                            timestamp,
                            midstream=True
                        )

                        active_tcp_connections[connection_key] = unique_key

                    # ------------------------------
                    # Update active connection
                    # ------------------------------

                    active_key = active_tcp_connections.get(
                        connection_key
                    )

                    if active_key is not None:

                        connection = tcp_connections[active_key]

                        client_ip = connection["endpoints"]["client_ip"]

                        client_port = connection["endpoints"]["client_port"]

                        is_client_packet = (
                            src_ip == client_ip
                            and src_port == client_port
                        )

                        update_tcp_state(
                            connection,
                            packet[TCP],
                            is_client_packet,
                            len(tcp_payload)
                        )

                        # ------------------------------
                        # Update TCP Flags
                        # ------------------------------

                        for flag_name, flag_value in tcp_flags.items():

                            if flags & flag_value:

                                connection["flags"][flag_name] += 1

                        # ------------------------------
                        # Packet and Byte Counts
                        # ------------------------------

                        connection["packets"] += 1

                        connection["bytes"] += packet_size

                        tcp_packet_count += 1

                        tcp_total_bytes += packet_size

                        # ------------------------------
                        # Timestamps
                        # ------------------------------

                        if timestamp is not None:

                            if connection["first_seen"] is None:

                                connection["first_seen"] = timestamp

                            else:

                                connection["first_seen"] = min(
                                    connection["first_seen"],
                                    timestamp
                                )

                            if connection["last_seen"] is None:

                                connection["last_seen"] = timestamp

                            else:

                                connection["last_seen"] = max(
                                    connection["last_seen"],
                                    timestamp
                                )

                            connection["duration"] = (
                                connection["last_seen"]
                                - connection["first_seen"]
                            )

            # ==================================
            # HTTP PAYLOAD REASSEMBLY
            # ==================================

            if tcp_payload and endpoints is not None:

                src_ip, dst_ip, src_port, dst_port = endpoints

                connection_key = get_tcp_connection_key(packet)

                if connection_key is not None:

                    # Include connection generation to avoid mixing
                    # data from reused TCP connections.

                    active_key = active_tcp_connections.get(
                        connection_key
                    )

                    if active_key is not None:

                        stream_key = (
                            active_key,
                            src_ip,
                            src_port
                        )

                        if stream_key not in http_streams:

                            http_streams[stream_key] = create_http_stream()

                        stream = http_streams[stream_key]

                        # Reassemble TCP payload
                        add_tcp_payload(
                            stream,
                            packet[TCP],
                            tcp_payload
                        )

                        # Extract complete HTTP requests
                        extracted_requests = extract_http_requests(
                            stream
                        )

                        for http_result in extracted_requests:

                            http_request_count += 1

                            http_method_counts[
                                http_result["method"]
                            ] += 1

                            if http_result["host"]:

                                http_host_counts[
                                    http_result["host"]
                                ] += 1

                            http_requests.append({

                                "method": http_result["method"],

                                "path": http_result["path"],

                                "version": http_result["version"],

                                "host": http_result["host"],

                                "user_agent": http_result.get(
                                    "user_agent"
                                ),

                                "timestamp": get_packet_timestamp(
                                    packet
                                ),

                                "packet_number": packet_number,

                                "source_ip": src_ip,

                                "destination_ip": dst_ip,

                                "source_port": src_port,

                                "destination_port": dst_port

                            })

        # ==================================
        # DNS DETECTION
        # ==================================

        if DNS not in packet:
            continue

        dns = packet[DNS]

        total_dns_packets += 1

        endpoints = get_packet_endpoints(packet)

        if endpoints is None:
            continue

        src_ip, dst_ip, src_port, dst_port = endpoints

        domain = get_domain(dns)

        query_type = get_query_type(dns)

        if domain is None:
            continue

        # ==================================
        # DNS QUERY
        # ==================================

        if dns.qr == 0:

            dns_query_count += 1

            dns_queries[domain] += 1

            if query_type is not None:

                dns_query_types[
                    get_dns_type_name(query_type)
                ] += 1

            base_key = (

                int(dns.id),
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                domain,
                query_type

            )

            transaction_counters[base_key] += 1

            occurrence = transaction_counters[base_key]

            transaction_key = base_key + (occurrence,)

            dns_transactions[transaction_key] = {

                "transaction_id": int(dns.id),

                "domain": domain,

                "query_type": query_type,

                "response": None

            }

            pending_transactions[base_key].append(
                transaction_key
            )

        # ==================================
        # DNS RESPONSE
        # ==================================

        elif dns.qr == 1:

            dns_response_count += 1

            response_code = int(dns.rcode)

            dns_response_code_stats[
                get_response_code(dns)
            ] += 1

            answers = extract_dns_answers(dns)

            for answer in answers:

                dns_answers.append(answer)

                answer_domain = answer["domain"].rstrip(".") + "."

                answer_type = answer["type"]

                answer_data = answer["data"]

                dns_response_types[answer_type] += 1

                if answer_type in ("A", "AAAA"):

                    dns_ip_mapping[answer_domain].add(
                        answer_data
                    )

            response_base_key = (

                int(dns.id),
                dst_ip,
                src_ip,
                dst_port,
                src_port,
                domain,
                query_type

            )

            pending_queue = pending_transactions.get(
                response_base_key
            )

            if pending_queue:

                transaction_key = pending_queue.popleft()

                dns_transactions[transaction_key]["response"] = {

                    "transaction_id": int(dns.id),

                    "response_code": response_code,

                    "answers": answers

                }

                if not pending_queue:

                    del pending_transactions[response_base_key]

            else:

                unmatched_responses += 1

    # ======================================
    # DNS TRANSACTION STATISTICS
    # ======================================

    total_transactions = len(dns_transactions)

    successful_transactions = 0
    failed_transactions = 0
    no_response_transactions = 0

    for transaction in dns_transactions.values():

        response = transaction["response"]

        if response is None:

            no_response_transactions += 1

        elif response["response_code"] == 0:

            successful_transactions += 1

        else:

            failed_transactions += 1

    dns_transaction_stats = {

        "total_transactions": total_transactions,

        "successful": successful_transactions,

        "failed": failed_transactions,

        "no_response": no_response_transactions,

        "unmatched_responses": unmatched_responses

    }

    # ======================================
    # TCP CONNECTION STATISTICS
    # ======================================

    tcp_connection_stats = {

        "total_connections": len(tcp_connections),

        "total_packets": tcp_packet_count,

        "total_bytes": tcp_total_bytes

    }

    # ======================================
    # HTTP STATISTICS
    # ======================================

    http_stats = {

        "total_requests": http_request_count,

        "method_counts": http_method_counts,

        "host_counts": http_host_counts

    }

    # ======================================
    # FINAL RESULTS
    # ======================================

    return {

        "protocol_stats": protocol_stats,

        "total_dns_packets": total_dns_packets,

        "dns_query_count": dns_query_count,

        "dns_response_count": dns_response_count,

        "dns_queries": dns_queries,

        "dns_query_types": dns_query_types,

        "dns_response_types": dns_response_types,

        "dns_response_code_stats": dns_response_code_stats,

        "dns_answers": dns_answers,

        "dns_ip_mapping": {

            domain: sorted(ips)

            for domain, ips in dns_ip_mapping.items()

        },

        "dns_transactions": dns_transactions,

        "dns_transaction_stats": dns_transaction_stats,

        "tcp_connections": tcp_connections,

        "tcp_connection_stats": tcp_connection_stats,

        "tcp_flag_counts": tcp_flag_counts,

        "tcp_sequence_stats": sequence_tracker.summary(),

        "tcp_sequence_events": sequence_tracker.events,

        "http_request_count": http_request_count,

        "http_requests": http_requests,

        "http_method_counts": http_method_counts,

        "http_host_counts": http_host_counts,

        "http_stats": http_stats

    }
