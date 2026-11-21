"""
PacketLens - command line entry point

Examples:
    python main.py captures/dns.cap
    python main.py captures/demo_incident.pcap --json
    python main.py                      (asks for the file path)
"""

import argparse
import os

from analyzer import analyze_packets
from investigation import generate_findings
from pcap_reader import load_capture, read_capture
from report import generate_report, save_json_report


def build_parser():

    parser = argparse.ArgumentParser(
        prog="packetlens",
        description=(
            "Analyze a pcap/pcapng file and write an investigation report."
        )
    )

    parser.add_argument(
        "pcap",
        nargs="?",
        help="path to the capture file (asked interactively if omitted)"
    )

    parser.add_argument(
        "-o", "--output-dir",
        default="reports",
        help="folder for the generated reports (default: reports)"
    )

    parser.add_argument(
        "--json",
        action="store_true",
        help="also save the full results as a JSON file"
    )

    return parser


def print_summary(results):

    stats = results["protocol_stats"]
    tcp = results["tcp_connection_stats"]

    print("\n========== Summary ==========")

    print(
        f"Packets: {stats['Total']} "
        f"(TCP {stats['TCP']}, UDP {stats['UDP']}, "
        f"ICMP {stats['ICMP']}, Other {stats['Other']})"
    )

    print(f"TCP connections: {tcp['total_connections']}")
    print(f"HTTP requests:   {results['http_request_count']}")
    print(
        f"DNS queries:     {results['dns_query_count']} "
        f"({len(results['dns_queries'])} unique domains)"
    )

    findings = generate_findings(results)

    print(f"\nFindings: {len(findings)}")

    for finding in findings:
        print(f"  [{finding['severity']}] {finding['title']}")


def main(argv=None):

    args = build_parser().parse_args(argv)

    if args.pcap:
        pcap_path = args.pcap
        packets = load_capture(pcap_path)

    else:
        packets, pcap_path = read_capture()

    if len(packets) == 0:
        print("No packets found. Report was not generated.")
        return 1

    results = analyze_packets(packets)

    print_summary(results)

    pcap_name = os.path.splitext(
        os.path.basename(pcap_path.strip().strip('"').strip("'"))
    )[0]

    report_path = os.path.join(
        args.output_dir,
        f"{pcap_name}_report.txt"
    )

    print()

    generate_report(results, report_path)

    if args.json:
        save_json_report(
            results,
            os.path.join(args.output_dir, f"{pcap_name}_report.json")
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
