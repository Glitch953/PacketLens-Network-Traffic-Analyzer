import os

from scapy.all import rdpcap


def load_capture(input_path):
    """
    Read a pcap / pcapng file without asking the user anything.

    Returns a list of packets (empty list if the file cannot be read).
    """

    # Paths dragged into a Windows terminal often arrive wrapped in quotes
    input_path = input_path.strip().strip('"').strip("'")

    if not input_path:
        print("No file path was given.")
        return []

    if not os.path.isfile(input_path):
        print(f"File not found: {input_path}")
        return []

    try:
        packets = rdpcap(input_path)

    except Exception as e:
        print(f"An error occurred while reading the pcap file: {e}")
        return []

    if len(packets) == 0:
        print("No packets found in the pcap file.")
    else:
        print("Packets read successfully.")

    print(f"Total packets read: {len(packets)}")

    return packets


def read_capture():
    """Interactive version: asks the user for the pcap path."""

    input_path = input("Enter the path to the pcap file: ")

    packets = load_capture(input_path)

    return packets, input_path.strip().strip('"').strip("'")


if __name__ == "__main__":
    packets, input_path = read_capture()
