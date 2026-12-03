PacketLens - Network Traffic Analyzer

WHAT IS INCLUDED
- PacketLens executable for this operating system.
- This instruction file.

REQUIREMENTS
- Windows: Windows 10 or newer, 64-bit.
- Linux: 64-bit Linux. This build is produced on Ubuntu 22.04 and is intended
  for modern distributions such as Kali Linux. Very old distributions may
  not provide a compatible system runtime.
- Python is not required to run the packaged executable.

RUN ON WINDOWS
1. Extract PacketLens-Windows.zip.
2. Open Command Prompt in the extracted folder.
3. Run:
   PacketLens.exe "C:\path\to\capture.pcap"
4. To also create a JSON report, add --json:
   PacketLens.exe "C:\path\to\capture.pcap" --json

RUN ON LINUX
1. Extract PacketLens-Linux.zip.
2. Open a terminal in the extracted folder.
3. If needed, make it executable:
   chmod +x ./PacketLens
4. Run:
   ./PacketLens /path/to/capture.pcap
5. To also create a JSON report, add --json:
   ./PacketLens /path/to/capture.pcap --json

OUTPUT
Text reports are written to a reports/ directory in the current working
folder. Use --output-dir to choose another directory. Add --json to also
write the full JSON results.

HELP
Run PacketLens.exe --help on Windows or ./PacketLens --help on Linux to see
all command-line options.

PacketLens analyzes offline PCAP/PCAPNG files. It does not capture live
network traffic.
