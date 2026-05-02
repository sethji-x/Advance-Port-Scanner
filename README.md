# 🚀 Advanced Port Scanner - Seth Ji Special

An **enterprise-grade, multi-threaded port scanner** built in Python. Features include:
- Ultra-fast scanning with threading
- Service detection (banner grabbing)
- OS fingerprinting via TTL analysis
- Multiple output formats: JSON, CSV
- Support for port ranges, individual ports, and common ports

## ⚡ Quick Start

```bash
# Install requirements
pip install -r requirements.txt

# Basic scan
python scanner.py 192.168.1.1

# Scan specific port range with banner grabbing
python scanner.py google.com -p 20-1000 -b

# Common ports scan with JSON output
python scanner.py scanme.nmap.org --common -o json

# Verbose scan with 200 threads
python scanner.py 192.168.1.1 -p 1-5000 -t 200 -v