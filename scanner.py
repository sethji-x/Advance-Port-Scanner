#!/usr/bin/env python3
"""
Advanced Port Scanner - Seth Ji Special
Features: Multi-threaded, Service Detection, OS Fingerprinting, Multiple Output Formats
"""

import socket
import threading
import argparse
import csv
import json
import time
from datetime import datetime
from queue import Queue

# Color codes for terminal output
class Colors:
    GREEN = '\033[92m'
    RED = '\033[91m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    RESET = '\033[0m'

# Common service mapping
SERVICES = {
    20: 'FTP-data', 21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP',
    53: 'DNS', 80: 'HTTP', 110: 'POP3', 111: 'RPC', 135: 'RPC',
    139: 'NetBIOS', 143: 'IMAP', 443: 'HTTPS', 445: 'SMB',
    993: 'IMAPS', 995: 'POP3S', 1433: 'MSSQL', 3306: 'MySQL',
    3389: 'RDP', 5432: 'PostgreSQL', 5900: 'VNC', 6379: 'Redis',
    27017: 'MongoDB', 8080: 'HTTP-Alt', 8443: 'HTTPS-Alt'
}

# OS Fingerprinting based on TTL values
OS_TTL = {
    64: 'Linux / macOS',
    128: 'Windows',
    255: 'Solaris / AIX / Cisco'
}


def get_banner(ip, port, timeout=3):
    """Grab service banner from open port"""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))
        sock.send(b'HEAD / HTTP/1.1\r\n\r\n')
        banner = sock.recv(1024).decode().strip()
        sock.close()
        return banner[:100]  # Limit banner length
    except:
        return None


def get_os_ttl(ip):
    """Guess OS based on TTL value of ICMP packet"""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        sock.settimeout(2)
        packet = b'\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'
        time_start = time.time()
        sock.sendto(packet, (ip, 1))
        data, addr = sock.recvfrom(1024)
        time_end = time.time()
        ttl = data[8]
        sock.close()
        return OS_TTL.get(ttl, f'Unknown (TTL={ttl})')
    except:
        return 'Could not determine (ICMP blocked)'


def scan_port(target, port, results, verbose=False, grab_banner=False):
    """Scan a single port"""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.5)
        result = sock.connect_ex((target, port))
        if result == 0:
            service = SERVICES.get(port, 'Unknown')
            banner = None
            if grab_banner:
                banner = get_banner(target, port)

            results.append({
                'port': port,
                'service': service,
                'banner': banner,
                'status': 'open'
            })

            if verbose:
                status_msg = f"{Colors.GREEN}[+] Port {port} is OPEN - Service: {service}{Colors.RESET}"
                if banner:
                    status_msg += f"\n    Banner: {banner[:50]}"
                print(status_msg)
        sock.close()
    except:
        pass


def worker(queue, target, results, verbose, grab_banner):
    """Worker thread to process ports from queue"""
    while not queue.empty():
        port = queue.get()
        scan_port(target, port, results, verbose, grab_banner)
        queue.task_done()


def start_scan(target, ports, threads=100, verbose=False, grab_banner=False, output_format=None):
    """Main function to start scanning"""
    print(f"{Colors.CYAN}[*] Starting scan on {target}{Colors.RESET}")
    print(f"[*] Scanning {len(ports)} ports with {threads} threads...\n")

    results = []
    queue = Queue()

    # Add all ports to queue
    for port in ports:
        queue.put(port)

    # Create and start threads
    thread_list = []
    for _ in range(threads):
        t = threading.Thread(target=worker, args=(queue, target, results, verbose, grab_banner))
        t.start()
        thread_list.append(t)

    # Wait for all threads to complete
    for t in thread_list:
        t.join()

    # Sort results by port number
    results.sort(key=lambda x: x['port'])

    # Print summary
    print(f"\n{Colors.CYAN}[*] Scan completed. {len(results)} open ports found.{Colors.RESET}\n")

    if results:
        print(f"{Colors.YELLOW}Port\tService\t\tBanner{Colors.RESET}")
        print(f"{Colors.YELLOW}{'-' * 60}{Colors.RESET}")
        for res in results:
            banner = res['banner'][:30] if res['banner'] else '-'
            print(f"{res['port']}\t{res['service']}\t\t{banner}")

    # OS Fingerprinting
    os_guess = get_os_ttl(target)
    print(f"\n{Colors.CYAN}[+] OS Fingerprint: {os_guess}{Colors.RESET}")

    # Save to file if format specified
    if output_format == 'json':
        save_json(target, results, os_guess)
    elif output_format == 'csv':
        save_csv(target, results, os_guess)

    return results


def save_json(target, results, os_guess):
    """Save results to JSON file"""
    data = {
        'target': target,
        'scan_time': str(datetime.now()),
        'os_guess': os_guess,
        'open_ports': results
    }
    filename = f"output/scan_{target}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    with open(filename, 'w') as f:
        json.dump(data, f, indent=4)
    print(f"\n{Colors.GREEN}[+] Results saved to {filename}{Colors.RESET}")


def save_csv(target, results, os_guess):
    """Save results to CSV file"""
    filename = f"output/scan_{target}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    with open(filename, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['Target', 'Port', 'Service', 'Banner', 'Status'])
        for res in results:
            writer.writerow([target, res['port'], res['service'], res['banner'], res['status']])
    print(f"\n{Colors.GREEN}[+] Results saved to {filename}{Colors.RESET}")


def parse_ports(port_input):
    """Parse port input (supports ranges like 20-1000 and list like 22,80,443)"""
    ports = set()
    if '-' in port_input:
        start, end = map(int, port_input.split('-'))
        ports.update(range(start, end + 1))
    elif ',' in port_input:
        ports.update(map(int, port_input.split(',')))
    else:
        ports.add(int(port_input))
    return list(ports)


def main():
    parser = argparse.ArgumentParser(description='Advanced Port Scanner - Seth Ji Special')
    parser.add_argument('target', help='Target IP address or hostname')
    parser.add_argument('-p', '--ports', default='1-1024', help='Port range (e.g., 1-1000, 22,80,443, 80)')
    parser.add_argument('-t', '--threads', type=int, default=100, help='Number of threads (default: 100)')
    parser.add_argument('-v', '--verbose', action='store_true', help='Verbose output')
    parser.add_argument('-b', '--banner', action='store_true', help='Grab service banners')
    parser.add_argument('-o', '--output', choices=['json', 'csv'], help='Output format (json or csv)')
    parser.add_argument('--common', action='store_true', help='Scan top 100 common ports only')

    args = parser.parse_args()

    # Resolve hostname to IP
    try:
        target_ip = socket.gethostbyname(args.target)
    except:
        print(f"{Colors.RED}[-] Could not resolve hostname: {args.target}{Colors.RESET}")
        return

    # Determine ports to scan
    if args.common:
        common_ports = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017]
        ports = common_ports
    else:
        ports = parse_ports(args.ports)

    # Create output directory if needed
    if args.output:
        import os
        os.makedirs('output', exist_ok=True)

    # Start scanning
    start_time = time.time()
    start_scan(target_ip, ports, args.threads, args.verbose, args.banner, args.output)
    end_time = time.time()

    print(f"\n{Colors.CYAN}[*] Total time: {end_time - start_time:.2f} seconds{Colors.RESET}")


if __name__ == '__main__':
    main()