#!/usr/bin/env python3
"""
Network Security Scanner
Author: Cyber Security Specialist
Purpose: Active host discovery and TCP port enumeration.
Concepts: TCP connect scan, service identification, threading.
"""

import socket
import sys
import threading
import ipaddress
import time
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

# Common service mapping
SERVICE_MAP = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 111: "RPC", 135: "MSRPC",
    139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS",
    995: "POP3S", 1433: "MSSQL", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC", 8080: "HTTP-Alt", 8443: "HTTPS-Alt"
}

class HostDiscovery:
    """Check if host is reachable (TCP ping to port 443)."""
    @staticmethod
    def is_reachable(host, port=443, timeout=2):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((host, port))
            sock.close()
            return result == 0
        except:
            return False

class ServiceIdentifier:
    """Map port to service and attempt banner grab."""
    @staticmethod
    def get_service(port):
        return SERVICE_MAP.get(port, "Unknown")

    @staticmethod
    def grab_banner(host, port, timeout=3):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((host, port))
            sock.send(b"\r\n")
            banner = sock.recv(1024).decode().strip()
            sock.close()
            return banner[:200]  # Limit length
        except:
            return None

class PortScanner:
    """Scan TCP ports on a single host."""
    def __init__(self, host, timeout=1, threads=100):
        self.host = host
        self.timeout = timeout
        self.threads = threads
        self.open_ports = []
        self.lock = threading.Lock()

    def scan_port(self, port):
        """Check single port."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((self.host, port))
            sock.close()
            if result == 0:
                service = ServiceIdentifier.get_service(port)
                banner = ServiceIdentifier.grab_banner(self.host, port)
                with self.lock:
                    self.open_ports.append((port, service, banner))
        except:
            pass

    def scan_range(self, start_port, end_port):
        """Multi-threaded port scan."""
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = [executor.submit(self.scan_port, port)
                       for port in range(start_port, end_port + 1)]
            for _ in as_completed(futures):
                pass  # Results collected in scan_port via lock
        return self.open_ports

class NetworkScanner:
    """Main orchestrator."""
    def __init__(self, target, start_port=1, end_port=1024, timeout=1, threads=100):
        self.target = target
        self.start_port = start_port
        self.end_port = end_port
        self.timeout = timeout
        self.threads = threads

    def resolve_host(self):
        """Resolve hostname to IP."""
        try:
            return socket.gethostbyname(self.target)
        except socket.gaierror:
            print(f"[-] Cannot resolve {self.target}")
            sys.exit(1)

    def run(self):
        """Execute scan."""
        ip = self.resolve_host()
        print(f"\n[*] Target: {self.target} -> {ip}")
        print(f"[*] Port range: {self.start_port}-{self.end_port}")
        print(f"[*] Timeout: {self.timeout}s | Threads: {self.threads}")
        print(f"[*] Scan started at: {datetime.now()}\n")

        # Host discovery
        if not HostDiscovery.is_reachable(ip):
            print(f"[!] Host {ip} seems down (TCP ping failed). Attempting scan anyway...\n")

        # Port scan
        scanner = PortScanner(ip, self.timeout, self.threads)
        start_time = time.time()
        open_ports = scanner.scan_range(self.start_port, self.end_port)
        elapsed = time.time() - start_time

        # Output results
        if open_ports:
            print(f"[+] Open ports on {ip} ({self.target}):\n")
            print(f"{'PORT':<8} {'SERVICE':<15} {'BANNER (first 100 chars)':<50}")
            print("-" * 75)
            for port, service, banner in sorted(open_ports):
                banner_short = banner[:100] if banner else ""
                print(f"{port:<8} {service:<15} {banner_short:<50}")
        else:
            print(f"[-] No open TCP ports found in range {self.start_port}-{self.end_port}")

        print(f"\n[*] Scan completed in {elapsed:.2f} seconds")

def main():
    if len(sys.argv) < 2:
        print("Usage: python scanner.py <target_ip|hostname> [start_port] [end_port]")
        print("Example: python scanner.py 192.168.1.1 1 1000")
        sys.exit(1)

    target = sys.argv[1]
    start = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    end = int(sys.argv[3]) if len(sys.argv) > 3 else 1024

    if start < 1 or end > 65535 or start > end:
        print("[-] Invalid port range. Use 1-65535.")
        sys.exit(1)

    scanner = NetworkScanner(target, start, end, timeout=1, threads=100)
    scanner.run()

if __name__ == "__main__":
    main()
