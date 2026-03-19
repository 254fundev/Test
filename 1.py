#!/usr/bin/env python3
"""
IP Rotation Tool for Authorized Penetration Testing
Fetches open-source proxies and provides automatic rotation
"""

import requests
import random
import time
import threading
import argparse
from concurrent.futures import ThreadPoolExecutor
from typing import List, Dict, Tuple
from dataclasses import dataclass
from urllib.parse import urlparse
import json

@dataclass
class Proxy:
    ip: str
    port: int
    protocol: str
    country: str
    anonymity: str
    source: str
    last_checked: float

class ProxyRotator:
    def __init__(self, max_proxies=50, timeout=10):
        self.proxies = []
        self.max_proxies = max_proxies
        self.timeout = timeout
        self.current_index = 0
        self.lock = threading.Lock()
        self.user_agents = [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/115.0"
        ]

    def fetch_free_proxy_list(self) -> List[Proxy]:
        """Fetch from free-proxy-list.net"""
        proxies = []
        try:
            url = "https://free-proxy-list.net/"
            headers = {"User-Agent": random.choice(self.user_agents)}
            response = requests.get(url, headers=headers, timeout=self.timeout)
            
            if response.status_code == 200:
                # Parse HTML table (simplified)
                lines = response.text.split('\n')
                for line in lines:
                    if '<td>' in line and '<td>' in line.split('</td>')[0]:
                        parts = line.split('<td>')
                        if len(parts) > 8:
                            ip = parts[1].split('</td>')[0]
                            port = parts[2].split('</td>')[0]
                            country = parts[3].split('</td>')[0]
                            anonymity = parts[4].split('</td>')[0]
                            if ip and port.isdigit():
                                proxies.append(Proxy(
                                    ip=ip,
                                    port=int(port),
                                    protocol='http',
                                    country=country,
                                    anonymity=anonymity,
                                    source='free-proxy-list.net',
                                    last_checked=time.time()
                                ))
        except Exception as e:
            print(f"Error fetching free-proxy-list.net: {e}")
        return proxies[:self.max_proxies // 3]

    def fetch_proxylists(self) -> List[Proxy]:
        """Fetch from proxylists.net"""
        proxies = []
        try:
            url = "http://www.proxylists.net/http.txt"
            response = requests.get(url, timeout=self.timeout)
            if response.status_code == 200:
                for line in response.text.strip().split('\n'):
                    if ':' in line:
                        ip, port = line.split(':')
                        if ip and port.isdigit():
                            proxies.append(Proxy(
                                ip=ip,
                                port=int(port),
                                protocol='http',
                                country='Unknown',
                                anonymity='Unknown',
                                source='proxylists.net',
                                last_checked=time.time()
                            ))
        except Exception as e:
            print(f"Error fetching proxylists.net: {e}")
        return proxies[:self.max_proxies // 3]

    def fetch_spys_one(self) -> List[Proxy]:
        """Fetch from spys.one"""
        proxies = []
        try:
            url = "https://spys.one/en/proxies/"
            headers = {"User-Agent": random.choice(self.user_agents)}
            response = requests.get(url, headers=headers, timeout=self.timeout)
            
            if response.status_code == 200:
                # Parse proxy entries from spys.one
                lines = response.text.split('\n')
                for line in lines:
                    if 'font color' in line and 'td>' in line:
                        # Extract IP:PORT pattern
                        import re
                        matches = re.findall(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(\d+)', line)
                        for ip, port in matches:
                            proxies.append(Proxy(
                                ip=ip,
                                port=int(port),
                                protocol='http',
                                country='Unknown',
                                anonymity='Unknown',
                                source='spys.one',
                                last_checked=time.time()
                            ))
        except Exception as e:
            print(f"Error fetching spys.one: {e}")
        return proxies[:self.max_proxies // 3]

    def fetch_all_sources(self):
        """Fetch proxies from all sources in parallel"""
        print("[*] Fetching proxies from open sources...")
        
        with ThreadPoolExecutor(max_workers=3) as executor:
            futures = [
                executor.submit(self.fetch_free_proxy_list),
                executor.submit(self.fetch_proxylists),
                executor.submit(self.fetch_spys_one)
            ]
            
            for future in futures:
                try:
                    source_proxies = future.result()
                    with self.lock:
                        self.proxies.extend(source_proxies)
                except Exception as e:
                    print(f"Error in thread: {e}")
        
        # Remove duplicates
        seen = set()
        unique_proxies = []
        for proxy in self.proxies:
            key = f"{proxy.ip}:{proxy.port}"
            if key not in seen:
                seen.add(key)
                unique_proxies.append(proxy)
        
        self.proxies = unique_proxies
        print(f"[*] Loaded {len(self.proxies)} unique proxies")
        
        # Save to file
        self.save_proxies_to_file()

    def save_proxies_to_file(self):
        """Save proxies to JSON file"""
        proxy_data = [{
            "ip": p.ip,
            "port": p.port,
            "protocol": p.protocol,
            "country": p.country,
            "anonymity": p.anonymity,
            "source": p.source
        } for p in self.proxies]
        
        with open("proxies.json", "w") as f:
            json.dump(proxy_data, f, indent=2)
        
        # Also save as proxychains format
        with open("proxychains_proxies.txt", "w") as f:
            for p in self.proxies:
                f.write(f"{p.protocol} {p.ip} {p.port}\n")
        
        print("[*] Proxies saved to proxies.json and proxychains_proxies.txt")

    def get_next_proxy(self) -> Proxy:
        """Get next proxy in rotation"""
        if not self.proxies:
            return None
        
        with self.lock:
            proxy = self.proxies[self.current_index]
            self.current_index = (self.current_index + 1) % len(self.proxies)
            return proxy

    def get_proxy_dict(self, proxy: Proxy) -> Dict[str, str]:
        """Convert proxy to requests format"""
        return {
            "http": f"http://{proxy.ip}:{proxy.port}",
            "https": f"http://{proxy.ip}:{proxy.port}"
        }

    def test_proxy(self, proxy: Proxy, test_url="http://httpbin.org/ip") -> bool:
        """Test if proxy is working"""
        try:
            proxies = self.get_proxy_dict(proxy)
            response = requests.get(test_url, proxies=proxies, timeout=5)
            if response.status_code == 200:
                return True
        except:
            pass
        return False

    def filter_working_proxies(self, test_url="http://httpbin.org/ip"):
        """Test all proxies and keep only working ones"""
        print("[*] Testing proxies for validity...")
        working = []
        
        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = {executor.submit(self.test_proxy, p, test_url): p for p in self.proxies}
            
            for future in futures:
                proxy = futures[future]
                try:
                    if future.result():
                        working.append(proxy)
                        print(f"[+] Working proxy: {proxy.ip}:{proxy.port}")
                except:
                    pass
        
        self.proxies = working
        print(f"[*] {len(working)} working proxies remaining")
        self.save_proxies_to_file()

    def scan_with_rotation(self, target: str, ports: List[int], requests_per_proxy=5):
        """Scan target using rotating proxies"""
        print(f"[*] Scanning {target} with proxy rotation...")
        
        for port in ports:
            for i in range(requests_per_proxy):
                proxy = self.get_next_proxy()
                if not proxy:
                    print("No proxies available")
                    return
                
                proxies = self.get_proxy_dict(proxy)
                url = f"http://{target}:{port}"
                
                try:
                    response = requests.get(url, proxies=proxies, timeout=5)
                    print(f"[+] {proxy.ip}:{proxy.port} -> {target}:{port} - Status: {response.status_code}")
                except Exception as e:
                    print(f"[-] {proxy.ip}:{proxy.port} -> {target}:{port} - Error: {e}")

def main():
    parser = argparse.ArgumentParser(description="IP Rotation Tool for Authorized Pentesting")
    parser.add_argument("--fetch", action="store_true", help="Fetch proxies from open sources")
    parser.add_argument("--test", action="store_true", help="Test proxies for validity")
    parser.add_argument("--scan", type=str, help="Target to scan with rotation")
    parser.add_argument("--ports", type=str, default="80,443,8080", help="Ports to scan (comma-separated)")
    parser.add_argument("--max-proxies", type=int, default=50, help="Maximum proxies to fetch")
    
    args = parser.parse_args()
    
    rotator = ProxyRotator(max_proxies=args.max_proxies)
    
    if args.fetch:
        rotator.fetch_all_sources()
    
    if args.test:
        if not rotator.proxies:
            rotator.fetch_all_sources()
        rotator.filter_working_proxies()
    
    if args.scan:
        if not rotator.proxies:
            rotator.fetch_all_sources()
            rotator.filter_working_proxies()
        
        ports = [int(p.strip()) for p in args.ports.split(',')]
        rotator.scan_with_rotation(args.scan, ports)

if __name__ == "__main__":
    main()
