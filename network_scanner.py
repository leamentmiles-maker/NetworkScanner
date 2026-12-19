#!/usr/bin/env python3
"""
Home Network Scanner v4 — beginner-friendly network & full local port scanner.

Features:
  • Scans local LAN devices and common risky ports
  • Full 1–65535 port scan on your own computer (127.0.0.1 + local IP)
  • Deep 1–65535 port scan on any selected LAN device
  • In-depth plain-English explanations for every finding
  • Network info grabber, 8 themes, and Donate button

Requirements: python3-tk (preinstalled on Kali), nmap (preinstalled on Kali)
Usage:        python3 network_scanner.py

Only scan networks and computers you own or are authorized to test.
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import subprocess
import threading
import ipaddress
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
import socket
import re
import os
import urllib.request
import webbrowser


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

DONATE_URL = "https://buy.stripe.com/9B64gz2sAffF1w2dyO4ko02"

COMMON_PORTS = "21,22,23,53,80,443,445,1900,2323,3389,5900,8080,8443"
ALL_PORTS = "1-65535"


# ---------------------------------------------------------------------------
# Port knowledge base — detailed plain-English explanations
# ---------------------------------------------------------------------------

PORT_INFO = {
    21: {
        "name": "FTP",
        "risk": "HIGH",
        "what": (
            "File Transfer Protocol moves files between computers without "
            "encryption. A device with FTP open accepts logins and lets "
            "remote users upload, download, or delete files."
        ),
        "why": (
            "FTP sends usernames and passwords in plain text. Anyone on the "
            "same Wi-Fi can capture your credentials with Wireshark. Files "
            "can also be tampered with in transit, and FTP bounce attacks "
            "can route traffic through your device."
        ),
        "fix": (
            "Turn FTP off in the device's settings if you don't use it. If "
            "you need file transfers, use SFTP or FTPS (encrypted) on port "
            "22 or 990 instead."
        ),
    },
    22: {
        "name": "SSH",
        "risk": "MEDIUM",
        "what": (
            "Secure Shell is an encrypted remote command-line login service. "
            "Anyone with valid credentials can run commands on the device."
        ),
        "why": (
            "The protocol is encrypted, but password-based SSH is vulnerable "
            "to automated brute-force attacks if exposed, and default "
            "credentials like admin/admin are cracked in seconds."
        ),
        "fix": (
            "Turn SSH off if not needed. If you use it: switch to SSH keys, "
            "set PasswordAuthentication no in sshd_config, change default "
            "passwords, and never forward port 22 from the internet."
        ),
    },
    23: {
        "name": "Telnet",
        "risk": "CRITICAL",
        "what": (
            "Telnet is a remote command-line login service from the 1960s "
            "with zero encryption. Every keystroke and password travels in "
            "plain text across the network."
        ),
        "why": (
            "Anyone on your network can capture your Telnet password in "
            "seconds with free tools and gain full command-line control of "
            "the device. Modern botnets (Mirai, Mozi) specifically hunt for "
            "Telnet on routers and IoT devices."
        ),
        "fix": (
            "Turn Telnet off immediately under Remote Management / "
            "Administration / System Services. Use SSH instead if you need "
            "remote command-line access."
        ),
    },
    53: {
        "name": "DNS",
        "risk": "MEDIUM",
        "what": (
            "Domain Name System translates domain names into IP addresses. "
            "If this port is open, the device is running a DNS server for "
            "other machines."
        ),
        "why": (
            "An open DNS server can be abused for DNS amplification attacks "
            "(attacker spoofs a victim's IP and floods them with large "
            "responses from your server) or cache poisoning to redirect "
            "traffic to fake sites."
        ),
        "fix": (
            "If you didn't deliberately set up Pi-hole, AdGuard Home, or a "
            "domain controller, disable the DNS server (dnsmasq, bind, or "
            "systemd-resolved DNS) in the device settings."
        ),
    },
    80: {
        "name": "HTTP",
        "risk": "MEDIUM",
        "what": (
            "Unencrypted web server. Often serves a router admin panel, "
            "status page, camera interface, or development web app."
        ),
        "why": (
            "Passwords and session cookies travel in plain text. On a router "
            "admin page, capturing the password gives an attacker control of "
            "your whole network."
        ),
        "fix": (
            "Enable HTTPS in the device settings and use https://<ip>. If "
            "HTTPS isn't supported, update firmware or replace the device."
        ),
    },
    135: {
        "name": "MSRPC",
        "risk": "MEDIUM",
        "what": (
            "Microsoft Remote Procedure Call endpoint mapper on Windows. "
            "Used by Windows networking, DCOM, and management tools."
        ),
        "why": (
            "Can leak system information and has been targeted by Windows "
            "exploits. Should never be exposed outside a trusted local "
            "network."
        ),
        "fix": (
            "On Windows, block port 135 at the firewall or restrict it to "
            "trusted subnets. Never forward it from the internet."
        ),
    },
    139: {
        "name": "NetBIOS",
        "risk": "HIGH",
        "what": (
            "Legacy Windows NetBIOS session service used for file and "
            "printer sharing on older Windows networks."
        ),
        "why": (
            "Leaks hostnames, usernames, and shares, and is tied to legacy "
            "SMB attacks. Rarely needed on modern networks."
        ),
        "fix": (
            "Disable NetBIOS over TCP/IP in Windows network adapter "
            "settings, or turn off File and Printer Sharing if unused."
        ),
    },
    161: {
        "name": "SNMP",
        "risk": "MEDIUM",
        "what": (
            "Simple Network Management Protocol monitors and configures "
            "routers, switches, printers, and NAS devices."
        ),
        "why": (
            "Many devices still use default community strings like 'public' "
            "or 'private', allowing anyone to read or modify configuration."
        ),
        "fix": (
            "Disable SNMP if unused, or switch to SNMPv3 with authentication "
            "and encryption and change default community strings."
        ),
    },
    443: {
        "name": "HTTPS",
        "risk": "LOW",
        "what": (
            "Encrypted web traffic using TLS. Standard for secure admin "
            "panels, web apps, and APIs."
        ),
        "why": (
            "Transport is encrypted, so the main risks are weak/default "
            "passwords, internet exposure via port forwarding, or self-signed "
            "certificate warnings."
        ),
        "fix": (
            "Ensure the device has a strong unique admin password and verify "
            "it isn't exposed to the internet through router port forwarding."
        ),
    },
    445: {
        "name": "SMB",
        "risk": "HIGH",
        "what": (
            "Server Message Block is Windows file and printer sharing. Also "
            "used by NAS devices and Samba on Linux."
        ),
        "why": (
            "SMB was the entry point for WannaCry and EternalBlue. Shared "
            "folders often have weak credentials, and legacy NTLM auth is "
            "cryptographically weak."
        ),
        "fix": (
            "Turn off File and Printer Sharing (Windows: Network and Sharing "
            "Center; Linux: disable Samba) if not needed. Patch the OS and "
            "disable SMBv1."
        ),
    },
    1433: {
        "name": "MSSQL",
        "risk": "HIGH",
        "what": (
            "Microsoft SQL Server database listener. Accepts database "
            "connections from clients."
        ),
        "why": (
            "Exposed databases are targeted for brute-force logins, weak "
            "'sa' passwords, and data exfiltration."
        ),
        "fix": (
            "Bind SQL Server to localhost or a trusted LAN interface, use "
            "strong credentials, and block port 1433 at the firewall if "
            "remote access isn't required."
        ),
    },
    1900: {
        "name": "UPnP",
        "risk": "MEDIUM",
        "what": (
            "Universal Plug and Play lets apps and devices automatically "
            "open ports on your router without confirmation."
        ),
        "why": (
            "No authentication or logging: any compromised device on your "
            "LAN can punch holes in your firewall. Vulnerable to "
            "CallStranger-style tunneling."
        ),
        "fix": (
            "Turn UPnP off in the router settings (Advanced / NAT / UPnP) "
            "and forward required ports manually."
        ),
    },
    2049: {
        "name": "NFS",
        "risk": "HIGH",
        "what": (
            "Network File System shares directories between Linux/Unix "
            "machines."
        ),
        "why": (
            "Misconfigured NFS exports can be mounted by anyone on the "
            "network, exposing sensitive files."
        ),
        "fix": (
            "Restrict exports in /etc/exports to specific trusted IPs, or "
            "disable the NFS server if unused."
        ),
    },
    2375: {
        "name": "Docker (unencrypted)",
        "risk": "CRITICAL",
        "what": (
            "Docker daemon exposed over plain TCP without TLS. Allows "
            "remote management of containers."
        ),
        "why": (
            "Anyone who can reach port 2375 gets root-equivalent control of "
            "the host by starting a privileged container and mounting the "
            "host filesystem."
        ),
        "fix": (
            "Do not expose Docker on TCP 2375. Remove '-H tcp://...' from "
            "the Docker service or use TLS-protected port 2376 with client "
            "certificates."
        ),
    },
    2376: {
        "name": "Docker (TLS)",
        "risk": "MEDIUM",
        "what": (
            "Docker daemon exposed over TLS. Requires client certificates."
        ),
        "why": (
            "Much safer than 2375, but still grants full host control to "
            "anyone holding a valid client cert."
        ),
        "fix": (
            "Verify certificate access is tightly controlled, and restrict "
            "port 2376 to trusted management hosts."
        ),
    },
    3000: {
        "name": "Dev Web App (3000)",
        "risk": "MEDIUM",
        "what": (
            "Common port for Node.js/React/Grafana or local development web "
            "servers."
        ),
        "why": (
            "Development servers often lack authentication, run debug modes, "
            "and expose forgotten endpoints."
        ),
        "fix": (
            "Stop the dev server when not coding (Ctrl+C), or bind it to "
            "127.0.0.1 instead of 0.0.0.0."
        ),
    },
    3306: {
        "name": "MySQL / MariaDB",
        "risk": "HIGH",
        "what": (
            "MySQL or MariaDB database listener accepting client "
            "connections."
        ),
        "why": (
            "Direct database exposure enables password brute-forcing and "
            "exploitation of SQL vulnerabilities."
        ),
        "fix": (
            "Bind MySQL to 127.0.0.1 in my.cnf (bind-address = 127.0.0.1) "
            "or firewall port 3306 to trusted hosts only."
        ),
    },
    3389: {
        "name": "RDP",
        "risk": "HIGH",
        "what": (
            "Microsoft Remote Desktop Protocol gives full graphical desktop "
            "control of a Windows machine."
        ),
        "why": (
            "Millions of RDP brute-force attempts happen daily. Past "
            "vulnerabilities (BlueKeep) allowed remote code execution without "
            "valid credentials."
        ),
        "fix": (
            "Turn Remote Desktop off if unused. If needed, never forward "
            "3389 from the internet — use a VPN, enable NLA, and use strong "
            "unique passwords."
        ),
    },
    5000: {
        "name": "UPnP / Dev App (5000)",
        "risk": "MEDIUM",
        "what": (
            "Often used by local dev servers (Flask, Python), Docker "
            "registry, or Synology/UPnP services."
        ),
        "why": (
            "Development servers and unauthenticated registries can expose "
            "code or permit uploads."
        ),
        "fix": (
            "Identify the process with 'sudo lsof -i :5000', stop it if "
            "unused, or bind it to localhost."
        ),
    },
    5432: {
        "name": "PostgreSQL",
        "risk": "HIGH",
        "what": "PostgreSQL database listener accepting client connections.",
        "why": (
            "Exposed databases are probed for weak passwords and CVEs."
        ),
        "fix": (
            "Set listen_addresses = 'localhost' in postgresql.conf and use "
            "pg_hba.conf to restrict access."
        ),
    },
    5900: {
        "name": "VNC",
        "risk": "HIGH",
        "what": (
            "Virtual Network Computing provides cross-platform graphical "
            "remote desktop access."
        ),
        "why": (
            "VNC sessions are unencrypted by default, and some servers allow "
            "'no authentication' mode."
        ),
        "fix": (
            "Enable TLS in the VNC server, use a strong password, never "
            "enable no-auth mode, and keep VNC local/VPN-only."
        ),
    },
    6379: {
        "name": "Redis",
        "risk": "CRITICAL",
        "what": (
            "Redis in-memory key-value database. By default has no password "
            "and accepts unauthenticated commands."
        ),
        "why": (
            "Unauthenticated Redis allows attackers to write SSH keys or "
            "cron jobs and take over the host completely."
        ),
        "fix": (
            "Bind Redis to 127.0.0.1, set 'requirepass' in redis.conf, or "
            "disable protected-mode=no and firewall port 6379."
        ),
    },
    8000: {
        "name": "HTTP Dev/Alt (8000)",
        "risk": "MEDIUM",
        "what": (
            "Common port for Django, Python http.server, and other "
            "development web servers."
        ),
        "why": (
            "Plain HTTP plus debug pages can expose source code, environment "
            "variables, and unauthenticated admin panels."
        ),
        "fix": (
            "Stop dev servers when not in use and never run them with debug "
            "mode on a shared network."
        ),
    },
    8080: {
        "name": "HTTP (alt)",
        "risk": "MEDIUM",
        "what": (
            "Alternative HTTP port used by proxies, Tomcat, Jenkins, and "
            "admin panels."
        ),
        "why": (
            "Unencrypted traffic exposes passwords, and admin tools like "
            "Jenkins/Tomcat often have default credentials or CVEs."
        ),
        "fix": (
            "Enable HTTPS if supported, change default admin passwords, and "
            "stop unused dev/proxy servers."
        ),
    },
    8443: {
        "name": "HTTPS (alt)",
        "risk": "LOW",
        "what": (
            "Alternative HTTPS port used by admin interfaces, Tomcat, and "
            "Kubernetes API servers."
        ),
        "why": (
            "Encrypted transport is safe; main risk is weak passwords or "
            "internet exposure."
        ),
        "fix": (
            "Ensure strong unique credentials and verify router "
            "port-forwarding does not expose 8443 to the internet."
        ),
    },
    9090: {
        "name": "Prometheus / Cockpit",
        "risk": "MEDIUM",
        "what": (
            "Common port for Prometheus metrics server, Cockpit system "
            "management, or Openfire."
        ),
        "why": (
            "Metrics and admin interfaces can reveal system details or "
            "allow unauthenticated management."
        ),
        "fix": (
            "Require authentication, bind to localhost if only needed "
            "locally, or firewall port 9090."
        ),
    },
    11211: {
        "name": "Memcached",
        "risk": "HIGH",
        "what": (
            "Memcached distributed memory cache. Traditionally has no "
            "authentication."
        ),
        "why": (
            "Exposed Memcached leaks cached data and can be abused for "
            "amplification DDoS attacks."
        ),
        "fix": (
            "Bind Memcached to 127.0.0.1 (-l 127.0.0.1) or disable UDP and "
            "block port 11211 at the firewall."
        ),
    },
    27017: {
        "name": "MongoDB",
        "risk": "HIGH",
        "what": "MongoDB database listener accepting client connections.",
        "why": (
            "Older/default MongoDB configurations had no authentication, "
            "leading to massive data leaks."
        ),
        "fix": (
            "Enable authorization in mongod.conf, bind to 127.0.0.1, and "
            "firewall port 27017."
        ),
    },
}


RISK_ORDER = {"OK": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

RISK_COLORS = {
    "CRITICAL": "#ff4444",
    "HIGH":     "#ff8800",
    "MEDIUM":   "#ccaa00",
    "LOW":      "#3399ff",
    "OK":       "#22aa44",
}

RISK_MEANINGS = {
    "OK": (
        "No issues found. This device isn't exposing any of the risky "
        "services we check for. That doesn't guarantee the device is "
        "perfectly secure — it means no obvious dangerous ports are open."
    ),
    "LOW": (
        "Only low-risk services found. These are typically encrypted "
        "protocols (such as HTTPS) or services that don't accept unencrypted "
        "credentials. Still verify the device has a strong, non-default "
        "password and isn't reachable from the internet."
    ),
    "MEDIUM": (
        "Moderate issues found. These may be normal for a device you use "
        "(for example, an HTTP admin page or a local dev server), but they "
        "can leak information or accept unencrypted logins. Review each "
        "finding and fix easy items like enabling HTTPS or stopping unused "
        "dev servers."
    ),
    "HIGH": (
        "Serious issues found. At least one exposed service is commonly "
        "targeted by attackers — FTP, SMB, RDP, VNC, exposed databases, or "
        "unauthenticated cache/Redis services. An attacker on your network "
        "could compromise this device or its data."
    ),
    "CRITICAL": (
        "Very serious issues found. At least one exposed service is "
        "completely unencrypted or unauthenticated — Telnet, alternate "
        "Telnet, unauthenticated Docker, or unauthenticated Redis. Anyone "
        "who can reach this port can read credentials or take full control. "
        "Fix this immediately."
    ),
}


# ---------------------------------------------------------------------------
# Themes
# ---------------------------------------------------------------------------

THEMES = {
    "Midnight Blue": {
        "bg": "#0f1626", "fg": "#c9d6e8", "frame_bg": "#0f1626",
        "entry_bg": "#1a2640", "entry_fg": "#c9d6e8",
        "button_bg": "#2d6cdf", "button_fg": "#ffffff", "button_active": "#4a8fff",
        "tree_bg": "#1a2640", "tree_fg": "#c9d6e8",
        "tree_heading_bg": "#0d3b8c", "tree_heading_fg": "#ffffff",
        "tree_select_bg": "#2d6cdf", "tree_select_fg": "#ffffff",
        "detail_bg": "#0a1220", "detail_fg": "#c9d6e8",
        "donate_bg": "#e74c3c", "donate_fg": "#ffffff", "donate_active": "#ff6655",
        "label_fg": "#c9d6e8", "accent": "#4a8fff",
    },
    "Hacker Green": {
        "bg": "#0a0a0a", "fg": "#00ff41", "frame_bg": "#0a0a0a",
        "entry_bg": "#151515", "entry_fg": "#00ff41",
        "button_bg": "#00aa2a", "button_fg": "#000000", "button_active": "#00ff41",
        "tree_bg": "#0d0d0d", "tree_fg": "#00ff41",
        "tree_heading_bg": "#0a3d15", "tree_heading_fg": "#00ff41",
        "tree_select_bg": "#00ff41", "tree_select_fg": "#000000",
        "detail_bg": "#050505", "detail_fg": "#00ff41",
        "donate_bg": "#ff2222", "donate_fg": "#ffffff", "donate_active": "#ff5555",
        "label_fg": "#00ff41", "accent": "#00ff41",
    },
    "Cyberpunk": {
        "bg": "#0f0b1e", "fg": "#f0e6ff", "frame_bg": "#0f0b1e",
        "entry_bg": "#1a1035", "entry_fg": "#f0e6ff",
        "button_bg": "#ff00ff", "button_fg": "#ffffff", "button_active": "#ff66ff",
        "tree_bg": "#140a2e", "tree_fg": "#e0d0ff",
        "tree_heading_bg": "#2a1055", "tree_heading_fg": "#00ffff",
        "tree_select_bg": "#ff00ff", "tree_select_fg": "#ffffff",
        "detail_bg": "#0a0618", "detail_fg": "#00ffff",
        "donate_bg": "#00ffff", "donate_fg": "#0f0b1e", "donate_active": "#66ffff",
        "label_fg": "#00ffff", "accent": "#ff00ff",
    },
    "Red Alert": {
        "bg": "#1a0505", "fg": "#ffcccc", "frame_bg": "#1a0505",
        "entry_bg": "#2a0808", "entry_fg": "#ffcccc",
        "button_bg": "#cc0000", "button_fg": "#ffffff", "button_active": "#ff2222",
        "tree_bg": "#2a0808", "tree_fg": "#ffcccc",
        "tree_heading_bg": "#4a0000", "tree_heading_fg": "#ff6666",
        "tree_select_bg": "#cc0000", "tree_select_fg": "#ffffff",
        "detail_bg": "#0f0000", "detail_fg": "#ffcccc",
        "donate_bg": "#ff3333", "donate_fg": "#ffffff", "donate_active": "#ff6666",
        "label_fg": "#ff6666", "accent": "#ff2222",
    },
    "OLED Black": {
        "bg": "#000000", "fg": "#e6f5ff", "frame_bg": "#000000",
        "entry_bg": "#0a0a0a", "entry_fg": "#e6f5ff",
        "button_bg": "#0088cc", "button_fg": "#ffffff", "button_active": "#00b8ff",
        "tree_bg": "#050505", "tree_fg": "#e6f5ff",
        "tree_heading_bg": "#003344", "tree_heading_fg": "#00ccff",
        "tree_select_bg": "#00b8ff", "tree_select_fg": "#000000",
        "detail_bg": "#000000", "detail_fg": "#00ccff",
        "donate_bg": "#e74c3c", "donate_fg": "#ffffff", "donate_active": "#ff6655",
        "label_fg": "#00ccff", "accent": "#00b8ff",
    },
    "Sunset": {
        "bg": "#1a0d1f", "fg": "#ffe0d0", "frame_bg": "#1a0d1f",
        "entry_bg": "#2a152f", "entry_fg": "#ffe0d0",
        "button_bg": "#ff7f50", "button_fg": "#1a0d1f", "button_active": "#ffa07a",
        "tree_bg": "#2a152f", "tree_fg": "#ffe0d0",
        "tree_heading_bg": "#5a2540", "tree_heading_fg": "#ffb07a",
        "tree_select_bg": "#ff7f50", "tree_select_fg": "#1a0d1f",
        "detail_bg": "#0f0615", "detail_fg": "#ffb07a",
        "donate_bg": "#ff3366", "donate_fg": "#ffffff", "donate_active": "#ff6688",
        "label_fg": "#ffb07a", "accent": "#ff7f50",
    },
    "Dark Mode": {
        "bg": "#2b2b2b", "fg": "#e0e0e0", "frame_bg": "#2b2b2b",
        "entry_bg": "#3c3c3c", "entry_fg": "#e0e0e0",
        "button_bg": "#4a4a4a", "button_fg": "#e0e0e0", "button_active": "#5a5a5a",
        "tree_bg": "#3c3c3c", "tree_fg": "#e0e0e0",
        "tree_heading_bg": "#3c3c3c", "tree_heading_fg": "#ffffff",
        "tree_select_bg": "#0078d7", "tree_select_fg": "#ffffff",
        "detail_bg": "#1e1e1e", "detail_fg": "#e0e0e0",
        "donate_bg": "#e74c3c", "donate_fg": "#ffffff", "donate_active": "#ff6655",
        "label_fg": "#e0e0e0", "accent": "#0078d7",
    },
    "Light Classic": {
        "bg": "#f5f5f5", "fg": "#222222", "frame_bg": "#f5f5f5",
        "entry_bg": "#ffffff", "entry_fg": "#222222",
        "button_bg": "#0078d7", "button_fg": "#ffffff", "button_active": "#1a8fe3",
        "tree_bg": "#ffffff", "tree_fg": "#222222",
        "tree_heading_bg": "#e0e0e0", "tree_heading_fg": "#222222",
        "tree_select_bg": "#0078d7", "tree_select_fg": "#ffffff",
        "detail_bg": "#ffffff", "detail_fg": "#222222",
        "donate_bg": "#e74c3c", "donate_fg": "#ffffff", "donate_active": "#ff6655",
        "label_fg": "#222222", "accent": "#0078d7",
    },
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def blend(hex_a: str, hex_b: str, ratio: float = 0.5) -> str:
    a = hex_a.lstrip("#")
    b = hex_b.lstrip("#")
    ra, ga, ba = int(a[0:2], 16), int(a[2:4], 16), int(a[4:6], 16)
    rb, gb, bb = int(b[0:2], 16), int(b[2:4], 16), int(b[4:6], 16)
    r = int(ra * ratio + rb * (1 - ratio))
    g = int(ga * ratio + gb * (1 - ratio))
    bl = int(ba * ratio + bb * (1 - ratio))
    return f"#{r:02x}{g:02x}{bl:02x}"


def port_risk_value(port_number: int) -> int:
    info = PORT_INFO.get(port_number)
    return RISK_ORDER[info["risk"]] if info else 0


def get_local_ip_and_iface():
    iface = ""
    local_ip = ""
    try:
        out = subprocess.check_output(
            ["ip", "-4", "-o", "addr", "show"], text=True
        )
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 4 or parts[1] == "lo":
                continue
            if "inet" in parts:
                idx = parts.index("inet")
                cidr = parts[idx + 1]
                iface = parts[1]
                local_ip = cidr.split("/")[0]
                return local_ip, iface, cidr
    except Exception:
        pass
    return local_ip, iface, ""


def get_local_subnet() -> str:
    _, _, cidr = get_local_ip_and_iface()
    if cidr:
        try:
            net = ipaddress.ip_interface(cidr).network
            return str(net)
        except Exception:
            pass
    return "192.168.1.0/24"


def gather_network_info() -> dict:
    info = {
        "Hostname": "(unknown)",
        "Local IP": "(unknown)",
        "Public IP": "(unavailable)",
        "MAC Address": "(unknown)",
        "Gateway": "(unknown)",
        "DNS Servers": "(unknown)",
    }

    try:
        info["Hostname"] = socket.gethostname() or "(unknown)"
    except Exception:
        pass

    local_ip, iface, cidr = get_local_ip_and_iface()
    if cidr:
        info["Local IP"] = f"{cidr}  ({iface})"

    if iface:
        try:
            out = subprocess.check_output(
                ["ip", "link", "show", iface], text=True
            )
            m = re.search(r"link/ether\s+([0-9a-fA-F:]+)", out)
            if m:
                info["MAC Address"] = m.group(1)
        except Exception:
            pass

    try:
        out = subprocess.check_output(
            ["ip", "route", "show", "default"], text=True
        )
        parts = out.split()
        if "via" in parts:
            info["Gateway"] = parts[parts.index("via") + 1]
    except Exception:
        pass

    try:
        dns = []
        with open("/etc/resolv.conf") as f:
            for line in f:
                if line.startswith("nameserver"):
                    dns.append(line.split()[1])
        if dns:
            info["DNS Servers"] = ", ".join(dns[:4])
    except Exception:
        pass

    try:
        req = urllib.request.urlopen("https://icanhazip.com", timeout=5)
        info["Public IP"] = req.read().decode().strip()
    except Exception:
        info["Public IP"] = "(no internet)"

    return info


# ---------------------------------------------------------------------------
# Application
# ---------------------------------------------------------------------------

class NetworkScannerApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.devices: dict = {}
        self.info_labels: dict = {}
        self.current_theme = "Midnight Blue"
        self._current_segments = []

        self.root.title("Home Network Scanner")
        self.root.geometry("1200x860")
        self.root.minsize(1000, 720)

        self._build_ui()
        self.apply_theme(self.current_theme)
        self._set_welcome_text()
        self.refresh_network_info()

    # ---------------- UI construction ----------------

    def _build_ui(self):
        toolbar = ttk.Frame(self.root, padding=8)
        toolbar.pack(fill="x")

        ttk.Label(toolbar, text="Network:").pack(side="left")
        self.subnet_var = tk.StringVar(value=get_local_subnet())
        ttk.Entry(toolbar, textvariable=self.subnet_var, width=17).pack(
            side="left", padx=(5, 6)
        )

        self.scan_btn = ttk.Button(
            toolbar, text="🔍 Scan LAN (Common)",
            command=self.start_scan
        )
        self.scan_btn.pack(side="left", padx=(0, 4))

        self.full_pc_btn = ttk.Button(
            toolbar, text="💻 Full Port Scan (My PC: 1–65535)",
            command=self.start_full_local_scan
        )
        self.full_pc_btn.pack(side="left", padx=(0, 4))

        self.deep_btn = ttk.Button(
            toolbar, text="🔥 Deep Scan Selected (1–65535)",
            command=self.start_full_selected_scan, state="disabled"
        )
        self.deep_btn.pack(side="left", padx=(0, 8))

        self.status_var = tk.StringVar(value="Ready.")
        ttk.Label(toolbar, textvariable=self.status_var).pack(
            side="left", padx=6
        )

        right = ttk.Frame(toolbar)
        right.pack(side="right")

        ttk.Label(right, text="🎨 Theme:").pack(side="left", padx=(0, 4))
        self.theme_var = tk.StringVar(value=self.current_theme)
        self.theme_combo = ttk.Combobox(
            right, textvariable=self.theme_var,
            values=list(THEMES.keys()),
            state="readonly", width=15
        )
        self.theme_combo.pack(side="left", padx=(0, 10))
        self.theme_combo.bind("<<ComboboxSelected>>", self._on_theme_change)

        ttk.Button(right, text="♥ Donate", style="Donate.TButton",
                   command=self._open_donate).pack(side="left")

        # Progress bar row
        self.progress = ttk.Progressbar(
            self.root, mode="indeterminate", length=200
        )
        self.progress.pack(fill="x", padx=10, pady=(0, 4))

        # Network info panel
        info_frame = ttk.Labelframe(
            self.root, text="🌐 My Network Information", padding=10
        )
        info_frame.pack(fill="x", padx=10, pady=(0, 6))

        fields = ["Hostname", "Local IP", "Public IP",
                  "MAC Address", "Gateway", "DNS Servers"]
        for i, field in enumerate(fields):
            row = i // 2
            col = (i % 2) * 2
            ttk.Label(info_frame, text=f"{field}:",
                      font=("TkDefaultFont", 9, "bold")).grid(
                row=row, column=col, sticky="e", padx=(8, 4), pady=2
            )
            lbl = ttk.Label(info_frame, text="checking…",
                            font=("TkDefaultFont", 9))
            lbl.grid(row=row, column=col + 1, sticky="w",
                     padx=(0, 24), pady=2)
            self.info_labels[field] = lbl

        self.refresh_btn = ttk.Button(info_frame, text="🔄 Refresh",
                                      command=self.refresh_network_info)
        self.refresh_btn.grid(row=0, column=4, rowspan=3, padx=12)

        info_frame.columnconfigure(1, weight=1)
        info_frame.columnconfigure(3, weight=1)

        # Device table
        mid = ttk.Frame(self.root, padding=(10, 0))
        mid.pack(fill="both", expand=True)

        cols = ("ip", "name", "mac", "ports", "risk")
        headers = {"ip": "IP", "name": "Name", "mac": "MAC",
                   "ports": "Open Ports", "risk": "Risk"}
        widths = {"ip": 130, "name": 220, "mac": 170,
                  "ports": 370, "risk": 90}

        self.tree = ttk.Treeview(mid, columns=cols, show="headings", height=9)
        for c in cols:
            self.tree.heading(c, text=headers[c])
            self.tree.column(c, width=widths[c], anchor="w")
        self.tree.pack(fill="both", expand=True, side="left")

        sb = ttk.Scrollbar(mid, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")

        for risk, color in RISK_COLORS.items():
            self.tree.tag_configure(risk, foreground=color)

        self.tree.bind("<<TreeviewSelect>>", self._on_select)

        # Details pane
        bottom = ttk.LabelFrame(
            self.root, text="📖 What this means (plain English)", padding=10
        )
        bottom.pack(fill="both", expand=True, padx=10, pady=10)

        self.details = scrolledtext.ScrolledText(
            bottom, height=16, wrap="word",
            font=("TkDefaultFont", 10), borderwidth=0,
            highlightthickness=0
        )
        self.details.pack(fill="both", expand=True)

    # ---------------- Theme system ----------------

    def _on_theme_change(self, _event=None):
        self.apply_theme(self.theme_var.get())

    def apply_theme(self, name: str):
        t = THEMES[name]
        self.current_theme = name

        style = ttk.Style()
        try:
            style.theme_use("clam")
        except Exception:
            pass

        style.configure(".", background=t["bg"], foreground=t["fg"])
        style.configure("TFrame", background=t["frame_bg"])

        style.configure("TLabelframe", background=t["frame_bg"],
                        foreground=t["label_fg"], bordercolor=t["accent"],
                        relief="solid")
        style.configure("TLabelframe.Label", background=t["frame_bg"],
                        foreground=t["accent"],
                        font=("TkDefaultFont", 10, "bold"))
        style.configure("TLabel", background=t["frame_bg"],
                        foreground=t["label_fg"])

        style.configure("TEntry",
                        fieldbackground=t["entry_bg"],
                        foreground=t["entry_fg"],
                        bordercolor=t["accent"],
                        insertcolor=t["entry_fg"])
        style.map("TEntry",
                  fieldbackground=[("focus", t["entry_bg"])],
                  foreground=[("focus", t["entry_fg"])])

        style.configure("TButton",
                        background=t["button_bg"],
                        foreground=t["button_fg"],
                        bordercolor=t["accent"],
                        focuscolor=t["accent"])
        style.map("TButton",
                  background=[("active", t["button_active"]),
                              ("pressed", t["button_active"])],
                  foreground=[("active", t["button_fg"])])

        style.configure("Donate.TButton",
                        background=t["donate_bg"],
                        foreground=t["donate_fg"],
                        font=("TkDefaultFont", 10, "bold"))
        style.map("Donate.TButton",
                  background=[("active", t["donate_active"]),
                              ("pressed", t["donate_active"])],
                  foreground=[("active", t["donate_fg"])])

        style.configure("TCombobox",
                        fieldbackground=t["entry_bg"],
                        background=t["button_bg"],
                        foreground=t["entry_fg"],
                        arrowcolor=t["label_fg"],
                        bordercolor=t["accent"])
        style.map("TCombobox",
                  fieldbackground=[("readonly", t["entry_bg"])],
                  selectbackground=[("readonly", t["entry_bg"])],
                  selectforeground=[("readonly", t["entry_fg"])])

        style.configure("Treeview",
                        background=t["tree_bg"],
                        foreground=t["tree_fg"],
                        fieldbackground=t["tree_bg"],
                        rowheight=26,
                        bordercolor=t["accent"])
        style.map("Treeview",
                  background=[("selected", t["tree_select_bg"])],
                  foreground=[("selected", t["tree_select_fg"])])

        style.configure("Treeview.Heading",
                        background=t["tree_heading_bg"],
                        foreground=t["tree_heading_fg"],
                        font=("TkDefaultFont", 10, "bold"))
        style.map("Treeview.Heading",
                  background=[("active", t["tree_heading_bg"])])

        style.configure("Vertical.TScrollbar",
                        background=t["button_bg"],
                        troughcolor=t["entry_bg"],
                        bordercolor=t["bg"],
                        arrowcolor=t["fg"])
        style.map("Vertical.TScrollbar",
                  background=[("active", t["button_active"])])

        style.configure("Horizontal.TProgressbar",
                        background=t["accent"],
                        troughcolor=t["entry_bg"],
                        bordercolor=t["bg"])

        self.root.configure(bg=t["bg"])
        self.details.configure(
            bg=t["detail_bg"], fg=t["detail_fg"],
            insertbackground=t["detail_fg"],
            selectbackground=t["tree_select_bg"],
            selectforeground=t["tree_select_fg"],
        )

        self._configure_detail_tags()
        if self._current_segments:
            self._render_details(self._current_segments)

    # ---------------- Status & Details helpers ----------------

    def _set_status(self, msg: str):
        self.root.after(0, lambda: self.status_var.set(msg))

    def _configure_detail_tags(self):
        t = THEMES[self.current_theme]
        muted = blend(t["detail_fg"], t["detail_bg"], 0.55)

        self.details.tag_configure(
            "h1", font=("TkDefaultFont", 12, "bold"), foreground=t["accent"])
        self.details.tag_configure(
            "h2", font=("TkDefaultFont", 10, "bold"), foreground=t["accent"])
        self.details.tag_configure("muted", foreground=muted)
        self.details.tag_configure(
            "label", font=("TkDefaultFont", 10, "bold"),
            foreground=t["detail_fg"])
        for risk in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "OK"):
            self.details.tag_configure(
                risk.lower(),
                foreground=RISK_COLORS[risk],
                font=("TkDefaultFont", 10, "bold"))

    def _render_details(self, segments):
        self._current_segments = segments
        self.details.config(state="normal")
        self.details.delete("1.0", "end")
        for text, tag in segments:
            if tag:
                self.details.insert("end", text, tag)
            else:
                self.details.insert("end", text)
        self.details.config(state="disabled")
        self.details.yview_moveto(0)

    def _set_plain_details(self, text: str):
        self._render_details([(text, None)])

    def _set_busy(self, busy: bool):
        state = "disabled" if busy else "normal"
        self.root.after(0, lambda: self.scan_btn.config(state=state))
        self.root.after(0, lambda: self.full_pc_btn.config(state=state))
        if busy:
            self.root.after(0, lambda: self.deep_btn.config(state="disabled"))
            self.root.after(0, self.progress.start, 12)
        else:
            self.root.after(0, self.progress.stop)
            self.root.after(0, lambda: self.progress.configure(value=0))
            has_sel = bool(self.tree.selection())
            self.root.after(
                0, lambda: self.deep_btn.config(
                    state="normal" if has_sel else "disabled"
                )
            )

    # ---------------- Welcome text ----------------

    def _set_welcome_text(self):
        segs = []

        def add(text, tag=None):
            segs.append((text, tag))

        add("═" * 62 + "\n", "muted")
        add("  Welcome to Home Network Scanner v4\n", "h1")
        add("═" * 62 + "\n\n", "muted")

        add("  What this tool does:\n\n", "label")
        add(
            "    1. 🔍 Scan LAN (Common) — finds devices on your local network\n"
            "       and checks 13 commonly abused ports on each one.\n"
            "    2. 💻 Full Port Scan (My PC: 1–65535) — scans every single\n"
            "       port (1 through 65,535) on your own computer (both\n"
            "       127.0.0.1 and your LAN IP).\n"
            "    3. 🔥 Deep Scan Selected (1–65535) — runs a full 65,535-port\n"
            "       scan against whichever device you have selected.\n\n"
        )

        add("  How to use it:\n", "label")
        add(
            "    • For your own PC: click 💻 Full Port Scan (My PC: 1–65535).\n"
            "      It uses a fast two-stage nmap scan so it finishes in\n"
            "      10–30 seconds instead of hanging on closed ports.\n"
            "    • For your LAN: click 🔍 Scan LAN (Common), then click any\n"
            "      device row to read the plain-English explanation.\n"
            "    • To deep-scan a specific LAN device on all 65,535 ports:\n"
            "      select it in the table and click 🔥 Deep Scan Selected.\n\n"
        )

        add("  In-depth explanations:\n", "label")
        add(
            "    Every open port is explained in four sections: What it is,\n"
            "    Why it's risky, What could go wrong, and How to fix it.\n"
            "    Ports not in our known list still get guidance on how to\n"
            "    identify the owning process (e.g. 'sudo lsof -i :PORT').\n\n"
        )

        add("─" * 62 + "\n", "muted")
        add(
            "  💡 Tip: use the 🎨 Theme picker (top right) for a different look.\n"
            "  💗 Enjoying the tool? The ♥ Donate button supports development.\n"
        )

        self._render_details(segs)

    # ---------------- Donate ----------------

    def _open_donate(self):
        try:
            webbrowser.open(DONATE_URL)
        except Exception:
            messagebox.showinfo(
                "Support development",
                f"Could not open your browser.\n\nPlease visit:\n{DONATE_URL}"
            )

    # ---------------- Network info panel ----------------

    def refresh_network_info(self):
        for lbl in self.info_labels.values():
            lbl.config(text="checking…")
        threading.Thread(target=self._fetch_network_info, daemon=True).start()

    def _fetch_network_info(self):
        info = gather_network_info()
        self.root.after(0, lambda: self._display_network_info(info))

    def _display_network_info(self, info: dict):
        for field, lbl in self.info_labels.items():
            lbl.config(text=info.get(field, "(unknown)"))

    # ---------------- LAN common scan ----------------

    def start_scan(self):
        subnet = self.subnet_var.get().strip()
        if not subnet:
            messagebox.showerror("Error",
                                 "Please enter a network (e.g. 192.168.1.0/24).")
            return

        self._set_busy(True)
        self.tree.delete(*self.tree.get_children())
        self.devices = {}
        self._set_plain_details(
            "Scanning LAN on common ports… results will appear as devices "
            "are found.\nThis usually takes 20–60 seconds depending on "
            "network size."
        )
        self._set_status("Scanning network…")

        threading.Thread(target=self._run_scan,
                         args=(subnet,), daemon=True).start()

    def _run_scan(self, subnet: str):
        try:
            self._set_status(f"Discovering live devices on {subnet}…")
            hosts = self._discover(subnet)

            if not hosts:
                self._set_status(
                    "No devices responded. Try a different range or check "
                    "whether ICMP/ping is blocked."
                )
                return

            self._set_status(
                f"Found {len(hosts)} device(s). Scanning common ports on each…"
            )

            with ThreadPoolExecutor(max_workers=8) as ex:
                futures = {ex.submit(self._scan_ports, h["ip"]): h
                           for h in hosts}
                for fut in as_completed(futures):
                    host = futures[fut]
                    try:
                        host["ports"] = fut.result()
                    except Exception:
                        host["ports"] = []
                    self.root.after(0, lambda h=host: self._add_device(h))

            self._set_status(f"LAN scan complete. {len(hosts)} device(s) found.")

        except FileNotFoundError:
            self._set_status("nmap is not installed.")
            self.root.after(0, lambda: messagebox.showerror(
                "Missing tool",
                "nmap is not installed.\nInstall with: sudo apt install nmap"
            ))
        except Exception as e:
            self._set_status(f"Scan error: {e}")
            self.root.after(0, lambda err=str(e): messagebox.showerror(
                "Scan error", err
            ))
        finally:
            self._set_busy(False)

    # ---------------- Full 1–65535 port scans ----------------

    def start_full_local_scan(self):
        """Scan every single port (1–65535) on this computer."""
        local_ip, iface, _ = get_local_ip_and_iface()
        targets = ["127.0.0.1"]
        if local_ip and local_ip not in targets:
            targets.append(local_ip)

        self._set_busy(True)
        self.tree.delete(*self.tree.get_children())
        self.devices = {}
        self._set_plain_details(
            "Full port scan starting for THIS COMPUTER (all 65,535 ports)…\n\n"
            f"Targets: {', '.join(targets)}\n"
            "Stage 1: sweeping ports 1–65535 (fast).\n"
            "Stage 2: identifying software on any open ports.\n\n"
            "This usually takes 10–30 seconds on localhost/LAN."
        )
        self._set_status("Full scan on My PC (1–65535)…")

        threading.Thread(
            target=self._run_full_scan,
            args=(targets, "My Computer (127.0.0.1 + local IP)", True),
            daemon=True
        ).start()

    def start_full_selected_scan(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("Select a device",
                                "Select a device in the table first.")
            return
        host = self.devices.get(sel[0])
        if not host:
            return
        target_ip = host["ip"]

        self._set_busy(True)
        self._set_plain_details(
            f"Full port scan starting for {target_ip} (all 65,535 ports)…\n\n"
            "Stage 1: sweeping ports 1–65535.\n"
            "Stage 2: identifying software on open ports.\n\n"
            "Note: On a remote device this can take 15–90 seconds depending "
            "on network speed and filtering."
        )
        self._set_status(f"Full scan on {target_ip} (1–65535)…")

        threading.Thread(
            target=self._run_full_scan,
            args=([target_ip], host["hostname"] or host["vendor"] or target_ip, False),
            daemon=True
        ).start()

    def _run_full_scan(self, targets, display_name, is_local_pc):
        try:
            self._set_status("Stage 1/2: Sweeping all 65,535 ports…")
            ports_by_target = self._full_port_scan_targets(targets)

            if not ports_by_target:
                self._set_status("Full scan finished: no open ports found.")
                self.root.after(0, lambda: self._set_plain_details(
                    "Full port scan completed across all 65,535 ports on "
                    f"{', '.join(targets)}.\n\n"
                    "No open TCP ports were found.\n\n"
                    "What this means:\n"
                    "    No process on your computer is listening on any "
                    "TCP port 1–65535, or the local firewall is dropping "
                    "incoming connections to all ports. That's actually a "
                    "very clean result for a host firewall."
                ))
                return

            # Merge results if scanning both 127.0.0.1 and local_ip
            merged_ports = {}
            for tgt, plist in ports_by_target.items():
                for p in plist:
                    merged_ports[p["port"]] = p

            all_open = sorted(
                merged_ports.values(),
                key=lambda p: port_risk_value(p["port"]),
                reverse=True
            )

            self._set_status(
                f"Stage 2/2: Identifying software on {len(all_open)} open port(s)…"
            )

            # Stage 2: version detection on discovered open ports only
            if all_open:
                port_nums = ",".join(str(p["port"]) for p in all_open)
                if len(port_nums) < 4000:  # avoid huge command lines
                    enriched = self._enrich_services(targets, port_nums)
                    if enriched:
                        by_num = {p["port"]: p for p in enriched}
                        for p in all_open:
                            if p["port"] in by_num:
                                e = by_num[p["port"]]
                                if e["product"]:
                                    p["product"] = e["product"]
                                    p["version"] = e["version"]
                                if e["service"] and e["service"] != "?":
                                    p["service"] = e["service"]

            host_obj = {
                "ip": "127.0.0.1 + " + targets[-1] if is_local_pc and len(targets) > 1 else targets[0],
                "hostname": "My Computer (Full 1–65535 scan)" if is_local_pc else display_name,
                "mac": "(local host)" if is_local_pc else "(LAN device)",
                "vendor": "This Computer" if is_local_pc else "",
                "ports": all_open,
            }

            self.root.after(0, lambda: self._add_device(host_obj))
            self.root.after(0, lambda: self._select_first_device())
            self._set_status(
                f"Full scan complete: {len(all_open)} open port(s) found."
            )

        except FileNotFoundError:
            self._set_status("nmap is not installed.")
            self.root.after(0, lambda: messagebox.showerror(
                "Missing tool",
                "nmap is not installed.\nInstall with: sudo apt install nmap"
            ))
        except subprocess.TimeoutExpired:
            self._set_status("Full scan timed out.")
            self.root.after(0, lambda: messagebox.showerror(
                "Timeout",
                "The full port scan timed out. Try scanning 127.0.0.1 alone "
                "or check firewall rules."
            ))
        except Exception as e:
            self._set_status(f"Full scan error: {e}")
            self.root.after(0, lambda err=str(e): messagebox.showerror(
                "Full scan error", err
            ))
        finally:
            self._set_busy(False)

    def _full_port_scan_targets(self, targets):
        """Stage 1: fast sweep of every port 1–65535 using nmap."""
        is_root = (os.geteuid() == 0)
        scan_type = "-sS" if is_root else "-sT"

        cmd = [
            "nmap", scan_type, "-Pn", "-p", ALL_PORTS,
            "-T4", "--min-rate", "4000", "--max-retries", "1",
            "--open", "-oX", "-",
        ] + list(targets)

        try:
            res = subprocess.run(cmd, capture_output=True, text=True,
                                 timeout=420)
        except subprocess.TimeoutExpired:
            return {}

        results = {}
        try:
            root = ET.fromstring(res.stdout)
        except ET.ParseError:
            return results

        for h in root.findall("host"):
            ip = ""
            for addr in h.findall("address"):
                if addr.get("addrtype") == "ipv4":
                    ip = addr.get("addr")
                    break
            if not ip:
                continue

            plist = []
            for port in h.findall("ports/port"):
                state = port.find("state")
                if state is None or state.get("state") != "open":
                    continue
                svc = port.find("service")
                plist.append({
                    "port": int(port.get("portid")),
                    "service": svc.get("name", "?") if svc is not None else "?",
                    "product": svc.get("product", "") if svc is not None else "",
                    "version": svc.get("version", "") if svc is not None else "",
                })
            results[ip] = plist

        return results

    def _enrich_services(self, targets, port_csv):
        """Stage 2: run -sV only on the discovered open ports."""
        cmd = [
            "nmap", "-sT", "-Pn", "-sV", "--version-light",
            "-p", port_csv, "-T4", "--max-retries", "1",
            "--open", "-oX", "-",
        ] + list(targets)

        try:
            res = subprocess.run(cmd, capture_output=True, text=True,
                                 timeout=180)
        except subprocess.TimeoutExpired:
            return []

        ports = []
        try:
            root = ET.fromstring(res.stdout)
        except ET.ParseError:
            return ports

        for h in root.findall("host"):
            for port in h.findall("ports/port"):
                state = port.find("state")
                if state is None or state.get("state") != "open":
                    continue
                svc = port.find("service")
                ports.append({
                    "port": int(port.get("portid")),
                    "service": svc.get("name", "?") if svc is not None else "?",
                    "product": svc.get("product", "") if svc is not None else "",
                    "version": svc.get("version", "") if svc is not None else "",
                })
        return ports

    def _select_first_device(self):
        children = self.tree.get_children()
        if children:
            first = children[0]
            self.tree.selection_set(first)
            self.tree.focus(first)
            host = self.devices.get(first)
            if host:
                self._show_details(host)

    # ---------------- nmap LAN common helpers ----------------

    def _discover(self, subnet: str):
        cmd = ["nmap", "-sn", "-T4", "--max-retries", "1",
               "-oX", "-", subnet]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=300)

        hosts = []
        try:
            root = ET.fromstring(res.stdout)
        except ET.ParseError:
            return hosts

        for h in root.findall("host"):
            status = h.find("status")
            if status is None or status.get("state") != "up":
                continue

            ip = mac = vendor = hostname = ""
            for addr in h.findall("address"):
                t = addr.get("addrtype")
                if t == "ipv4":
                    ip = addr.get("addr")
                elif t == "mac":
                    mac = addr.get("addr")
                    vendor = addr.get("vendor", "")

            hn = h.find("hostnames/hostname")
            if hn is not None:
                hostname = hn.get("name", "")

            if ip:
                hosts.append({
                    "ip": ip, "mac": mac, "vendor": vendor,
                    "hostname": hostname, "ports": []
                })
        return hosts

    def _scan_ports(self, ip: str):
        cmd = [
            "nmap", "-sT", "-sV", "--version-light", "-T4",
            "--max-retries", "1", "-p", COMMON_PORTS,
            "--open", "-oX", "-", ip
        ]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True,
                                 timeout=180)
        except subprocess.TimeoutExpired:
            return []

        ports = []
        try:
            root = ET.fromstring(res.stdout)
        except ET.ParseError:
            return ports

        for port in root.findall("host/ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = port.find("service")
            ports.append({
                "port": int(port.get("portid")),
                "service": svc.get("name", "?") if svc is not None else "?",
                "product": svc.get("product", "") if svc is not None else "",
                "version": svc.get("version", "") if svc is not None else "",
            })
        return ports

    # ---------------- Device table ----------------

    def _add_device(self, host: dict):
        if len(host["ports"]) > 12:
            shown = ", ".join(str(p["port"]) for p in host["ports"][:12])
            port_list = f"{shown}, … (+{len(host['ports']) - 12} more)"
        else:
            port_list = ", ".join(
                str(p["port"]) for p in host["ports"]
            ) or "(none open)"

        risk = self._assess_risk(host["ports"])
        name = host["hostname"] or host["vendor"] or "(unknown)"

        iid = self.tree.insert(
            "", "end",
            values=(host["ip"], name, host["mac"] or "(no MAC)",
                    port_list, risk),
            tags=(risk,),
        )
        self.devices[iid] = host

    def _assess_risk(self, ports) -> str:
        worst = "OK"
        for p in ports:
            info = PORT_INFO.get(p["port"])
            if info and RISK_ORDER[info["risk"]] > RISK_ORDER[worst]:
                worst = info["risk"]
        return worst

    # ---------------- Detail view ----------------

    def _on_select(self, _event):
        sel = self.tree.selection()
        if not sel:
            self.root.after(0, lambda: self.deep_btn.config(state="disabled"))
            return
        self.root.after(0, lambda: self.deep_btn.config(state="normal"))
        host = self.devices.get(sel[0])
        if host:
            self._show_details(host)

    def _show_details(self, host: dict):
        segs = []

        def add(text, tag=None):
            segs.append((text, tag))

        add("═" * 62 + "\n", "muted")
        add(f"  DEVICE: {host['ip']}\n", "h1")
        add("═" * 62 + "\n\n", "muted")

        add("  Hostname:     ", "label")
        add(f"{host['hostname'] or '(not available)'}\n")
        add("  MAC Address:  ", "label")
        if host["mac"]:
            extra = f"  ({host['vendor']})" if host["vendor"] else ""
            add(f"{host['mac']}{extra}\n")
        else:
            add("(not available)\n")
        add("\n")

        risk = self._assess_risk(host["ports"])
        add("─" * 62 + "\n", "muted")
        add("  OVERALL RISK: ", "h2")
        add(risk + "\n", risk.lower())
        add("─" * 62 + "\n\n", "muted")
        add("  " + RISK_MEANINGS[risk] + "\n\n")

        if not host["ports"]:
            add("─" * 62 + "\n", "muted")
            add("  FINDINGS — no open ports found\n", "h2")
            add("─" * 62 + "\n\n", "muted")
            add(
                "  No TCP ports were found open on this device during the scan.\n\n"
                "  What this means:\n"
                "    The device is not exposing any listening services on the "
                "ports checked, or a firewall is blocking access.\n\n"
                "  What this doesn't mean:\n"
                "    This doesn't guarantee the device is perfectly secure — "
                "weak passwords, outdated firmware, or UDP services could "
                "still be issues.\n\n"
            )
        else:
            add("─" * 62 + "\n", "muted")
            add(f"  FINDINGS — {len(host['ports'])} open port"
                f"{'s' if len(host['ports']) != 1 else ''}\n", "h2")
            add("─" * 62 + "\n\n", "muted")

            sorted_ports = sorted(
                host["ports"],
                key=lambda p: port_risk_value(p["port"]),
                reverse=True,
            )

            for p in sorted_ports:
                info = PORT_INFO.get(p["port"])

                if info:
                    add(f"  ▸ Port {p['port']} · {info['name']} · ", "h2")
                    add(info["risk"] + "\n", info["risk"].lower())

                    if p["product"]:
                        add(f"    Software: {p['product']} "
                            f"{p['version']}\n\n".rstrip() + "\n", "muted")
                    else:
                        add("\n")

                    add("    What it is:\n", "label")
                    add(f"      {info['what']}\n\n")

                    add("    Why it's risky:\n", "label")
                    add(f"      {info['why']}\n\n")

                    add("    How to fix it:\n", "label")
                    add(f"      {info['fix']}\n\n")
                else:
                    add(f"  ▸ Port {p['port']} · {p['service']} · ", "h2")
                    add("UNKNOWN / OTHER\n\n", "low")
                    svc_line = (
                        f"    Detected service: {p['product']} {p['version']}\n"
                        if p["product"] else ""
                    )
                    add(
                        "    What it is:\n"
                        f"      An open TCP port not in our standard risk list. "
                        f"nmap labeled it '{p['service']}'.\n"
                        f"{svc_line}\n"
                        "    Why it matters:\n"
                        "      Any open port is a potential entry point if the "
                        "software listening on it is outdated or misconfigured. "
                        "Ephemeral ports (usually above 32768) are often used "
                        "by outgoing connections or local apps.\n\n"
                        "    How to identify and fix it on this computer:\n"
                        f"      Run: sudo ss -tulpn | grep :{p['port']}\n"
                        f"      Or:  sudo lsof -i :{p['port']}\n"
                        "      That shows the exact process name and PID. If "
                        "you don't need it, stop the service; if you do need "
                        "it, bind it to 127.0.0.1 or block it with ufw.\n\n"
                    )

                add("─" * 62 + "\n\n", "muted")

        if self._looks_like_router(host):
            segs.extend(self._router_check_segments(host))

        self._render_details(segs)

    # ---------------- Router heuristics ----------------

    def _looks_like_router(self, host: dict) -> bool:
        if host["ip"].split(".")[-1] in ("1", "254"):
            return True
        ports = {p["port"] for p in host["ports"]}
        return bool(ports & {80, 443, 8080, 8443})

    def _router_check_segments(self, host: dict):
        segs = []
        nums = {p["port"] for p in host["ports"]}

        def add(text, tag=None):
            segs.append((text, tag))

        add("═" * 62 + "\n", "muted")
        add("  ROUTER / GATEWAY — EXTRA CHECKS\n", "h1")
        add("═" * 62 + "\n\n", "muted")

        add(
            "  This device looks like your router or gateway — the box that "
            "connects your home network to the internet. Routers are the "
            "most important device to secure because compromise here affects "
            "every other device on your network.\n\n"
        )

        serious = nums & {21, 23, 53, 80, 1900, 2323, 3389}
        if not serious:
            add(
                "  ✓ No obvious misconfigurations were found on the ports "
                "we checked.\n\n", "ok"
            )
        else:
            add("  Issues found:\n\n")

            if 23 in nums:
                add("  ✗ Telnet is enabled\n", "critical")
                add(
                    "      Telnet gives remote command-line access with NO "
                    "encryption. Anyone on your Wi-Fi can capture your "
                    "router password in seconds. Disable Telnet under "
                    "Administration → Remote Management.\n\n"
                )
            if 2323 in nums:
                add("  ✗ Alternate Telnet is enabled (port 2323)\n",
                    "critical")
                add(
                    "      Same plain-text risk as Telnet. Turn it off in "
                    "the router settings.\n\n"
                )
            if 21 in nums:
                add("  ✗ FTP is enabled\n", "high")
                add(
                    "      FTP sends credentials in plain text. Turn it off "
                    "in the router settings.\n\n"
                )
            if 80 in nums and 443 not in nums:
                add("  ✗ Admin page is HTTP-only (no HTTPS)\n", "medium")
                add(
                    "      Enable HTTPS in Administration → Security so "
                    "your router password isn't sent in plain text.\n\n"
                )
            if 1900 in nums:
                add("  ! UPnP is enabled\n", "medium")
                add(
                    "      Any app or malware on your network can open "
                    "firewall ports automatically. Turn UPnP off in "
                    "Advanced → NAT / UPnP.\n\n"
                )
            if 53 in nums:
                add("  ! DNS server is exposed\n", "medium")
                add(
                    "      If you didn't set up Pi-hole or a local DNS "
                    "server intentionally, disable the DNS server.\n\n"
                )
            if 3389 in nums:
                add("  ✗ RDP is exposed on the router\n", "high")
                add(
                    "      Unusual and very risky — turn it off immediately.\n\n"
                )

        add("─" * 62 + "\n", "muted")
        add("  MANUAL CHECKS — things a port scan can't see\n", "h2")
        add("─" * 62 + "\n\n", "muted")
        add(
            "  ▸ Change the default admin password\n"
            "  ▸ Update the router's firmware\n"
            "  ▸ Use WPA2 or WPA3 for Wi-Fi (never WEP or WPA)\n"
            "  ▸ Disable WPS if it's on\n"
            "  ▸ Turn off 'remote administration' if you don't use it\n"
            "  ▸ Check port forwarding rules for old/unused entries\n"
            "  ▸ Disable unused services (file-sharing, media server, etc.)\n"
        )

        return segs


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    root = tk.Tk()
    NetworkScannerApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()