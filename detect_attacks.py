#!/usr/bin/env python3
"""
Cloud Attack Detection and Auto-Response Script
Simulates attack detection from logs and blocks suspicious IP addresses.
"""

import re
import json
import time
from datetime import datetime

# Simulated log entries (in production, these would come from Wazuh/AWS logs)
SAMPLE_LOGS = [
    {
        "timestamp": "2026-12-27T10:15:30Z",
        "source_ip": "203.0.113.45",
        "destination": "web-server-1",
        "event": "Brute force SSH attempt",
        "details": "Failed login attempts from 203.0.113.45"
    },
    {
        "timestamp": "2026-12-27T10:15:35Z",
        "source_ip": "198.51.100.22",
        "destination": "database-server",
        "event": "SQL injection attempt",
        "details": "Suspicious query from 198.51.100.22"
    },
    {
        "timestamp": "2026-12-27T10:15:40Z",
        "source_ip": "192.0.2.100",
        "destination": "api-endpoint",
        "event": "Port scan detected",
        "details": "Multiple port scans from 192.0.2.100"
    }
]

# Known malicious/IPS to block (in production, this would be dynamically generated)
BLOCKED_IPS_FILE = "blocked_ips.json"


def parse_log_entry(log_entry):
    """Parse a log entry to extract relevant information."""
    return {
        "timestamp": log_entry.get("timestamp", ""),
        "source_ip": log_entry.get("source_ip", ""),
        "event": log_entry.get("event", ""),
        "details": log_entry.get("details", "")
    }


def detect_attack_patterns(parsed_log):
    """Detect attack patterns from parsed log entries."""
    alerts = []
    
    # Pattern 1: Brute force detection
    brute_force_keywords = ["brute force", "failed login", "ssh"]
    if any(keyword in parsed_log["event"].lower() for keyword in brute_force_keywords):
        alerts.append({
            "type": "brute_force",
            "source_ip": parsed_log["source_ip"],
            "severity": "high",
            "message": f"Brute force attack detected from {parsed_log['source_ip']}"
        })
    
    # Pattern 2: SQL injection detection
    sql_keywords = ["sql injection", "sqlmap", "inject"]
    if any(keyword in parsed_log["details"].lower() for keyword in sql_keywords):
        alerts.append({
            "type": "sql_injection",
            "source_ip": parsed_log["source_ip"],
            "severity": "critical",
            "message": f"SQL injection attempt detected from {parsed_log['source_ip']}"
        })
    
    # Pattern 3: Port scan detection
    scan_keywords = ["port scan", "scanning", "probe"]
    if any(keyword in parsed_log["event"].lower() for keyword in scan_keywords):
        alerts.append({
            "type": "port_scan",
            "source_ip": parsed_log["source_ip"],
            "severity": "medium",
            "message": f"Port scan detected from {parsed_log['source_ip']}"
        })
    
    return alerts


def block_ip(source_ip, reason):
    """Simulate blocking an IP address."""
    print(f"[ACTION] Blocking IP: {source_ip}")
    print(f"[REASON]: {reason}")
    
    # In a real implementation, this would:
    # 1. Update firewall rules (AWS Security Groups, Wazuh response)
    # 2. Add to blocklist
    # 3. Notify security team
    # 4. Log the action
    
    # For demonstration, we'll just record it
    try:
        with open(BLOCKED_IPS_FILE, "r") as f:
            blocked = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        blocked = []
    
    # Check if already blocked
    if source_ip not in blocked:
        blocked.append(source_ip)
        with open(BLOCKED_IPS_FILE, "w") as f:
            json.dump(blocked, f, indent=2)
        print(f"[SUCCESS] IP {source_ip} added to blocked list")
    else:
        print(f"[INFO] IP {source_ip} is already blocked")


def process_logs(logs):
    """Process a list of log entries and respond to alerts."""
    print(f"\n{'='*60}")
    print(f"Processing {len(logs)} log entries...")
    print(f"{'='*60}\n")
    
    all_alerts = []
    
    for log_entry in logs:
        parsed = parse_log_entry(log_entry)
        alerts = detect_attack_patterns(parsed)
        all_alerts.extend(alerts)
        
        if alerts:
            print(f"[ALERT] {parsed['event']}")
            print(f"   Source IP: {parsed['source_ip']}")
            print(f"   Details: {parsed['details']}")
            
            # Auto-response: block the IP
            for alert in alerts:
                block_ip(alert["source_ip"], alert["message"])
        else:
            print(f"[OK] Normal traffic: {parsed['event']}")
    
    print(f"\n{'='*60}")
    print(f"Summary: {len(all_alerts)} alerts generated")
    print(f"IPs blocked: {len(set([a['source_ip'] for a in all_alerts]))}")
    print(f"{'='*60}\n")
    
    return all_alerts


if __name__ == "__main__":
    print("="*60)
    print("Cloud Attack Detection and Auto-Response System")
    print("="*60)
    print(f"Started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
    
    # Process sample logs
    alerts = process_logs(SAMPLE_LOGS)
    
    print("\n" + "="*60)
    print("Detection complete.")
    print("Check 'blocked_ips.json' for blocked IPs.")
    print("="*60)
