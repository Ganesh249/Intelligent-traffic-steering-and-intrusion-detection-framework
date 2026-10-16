"""Typical example flows (one per traffic profile) used by the dashboard's Flow Analyzer and by tests."""
from __future__ import annotations


def _flow(protocol, dst_port, duration, fwd_pkts, bwd_pkts, fwd_bytes, bwd_bytes,
          syn_ratio, dns_qname_len, failed_ratio, src_flow_count, distinct_ports):
    return {
        "protocol": protocol, "dst_port": dst_port, "duration": duration,
        "fwd_pkts": fwd_pkts, "bwd_pkts": bwd_pkts, "fwd_bytes": fwd_bytes, "bwd_bytes": bwd_bytes,
        "syn_ratio": syn_ratio, "dns_qname_len": dns_qname_len, "failed_ratio": failed_ratio,
        "src_flow_count": src_flow_count, "distinct_ports": distinct_ports,
    }


PRESETS = [
    {"name": "benign_web", "label": "Normal web browsing", "expected": "benign",
     "flow": _flow("TCP", 443, 0.8, 9, 15, 4200, 14000, 0.11, 0, 0.02, 3, 1)},
    {"name": "benign_dns", "label": "Normal DNS lookup", "expected": "benign",
     "flow": _flow("UDP", 53, 0.05, 1, 1, 74, 150, 0.0, 22, 0.01, 6, 1)},
    {"name": "benign_ssh", "label": "Normal SSH session", "expected": "benign",
     "flow": _flow("TCP", 22, 12.0, 40, 38, 5200, 6100, 0.03, 0, 0.02, 2, 1)},
    {"name": "syn_flood", "label": "SYN flood", "expected": "syn_flood",
     "flow": _flow("TCP", 443, 0.9, 320, 3, 19200, 180, 0.96, 0, 0.62, 6, 1)},
    {"name": "port_scan", "label": "Port scan", "expected": "port_scan",
     "flow": _flow("TCP", 3306, 0.01, 1, 1, 52, 40, 0.95, 0, 0.80, 190, 130)},
    {"name": "dns_tunnel", "label": "DNS tunnelling", "expected": "dns_tunnel",
     "flow": _flow("UDP", 53, 0.4, 4, 4, 760, 1200, 0.0, 98, 0.06, 38, 1)},
    {"name": "dns_flood", "label": "DNS amplification flood", "expected": "dns_flood",
     "flow": _flow("UDP", 53, 1.5, 160, 170, 11200, 153000, 0.0, 30, 0.08, 9, 1)},
    {"name": "web_attack", "label": "Web login brute force", "expected": "web_attack",
     "flow": _flow("TCP", 443, 0.7, 48, 42, 25000, 12600, 0.03, 0, 0.60, 55, 1)},
    {"name": "ssh_bruteforce", "label": "SSH brute force", "expected": "ssh_bruteforce",
     "flow": _flow("TCP", 22, 2.2, 22, 20, 2400, 2200, 0.05, 0, 0.80, 65, 1)},
]
