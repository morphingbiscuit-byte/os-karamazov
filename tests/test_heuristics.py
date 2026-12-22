import json
import math
import os
from pathlib import Path
import socket
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent
HEURISTICS_DIR = REPO_ROOT / "daemon" / "karamazov-heuristics"
ML_DIR = REPO_ROOT / "daemon" / "karamazov-ml"
for p in (HEURISTICS_DIR, ML_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from detectors import (  # noqa: E402
    Finding,
    HeuristicDetectors,
    sanitize_telemetry_text,
    shannon_entropy,
)
from engine import (  # noqa: E402
    DualEveReader,
    HeuristicEngine,
    RotatingJsonFileTailer,
    TelemetryDB,
)
from responder import (  # noqa: E402
    MAX_SYSLOG_UDP_BYTES,
    GraduatedResponder,
    default_syslog_sender,
    format_rfc5424_syslog,
)

# Zones are user-defined now; these tests describe a site with one enforce zone.
TEST_ZONE_MODES = {"LAB": "enforce", "SERVERS": "monitor", "DMZ": "monitor", "SOC": "monitor", "WAN": "monitor"}
from train_karamazov_ml import (  # noqa: E402
    build_factory_default,
    load_and_verify_karamazovml,
    score_iforest,
)


class TestHeuristicDetectors(unittest.TestCase):
    def test_sanitize_telemetry_text_strips_xss_and_controls(self) -> None:
        xss_a = "<script>alert(1)</script>\x00\x1f"
        xss_b = '"><img src=x onerror=alert(1)>\\test'
        clean_a = sanitize_telemetry_text(xss_a)
        clean_b = sanitize_telemetry_text(xss_b)

        for val in (clean_a, clean_b):
            self.assertNotIn("<", val)
            self.assertNotIn(">", val)
            self.assertNotIn('"', val)
            self.assertNotIn("'", val)
            self.assertNotIn("\\", val)
            self.assertNotIn("\x00", val)
            self.assertNotIn("\x1f", val)
            self.assertNotIn("<script", val.lower())
            self.assertNotIn("onerror=", val.lower())

        benign = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        self.assertEqual(sanitize_telemetry_text(benign), benign)
        self.assertGreater(shannon_entropy("xk9q2m7p4z8v1w3r"), 3.8)
        self.assertEqual(shannon_entropy(""), 0.0)

    def test_detector_01_c2_beacon_positive_and_negative(self) -> None:
        det = HeuristicDetectors()
        beacon_findings = []
        for i in range(12):
            ev = {
                "ts": 1000.0 + i * 300.0 + (0.05 if i % 2 else -0.05),
                "event_type": "flow",
                "src_ip": "172.16.20.11",
                "dst_ip": "203.0.113.45",
                "dst_port": 443,
                "proto": "TCP",
                "vlan_zone": "LAB",
                "bytes_out": 128 + (i % 3),
            }
            beacon_findings.extend(det.process_event(ev))

        hits = [f for f in beacon_findings if f.detector == "c2_beacon"]
        self.assertTrue(hits, "Expected c2_beacon finding for callbacks every five minutes")
        self.assertEqual(hits[-1].mitre_id, "T1071")
        self.assertTrue(75 <= hits[-1].score <= 90)

        # Negative: irregular human browsing intervals and sizes
        det_neg = HeuristicDetectors()
        neg_findings = []
        offsets = [0, 1.2, 4.8, 19.5, 21.0, 48.2, 49.0, 82.5, 95.1, 140.0, 141.5, 190.0]
        sizes = [120, 4500, 310, 9800, 64, 2200, 15000, 440, 820, 6100, 90, 3300]
        for off, sz in zip(offsets, sizes):
            ev = {
                "ts": 2000.0 + off,
                "event_type": "flow",
                "src_ip": "172.16.20.12",
                "dst_ip": "198.51.100.20",
                "dst_port": 443,
                "proto": "TCP",
                "vlan_zone": "LAB",
                "bytes_out": sz,
            }
            neg_findings.extend(det_neg.process_event(ev))
        self.assertFalse([f for f in neg_findings if f.detector == "c2_beacon"])

    def test_detector_02_dga_and_dns_tunnel_positive_and_negative(self) -> None:
        det = HeuristicDetectors()

        # High-entropy DGA domain
        dga_ev = {
            "ts": 1000.0,
            "event_type": "dns",
            "src_ip": "172.16.20.15",
            "dst_ip": "198.51.100.53",
            "dst_port": 53,
            "proto": "UDP",
            "vlan_zone": "LAB",
            "dns_query": "x9k2m7p4z8v1q3w6r5t0b.evil-c2.example",
            "dns_rrtype": "A",
            "dns_rcode": "NOERROR",
        }
        # One odd name is what content networks use as well, so it says nothing by itself.
        self.assertFalse([f for f in det.process_event(dga_ev) if f.detector == "dga_dns_tunnel"])
        dga_hits = []
        for i, name in enumerate(("x9k2m7p4z8v1q3w6r5t0b", "q7z1x8c3v9b2n4m6k5j0h", "w2r8t4y1p9s6d3f7g5h0k",
                                  "z5x9c1v7b3n8m2q6w4r0t")):
            ev = {**dga_ev, "ts": 1000.5 + i / 10, "dns_query": f"{name}.example", "dns_rcode": "NXDOMAIN"}
            dga_hits += [f for f in det.process_event(ev) if f.detector == "dga_dns_tunnel"]
        self.assertTrue(dga_hits)
        self.assertTrue(65 <= dga_hits[0].score <= 90)

        # >50-char DNS tunneling subdomain
        tun_ev = {
            "ts": 1001.0,
            "event_type": "dns",
            "src_ip": "172.16.20.16",
            "dst_ip": "198.51.100.53",
            "dst_port": 53,
            "proto": "UDP",
            "vlan_zone": "LAB",
            "dns_query": ("a1b2c3d4e5" * 6) + ".tunnel.example",
            "dns_rrtype": "TXT",
            "dns_rcode": "NOERROR",
        }
        tun_hits = [
            f for i in range(12)
            for f in det.process_event({**tun_ev, "ts": 1001.0 + i, "dns_query": f"{i:02d}" + tun_ev["dns_query"]})
            if f.detector == "dga_dns_tunnel"]
        self.assertTrue(tun_hits)
        self.assertEqual(tun_hits[0].mitre_id, "T1071.004")

        # NXDOMAIN burst (> 25 in 60s)
        nx_hits = []
        for i in range(27):
            nx_hits.extend(
                det.process_event(
                    {
                        "ts": 1100.0 + i * 0.5,
                        "event_type": "dns",
                        "src_ip": "172.16.20.17",
                        "dst_ip": "198.51.100.53",
                        "dst_port": 53,
                        "proto": "UDP",
                        "vlan_zone": "LAB",
                        "dns_query": f"host{i}.example.org",
                        "dns_rrtype": "A",
                        "dns_rcode": "NXDOMAIN",
                    }
                )
            )
        self.assertTrue([f for f in nx_hits if f.detector == "dga_dns_tunnel"])

        # TXT/NULL burst (> 15 in 60s to single apex)
        txt_hits = []
        for i in range(17):
            txt_hits.extend(
                det.process_event(
                    {
                        "ts": 1200.0 + i * 0.5,
                        "event_type": "dns",
                        "src_ip": "172.16.20.18",
                        "dst_ip": "198.51.100.53",
                        "dst_port": 53,
                        "proto": "UDP",
                        "vlan_zone": "LAB",
                        "dns_query": f"chunk{i}.exfil.example",
                        "dns_rrtype": "TXT",
                        "dns_rcode": "NOERROR",
                    }
                )
            )
        self.assertTrue([f for f in txt_hits if f.detector == "dga_dns_tunnel"])

        # Negative: benign short domains
        benign_ev = {
            "ts": 1300.0,
            "event_type": "dns",
            "src_ip": "172.16.20.19",
            "dst_ip": "198.51.100.53",
            "dst_port": 53,
            "proto": "UDP",
            "vlan_zone": "LAB",
            "dns_query": "cdn.static.example.com",
            "dns_rrtype": "A",
            "dns_rcode": "NOERROR",
        }
        self.assertFalse(
            [f for f in det.process_event(benign_ev) if f.detector == "dga_dns_tunnel"]
        )

    def test_detector_03_nrd_nod_positive_and_negative(self) -> None:
        det = HeuristicDetectors(nrd_domains={"fresh-malware-domain.example"})
        pos = det.process_event(
            {
                "ts": 1000.0,
                "event_type": "tls",
                "src_ip": "172.16.20.20",
                "dst_ip": "203.0.113.80",
                "dst_port": 443,
                "proto": "TCP",
                "vlan_zone": "LAB",
                "sni": "fresh-malware-domain.example",
                "ja4": "t13d151600_8daaf6152771_e5627efa2ab1",
            }
        )
        nrd_hits = [f for f in pos if f.detector == "nrd_nod"]
        self.assertTrue(nrd_hits)
        self.assertEqual(nrd_hits[0].mitre_id, "T1583.001")
        self.assertTrue(55 <= nrd_hits[0].score <= 80)

        # Negative: normal browser JA4 + GET to unseen normal domain
        neg = det.process_event(
            {
                "ts": 1005.0,
                "event_type": "tls",
                "src_ip": "172.16.20.21",
                "dst_ip": "198.51.100.80",
                "dst_port": 443,
                "proto": "TCP",
                "vlan_zone": "LAB",
                "sni": "docs.example.org",
                "ja4": "t13d1516h2_8daaf6152771_e5627efa2ab1",
                "http_method": "GET",
            }
        )
        self.assertFalse([f for f in neg if f.detector == "nrd_nod"])

        # Positive: 3 HTTP POSTs within 60s on a newly observed domain trigger post_burst
        post_hits = []
        for idx in range(3):
            post_hits.extend(
                det.process_event(
                    {
                        "ts": 1010.0 + idx,
                        "event_type": "http",
                        "src_ip": "172.16.20.21",
                        "dst_ip": "203.0.113.81",
                        "dst_port": 443,
                        "proto": "TCP",
                        "vlan_zone": "LAB",
                        "sni": "newly-seen-drop.example",
                        "ja4": "t13d1516h2_8daaf6152771_e5627efa2ab1",
                        "http_method": "POST",
                    }
                )
            )
        burst_findings = [f for f in post_hits if f.detector == "nrd_nod"]
        self.assertTrue(burst_findings)
        self.assertTrue(burst_findings[-1].evidence.get("post_burst"))

    def test_detector_04_ja4_anomaly_positive_and_negative(self) -> None:
        det = HeuristicDetectors()

        # Domain fronting (SNI vs HTTP Host mismatch)
        front = det.process_event(
            {
                "ts": 1000.0,
                "event_type": "http",
                "src_ip": "172.16.20.22",
                "dst_ip": "203.0.113.90",
                "dst_port": 443,
                "proto": "TCP",
                "vlan_zone": "LAB",
                "sni": "cdn.legit.example",
                "http_host": "c2-hidden.evil.example",
                "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
                "ja4": "t13d1516h2_8daaf6152771_e5627efa2ab1",
            }
        )
        self.assertTrue([f for f in front if f.detector == "ja4_anomaly"])

        # Browser JA4 + python-requests UA spoofing
        spoof = det.process_event(
            {
                "ts": 1001.0,
                "event_type": "http",
                "src_ip": "172.16.20.23",
                "dst_ip": "203.0.113.91",
                "dst_port": 443,
                "proto": "TCP",
                "vlan_zone": "LAB",
                "sni": "api.example.com",
                "http_host": "api.example.com",
                "user_agent": "python-requests/2.31.0",
                "ja4": "t13d1516h2_8daaf6152771_e5627efa2ab1",
            }
        )
        self.assertTrue([f for f in spoof if f.detector == "ja4_anomaly"])

        # JA4SSH interactive rhythm on non-SSH port
        ssh_rhythm = det.process_event(
            {
                "ts": 1002.0,
                "event_type": "flow",
                "src_ip": "172.16.20.24",
                "dst_ip": "203.0.113.92",
                "dst_port": 443,
                "proto": "TCP",
                "vlan_zone": "LAB",
                "ja4ssh": "c36s36_p52p52",
            }
        )
        self.assertTrue([f for f in ssh_rhythm if f.detector == "ja4_anomaly"])

        # Self-signed CN=localhost
        self_signed = det.process_event(
            {
                "ts": 1003.0,
                "event_type": "tls",
                "src_ip": "172.16.20.25",
                "dst_ip": "203.0.113.93",
                "dst_port": 443,
                "proto": "TCP",
                "vlan_zone": "LAB",
                "sni": "update.example.com",
                "tls_subject": "CN=localhost",
                "self_signed": True,
            }
        )
        self.assertTrue([f for f in self_signed if f.detector == "ja4_anomaly"])

        # JA4L RTT jump
        for idx, rtt in enumerate((12.0, 14.0, 13.0, 180.0)):
            res = det.process_event(
                {
                    "ts": 1010.0 + idx,
                    "event_type": "tls",
                    "src_ip": "172.16.20.26",
                    "dst_ip": "203.0.113.94",
                    "dst_port": 443,
                    "proto": "TCP",
                    "vlan_zone": "LAB",
                    "sni": "portal.example.com",
                    "ja4l": rtt,
                }
            )
        self.assertTrue([f for f in res if f.detector == "ja4_anomaly"])

        # Negative: coherent Chrome JA4 + Chrome UA + matching SNI/Host
        neg = det.process_event(
            {
                "ts": 1020.0,
                "event_type": "http",
                "src_ip": "172.16.20.27",
                "dst_ip": "198.51.100.30",
                "dst_port": 443,
                "proto": "TCP",
                "vlan_zone": "LAB",
                "sni": "www.example.com",
                "http_host": "www.example.com",
                "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0",
                "ja4": "t13d1516h2_8daaf6152771_e5627efa2ab1",
            }
        )
        self.assertFalse([f for f in neg if f.detector == "ja4_anomaly"])

    def test_detector_05_ech_and_tls_downgrade_positive_and_negative(self) -> None:
        det = HeuristicDetectors()
        ech = det.process_event(
            {
                "ts": 1000.0,
                "event_type": "tls",
                "src_ip": "172.16.20.30",
                "dst_ip": "203.0.113.30",
                "dst_port": 443,
                "proto": "TCP",
                "vlan_zone": "LAB",
                "sni": "cloudflare-ech.com",
                "ech_present": True,
                "tls_version": "TLSv1.3",
            }
        )
        ech_hits = [f for f in ech if f.detector == "ech_tls_downgrade"]
        self.assertTrue(ech_hits)
        self.assertTrue(45 <= ech_hits[0].score <= 70)

        downgrade = det.process_event(
            {
                "ts": 1001.0,
                "event_type": "tls",
                "src_ip": "172.16.20.31",
                "dst_ip": "203.0.113.31",
                "dst_port": 443,
                "proto": "TCP",
                "vlan_zone": "LAB",
                "tls_version": "TLSv1.0",
                "tls_cipher": "TLS_RSA_WITH_RC4_128_SHA",
            }
        )
        dg_hits = [f for f in downgrade if f.detector == "ech_tls_downgrade"]
        self.assertTrue(dg_hits)
        self.assertTrue(45 <= dg_hits[0].score <= 70)

        # Negative: clean TLS 1.3 without ECH
        neg = det.process_event(
            {
                "ts": 1002.0,
                "event_type": "tls",
                "src_ip": "172.16.20.32",
                "dst_ip": "198.51.100.32",
                "dst_port": 443,
                "proto": "TCP",
                "vlan_zone": "LAB",
                "tls_version": "TLSv1.3",
                "tls_cipher": "TLS_AES_256_GCM_SHA384",
                "ech_present": False,
            }
        )
        self.assertFalse([f for f in neg if f.detector == "ech_tls_downgrade"])

    def test_detector_06_port_proto_mismatch_positive_and_negative(self) -> None:
        det = HeuristicDetectors()
        pos = det.process_event(
            {
                "ts": 1000.0,
                "event_type": "flow",
                "src_ip": "172.16.20.33",
                "dst_ip": "203.0.113.33",
                "dst_port": 443,
                "proto": "TCP",
                "vlan_zone": "LAB",
                "app_proto": "ssh",
            }
        )
        hits = [f for f in pos if f.detector == "port_proto_mismatch"]
        self.assertTrue(hits)
        self.assertEqual(hits[0].mitre_id, "T1571")
        self.assertTrue(70 <= hits[0].score <= 85)

        neg = det.process_event(
            {
                "ts": 1001.0,
                "event_type": "flow",
                "src_ip": "172.16.20.33",
                "dst_ip": "198.51.100.33",
                "dst_port": 443,
                "proto": "TCP",
                "vlan_zone": "LAB",
                "app_proto": "tls",
            }
        )
        self.assertFalse([f for f in neg if f.detector == "port_proto_mismatch"])

    def test_detector_07_lateral_recon_positive_and_negative(self) -> None:
        det = HeuristicDetectors()

        # 15 unique dst ports in 60s
        port_hits = []
        for port in range(8000, 8016):
            port_hits.extend(
                det.process_event(
                    {
                        "ts": 1000.0 + (port - 8000),
                        "event_type": "flow",
                        "src_ip": "172.16.20.40",
                        "dst_ip": "172.16.30.10",
                        "dst_port": port,
                        "proto": "TCP",
                        "vlan_zone": "LAB",
                    }
                )
            )
        self.assertTrue([f for f in port_hits if f.detector == "lateral_recon"])

        # Cross-VLAN probe on 445
        cross_vlan = det.process_event(
            {
                "ts": 1100.0,
                "event_type": "flow",
                "src_ip": "172.16.20.41",
                "dst_ip": "172.16.30.50",
                "dst_port": 445,
                "proto": "TCP",
                "vlan_zone": "LAB",
                "dst_vlan_zone": "SERVERS",
            }
        )
        cv_hits = [f for f in cross_vlan if f.detector == "lateral_recon"]
        self.assertTrue(cv_hits)
        self.assertTrue(72 <= cv_hits[0].score <= 92)

        # Negative: normal single flow
        neg = det.process_event(
            {
                "ts": 1200.0,
                "event_type": "flow",
                "src_ip": "172.16.20.42",
                "dst_ip": "198.51.100.42",
                "dst_port": 443,
                "proto": "TCP",
                "vlan_zone": "LAB",
            }
        )
        self.assertFalse([f for f in neg if f.detector == "lateral_recon"])

    def test_detector_08_exfil_asymmetry_positive_and_negative(self) -> None:
        det = HeuristicDetectors()
        pos = det.process_event(
            {
                "ts": 1000.0,
                "event_type": "flow",
                "src_ip": "172.16.30.15",
                "dst_ip": "203.0.113.150",
                "dst_port": 443,
                "proto": "TCP",
                "vlan_zone": "SERVERS",
                "bytes_out": 25 * 1024 * 1024,
                "bytes_in": 512 * 1024,
            }
        )
        hits = [f for f in pos if f.detector == "exfil_asymmetry"]
        self.assertTrue(hits)
        self.assertEqual(hits[0].mitre_id, "T1041")
        self.assertTrue(70 <= hits[0].score <= 88)

        # Negative: high download / balanced ratio
        neg = det.process_event(
            {
                "ts": 1010.0,
                "event_type": "flow",
                "src_ip": "172.16.30.16",
                "dst_ip": "198.51.100.150",
                "dst_port": 443,
                "proto": "TCP",
                "vlan_zone": "SERVERS",
                "bytes_out": 2 * 1024 * 1024,
                "bytes_in": 20 * 1024 * 1024,
            }
        )
        self.assertFalse([f for f in neg if f.detector == "exfil_asymmetry"])

    def test_detector_09_rogue_doh_dot_positive_and_negative(self) -> None:
        det = HeuristicDetectors(configured_dns_ips={"198.51.100.53"})
        dot = det.process_event(
            {
                "ts": 1000.0,
                "event_type": "tls",
                "src_ip": "172.16.20.50",
                "dst_ip": "203.0.113.53",
                "dst_port": 853,
                "proto": "TCP",
                "vlan_zone": "LAB",
                "sni": "dns.google",
            }
        )
        hits = [f for f in dot if f.detector == "rogue_doh_dot"]
        self.assertTrue(hits)
        self.assertEqual(hits[0].mitre_id, "T1071.004")
        self.assertTrue(65 <= hits[0].score <= 80)

        doh = det.process_event(
            {
                "ts": 1001.0,
                "event_type": "tls",
                "src_ip": "172.16.20.51",
                "dst_ip": "203.0.113.54",
                "dst_port": 443,
                "proto": "TCP",
                "vlan_zone": "LAB",
                "sni": "cloudflare-dns.com",
            }
        )
        self.assertTrue([f for f in doh if f.detector == "rogue_doh_dot"])

        # Negative: traffic going to the configured DNS resolver IP
        neg = det.process_event(
            {
                "ts": 1002.0,
                "event_type": "tls",
                "src_ip": "172.16.20.52",
                "dst_ip": "198.51.100.53",
                "dst_port": 853,
                "proto": "TCP",
                "vlan_zone": "LAB",
                "sni": "dns.nextdns.io",
            }
        )
        self.assertFalse([f for f in neg if f.detector == "rogue_doh_dot"])

    def test_detector_10_deception_canary_positive_and_negative(self) -> None:
        det = HeuristicDetectors(canary_ports={31337})
        pos = det.process_event(
            {
                "ts": 1000.0,
                "event_type": "flow",
                "src_ip": "172.16.20.60",
                "dst_ip": "172.16.20.250",
                "dst_port": 31337,
                "proto": "TCP",
                "vlan_zone": "LAB",
            }
        )
        hits = [f for f in pos if f.detector == "deception_canary"]
        self.assertTrue(hits)
        self.assertEqual(hits[0].score, 95)

        neg = det.process_event(
            {
                "ts": 1001.0,
                "event_type": "flow",
                "src_ip": "172.16.20.61",
                "dst_ip": "198.51.100.60",
                "dst_port": 443,
                "proto": "TCP",
                "vlan_zone": "LAB",
                "canary_hit": False,
            }
        )
        self.assertFalse([f for f in neg if f.detector == "deception_canary"])

    def test_ml_iforest_fusion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            model_path = Path(tmp) / "factory-default.karamazovml"
            build_factory_default(model_path)
            model = load_and_verify_karamazovml(model_path)

            det = HeuristicDetectors(ml_scorer=lambda vec: score_iforest(model, vec))
            anomalous_vec = [
                0.94, 0.96, 0.88, 0.97, 0.96, 0.03, 0.82, 0.78,
                0.92, 0.88, 0.85, 0.94, 0.86, 0.91, 1.00, 0.95,
            ]
            benign_vec = [
                0.14, 0.16, 0.40, 0.44, 0.24, 0.56, 0.08, 0.08,
                0.05, 0.04, 0.04, 0.30, 0.03, 0.05, 0.00, 0.02,
            ]

            pos = det.process_event(
                {
                    "ts": 1000.0,
                    "event_type": "flow",
                    "src_ip": "172.16.20.70",
                    "dst_ip": "203.0.113.70",
                    "dst_port": 443,
                    "proto": "TCP",
                    "vlan_zone": "LAB",
                    "ml_features": anomalous_vec,
                }
            )
            ml_hits = [f for f in pos if f.detector == "ml_zeroday_flow"]
            self.assertTrue(ml_hits)
            self.assertEqual(ml_hits[0].mitre_id, "T1071")
            self.assertLessEqual(ml_hits[0].score, 85)

            neg = det.process_event(
                {
                    "ts": 1001.0,
                    "event_type": "flow",
                    "src_ip": "172.16.20.71",
                    "dst_ip": "198.51.100.71",
                    "dst_port": 443,
                    "proto": "TCP",
                    "vlan_zone": "LAB",
                    "ml_features": benign_vec,
                }
            )
            self.assertFalse([f for f in neg if f.detector == "ml_zeroday_flow"])

            # Malformed ml_features (str, non-numeric, NaN) and invalid Finding.ts must not raise
            for bad_vec in (
                "0123456789abcdef",
                ["bad"] * 16,
                [0.9] * 15 + [math.nan],
            ):
                res = det.process_event(
                    {
                        "ts": 1002.0,
                        "event_type": "flow",
                        "src_ip": "172.16.20.72",
                        "dst_ip": "198.51.100.72",
                        "dst_port": 443,
                        "proto": "TCP",
                        "vlan_zone": "LAB",
                        "ml_features": bad_vec,
                    }
                )
                self.assertFalse([f for f in res if f.detector == "ml_zeroday_flow"])

            clamped_neg = Finding(
                detector="test",
                mitre_id="T1071",
                score=50,
                src_ip="172.16.20.72",
                dst_ip="198.51.100.72",
                dst_port=443,
                proto="TCP",
                vlan_zone="LAB",
                sni="a" * 512,
                ja4="",
                summary="test",
                ts=math.nan,
            )
            self.assertTrue(math.isfinite(clamped_neg.ts))
            self.assertEqual(len(clamped_neg.sni), 256)


class TestResponderEngineAndDB(unittest.TestCase):
    def test_vlan_monitor_vs_enforce_and_graduated_thresholds(self) -> None:
        enforcer_calls: list[dict] = []
        syslog_msgs: list[tuple[bytes, str, int]] = []

        resp = GraduatedResponder(
            zone_modes=TEST_ZONE_MODES,
            enforcer_sender=lambda payload: enforcer_calls.append(payload),
            syslog_sender=lambda msg, host, port: syslog_msgs.append((msg, host, port)),
            syslog_host="198.51.100.10",
            syslog_port=514,
        )

        # SERVERS is monitor by default -> alert/syslog only, zero enforcer calls
        f_servers = Finding(
            detector="deception_canary",
            mitre_id="T1046",
            score=95,
            src_ip="172.16.30.10",
            dst_ip="203.0.113.10",
            dst_port=31337,
            proto="TCP",
            vlan_zone="SERVERS",
            sni="",
            ja4="",
            summary="Canary hit",
            ts=1000.0,
            evidence={},
        )
        res_srv = resp.handle_finding(f_servers)
        self.assertTrue(res_srv["action"].startswith("monitor_"), res_srv["action"])
        self.assertEqual(len(enforcer_calls), 0)
        self.assertEqual(len(syslog_msgs), 1)
        self.assertTrue(syslog_msgs[0][0].startswith(b"<132>1 "))

        # LAB score 55 -> alert only, zero enforcer calls
        f_lab_mid = Finding(
            detector="ech_tls_downgrade",
            mitre_id="T1573",
            score=55,
            src_ip="172.16.20.10",
            dst_ip="203.0.113.20",
            dst_port=443,
            proto="TCP",
            vlan_zone="LAB",
            sni="ech.example",
            ja4="",
            summary="ECH detected",
            ts=1001.0,
            evidence={},
        )
        res_mid = resp.handle_finding(f_lab_mid)
        self.assertEqual(res_mid["action"], "alert")
        self.assertEqual(len(enforcer_calls), 0)
        self.assertEqual(len(syslog_msgs), 2)

        # LAB score 80 -> kill_state + 900s ban (no crowdsec)
        f_lab_high = Finding(
            detector="c2_beacon",
            mitre_id="T1071",
            score=80,
            src_ip="172.16.20.10",
            dst_ip="203.0.113.21",
            dst_port=443,
            proto="TCP",
            vlan_zone="LAB",
            sni="",
            ja4="",
            summary="Beacon",
            ts=1002.0,
            evidence={},
        )
        res_high = resp.handle_finding(f_lab_high)
        self.assertEqual(res_high["action"], "kill_ban_short")
        self.assertEqual(len(enforcer_calls), 2)
        self.assertEqual(enforcer_calls[0], {"action": "kill_state", "ip": "203.0.113.21"})
        self.assertEqual(enforcer_calls[1]["action"], "ban")
        self.assertEqual(enforcer_calls[1]["ip"], "203.0.113.21")
        self.assertEqual(enforcer_calls[1]["ttl"], 900)
        self.assertFalse(enforcer_calls[1]["crowdsec_sync"])

        # LAB score 95 -> kill_state + 86400s ban + crowdsec_sync=True
        enforcer_calls.clear()
        f_lab_crit = Finding(
            detector="deception_canary",
            mitre_id="T1046",
            score=95,
            src_ip="172.16.20.10",
            dst_ip="203.0.113.22",
            dst_port=31337,
            proto="TCP",
            vlan_zone="LAB",
            sni="",
            ja4="",
            summary="Canary critical",
            ts=1003.0,
            evidence={},
        )
        res_crit = resp.handle_finding(f_lab_crit)
        self.assertEqual(res_crit["action"], "kill_ban_long")
        self.assertTrue(res_crit["crowdsec_push"])
        self.assertEqual(len(enforcer_calls), 2)
        self.assertEqual(enforcer_calls[1]["ttl"], 86400)
        self.assertTrue(enforcer_calls[1]["crowdsec_sync"])

        # Internal-only flow does not auto-ban RFC1918 when allow_internal_ban=False
        enforcer_calls.clear()
        f_internal = Finding(
            detector="deception_canary",
            mitre_id="T1046",
            score=95,
            src_ip="172.16.20.10",
            dst_ip="172.16.20.250",
            dst_port=31337,
            proto="TCP",
            vlan_zone="LAB",
            sni="",
            ja4="",
            summary="Internal canary",
            ts=1004.0,
            evidence={},
        )
        resp.handle_finding(f_internal)
        self.assertFalse([c for c in enforcer_calls if c.get("action") == "ban"])

        # Check RFC 5424 formatting helper directly
        raw_msg = format_rfc5424_syslog(f_lab_crit, "kill_ban_long", "enforce", crowdsec_push=True)
        self.assertIn(b"karamazov-heuristics", raw_msg)
        self.assertIn(b"deception_canary", raw_msg)

    def test_xss_sanitized_in_finding_and_sqlite_db(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "karamazov.db"
            db = TelemetryDB(db_path)
            det = HeuristicDetectors()
            resp = GraduatedResponder(
            zone_modes=TEST_ZONE_MODES,
                enforcer_sender=lambda _: None,
                syslog_sender=lambda *_: None,
            )
            engine = HeuristicEngine(detectors=det, responder=resp, db=db)

            xss_sni = "<script>alert(1)</script>"
            xss_ua = '"><img src=x onerror=alert(1)>'
            findings = engine.process_event(
                {
                    "ts": 1000.0,
                    "event_type": "http",
                    "src_ip": "172.16.20.80",
                    "dst_ip": "203.0.113.80",
                    "dst_port": 443,
                    "proto": "TCP",
                    "vlan_zone": "LAB",
                    "sni": xss_sni,
                    "http_host": "evil-other.example",
                    "user_agent": xss_ua,
                    "ja4": "t13d1516h2_8daaf6152771_e5627efa2ab1",
                }
            )
            self.assertTrue(findings)
            for f in findings:
                self.assertNotIn("<script", f.sni.lower())
                self.assertNotIn("onerror=", f.summary.lower())

            conn = sqlite3.connect(str(db_path))
            try:
                rows = conn.execute(
                    "SELECT sni, ja4, summary, evidence_json FROM findings"
                ).fetchall()
            finally:
                conn.close()
                db.close()

            self.assertTrue(rows)
            for sni_val, ja4_val, summary_val, ev_json in rows:
                joined = f"{sni_val} {ja4_val} {summary_val} {ev_json}".lower()
                self.assertNotIn("<script", joined)
                self.assertNotIn("onerror=", joined)
                self.assertNotIn("<img", joined)

    def test_rotating_tailer_and_dual_eve_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            eve_path = tmp_path / "eve.json"
            rotated_path = tmp_path / "eve.json.1"
            absent_sock = tmp_path / "missing_dir" / "eve.sock"

            old = json.dumps({"timestamp": 900.0, "event_type": "flow", "src_ip": "172.16.20.9"}) + "\n"
            eve_path.write_text(old, encoding="utf-8")
            reader = DualEveReader(sock_path=absent_sock, eve_json_path=eve_path)
            with eve_path.open("a", encoding="utf-8") as fh:  # what was there before is not read again
                fh.write(
                    json.dumps({"timestamp": 1000.0, "event_type": "flow", "src_ip": "172.16.20.1"})
                    + "\n"
                    + json.dumps({"timestamp": 1001.0, "event_type": "flow", "src_ip": "172.16.20.2"})
                    + "\n"
                )
            try:
                self.assertEqual(reader.active_source, "file_tail")
                batch1 = reader.poll_events()
                self.assertEqual(len(batch1), 2)
                self.assertEqual(batch1[0]["src_ip"], "172.16.20.1")
                self.assertEqual(batch1[1]["src_ip"], "172.16.20.2")

                # Append one more line and read before rotation
                with eve_path.open("a", encoding="utf-8") as fh:
                    fh.write(
                        json.dumps({"timestamp": 1002.0, "event_type": "flow", "src_ip": "172.16.20.3"})
                        + "\n"
                    )
                batch2 = reader.poll_events()
                self.assertEqual([e["src_ip"] for e in batch2], ["172.16.20.3"])

                # Rotate: rename old file and create new file with new inode
                os.replace(eve_path, rotated_path)
                eve_path.write_text(
                    json.dumps(
                        {
                            "timestamp": 1003.0,
                            "event_type": "flow",
                            "src_ip": "172.16.20.4",
                            "padding": "A" * 120,
                        }
                    )
                    + "\n",
                    encoding="utf-8",
                )

                batch3 = reader.poll_events()
                self.assertEqual([e["src_ip"] for e in batch3], ["172.16.20.4"])

                # In-place truncation (copytruncate) resets offset cleanly
                eve_path.write_text(
                    json.dumps({"timestamp": 1004.0, "event_type": "flow", "src_ip": "172.16.20.5"})
                    + "\n",
                    encoding="utf-8",
                )
                batch4 = reader.poll_events()
                self.assertEqual([e["src_ip"] for e in batch4], ["172.16.20.5"])

                # No duplicates on subsequent poll
                self.assertEqual(reader.poll_events(), [])
            finally:
                reader.close()

    def test_sqlite_wal_size_cap_pruning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "karamazov_cap.db"
            db = TelemetryDB(db_path)
            try:
                for i in range(120):
                    f = Finding(
                        detector="c2_beacon",
                        mitre_id="T1071",
                        score=80,
                        src_ip="172.16.20.99",
                        dst_ip="203.0.113.99",
                        dst_port=443,
                        proto="TCP",
                        vlan_zone="LAB",
                        sni=f"beacon-{i}.example",
                        ja4="",
                        summary="X" * 200,
                        ts=1000.0 + i,
                        evidence={"seq": i, "pad": "Y" * 200},
                    )
                    db.insert_finding(f, action="kill_ban_short")

                self.assertEqual(db.count_findings(), 120)
                pruned_rows = db.enforce_size_cap(max_bytes=1024 * 1024, max_rows=30)
                self.assertEqual(pruned_rows, 90)
                self.assertEqual(db.count_findings(), 30)

                recent = db.query_recent(limit=5)
                self.assertEqual(recent[0]["sni"], "beacon-119.example")

                # Enforce tight byte cap so remaining rows are pruned down
                db.enforce_size_cap(max_bytes=16 * 1024)
                self.assertLess(db.count_findings(), 30)

                # Concurrent reader lock during VACUUM must not crash enforce_size_cap
                reader_conn = sqlite3.connect(str(db_path))
                try:
                    reader_conn.execute("BEGIN;")
                    reader_conn.execute("SELECT COUNT(*) FROM findings;").fetchone()
                    db.enforce_size_cap(max_bytes=1)
                finally:
                    reader_conn.rollback()
                    reader_conn.close()
            finally:
                db.close()

    def test_a_flood_of_one_kind_does_not_push_out_other_evidence(self) -> None:
        def finding(detector: str, n: int) -> Finding:
            return Finding(detector=detector, mitre_id="T1071", score=80, src_ip="172.16.20.99", dst_ip="203.0.113.99",
                           dst_port=443, proto="TCP", vlan_zone="LAB", sni="", ja4="", summary="", ts=1000.0 + n, evidence={})

        with tempfile.TemporaryDirectory() as tmp:
            db = TelemetryDB(Path(tmp) / "k.db")
            try:
                db.insert_finding(finding("scan", 0), action="kill_ban_short")
                for n in range(5):
                    db.insert_finding(finding("c2_beacon", n))
                for n in range(300):
                    db.insert_finding(finding("scan", n))
                for n in range(100):
                    db.insert_finding(finding("sweep", n))
                left = lambda: dict(db._conn.execute("SELECT detector, COUNT(*) FROM findings GROUP BY detector"))  # noqa: E731
                self.assertEqual(db.enforce_size_cap(max_rows=251), 155)
                self.assertEqual(left(), {"c2_beacon": 5, "scan": 146, "sweep": 100})
                self.assertEqual(db.query_recent(400)[-1]["action"], "kill_ban_short")
                self.assertEqual(db.enforce_size_cap(max_rows=26), 225)
                self.assertEqual(left(), {"c2_beacon": 5, "scan": 11, "sweep": 10})
                db.enforce_size_cap(max_rows=1)
                self.assertEqual([r["action"] for r in db.query_recent()], ["kill_ban_short"])
                db.enforce_size_cap(max_rows=0)
                self.assertEqual(left(), {})
            finally:
                db.close()

    def test_unix_socket_disconnect_failover_partial_lines_and_oversized_skip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            eve_path = tmp_path / "eve.json"
            eve_path.write_text(
                json.dumps({"timestamp": 1000.0, "event_type": "flow", "src_ip": "172.16.20.200"})
                + "\n",
                encoding="utf-8",
            )

            # Test oversized (> 64 KiB) line skip + partial tail line split across reads
            tailer = RotatingJsonFileTailer(eve_path)
            try:
                oversized_path = tmp_path / "eve_big.json"
                oversized_line = '{"pad":"' + ("Z" * 70000) + '"}\n'
                valid_tail = '{"timestamp":1001.0,"event_type":"flow","src_ip":"172.16.20.201"}\n'
                partial_part1 = '{"timestamp":1002.0,"event_type":"flow",'
                partial_part2 = '"src_ip":"172.16.20.202"}\n'
                oversized_path.write_text(oversized_line + valid_tail + partial_part1, encoding="utf-8")

                big_tailer = RotatingJsonFileTailer(oversized_path)
                try:
                    ev1 = big_tailer.poll_events(max_events=5)
                    self.assertEqual([e["src_ip"] for e in ev1], ["172.16.20.201"])
                    with oversized_path.open("a", encoding="utf-8") as fh:
                        fh.write(partial_part2)
                    ev2 = big_tailer.poll_events(max_events=5)
                    self.assertEqual([e["src_ip"] for e in ev2], ["172.16.20.202"])
                finally:
                    big_tailer.close()
            finally:
                tailer.close()

            # Test bounded backlog read on > 128 KiB file with max_events=5
            backlog_path = tmp_path / "eve_backlog.json"
            pad = "B" * 800
            with backlog_path.open("w", encoding="utf-8") as fh:
                for idx in range(200):
                    fh.write(
                        json.dumps(
                            {
                                "timestamp": 1000.0 + idx,
                                "event_type": "flow",
                                "src_ip": "172.16.20.205",
                                "pad": pad,
                            }
                        )
                        + "\n"
                    )
            backlog_tailer = RotatingJsonFileTailer(backlog_path)
            try:
                batch_a = backlog_tailer.poll_events(max_events=5)
                self.assertEqual(len(batch_a), 5)
                # Should stop after first 64 KiB chunk instead of loading all 200 lines
                self.assertLess(len(backlog_tailer._pending), 120)
            finally:
                backlog_tailer.close()

            # Test Unix socket stream -> split recv -> disconnect -> eve.json failover
            if hasattr(socket, "AF_UNIX"):
                sock_path = tmp_path / "eve.sock"
                reader = DualEveReader(sock_path=sock_path, eve_json_path=eve_path)
                try:
                    if reader.listener.available:
                        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                        try:
                            client.connect(str(sock_path))
                            client.sendall(b'{"timestamp":1005.0,"event_type":"flow",')
                            self.assertEqual(reader.poll_events(), [])
                            self.assertEqual(reader.active_source, "unix_socket")
                            client.sendall(b'"src_ip":"172.16.20.210"}\n')
                            sock_ev = reader.poll_events()
                            self.assertEqual([e["src_ip"] for e in sock_ev], ["172.16.20.210"])
                        finally:
                            client.close()

                        # After the disconnect the reader follows eve.json, without what the stream has covered
                        self.assertEqual(reader.poll_events(), [])
                        self.assertEqual(reader.active_source, "file_tail")
                        with eve_path.open("a", encoding="utf-8") as fh:
                            fh.write('{"timestamp":1006.0,"event_type":"flow","src_ip":"172.16.20.211"}\n')
                        self.assertEqual([e["src_ip"] for e in reader.poll_events()], ["172.16.20.211"])
                finally:
                    reader.close()

    def test_syslog_bounds_and_enforced_status_accuracy(self) -> None:
        # RFC 5424 payload capped <= 8192B and identifier sanitized
        heavy_finding = Finding(
            detector="c2_beacon",
            mitre_id="T1071",
            score=85,
            src_ip="172.16.20.10",
            dst_ip="203.0.113.50",
            dst_port=443,
            proto="TCP",
            vlan_zone="LAB",
            sni="evil.example",
            ja4="t13d151600_a_b",
            summary="Heavy payload",
            ts=1000.0,
            evidence={"blob": "X" * 20000},
        )
        msg = format_rfc5424_syslog(
            heavy_finding,
            "kill_ban_short",
            "enforce",
            hostname="opnsense\r\n",
            app_name="karamazov heuristics\n",
        )
        self.assertLessEqual(len(msg), MAX_SYSLOG_UDP_BYTES)
        self.assertNotIn(b"\r", msg)
        self.assertNotIn(b"\n", msg)

        # default_syslog_sender validates port and non-IP host without blocking DNS
        with patch("responder.socket.socket") as mock_sock:
            default_syslog_sender(msg, "nonexistent.invalid.host", 514)
            default_syslog_sender(msg, "198.51.100.10", 0)
            default_syslog_sender(msg, "198.51.100.10", 70000)
            mock_sock.assert_not_called()

        # enforced is False if enforcer_sender returns None or ok=False, True only on ok=True
        resp_fail = GraduatedResponder(
            zone_modes=TEST_ZONE_MODES,
            enforcer_sender=lambda _: {"ok": False, "status": "blocked_protected"},
            syslog_sender=lambda *_: None,
        )
        out_fail = resp_fail.handle_finding(heavy_finding)
        self.assertFalse(out_fail["enforced"])

        resp_ok = GraduatedResponder(
            zone_modes=TEST_ZONE_MODES,
            enforcer_sender=lambda _: {"ok": True, "status": "banned"},
            syslog_sender=lambda *_: None,
        )
        out_ok = resp_ok.handle_finding(heavy_finding)
        self.assertTrue(out_ok["enforced"])


if __name__ == "__main__":
    unittest.main()
