import json
import math
import os
from pathlib import Path
import socket
import sqlite3
import sys
import tempfile
import time
import threading
from typing import Any
import unittest
import unittest.mock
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
from findings_db import count_findings, recent_findings  # noqa: E402
from intel import DomainIntel  # noqa: E402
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

    def test_detector_03_new_domain(self) -> None:
        det = HeuristicDetectors()
        base = {"event_type": "tls", "src_ip": "172.16.20.20", "dst_ip": "203.0.113.80", "dst_port": 443, "proto": "TCP", "vlan_zone": "LAB"}
        tool, browser = "t13d151600_8daaf6152771_e5627efa2ab1", "t13d1516h2_8daaf6152771_e5627efa2ab1"

        def hits(ts: float, sni: str, **more: Any) -> list[Finding]:
            return [f for f in det.process_event({**base, "ts": ts, "sni": sni, "ja4": tool, **more}) if f.detector == "nrd_nod"]

        self.assertFalse(hits(1000.0, "old.example"), "on the first day every domain is new")
        det.flow_rules.t = 2 * 86400.0
        found = hits(1001.0, "api.fresh.example")
        self.assertEqual((found[0].mitre_id, found[0].score), ("T1583.001", 58))
        self.assertFalse(hits(1002.0, "www.old.example"))
        self.assertFalse(hits(1003.0, "docs.example.org", ja4=browser, http_method="GET"))
        posts = [hits(1010.0 + n, "drop.example", event_type="http", ja4=browser, http_method="POST") for n in range(3)]
        self.assertEqual([len(p) for p in posts], [0, 0, 1])
        self.assertTrue(posts[2][0].evidence["post_burst"])
        det.flow_rules.t += 3601
        self.assertFalse(hits(1020.0, "api.fresh.example"), "no longer new")

    def test_known_domains_survive_a_restart(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "flow-rules.json"
            det = HeuristicDetectors(flow_rules_state=path)
            det.flow_rules.t = 86400.0
            det.flow_rules.new_name("known.example", 3600)
            det.flow_rules.t = 3 * 86400.0
            det.flow_rules.save(lambda p, text: p.write_text(text, encoding="utf-8") and None)
            again = HeuristicDetectors(flow_rules_state=path).flow_rules
            self.assertFalse(again.new_name("known.example", 3600))
            self.assertTrue(again.new_name("new.example", 3600))
            state = json.loads(path.read_text(encoding="utf-8"))
            del state["names"], state["names_from"]  # as version 2.6 wrote it
            path.write_text(json.dumps(state), encoding="utf-8")
            old = HeuristicDetectors(flow_rules_state=path).flow_rules
            self.assertFalse(old.new_name("known.example", 3600), "an update must not make every domain new")

    def test_detector_04_and_05_certificates_and_old_tls(self) -> None:
        det = HeuristicDetectors()

        def hits(dst: str = "203.0.113.93", **tls: str) -> list[str]:
            """The event as Suricata writes it."""
            return [f.detector for f in det.process_event({
                "timestamp": "2026-01-01T00:00:00.000000+0000", "event_type": "tls", "src_ip": "172.16.20.25", "dest_ip": dst,
                "dest_port": 443, "proto": "TCP", "tls": {"sni": "update.example.com", **tls}})
                if f.detector in ("ja4_anomaly", "ech_tls_downgrade")]

        local = {"subject": "CN=localhost", "issuerdn": "CN=localhost"}
        self.assertEqual(hits(**local), ["ja4_anomaly"])
        self.assertEqual(hits("172.16.20.40", **local), [], "a test server inside")
        self.assertEqual(hits(subject="CN=localhost", issuerdn="CN=Some CA"), [])
        for version in ("SSLv3", "TLSv1", "TLS 1.1"):
            self.assertEqual(hits(version=version), ["ech_tls_downgrade"], version)
        for version in ("TLS 1.2", "TLS 1.3", "UNDETERMINED"):
            self.assertEqual(hits(version=version), [], version)

    def test_unusual_characters_hide_no_name(self) -> None:
        det = HeuristicDetectors(domain_intel=DomainIntel.from_sets(feed={"listed.example"}))
        for field in ("dns_query", "sni", "http_host"):
            for name, told in (("a:b.listed.example", True), ("a+b.listed.example", True), ("listed.example", True),
                               ("listed.example:443", field == "http_host"), ("listed.example.:", field == "http_host"), ("[::1]:80", False)):
                with self.subTest(field=field, name=name):
                    found = det.process_event({"event_type": "dns", "src_ip": "172.16.20.5", "dst_ip": "172.16.20.1", field: name})
                    self.assertEqual("threat_intel_domain" in {f.detector for f in found}, told)

    def test_many_names_that_cannot_be_read_are_told(self) -> None:
        det = HeuristicDetectors()
        def ask(ts: float) -> list:
            return det.process_event({"event_type": "dns", "timestamp": ts, "src_ip": "172.16.20.5", "dest_port": 53, "proto": "UDP",
                                      "dns": {"type": "query", "rrname": "<name unprintable>", "rrtype": "A"}})
        self.assertFalse([f for i in range(60) for f in ask(1000.0 + 60 * i)])  # a few now and then
        found = [f for i in range(20) for f in ask(9000.0 + i)]
        self.assertEqual({f.detector for f in found}, {"dga_dns_tunnel"})
        self.assertIn("unreadable_names", found[-1].evidence["about"])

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
            }
        )
        self.assertFalse([f for f in neg if f.detector == "deception_canary"])

    def test_ml_iforest_fusion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            model_path = Path(tmp) / "factory-default.karamazovml"
            build_factory_default(model_path)
            model = load_and_verify_karamazovml(model_path)

            det = HeuristicDetectors(ml_scorer=lambda vec: score_iforest(model, vec))
            event = {"ts": 1000.0, "event_type": "flow", "src_ip": "172.16.20.70", "dst_ip": "203.0.113.70", "dst_port": 443,
                     "proto": "TCP", "vlan_zone": "LAB", "bytes_out": 500, "bytes_in": 5000}
            strange = {**event, "bytes_out": 50_000_000, "bytes_in": 0, "dns_query": "q7x2k9v4m1z8w3.example", "dns_rcode": "NXDOMAIN",
                       "ja4": "t12d1516h2_8daaf6152771_e5627efa2ab1", "ndpi_risk_score": 300}
            hits = [f for f in det.process_event(strange) if f.detector == "ml_zeroday_flow"]
            self.assertEqual(hits[0].mitre_id, "T1071")
            self.assertLessEqual(hits[0].score, 65)
            self.assertFalse([f for f in det.process_event(event) if f.detector == "ml_zeroday_flow"])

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
                    "tls": {"version": "TLSv1", "subject": xss_ua},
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

                self.assertEqual(count_findings(db), 120)
                pruned_rows = db.enforce_size_cap(max_bytes=1024 * 1024, max_rows=30)
                self.assertEqual(pruned_rows, 90)
                self.assertEqual(count_findings(db), 30)

                recent = recent_findings(db, limit=5)
                self.assertEqual(recent[0]["sni"], "beacon-119.example")

                # Enforce tight byte cap so remaining rows are pruned down
                db.enforce_size_cap(max_bytes=16 * 1024)
                self.assertLess(count_findings(db), 30)

                # Concurrent reader lock during VACUUM must not crash enforce_size_cap
                reader_conn = sqlite3.connect(str(db_path))
                try:
                    reader_conn.execute("BEGIN;")
                    reader_conn.execute("SELECT COUNT(*) FROM findings;").fetchone()
                    held = count_findings(db)
                    self.assertEqual((db.enforce_size_cap(max_bytes=1), count_findings(db)), (0, held), "nothing is lost while it cannot help")
                finally:
                    reader_conn.rollback()
                    reader_conn.close()
            finally:
                db.close()

    def test_a_database_damaged_while_running_is_replaced(self) -> None:
        import engine as engine_module  # noqa: PLC0415

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "k.db"
            db = TelemetryDB(path)
            running = engine_module.HeuristicEngine(detectors=HeuristicDetectors(), db=db, db_path=path)
            db._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            damaged = sqlite3.DatabaseError("database disk image is malformed")
            running._db_failed("store a finding", sqlite3.OperationalError("database is locked"))
            self.assertIs(running.db, db)
            running._db_failed("store a finding", damaged)
            self.assertIsNone(running.db)
            path.write_bytes(b"\xff" * 9000)
            clock, stop = [0.0], threading.Event()

            class Reader:
                def poll_events(self, max_events: int = 0) -> list:
                    clock[0] += 400.0
                    if running.db is not None or clock[0] > 4000:
                        stop.set()
                    return []

            running._clock, running.reader = (lambda: clock[0]), Reader()
            with unittest.mock.patch.object(engine_module, "wait_for_events"):
                running.run_loop(stop_event=stop)
            self.assertIsNotNone(running.db)
            self.assertEqual(count_findings(running.db), 0)
            running.db.close()

    def test_a_command_that_writes_faster_than_it_is_read_does_not_fill_the_memory(self) -> None:
        import sources  # noqa: PLC0415

        source = sources.CommandLineSource(["sh", "-c", "exec yes 0123456789abcdef"], lambda line: {"line": line})
        try:
            end = time.monotonic() + 5
            got = 0
            while got < 5000 and time.monotonic() < end:
                got += len(source.poll_events(max_events=50))
                self.assertLess(len(source._buf), 3 * 65536)
            self.assertGreaterEqual(got, 5000)
        finally:
            source.close()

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
                self.assertEqual(recent_findings(db, 400)[-1]["action"], "kill_ban_short")
                self.assertEqual(db.enforce_size_cap(max_rows=26), 225)
                self.assertEqual(left(), {"c2_beacon": 5, "scan": 11, "sweep": 10})
                db.enforce_size_cap(max_rows=1)
                self.assertEqual([r["action"] for r in recent_findings(db)], ["kill_ban_short"])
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

                        # A verdict of the file scanner comes over the same socket. It is no reason to skip the file.
                        with eve_path.open("a", encoding="utf-8") as fh:
                            fh.write('{"timestamp":1007.0,"event_type":"flow","src_ip":"172.16.20.212"}\n')
                        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as scanner:
                            scanner.connect(str(sock_path))
                            scanner.sendall(b'{"timestamp":1007.0,"event_type":"av","src_ip":"172.16.20.213"}\n')
                            seen = [e["src_ip"] for _ in range(3) for e in reader.poll_events()]
                        self.assertEqual(sorted(seen), ["172.16.20.212", "172.16.20.213"])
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
