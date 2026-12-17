"""Unit and live-server integration tests for Mini Vulnerability Scanner."""

import http.server
import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from scanner import (
    PortResult,
    detect_outdated_software,
    parse_version,
    render_console_report,
    render_html_report,
    render_markdown_report,
    save_report,
    scan_ports,
)
from vuln_scanner import parse_ports_arg, run_scan


class _VulnerableMockHandler(http.server.BaseHTTPRequestHandler):
    """Local HTTP handler simulating weak headers, insecure cookie, and outdated software."""

    def do_GET(self):
        self.send_response(200)
        self.send_header("Server", "Apache/2.4.49 (Unix)")
        self.send_header("X-Powered-By", "PHP/7.4.33")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Set-Cookie", "sessionid=abc123; Path=/")
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(
            b"<html><head><script src='/js/jquery-1.12.4.min.js'></script></head>"
            b"<body>Test App</body></html>"
        )

    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Server", "Apache/2.4.49 (Unix)")
        self.end_headers()

    def log_message(self, format, *args):
        # Silence test server logs
        pass


class TestVulnerabilityScanner(unittest.TestCase):
    def test_parse_version(self):
        self.assertEqual(parse_version("2.4.49"), (2, 4, 49))
        self.assertEqual(parse_version("8.2p1"), (8, 2, 1))
        self.assertTrue(parse_version("2.4.49") < parse_version("2.4.58"))

    def test_parse_ports_arg(self):
        self.assertEqual(parse_ports_arg("80, 22, 443, 8000-8002"), [22, 80, 443, 8000, 8001, 8002])
        with self.assertRaises(ValueError):
            parse_ports_arg("70000")

    def test_port_scan_on_local_socket(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        try:
            open_ports, findings = scan_ports("127.0.0.1", ports=[port], timeout=0.5)
            self.assertEqual(len(open_ports), 1)
            self.assertEqual(open_ports[0].port, port)
            self.assertTrue(any("Open Port" in f.title for f in findings))
        finally:
            srv.close()

    def test_outdated_software_banner_detection(self):
        ports = [PortResult(port=22, service="SSH", state="open", banner="SSH-2.0-OpenSSH_8.2p1 Ubuntu")]
        detected, findings = detect_outdated_software(
            target="127.0.0.1",
            open_ports=ports,
            http_headers={"Server": "nginx/1.18.0"},
            inspect_html=False,
        )
        names = {d["name"]: d["status"] for d in detected}
        self.assertEqual(names.get("OpenSSH"), "OUTDATED")
        self.assertEqual(names.get("nginx"), "OUTDATED")
        self.assertTrue(any("Outdated Software: OpenSSH" in f.title for f in findings))

    def test_end_to_end_live_http_scan_and_reports(self):
        server = http.server.HTTPServer(("127.0.0.1", 0), _VulnerableMockHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            target = f"http://127.0.0.1:{port}"
            report = run_scan(target=target, ports=[port], timeout=1.0)

            titles = [f.title for f in report.findings]
            self.assertTrue(any("Missing Security Header: Content-Security-Policy" in t for t in titles))
            self.assertTrue(any("Overly Permissive CORS Policy" in t for t in titles))
            self.assertTrue(any("Cookie Missing HttpOnly Flag" in t for t in titles))
            self.assertTrue(any("Outdated Software: Apache HTTP Server 2.4.49" in t for t in titles))
            self.assertTrue(any("Outdated Software: PHP 7.4.33" in t for t in titles))
            self.assertTrue(any("Outdated Software: jQuery 1.12.4" in t for t in titles))

            # Verify all report renderers
            console_out = render_console_report(report)
            self.assertIn("VULNERABILITY SCAN REPORT", console_out)

            md_out = render_markdown_report(report)
            self.assertIn("# Vulnerability Scan Report", md_out)

            html_out = render_html_report(report)
            self.assertIn("<!DOCTYPE html>", html_out)

            with tempfile.TemporaryDirectory() as tmpdir:
                json_path = save_report(report, str(Path(tmpdir) / "report.json"), fmt="json")
                data = json.loads(json_path.read_text(encoding="utf-8"))
                self.assertGreater(len(data["findings"]), 0)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
