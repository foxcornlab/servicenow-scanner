import json, os, sys, tempfile, threading, unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from servicenow_scanner import assess, main, parse_build

class Grade(unittest.TestCase):
    def g(self, b, **kw): return assess(b, **kw)
    def test_kb_fixed(self):
        for b in ["Zurich Patch 12 W46","Zurich Patch 12a W48","Zurich Patch 12b W46","Zurich Patch 12m W47","Zurich Patch 13 W46",
                  "Australia Patch 5a W46","Australia Patch 5b W48","Australia Patch 5c","Australia Patch 6m W46",
                  "Australia Patch 7m W46","Australia Patch 8 W46","Australia Patch 9",
                  "Brazil Patch 2 W46","Brazil Patch 2m","Brazil Patch 3"]:
            self.assertEqual(self.g(b)["overall"], "PATCHED", b)
    def test_week_trap(self):
        self.assertEqual(self.g("Zurich Patch 12")["overall"], "UNKNOWN")
        self.assertEqual(self.g("Zurich Patch 12 W45")["overall"], "VULNERABLE")
        self.assertEqual(self.g("Australia Patch 8")["overall"], "UNKNOWN")
    def test_below_fixed(self):
        for b in ["Zurich Patch 11 W50","Australia Patch 4 W46","Brazil Patch 0","Yokohama Patch 12 W46"]:
            self.assertEqual(self.g(b)["overall"], "VULNERABLE", b)
    def test_cve_only(self):
        r = self.g("Yokohama Patch 13 Hot Fix 5a")
        self.assertEqual(r["per_cve"]["CVE-2026-138442"], "PATCHED")
        self.assertEqual(r["per_cve"]["CVE-2026-129922"], "UNKNOWN")
        self.assertEqual(r["overall"], "UNKNOWN")
        self.assertEqual(self.g("Yokohama Patch 13 Hot Fix 4")["overall"], "VULNERABLE")
        self.assertEqual(self.g("Yokohama Patch 13")["overall"], "UNKNOWN")
        self.assertEqual(self.g("Zurich Patch 10 Hot Fix 4b")["per_cve"]["CVE-2026-138442"], "PATCHED")
        self.assertEqual(self.g("Zurich Patch 10 Hot Fix 4a")["overall"], "VULNERABLE")
    def test_ambiguous_lines(self):
        self.assertEqual(self.g("Australia Patch 5")["overall"], "UNKNOWN")
        self.assertEqual(self.g("Brazil Patch 1")["overall"], "UNKNOWN")
        self.assertEqual(self.g("Zurich Patch 14 W46")["overall"], "UNKNOWN")
        self.assertEqual(self.g("nonsense")["overall"], "UNKNOWN")
        self.assertEqual(self.g("")["overall"], "UNKNOWN")
    def test_hosting_never_clears(self):
        self.assertEqual(self.g("Zurich Patch 11 W46", hosting="hosted")["overall"], "VULNERABLE")
        self.assertEqual(self.g("", hosting="hosted")["overall"], "UNKNOWN")
        r = self.g("Zurich Patch 12 W46", hosting="self-hosted", instance="clone")
        self.assertEqual(r["overall"], "PATCHED")
        self.assertTrue(any("clone" in n for n in r["notes"]))
    def test_parse(self):
        b = parse_build("Australia Patch 5b W48")
        self.assertEqual((b["family"], b["line"], b["week"]), ("australia", "5b", 48))

class Cli(unittest.TestCase):
    def test_exit_codes(self):
        self.assertEqual(main(["--build", "Zurich Patch 12 W46"]), 0)
        self.assertEqual(main(["--build", "Zurich Patch 12 W45"]), 1)
        self.assertEqual(main(["--build", "Zurich Patch 12"]), 2)
        self.assertEqual(main([]), 3)
        self.assertEqual(main(["--list"]), 0)
    def test_inventory(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump([{"build": "Brazil Patch 3"}, {"build": "Brazil Patch 2 W40", "hosting": "partner-hosted"}], f)
            path = f.name
        self.assertEqual(main(["--inventory-json", path, "--json"]), 1)
    def test_probe_mock(self):
        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200); self.end_headers()
                self.wfile.write(b"<html>ServiceNow now/nav</html>")
            def log_message(self, *a): pass
        srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        r = assess("Zurich Patch 12 W45", url=f"http://127.0.0.1:{srv.server_port}")
        self.assertIn("servicenow", r["probe"]["servicenow_markers"])
        self.assertEqual(r["overall"], "VULNERABLE")  # probe never affects grade
        srv.shutdown()

if __name__ == "__main__":
    unittest.main()
