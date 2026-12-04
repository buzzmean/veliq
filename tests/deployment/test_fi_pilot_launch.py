import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest

DEPLOY = Path(__file__).resolve().parents[2] / "deploy" / "vps"

class FIPilotLaunch(unittest.TestCase):
    def test_exact_fi_fleet_https_opt_in_only(self):
        wrapper = (DEPLOY / "relay-start.sh").read_text()
        target = "exec /opt/neexitlag/bin/relay"
        self.assertEqual(wrapper.count(target), 1)
        body = 'fixture_relay() { printf "%s\\n" "$@"; }\n' + wrapper.replace(target, "fixture_relay")
        table = (
            ("F3-FI-01", "1", "", "https://127.0.0.1:8443", 0, False),
            ("F3-FI-01", "1", "0", "https://127.0.0.1:8443", 0, False),
            ("F3-FI-01", "1", "1", "https://127.0.0.1:8443", 0, True),
            ("F3-DE-01", "1", "1", "https://127.0.0.1:8443", 1, False),
            ("F3-NL-01", "1", "1", "https://127.0.0.1:8443", 1, False),
            ("F3-FI-01", "observe", "1", "https://127.0.0.1:8443", 1, False),
            ("F3-FI-01", "0", "1", "https://127.0.0.1:8443", 1, False),
            ("F3-FI-01", "1", "1", "http://127.0.0.1:8443", 1, False),
            ("F3-FI-01", "1", "invalid", "https://127.0.0.1:8443", 1, False),
        )
        for node, fleet, pilot, cp, code, enabled in table:
            with self.subTest(node=node, fleet=fleet, pilot=pilot, cp=cp):
                env = {"PATH": os.defpath, "RELAY_DESTINATION_POLICY": "public-only",
                       "RELAY_ID": node, "RELAY_FLEET_ADMISSION": fleet,
                       "RELAY_ISOLATED_PILOT": pilot, "RELAY_CONTROL_PLANE": cp}
                r = subprocess.run(["bash", "--noprofile", "--norc", "-s"], input=body,
                                   text=True, capture_output=True, env=env, timeout=5)
                self.assertEqual(r.returncode, code, r.stderr)
                self.assertEqual("-isolated-pilot" in r.stdout.splitlines(), enabled)

    def test_env_validator_agrees_with_launcher_on_node_and_mode(self):
        validate = runpy.run_path(str(DEPLOY / "validate-env.py"))["validate"]
        text = (DEPLOY / "example.env").read_text().replace("REPLACE_TARGET_IPV4", "198.51.100.25")
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "relay.env"
            for node, mode, accepted in (("F3-FI-01", "1", True), ("F3-NL-01", "1", False), ("F3-FI-01", "observe", False)):
                with self.subTest(node=node, fleet=mode):
                    import re
                    fixture = re.sub(r"(?m)^RELAY_ID=.*$", "RELAY_ID="+node, text)
                    fixture = fixture.replace("RELAY_ISOLATED_PILOT=0", "RELAY_ISOLATED_PILOT=1").replace("RELAY_FLEET_ADMISSION=0", "RELAY_FLEET_ADMISSION="+mode)
                    f.write_text(fixture)
                    if accepted:
                        self.assertEqual(validate(f)["RELAY_ISOLATED_PILOT"], "1")
                    else:
                        with self.assertRaisesRegex(ValueError, "isolated pilot"):
                            validate(f)

if __name__ == "__main__":
    unittest.main()
