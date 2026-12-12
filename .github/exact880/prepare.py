"""Bind a separate, egress-restricted hosted test to immutable Setup bytes."""
from pathlib import Path
import hashlib
import json
import os
import subprocess
import zipfile

def check(ok):
    if not ok:
        raise RuntimeError("INPUT_MISMATCH")

def get(endpoint, target, size, sha):
    with target.open('xb') as stream:
        subprocess.run(["gh", "api", "repos/buzzmean/veliq/"+endpoint,
                        "-H", "Accept: " + ("application/json" if endpoint.startswith("actions/") else "application/octet-stream")],
                       stdout=stream, stderr=subprocess.DEVNULL, check=True, timeout=160)
    check(target.stat().st_size == size and hashlib.sha256(target.read_bytes()).hexdigest() == sha)

check(os.environ["FIXTURE_HOST"] == "github-hosted" and os.environ["RUNNER_OS"] == "Windows")
base = Path(os.environ["RUNNER_TEMP"])/"exact880"
base.mkdir()
archive = base/"kit.zip"
get("actions/artifacts/16612122968/zip", archive, 135906231,
    "ca5c24e7d84b749427cfb63b809ed72556729984e03084d233a0e2a98ae6d614")
with zipfile.ZipFile(archive) as z:
    check(len(set(z.namelist())) == len(z.infolist()) == 15 and z.testzip() is None)
    m = json.loads(z.read("candidate.json"))
    check(m["source_commit"] == "50e395216f241e82439e0dc3f483d19538a32912" and
          m["build_sequence"] == 880 and m["approval"] == "NOT_APPROVED")
    for name, size, sha in (
        ("VELIQ-Setup.exe",58101650,"28f1f3a75207d578cdf8bf3eb322d16cc7929293a222f58ef235f3c02950a5a6"),
        ("veliq-service.exe",19593728,"2c7e49bebaf24431c162bc2781799af81dd7789cfb94d53d913f45aa21447d6d"),
        ("VELIQ.exe",162885723,"2ac13b855e1c96f6f954581e60d4d99b8481c048e97a7b1e97012ca89d02321a")):
        data=z.read(name)
        check(len(data)==size and hashlib.sha256(data).hexdigest()==sha)
        if name != "VELIQ.exe":
            (base/name).write_bytes(data)
print("ZIP CRC15 SETUP SERVICE GUI SOURCE PASS")
if os.environ["SCENARIO"]=="upgrade":
    get("releases/assets/862592531",base/"old.exe",58072060,
        "c5d8fd883852e590bd21d84fbcd8214099641b7de4afa03ca06628813a97a663")
    print("PUBLIC_876_SHA PASS")

root=Path("tests/windows-tools")
raw=(root/"beta-installer-smoke.ps1").read_bytes().replace(b"\r\n",b"\n")
check(hashlib.sha1(b"blob %d\0"%len(raw)+raw).hexdigest()=="30f725e7dc69dd3de5149b3db9000bdb28353348")
lines=raw.decode().splitlines(True)
def part(a,b):
    return "".join(lines[a-1:b])
# Reuse the exact fixture's owned installer, SYSTEM upgrade, GUI and uninstall checks.
# No change to the original loopback-only test.
src=Path(".github/exact880/hosted.ps1.in").read_text()
for symbol,fragment in {
    "HELPERS":part(13,20)+part(23,145),
    "SYSTEM_UPDATE":part(368,415),
    "REMOVE":part(416,420),
}.items():
    check(src.count("@@"+symbol+"@@")==1)
    src=src.replace("@@"+symbol+"@@", fragment)
(root/"exact880.ps1").write_text(src,encoding="utf-8-sig")
