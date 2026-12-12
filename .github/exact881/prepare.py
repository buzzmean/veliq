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
base = Path(os.environ["RUNNER_TEMP"])/"exact881"
base.mkdir()
archive = base/"kit.zip"
get("actions/artifacts/16619014128/zip", archive, 135890754, "cdbeba241c494a33f944ca78e7a6a7bc93af34c1ff2c7fd8a378b634247a4e24")
with zipfile.ZipFile(archive) as z:
    names=set(z.namelist())
    check(len(names)==len(z.infolist())==16 and z.testzip() is None)
    m=json.loads(z.read('candidate.json'))
    r=json.loads(z.read('versions.json').decode('utf-8-sig'))
    check(m["source_commit"] == r['commit'] == "3866f32847857ef2d48f6ec5efc806585c2d046c" and
          m["build_sequence"] == r['build'] == 881 and m["approval"] == "NOT_APPROVED")
    check(r['version']=='0.3.881' and m['public_ca_der_sha256']=='622db56fba69041b108fc31b5b3cf81a5ed722faa3110ef2b896b8fac42abd85')
    lines=z.read('SHA256SUMS').decode('utf-8-sig').splitlines()
    sums={line[66:]:line[:64] for line in lines if line[64:66]=='  '}
    files={x['path']:x['sha256'] for x in m['files']}
    check(len(lines)==len(sums)==15 and set(sums)==names-{'SHA256SUMS'})
    check(len(m['files'])==len(files)==14 and files=={k:v for k,v in sums.items() if k!='candidate.json'})
    for name,digest in sums.items():
        data=z.read(name)
        check(hashlib.sha256(data).hexdigest()==digest)
        if name in ('VELIQ-Setup.exe','veliq-service.exe','VELIQ.exe'):
            (base/name).write_bytes(data)
    binaries={'VELIQ-Setup.exe':'SETUP','veliq-service.exe':'SERVICE','VELIQ.exe':'GUI'}
    check(len(r['files'])==3 and {e['File'] for e in r['files']}==set(binaries))
    for e in r['files']:
        name=e['File']
        check(e['SHA256'].lower()==sums[name] and all(e[k].split('+')[0].strip() in ('0.3.881','0.3.881.0') for k in ('FileVersion','ProductVersion')))
        print(binaries[name],z.getinfo(name).file_size,sums[name])
    check(sums['VELIQ-Setup.exe']=='512f4e1385f56e119f9c856eaab7af3e80405cfbd1700e32c11637a616c40b7a')
    check(sums['VELIQ.exe']=='e7f29645ae71337760c473e17d2e1c0dbc148e3fa655ce451e922cd4999b2505')
    check(sums['veliq-service.exe']=='1ea8a5c52e8282e93cd67a1c239f7608ad2b4fd2214273dc024067781f13ceee')
print("ZIP CRC16 SETUP SERVICE GUI SOURCE VERSIONS PASS")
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
src=Path(".github/exact881/hosted.ps1.in").read_text()
for symbol,fragment in {
    **{k:sums[n] for n,k in binaries.items()},
    "HELPERS":part(13,20)+part(23,145),
    "SYSTEM_UPDATE":part(368,415),
    "REMOVE":part(416,420),
}.items():
    check(src.count("@@"+symbol+"@@")==1)
    src=src.replace("@@"+symbol+"@@", fragment)
(root/"exact881.ps1").write_text(src,encoding="utf-8-sig")
