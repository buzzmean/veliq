from pathlib import Path
import runpy

source = Path("upstream/tools/extract_published_trust.py")
script = source.read_text(encoding="utf-8-sig")
old_url = "https://github.com/buzzmean/veliq/releases/download/v0.3.577/VELIQ-Setup.exe"
old_hash = "d3b98904f1f0360607fae3479a0bc7de34861131fe933363015433f79f8556c8"
anchor = "        (output/'ca.der').write_bytes(der)"
for pinned in (old_url, old_hash, anchor):
    if script.count(pinned) != 1:
        raise SystemExit("EXTRACTOR_PIN_OR_LAYOUT_MISMATCH")
script = script.replace(old_url, old_url.replace("v0.3.577", "v0.3.889"))
script = script.replace(old_hash, "e6851f014f128aee22a132cfdb71070ae0b6ce21efbf4bead1090a3facb9e2d4")
script = script.replace(anchor, anchor + "\n" +
    "        (output/'ca.pem').write_bytes((extracted/'app/public/ca.pem').read_bytes())\n" +
    "        (output/'release-config.json').write_bytes((extracted/'app/public/release.json').read_bytes())")
script = script.replace("v0.3.577", "v0.3.889")
work = Path("extract-889-in-disposable-ci.py")
work.write_text(script, encoding="utf-8")
runpy.run_path(str(work), run_name="__main__")
