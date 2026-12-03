import base64, json, os, pathlib, shutil, socket, subprocess, tempfile, time, urllib.error, urllib.request
import sys
repo=pathlib.Path(__file__).resolve().parents[2]
binary=pathlib.Path(sys.argv[1]).resolve(strict=True)
with tempfile.TemporaryDirectory() as tmp:
    d=pathlib.Path(tmp)
    subprocess.run(["openssl","req","-x509","-newkey","ed25519","-nodes","-subj","/CN=fixture-fi","-days","1","-keyout",str(d/"server.key"),"-out",str(d/"server.pem")],check=True,capture_output=True)
    shutil.copyfile(d/"server.pem",d/"ca.pem")
    (d/"trust.json").write_text(json.dumps({"fixture":base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")}))
    (d/"heartbeat.token").write_text("f"*32)
    shell=(repo/"deploy/vps/relay-start.sh").read_text().replace("/opt/neexitlag/bin/relay",str(binary)).replace("/etc/neexitlag/relay/",str(d)+"/").replace("/var/lib/neexitlag/",str(d)+"/")
    launch=d/"relay-start.sh"; launch.write_text(shell)
    def target(kind):
        with socket.socket(socket.AF_INET,kind) as s:
            s.bind(("127.0.0.1",0))
            return "127.0.0.1:"+str(s.getsockname()[1])
    http=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for enabled in (False,True):
        metrics=target(socket.SOCK_STREAM)
        env={"PATH":os.defpath,"RELAY_DESTINATION_POLICY":"public-only","RELAY_ID":"F3-FI-01",
             "RELAY_FLEET_ADMISSION":"1","RELAY_CONTROL_PLANE":"https://127.0.0.1:1",
             "RELAY_LISTEN":target(socket.SOCK_DGRAM),"RELAY_METRICS":metrics,
             "RELAY_ISOLATED_PILOT":str(int(enabled))}
        proc=subprocess.Popen(["bash",str(launch)],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            end=time.monotonic()+4
            while time.monotonic()<end:
                try:
                    with http.open("http://"+metrics+"/healthz",timeout=1) as r: assert r.status==200
                    break
                except urllib.error.URLError: time.sleep(.025)
            else: raise RuntimeError("relay health did not open")
            try:
                with http.open("http://"+metrics+"/pilot/status",timeout=1) as r:
                    desc=json.load(r)
                    assert enabled and r.status==200 and desc["node"]=="F3-FI-01"
                    print("stock relay executable via staged launch wrapper: FI opt-in advertises isolated pilot (HTTP 200)")
            except urllib.error.HTTPError as e:
                assert not enabled and e.code==404
                print("stock relay executable via staged launch wrapper: default off (HTTP 404)")
        finally:
            proc.terminate(); stdout,stderr=proc.communicate(timeout=5)
            if proc.returncode not in (0,-15): print(stderr.decode(errors="replace"))
