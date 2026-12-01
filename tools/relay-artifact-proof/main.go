// relay-artifact-proof signs only an independently observed running executable.
// It does not install, stop, update or contact a service or control plane.
package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"github.com/buzzmean/veliq/core/relayartifact"
	"github.com/buzzmean/veliq/core/security"
	"os"
	"runtime"
)

func main() {
	manifest := flag.String("manifest", "", "retained signed relay manifest")
	trust := flag.String("release-trust", "", "reviewed release public keys JSON")
	retained := flag.String("artifact", "", "retained immutable signed executable")
	key := flag.String("witness-key", "", "independent protected PKCS8 Ed25519 witness key")
	kid := flag.String("key-id", "", "pinned witness key identifier")
	node := flag.String("node", "", "one pinned node")
	address := flag.String("address", "", "exact locally owned IPv4 UDP endpoint")
	step := flag.String("step", "", "prepare, commit, restore or finish")
	nonce := flag.String("challenge", "", "fresh operation or transition challenge from registry")
	version := flag.Uint64("registry-version", 0, "fresh expected registry version")
	pid := flag.Uint("pid", 0, "actual supervised relay PID")
	out := flag.String("out", "", "new protected proof file (must not exist)")
	flag.Parse()
	fail := func(code string) { fmt.Fprintln(os.Stderr, code); os.Exit(1) }
	// The production host is Linux. Windows process observation is tested by the
	// library; Windows key ACL provisioning is deliberately not inferred from mode.
	if runtime.GOOS != "linux" {
		fail("WITNESS_KEY_ACL_PLATFORM_NOT_VERIFIED")
	}
	if *pid == 0 || uint64(*pid) > 0xffffffff || *kid == "" || *out == "" {
		fail("INVALID_SCOPE")
	}
	switch *step {
	case "prepare", "commit", "restore", "finish":
	default:
		fail("INVALID_STAGE")
	}
	st, e := os.Lstat(*key)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		fail("PROTECTED_WITNESS_KEY_REQUIRED")
	}
	secret, e := os.ReadFile(*key)
	if e != nil {
		fail("WITNESS_KEY_UNAVAILABLE")
	}
	block, _ := pem.Decode(secret)
	if block == nil {
		fail("INVALID_WITNESS_KEY")
	}
	parsed, e := x509.ParsePKCS8PrivateKey(block.Bytes)
	if e != nil {
		fail("INVALID_WITNESS_KEY")
	}
	private, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		fail("INVALID_WITNESS_KEY")
	}
	raw, e := os.ReadFile(*manifest)
	if e != nil {
		fail("MANIFEST_UNAVAILABLE")
	}
	trustRaw, e := os.ReadFile(*trust)
	if e != nil {
		fail("TRUST_UNAVAILABLE")
	}
	var encoded map[string]string
	if security.Parse(trustRaw, &encoded) != nil {
		fail("INVALID_TRUST")
	}
	keys := map[string]ed25519.PublicKey{}
	for id, v := range encoded {
		k, e := security.DecodePublicKey(v)
		if e != nil {
			fail("INVALID_TRUST_KEY")
		}
		keys[id] = k
	}
	w, e := relayartifact.Observe(uint32(*pid), *retained, raw, keys, relayartifact.Witness{Node: *node, Address: *address, Step: *step, Challenge: *nonce, RegistryVersion: *version}, "linux-amd64")
	if e != nil {
		fail("EXECUTABLE_OR_ENDPOINT_NOT_VERIFIED")
	}
	proof, e := security.Sign(relayartifact.WitnessDomain, *kid, private, w)
	if e != nil {
		fail("WITNESS_SIGN_FAILED")
	}
	f, e := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		fail("PROOF_OUTPUT_NOT_NEW")
	}
	if _, e = f.Write(proof); e != nil {
		_ = f.Close()
		fail("PROOF_WRITE_FAILED")
	}
	if f.Sync() != nil {
		_ = f.Close()
		fail("PROOF_SYNC_FAILED")
	}
	if f.Close() != nil {
		fail("PROOF_CLOSE_FAILED")
	}
	fmt.Println("RUNNING_EXECUTABLE_WITNESS_WRITTEN")
}
