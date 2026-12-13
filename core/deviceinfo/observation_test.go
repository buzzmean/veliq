package deviceinfo

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/buzzmean/veliq/core/security"
)

func TestContactObservationBoundToExactProof(t *testing.T) {
	now := time.Now().UTC()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	proof, _ := security.NewProof("device", "payload", key, now)
	next, _ := security.NewProof("device", "payload", key, now)
	o := Observation{StartedMS: now.Add(-time.Hour).UnixMilli(), Failure: "tls", FailureMS: now.Add(-time.Minute).UnixMilli()}
	header, err := o.Header(proof, key, now)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := ParseObservation(header, proof, pub, now); !ok || got != o {
		t.Fatalf("signed observation failed: %+v", got)
	}
	if _, ok := ParseObservation(header, next, pub, now); ok {
		t.Fatal("accepted replay onto a different request")
	}
	raw, _ := base64.RawURLEncoding.DecodeString(header)
	var packet signedObservation
	_ = json.Unmarshal(raw, &packet)
	packet.Data.Failure = "dns"
	raw, _ = json.Marshal(packet)
	if _, ok := ParseObservation(base64.RawURLEncoding.EncodeToString(raw), proof, pub, now); ok {
		t.Fatal("accepted modified class")
	}
	if _, ok := ParseObservation(header, proof, pub, now.Add(25*time.Hour)); ok {
		t.Fatal("accepted expired observation")
	}
	o.Failure = "10.0.0.1"
	if _, err := o.Header(proof, key, now); err == nil {
		t.Fatal("accepted arbitrary data in failure class")
	}
}
