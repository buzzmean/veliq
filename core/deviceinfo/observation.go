package deviceinfo

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/buzzmean/veliq/core/security"
)

const ObservationHeader = "Veliq-Contact-Observation"
const ObservationMaxAge = 24 * time.Hour

// Observation is optional, separately signed telemetry. Times are UTC epoch milliseconds.
// The original metadata proof and body are not changed, so older servers ignore the header.
type Observation struct {
	StartedMS int64  `json:"started_ms"`
	Failure   string `json:"failure,omitempty"`
	FailureMS int64  `json:"failure_ms,omitempty"`
}

func (o Observation) Valid(now time.Time) bool {
	maxTime := now.Add(time.Minute).UnixMilli()
	if o.StartedMS <= 0 || o.StartedMS > maxTime {
		return false
	}
	switch o.Failure {
	case "":
		return o.FailureMS == 0
	case "dns", "tcp", "tls", "timeout", "refused", "5xx", "auth", "unsupported", "unknown":
		return o.FailureMS >= o.StartedMS &&
			o.FailureMS >= now.Add(-ObservationMaxAge).UnixMilli() && o.FailureMS <= maxTime
	default:
		return false
	}
}

type signedObservation struct {
	Data      Observation `json:"data"`
	Signature string      `json:"signature"`
}

func observationMessage(proof security.Proof, o Observation) []byte {
	// Bind to the exact already authenticated request (details, device, and nonce).
	raw, _ := json.Marshal(o)
	return []byte("veliq:contact-observation:v1\x00" + proof.Signature + "\x00" + string(raw))
}

func (o Observation) Header(proof security.Proof, key ed25519.PrivateKey, now time.Time) (string, error) {
	if len(key) != ed25519.PrivateKeySize || !o.Valid(now) {
		return "", errors.New("invalid contact observation")
	}
	sig := ed25519.Sign(key, observationMessage(proof, o))
	raw, _ := json.Marshal(signedObservation{Data: o, Signature: base64.RawURLEncoding.EncodeToString(sig)})
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func ParseObservation(encoded string, proof security.Proof, key ed25519.PublicKey, now time.Time) (Observation, bool) {
	if len(encoded) == 0 || len(encoded) > 512 || len(key) != ed25519.PublicKeySize {
		return Observation{}, false
	}
	var packet signedObservation
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || security.Parse(raw, &packet) != nil || !packet.Data.Valid(now) {
		return Observation{}, false
	}
	sig, err := base64.RawURLEncoding.DecodeString(packet.Signature)
	if err != nil || !ed25519.Verify(key, observationMessage(proof, packet.Data), sig) {
		return Observation{}, false
	}
	return packet.Data, true
}
