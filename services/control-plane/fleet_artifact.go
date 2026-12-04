package controlplane

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"github.com/buzzmean/veliq/core/relayartifact"
	"github.com/buzzmean/veliq/core/security"
	"github.com/jackc/pgx/v5"
	"time"
)

// ArtifactChange is an explicit branch of the existing authenticated registry
// API. It can neither resize limits nor change identity, phase or audience.
type artifactConflict struct{ Stage string }

func (e *artifactConflict) Error() string { return "FLEET_ARTIFACT_" + e.Stage }
func (e *artifactConflict) Unwrap() error { return ErrFleetRegistryConflict }

type ArtifactChange struct {
	Action      string          `json:"action"`
	Node        string          `json:"relay_id"`
	Expected    FleetArtifact   `json:"expected_artifact"`
	OldManifest json.RawMessage `json:"old_manifest,omitempty"`
	NewManifest json.RawMessage `json:"new_manifest,omitempty"`
	Evidence    json.RawMessage `json:"evidence"`
}
type artifactTransition struct {
	ID          string        `json:"id"`
	State       string        `json:"state"`
	Challenge   string        `json:"challenge"`
	Old         FleetArtifact `json:"old"`
	New         FleetArtifact `json:"new"`
	OldManifest []byte        `json:"old_manifest"`
	NewManifest []byte        `json:"new_manifest"`
}
type artifactAuthority struct {
	node, platform   string
	release, witness map[string]ed25519.PublicKey
	returnOnly       bool
}

func cloneArtifactKeys(keys map[string]ed25519.PublicKey) map[string]ed25519.PublicKey {
	out := map[string]ed25519.PublicKey{}
	for k, v := range keys {
		out[k] = append(ed25519.PublicKey(nil), v...)
	}
	return out
}
func validateArtifactAuthority(c Settings) error {
	if !c.ArtifactTransitions {
		return nil
	}
	if len(c.SigningKey) != ed25519.PrivateKeySize || !security.FleetNodeID(c.ArtifactNode) || (c.ArtifactPlatform != "linux-amd64" && c.ArtifactPlatform != "windows-amd64") || len(c.FleetRegistryToken) < 24 || len(c.ArtifactReleaseKeys) == 0 || len(c.ArtifactWitnessKeys) == 0 {
		return relayartifact.ErrProof
	}
	seen := map[string]bool{security.Fingerprint(c.SigningKey.Public().(ed25519.PublicKey)): true}
	for _, keys := range []map[string]ed25519.PublicKey{c.ArtifactReleaseKeys, c.ArtifactWitnessKeys} {
		for id, key := range keys {
			if id == "" || len(key) != ed25519.PublicKeySize || seen[security.Fingerprint(key)] {
				return relayartifact.ErrProof
			}
			seen[security.Fingerprint(key)] = true
		}
	}
	return nil
}
func (a *API) artifactAuthority() *artifactAuthority {
	if !a.Settings.ArtifactTransitions {
		return nil
	}
	return &artifactAuthority{node: a.Settings.ArtifactNode, platform: a.Settings.ArtifactPlatform, release: a.Settings.ArtifactReleaseKeys, witness: a.Settings.ArtifactWitnessKeys}
}
func changeFleetArtifact(ctx context.Context, tx pgx.Tx, req FleetRegistryChange, cohort FleetCohort, version uint64, auth *artifactAuthority) error {
	stage := "SCOPE"
	q := req.Artifact
	now := time.Now().UTC()
	if auth == nil || q == nil || q.Node != auth.node || !q.Expected.valid() || cohort.Enabled {
		return &artifactConflict{stage}
	}
	row, e := readFleetRow(ctx, tx, q.Node, true)
	if e != nil || row.Fleet == nil {
		return &artifactConflict{stage}
	}
	m := row.Fleet
	if auth.returnOnly && (m.ArtifactTransition == nil ||
		(q.Action != "restore" && (q.Action != "finish" || m.ArtifactTransition.State != "restored"))) {
		return &artifactConflict{"RETURN_SCOPE"}
	}
	stage = "IDLE_ACK"
	if m.FleetArtifact != q.Expected || !artifactNodeIdle(m, cohort, version, now) {
		return &artifactConflict{stage}
	}
	expected := relayartifact.Witness{Node: row.ID, Address: row.Address, Step: q.Action, RegistryVersion: version, Identity: relayartifact.Identity(m.FleetArtifact)}
	var next artifactTransition
	stage = "MANIFEST"
	if q.Action == "prepare" {
		if m.ArtifactTransition != nil {
			return &artifactConflict{stage}
		}
		// Serialize with pilot authorization on this locked node. No previously
		// issued current-check response can authorize a late connection: all grants
		// for the node must have expired before the maintenance window begins.
		var pilotTable bool
		if tx.QueryRow(ctx, "SELECT to_regclass('isolated_pilot_grants') IS NOT NULL").Scan(&pilotTable) != nil {
			return &artifactConflict{stage}
		}
		if pilotTable {
			var active bool
			if tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM isolated_pilot_grants WHERE node_id=$1 AND expires_at>$2)", row.ID, now).Scan(&active) != nil || active {
				return &artifactConflict{stage}
			}
		}

		old, err := relayartifact.VerifyManifest(auth.release, q.OldManifest, row.ID, auth.platform)
		if err != nil || old.Identity != relayartifact.Identity(q.Expected) {
			return &artifactConflict{stage}
		}
		newer, err := relayartifact.VerifyManifest(auth.release, q.NewManifest, row.ID, auth.platform)
		if err != nil || newer.Identity == old.Identity {
			return &artifactConflict{stage}
		}
		next = artifactTransition{ID: req.Operation, State: "prepared", Old: q.Expected, New: FleetArtifact(newer.Identity), OldManifest: append([]byte(nil), q.OldManifest...), NewManifest: append([]byte(nil), q.NewManifest...)}
		expected.Challenge = req.Operation
	} else {
		if m.ArtifactTransition == nil || len(q.OldManifest) != 0 || len(q.NewManifest) != 0 {
			return &artifactConflict{stage}
		}
		next = *m.ArtifactTransition
		expected.Challenge = next.Challenge
		// Reverify retained signatures on every stage; key removal fails closed.
		old, err := relayartifact.VerifyManifest(auth.release, next.OldManifest, row.ID, auth.platform)
		if err != nil || old.Identity != relayartifact.Identity(next.Old) {
			return &artifactConflict{stage}
		}
		newer, err := relayartifact.VerifyManifest(auth.release, next.NewManifest, row.ID, auth.platform)
		if err != nil || newer.Identity != relayartifact.Identity(next.New) {
			return &artifactConflict{stage}
		}
		stage = "TRANSITION"
		switch q.Action {
		case "commit":
			if next.State != "prepared" || m.FleetArtifact != next.Old {
				return &artifactConflict{stage}
			}
			expected.Identity = relayartifact.Identity(next.New)
			next.State = "committed"
		case "restore":
			if next.State != "prepared" && next.State != "committed" {
				return &artifactConflict{stage}
			}
			expected.Identity = relayartifact.Identity(next.Old)
			next.State = "restored"
		case "finish":
			if next.State != "committed" && next.State != "restored" {
				return &artifactConflict{stage}
			}
		default:
			return &artifactConflict{stage}
		}
	}
	stage = "WITNESS"
	witness, e := relayartifact.VerifyWitness(auth.witness, q.Evidence, expected, now)
	if e != nil || m.Observed.Before(witness.ObservedAt) {
		return &artifactConflict{stage}
	}
	if q.Action == "commit" {
		m.FleetArtifact = next.New
	}
	if q.Action == "restore" {
		m.FleetArtifact = next.Old
	}
	if q.Action == "finish" {
		m.ArtifactTransition = nil
	} else {
		next.Challenge, e = security.NewID()
		if e != nil {
			return e
		}
		m.ArtifactTransition = &next
	}
	evidence, err := json.Marshal(struct {
		Operation, Node, Action string
		Before, After           FleetArtifact
		Witness                 []byte
	}{req.Operation, row.ID, q.Action, q.Expected, m.FleetArtifact, q.Evidence})
	if err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, "INSERT INTO audit_log(actor,action,entity_id) VALUES('owner','fleet.artifact.evidence',$1)", string(evidence)); err != nil {
		return err
	}
	// No stale sample/ACK from before this stage can unlock another action.
	m.Sampled = false
	return writeFleetMeta(ctx, tx, row.ID, m)
}

func artifactNodeIdle(m *fleetRegistryMeta, cohort FleetCohort, version uint64, now time.Time) bool {
	return !(cohort.Enabled || version == 0 || !m.Managed || m.Phase != security.FleetDrain || !m.Sampled || m.AppliedVersion != version || m.Observed.IsZero() || m.Observed.After(now.Add(time.Second)) || !m.Observed.Add(security.FleetFreshness).After(now) || m.Load != (security.FleetResources{}) || m.ProbeDevice != "" || m.ProbeTarget != "" || m.CanaryDevice != "")
}
