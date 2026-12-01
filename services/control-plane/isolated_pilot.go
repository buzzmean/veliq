package controlplane

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/buzzmean/veliq/core/security"
	"github.com/jackc/pgx/v5"
)

type PilotAuthorization struct {
	Operation string              `json:"operation"`
	Scope     security.PilotScope `json:"scope"`
	ExpiresAt time.Time           `json:"expires_at"`
}

func (a *API) pilotAdmin(r *http.Request) bool {
	want := a.Settings.FleetRegistryToken
	got := r.Header.Get("Authorization")
	return a.Settings.IsolatedPilot && len(want) >= 24 && subtle.ConstantTimeCompare([]byte(got), []byte("Bearer "+want)) == 1
}
func (a *API) authorizePilot(w http.ResponseWriter, r *http.Request) {
	if !a.Settings.IsolatedPilot {
		a.fail(w, 404, "PILOT_DISABLED")
		return
	}
	if !a.pilotAdmin(r) {
		a.fail(w, 401, "PILOT_OPERATOR_REQUIRED")
		return
	}
	var q PilotAuthorization
	if body(r, &q) != nil {
		a.fail(w, 400, "PILOT_INVALID_SCOPE")
		return
	}
	if q.Scope.Node != a.Settings.PilotNode || q.Scope.Device != a.Settings.PilotDevice || q.Scope.Target != a.Settings.PilotTarget {
		a.fail(w, 403, "PILOT_CONFIG_SCOPE_DENIED")
		return
	}
	g, e := a.Store.AuthorizePilot(r.Context(), q, time.Now().UTC())
	if e != nil {
		a.fail(w, 409, "PILOT_AUTHORIZATION_REJECTED")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(map[string]string{"grant_id": g.ID})
}
func (s *Store) AuthorizePilot(ctx context.Context, q PilotAuthorization, now time.Time) (security.PilotGrant, error) {
	if !security.FleetNodeID(q.Operation) || !q.Scope.Valid() || !q.ExpiresAt.After(now) || q.ExpiresAt.Sub(now) > security.PilotMaxTTL {
		return security.PilotGrant{}, security.ErrPilot
	}
	ent, e := s.DeviceEntitlement(ctx, q.Scope.Device)
	if e != nil || !ent.Active(now) || !ent.TrialUntil.IsZero() && !ent.paidActive(now) && q.ExpiresAt.After(ent.TrialUntil) {
		return security.PilotGrant{}, security.ErrPilot
	}
	encoded, _ := json.Marshal(q)
	sum := sha256.Sum256(encoded)
	fingerprint := hex.EncodeToString(sum[:])
	tx, e := s.DB.Begin(ctx)
	if e != nil {
		return security.PilotGrant{}, e
	}
	defer tx.Rollback(ctx)
	if _, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(724221)"); e != nil {
		return security.PilotGrant{}, e
	}
	var old []byte
	var fp string
	e = tx.QueryRow(ctx, "SELECT document,fingerprint FROM isolated_pilot_grants WHERE operation=$1", q.Operation).Scan(&old, &fp)
	if e == nil {
		var g security.PilotGrant
		if fp != fingerprint || json.Unmarshal(old, &g) != nil || g.Validate(now) != nil {
			return g, security.ErrPilot
		}
		return g, tx.Commit(ctx)
	}
	if !errors.Is(e, pgx.ErrNoRows) {
		return security.PilotGrant{}, e
	}
	cohort, e := readFleetCohort(ctx, tx)
	if e != nil || cohort.Enabled {
		return security.PilotGrant{}, security.ErrPilot
	}
	node, e := readFleetRow(ctx, tx, q.Scope.Node, true)
	if e != nil || node.Fleet == nil || node.Fleet.ArtifactTransition != nil || !node.Fleet.Managed || node.Fleet.Phase != security.FleetDrain || node.Address != q.Scope.Address {
		return security.PilotGrant{}, security.ErrPilot
	}
	version, e := readFleetVersion(ctx, tx)
	m := node.Fleet
	if e != nil || !m.Sampled || m.AppliedVersion != version || m.Observed.After(now.Add(3*time.Second)) || !m.Observed.Add(security.FleetFreshness).After(now) || m.Load.Sessions >= m.Limits.Sessions || m.Load.Flows >= m.Limits.Flows || !m.Load.Valid() || m.Load.Bits >= m.Limits.Bits || q.Scope.BitsPerSecond > m.Limits.Bits-m.Load.Bits || m.Load.Packets >= m.Limits.Packets {
		return security.PilotGrant{}, security.ErrPilot
	}
	var public string
	var revoked bool
	if tx.QueryRow(ctx, "SELECT public_key,revoked FROM devices WHERE id=$1 FOR SHARE", q.Scope.Device).Scan(&public, &revoked) != nil || revoked {
		return security.PilotGrant{}, security.ErrPilot
	}
	key, e := security.DecodePublicKey(public)
	if e != nil || security.Fingerprint(key) != q.Scope.DeviceKey {
		return security.PilotGrant{}, security.ErrPilot
	}
	var count int
	if e = tx.QueryRow(ctx, "SELECT count(*) FROM isolated_pilot_grants WHERE node_id=$1 AND expires_at>$2", q.Scope.Node, now).Scan(&count); e != nil || count != 0 {
		return security.PilotGrant{}, security.ErrPilot
	}
	id, e := security.NewID()
	if e != nil {
		return security.PilotGrant{}, e
	}
	g := security.PilotGrant{Schema: 1, ID: id, Scope: q.Scope, IssuedAt: now, ExpiresAt: q.ExpiresAt}
	raw, _ := json.Marshal(g)
	_, e = tx.Exec(ctx, "INSERT INTO isolated_pilot_grants(id,operation,fingerprint,node_id,device_id,document,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7)", id, q.Operation, fingerprint, q.Scope.Node, q.Scope.Device, raw, q.ExpiresAt)
	if e != nil {
		return security.PilotGrant{}, e
	}
	return g, tx.Commit(ctx)
}
func (a *API) pilotTicket(w http.ResponseWriter, r *http.Request) {
	if !a.Settings.IsolatedPilot {
		a.fail(w, 404, "PILOT_DISABLED")
		return
	}
	var q struct {
		Proof   security.Proof `json:"proof"`
		GrantID string         `json:"grant_id"`
	}
	if body(r, &q) != nil || q.Proof.RelayID != security.PilotAudience {
		a.fail(w, 400, "PILOT_PROOF_REQUIRED")
		return
	}
	now := time.Now().UTC()
	if q.Proof.DeviceID != a.Settings.PilotDevice {
		a.fail(w, 403, "PILOT_CONFIG_SCOPE_DENIED")
		return
	}
	d, e := a.Store.Device(r.Context(), q.Proof.DeviceID)
	if e != nil || d.Revoked {
		a.fail(w, 401, "PILOT_DEVICE_UNAVAILABLE")
		return
	}
	pub, e := security.DecodePublicKey(d.PublicKey)
	if e != nil || q.Proof.Verify(pub, now) != nil {
		a.fail(w, 401, "PILOT_PROOF_INVALID")
		return
	}
	ent, e := a.Store.DeviceEntitlement(r.Context(), d.ID)
	if e != nil || !ent.Active(now) {
		a.fail(w, 402, "PILOT_SUBSCRIPTION_REQUIRED")
		return
	}
	g, e := a.Store.issuePilot(r.Context(), q.GrantID, q.Proof, security.Fingerprint(pub), now)
	if e != nil {
		a.fail(w, 403, "PILOT_SCOPE_OR_ISSUANCE_DENIED")
		return
	}
	a.sendFleetSigned(w, security.PilotDomain, g)
}
func (s *Store) issuePilot(ctx context.Context, id string, proof security.Proof, key string, now time.Time) (security.PilotGrant, error) {
	device := proof.DeviceID
	tx, e := s.DB.Begin(ctx)
	if e != nil {
		return security.PilotGrant{}, e
	}
	defer tx.Rollback(ctx)
	var raw []byte
	var issued, revoked bool
	e = tx.QueryRow(ctx, "SELECT document,issued,revoked FROM isolated_pilot_grants WHERE id=$1 FOR UPDATE", id).Scan(&raw, &issued, &revoked)
	var g security.PilotGrant
	if e != nil || issued || revoked || json.Unmarshal(raw, &g) != nil || g.Validate(now) != nil || g.Scope.Device != device || g.Scope.DeviceKey != key {
		return g, security.ErrPilot
	}
	cohort, e := readFleetCohort(ctx, tx)
	if e != nil || cohort.Enabled {
		return g, security.ErrPilot
	}
	node, e := readFleetRow(ctx, tx, g.Scope.Node, false)
	if e != nil || node.Fleet == nil || node.Fleet.ArtifactTransition != nil || node.Fleet.Phase != security.FleetDrain || node.Address != g.Scope.Address {
		return g, security.ErrPilot
	}
	var pk string
	var dead bool
	if tx.QueryRow(ctx, "SELECT public_key,revoked FROM devices WHERE id=$1 FOR SHARE", device).Scan(&pk, &dead) != nil || dead {
		return g, security.ErrPilot
	}
	pub, e := security.DecodePublicKey(pk)
	if e != nil || security.Fingerprint(pub) != key {
		return g, security.ErrPilot
	}
	if _, e = tx.Exec(ctx, "INSERT INTO auth_nonces(device_id,nonce,expires_at) VALUES($1,$2,$3)", device, proof.Nonce, now.Add(2*time.Minute)); e != nil {
		return g, security.ErrPilot
	}
	if _, e = tx.Exec(ctx, "UPDATE isolated_pilot_grants SET issued=true WHERE id=$1", id); e != nil {
		return g, e
	}
	return g, tx.Commit(ctx)
}
func (a *API) revokePilot(w http.ResponseWriter, r *http.Request) {
	if !a.Settings.IsolatedPilot {
		a.fail(w, 404, "PILOT_DISABLED")
		return
	}
	if !a.pilotAdmin(r) {
		a.fail(w, 401, "PILOT_OPERATOR_REQUIRED")
		return
	}
	var q struct {
		ID string `json:"grant_id"`
	}
	if body(r, &q) != nil || len(q.ID) != 32 {
		a.fail(w, 400, "PILOT_INVALID_ID")
		return
	}
	tag, e := a.Store.DB.Exec(r.Context(), "UPDATE isolated_pilot_grants SET revoked=true WHERE id=$1 AND node_id=$2 AND device_id=$3 AND document #>> '{scope,target}'=$4", q.ID, a.Settings.PilotNode, a.Settings.PilotDevice, a.Settings.PilotTarget.String())
	if e != nil {
		a.fail(w, 503, "PILOT_REVOKE_UNAVAILABLE")
		return
	}
	if tag.RowsAffected() != 1 {
		a.fail(w, 404, "PILOT_SCOPE_NOT_FOUND")
		return
	}
	w.WriteHeader(204)
}

func (a *API) checkPilot(w http.ResponseWriter, r *http.Request) {
	if !a.Settings.IsolatedPilot {
		a.fail(w, 404, "PILOT_DISABLED")
		return
	}
	var q struct {
		Grant json.RawMessage `json:"grant"`
		Nonce string          `json:"nonce"`
	}
	if body(r, &q) != nil || len(q.Nonce) != 32 {
		a.fail(w, 400, "PILOT_INVALID_DOCUMENT")
		return
	}
	now := time.Now().UTC()
	keys := map[string]ed25519.PublicKey{a.Settings.KeyID: a.Settings.SigningKey.Public().(ed25519.PublicKey)}
	g, e := security.VerifyPilot(keys, q.Grant, now)
	if e != nil || g.Scope.Node != a.Settings.PilotNode || g.Scope.Device != a.Settings.PilotDevice || g.Scope.Target != a.Settings.PilotTarget {
		a.fail(w, 403, "PILOT_INVALID_DOCUMENT")
		return
	}
	if e = a.Store.checkPilot(r.Context(), g, now); e != nil {
		a.fail(w, 403, "PILOT_CURRENT_ADMISSION_DENIED")
		return
	}
	a.sendFleetSigned(w, security.PilotCheckDomain, security.PilotCheck{Nonce: q.Nonce, ID: g.ID, Boot: g.Scope.Boot, Allowed: true, IssuedAt: now, ExpiresAt: minTime(now.Add(3*time.Second), g.ExpiresAt)})
}
func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
func (s *Store) checkPilot(ctx context.Context, g security.PilotGrant, now time.Time) error {
	tx, e := s.DB.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	var raw []byte
	var issued, revoked bool
	if tx.QueryRow(ctx, "SELECT document,issued,revoked FROM isolated_pilot_grants WHERE id=$1", g.ID).Scan(&raw, &issued, &revoked) != nil || !issued || revoked {
		return security.ErrPilot
	}
	var stored security.PilotGrant
	if json.Unmarshal(raw, &stored) != nil || stored != g || g.Validate(now) != nil {
		return security.ErrPilot
	}
	cohort, e := readFleetCohort(ctx, tx)
	if e != nil || cohort.Enabled {
		return security.ErrPilot
	}
	node, e := readFleetRow(ctx, tx, g.Scope.Node, false)
	if e != nil || node.Fleet == nil || node.Fleet.ArtifactTransition != nil || node.Fleet.Phase != security.FleetDrain || node.Address != g.Scope.Address {
		return security.ErrPilot
	}
	var public string
	var deviceRevoked bool
	e = tx.QueryRow(ctx, "SELECT public_key,revoked FROM devices WHERE id=$1", g.Scope.Device).Scan(&public, &deviceRevoked)
	if e != nil || deviceRevoked {
		return security.ErrPilot
	}
	pub, e := security.DecodePublicKey(public)
	if e != nil || security.Fingerprint(pub) != g.Scope.DeviceKey {
		return security.ErrPilot
	}
	ent, e := deviceEntitlement(ctx, tx, g.Scope.Device)
	if e != nil || !ent.Active(now) {
		return security.ErrPilot
	}
	return tx.Commit(ctx)
}

// Optional storage is created only on explicit feature enable. Ordinary Migrate
// remains schema15 and old deployment/rollback consumers remain unchanged.
func (s *Store) enablePilotStorage(ctx context.Context) error {
	tx, e := s.DB.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	if _, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(724222)"); e != nil {
		return e
	}
	raw, e := migrations.ReadFile("migrations/pilot_001.sql")
	if e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, string(raw)); e != nil {
		return e
	}
	return tx.Commit(ctx)
}
