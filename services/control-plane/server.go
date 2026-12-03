package controlplane

import (
	"context"
	"crypto"
	"crypto/ed25519"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/buzzmean/veliq/core/locallearning"
	"github.com/buzzmean/veliq/core/optimizer"
	"github.com/buzzmean/veliq/core/profiles"
	"github.com/buzzmean/veliq/core/security"
	"github.com/buzzmean/veliq/core/traffic"
)

type Settings struct {
	ArtifactTransitions bool
	ArtifactNode        string
	ArtifactPlatform    string
	ArtifactReleaseKeys map[string]ed25519.PublicKey
	ArtifactWitnessKeys map[string]ed25519.PublicKey
	ArtifactReturnToken string
	// IsolatedPilot is explicit opt-in; nil/false leaves all normal admission unchanged.
	IsolatedPilot bool
	PilotNode     string
	PilotDevice   string
	PilotTarget   netip.AddrPort

	RelayTrafficFile     string
	LocalCatalogFile     string
	LocalLearningFile    string
	EnrollmentProbeToken string
	AdminToken           string
	FleetRegistryToken   string
	KeyID                string
	SigningKey           ed25519.PrivateKey
	CA                   *x509.Certificate
	CAKey                crypto.Signer
	ServerCertificate    *x509.Certificate
	// Accounts and subscriptions. The cabinet API stays off until AccountOrigin
	// is set; subscription periods are only enforced with EnforceSubscription.
	AccountOrigin         string
	Mailer                Mailer
	Plans                 []Plan
	Payments              PaymentProvider
	EnforceSubscription   bool
	PersonalTrials        bool
	ClubVerificationToken string
}
type API struct {
	relayTrafficMu                            sync.Mutex
	traffic                                   *traffic.Month
	localCatalogMu                            sync.Mutex
	localLearningMu                           sync.Mutex
	learning                                  *locallearning.Broker
	Store                                     *Store
	Settings                                  Settings
	Requests, Errors, AuthFailures, Telemetry atomic.Uint64
	LatencyNS                                 atomic.Uint64
	limit                                     *limiter
	enrollIP, enrollCode                      *limiter
	loginIP                                   *limiter
	fleetTickets                              *limiter
	loginDeliveries                           chan struct{}
}

func New(s *Store, c Settings) (*API, error) {
	if c.IsolatedPilot && (len(c.FleetRegistryToken) < 24 || !security.FleetNodeID(c.PilotNode) || c.PilotDevice == "" || len(c.PilotDevice) > 128 || !c.PilotTarget.IsValid() || c.PilotTarget.Port() == 0 || c.PilotTarget.Port() == 53) {
		return nil, errors.New("isolated pilot requires one pinned node, device and target")
	}
	if len(c.AdminToken) < 24 || len(c.SigningKey) != ed25519.PrivateKeySize || c.KeyID == "" || c.CA == nil || c.CAKey == nil {
		return nil, errors.New("admin token, signing key and device CA required")
	}
	if c.ClubVerificationToken != "" && (len(c.ClubVerificationToken) < 32 || c.ClubVerificationToken == c.AdminToken || c.ClubVerificationToken == c.EnrollmentProbeToken || strings.ContainsAny(c.ClubVerificationToken, " \t\r\n")) {
		return nil, errors.New("distinct club verification token of at least 32 characters required")
	}
	if token := c.FleetRegistryToken; token != "" &&
		(len(token) < 24 || len(token) > 256 || strings.ContainsAny(token, " \r\n\t") ||
			subtle.ConstantTimeCompare([]byte(token), []byte(c.AdminToken)) == 1) {
		return nil, errors.New("invalid fleet registry credential")
	}
	if token := c.ArtifactReturnToken; token != "" && (!c.ArtifactTransitions || c.ArtifactPlatform != "linux-amd64" ||
		len(token) < 32 || len(token) > 256 || strings.ContainsAny(token, " \r\n\t\x00") ||
		token == c.FleetRegistryToken || token == c.AdminToken || token == c.EnrollmentProbeToken || token == c.ClubVerificationToken) {
		return nil, errors.New("invalid or reused artifact return credential")
	}
	if e := validateArtifactAuthority(c); e != nil {
		return nil, e
	}
	c.ArtifactReleaseKeys = cloneArtifactKeys(c.ArtifactReleaseKeys)
	c.ArtifactWitnessKeys = cloneArtifactKeys(c.ArtifactWitnessKeys)
	if c.IsolatedPilot {
		if s == nil {
			return nil, errors.New("pilot storage required")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if e := s.enablePilotStorage(ctx); e != nil {
			return nil, e
		}
	}
	return &API{Store: s, Settings: c, limit: newLimiter(time.Now()), enrollIP: newEnrollmentLimiter(time.Now()), enrollCode: newEnrollmentLimiter(time.Now()), loginIP: newLoginLimiter(time.Now()), fleetTickets: newFleetTicketLimiter(time.Now()), loginDeliveries: make(chan struct{}, 2)}, nil
}
func (a *API) publish(ctx context.Context) ([]byte, error) {
	pub := a.Settings.SigningKey.Public().(ed25519.PublicKey)
	return a.Store.Publish(ctx, a.Settings.KeyID, a.Settings.SigningKey, map[string]string{a.Settings.KeyID: base64.RawURLEncoding.EncodeToString(pub)})
}
func (a *API) Initialize(ctx context.Context) error {
	raw, e := a.Store.LatestConfig(ctx)
	if e == nil {
		_, e = security.ValidateConfig(map[string]ed25519.PublicKey{a.Settings.KeyID: a.Settings.SigningKey.Public().(ed25519.PublicKey)}, raw, time.Now())
	}
	if e != nil {
		_, e = a.publish(ctx)
	}
	return e
}
func (a *API) admin(r *http.Request) bool {
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	return len(token) == len(a.Settings.AdminToken) && subtle.ConstantTimeCompare([]byte(token), []byte(a.Settings.AdminToken)) == 1
}
func body(r *http.Request, v any) error {
	b, e := io.ReadAll(io.LimitReader(r.Body, security.MaxDocument+1))
	if e != nil {
		return e
	}
	return security.Parse(b, v)
}
func respond(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
func (a *API) fail(w http.ResponseWriter, status int, msg string) {
	a.Errors.Add(1)
	respond(w, status, map[string]string{"error": msg})
}
func (a *API) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("POST /api/v1/fleet/pilot/authorize", a.authorizePilot)
	m.HandleFunc("POST /api/v1/fleet/pilot/ticket", a.pilotTicket)
	m.HandleFunc("POST /api/v1/fleet/pilot/revoke", a.revokePilot)
	m.HandleFunc("POST /api/v1/fleet/pilot/check", a.checkPilot)
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), time.Second)
		defer cancel()
		if a.Store.DB.Ping(ctx) != nil {
			a.fail(w, 503, "database unavailable")
			return
		}
		respond(w, 200, map[string]string{"status": "ok"})
	})
	m.HandleFunc("GET /metrics", a.metrics)
	m.HandleFunc("POST /api/v1/auth", a.auth)
	m.HandleFunc("POST /api/v1/enroll", a.enroll)
	m.HandleFunc("GET /api/v1/enroll/policy", a.enrollmentPolicy)
	m.HandleFunc("POST /api/v1/enroll/device/start", a.deviceLinkStart)
	m.HandleFunc("POST /api/v1/enroll/device/poll", a.deviceLinkPoll)
	m.HandleFunc("POST /api/v1/enroll/club", a.enrollClub)
	m.HandleFunc("POST /api/v1/account/profile", a.accountProfile)
	m.HandleFunc("/api/v1/account/device-links/", a.accountDeviceLink)
	m.HandleFunc("/api/v1/account/club-images", a.accountClubImages)
	m.HandleFunc("/api/v1/account/club-images/", a.accountClubImages)
	m.HandleFunc("/api/v1/codes", a.codes)
	m.HandleFunc("/api/v1/codes/", a.codes)
	m.HandleFunc("GET /api/v1/config", a.config)
	m.HandleFunc("/api/v1/local/catalog", a.localCatalog)
	m.HandleFunc("POST /api/v1/local/learning", a.localLearning)
	m.HandleFunc("/api/v1/relays/traffic", a.relayTraffic)
	m.HandleFunc("GET /api/v1/version", func(w http.ResponseWriter, r *http.Request) {
		respond(w, 200, map[string]string{"version": "0.3.0-dev", "ipc_version": "1"})
	})
	m.HandleFunc("/api/v1/devices", a.devices)
	m.HandleFunc("POST /api/v1/devices/renew", a.renewCertificate)
	m.HandleFunc("/api/v1/relays", a.relays)
	m.HandleFunc("POST /api/v1/relays/heartbeat", a.heartbeat)
	m.HandleFunc("POST /api/v1/fleet/config", a.fleetConfig)
	m.HandleFunc("POST /api/v1/fleet/heartbeat", a.fleetHeartbeat)
	m.HandleFunc("GET /api/v1/fleet/registry", a.fleetRegistry)
	m.HandleFunc("POST /api/v1/fleet/registry", a.fleetRegistry)
	m.HandleFunc("/api/v1/apps", a.apps)
	m.HandleFunc("POST /api/v1/telemetry", a.telemetry)
	m.HandleFunc("POST /api/v1/subscription/status", a.subscriptionStatus)
	m.HandleFunc("GET /api/v1/device/details", func(w http.ResponseWriter, r *http.Request) { respond(w, 200, map[string]bool{"supported": true}) })
	m.HandleFunc("POST /api/v1/device/details", a.deviceDetails)
	m.HandleFunc("POST /api/v1/club/health/persistent", a.persistentClubHealth)
	m.HandleFunc("GET /api/v1/account/diagnostics", a.accountDiagnostics)
	m.HandleFunc("GET /api/v1/account/diagnostics/view", a.accountDiagnostics)
	m.HandleFunc("POST /api/v1/account/login/start", a.loginStart)
	m.HandleFunc("POST /api/v1/account/login/verify", a.loginVerify)
	m.HandleFunc("POST /api/v1/account/logout", a.logout)
	m.HandleFunc("GET /api/v1/account", a.accountView)
	m.HandleFunc("POST /api/v1/account/club-invitations/{action}", a.clubInvitation)
	m.HandleFunc("GET /api/v1/account/trial", a.trialAvailability)
	m.HandleFunc("POST /api/v1/account/trial/activate", a.trialActivate)
	m.HandleFunc("POST /api/v1/account/subscriptions", a.subscriptionCreate)
	m.HandleFunc("POST /api/v1/account/subscriptions/", a.subscriptionAction)
	m.HandleFunc("POST /api/v1/payments/webhook", a.paymentWebhook)
	m.HandleFunc("POST /api/v1/account/payments/{id}/refresh", a.paymentRefresh)
	m.HandleFunc("GET /api/v1/admin/subscriptions", a.adminSubscriptions)
	m.HandleFunc("GET /api/v1/admin/subscriptions/cutoff", a.adminSubscriptions)
	m.HandleFunc("POST /api/v1/admin/subscriptions/payments", a.adminSubscriptions)
	m.HandleFunc("POST /api/v1/admin/promotions/reconcile", a.reconcilePromotion)
	m.HandleFunc("GET /api/v1/club-verifications", a.clubVerificationQueue)
	m.HandleFunc("POST /api/v1/club-verifications/{id}/notified", a.clubVerificationNotified)
	m.HandleFunc("POST /api/v1/club-verifications/{id}/approve", a.clubVerificationApprove)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		defer func() { a.LatencyNS.Add(uint64(time.Since(start))) }()
		a.Requests.Add(1)
		// Liveness probes cost one ping and must work even when clients are throttled.
		allowed := r.URL.Path == "/healthz" || a.limit.allow(time.Now(), sourceKey(r))
		if !allowed {
			if strings.HasPrefix(r.URL.Path, "/api/v1/fleet/") {
				w.Header().Set("Retry-After", "1")
			}
			a.fail(w, 429, "rate limit")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		m.ServeHTTP(w, r.WithContext(ctx))
	})
}
func (a *API) auth(w http.ResponseWriter, r *http.Request) {
	var p security.Proof
	if body(r, &p) != nil {
		a.fail(w, 400, "invalid device proof")
		return
	}
	d, e := a.Store.Device(r.Context(), p.DeviceID)
	if e != nil || d.Revoked {
		a.AuthFailures.Add(1)
		a.fail(w, 401, "device unavailable")
		return
	}
	key, e := security.DecodePublicKey(d.PublicKey)
	if e != nil || p.Verify(key, time.Now()) != nil {
		a.AuthFailures.Add(1)
		a.fail(w, 401, "invalid device proof")
		return
	}
	ent, e := a.Store.DeviceEntitlement(r.Context(), d.ID)
	if e != nil {
		a.fail(w, 503, "SUBSCRIPTION_UNAVAILABLE")
		return
	}
	if (a.Settings.EnforceSubscription || ent.AccountBound) && !ent.Active(time.Now()) {
		a.fail(w, 402, "SUBSCRIPTION_EXPIRED")
		return
	}
	relays, e := a.Store.Relays(r.Context())
	if e != nil {
		a.fail(w, 503, "registry unavailable")
		return
	}
	exists := false
	for _, relay := range relays {
		if relay.ID == p.RelayID {
			exists = true
		}
	}
	if !exists {
		allowed, err := a.Store.fleetTicket(r.Context(), p.RelayID, d.ID)
		if err != nil {
			a.fail(w, 503, "fleet registry unavailable")
			return
		}
		if !allowed {
			a.fail(w, 400, "unknown relay")
			return
		}
		if !ent.Active(time.Now()) {
			a.fail(w, 402, "SUBSCRIPTION_EXPIRED")
			return
		}
		if !a.fleetTickets.allow(time.Now(), d.ID) {
			w.Header().Set("Retry-After", "1")
			a.fail(w, 429, "fleet ticket rate limit")
			return
		}
	}
	if e = a.Store.ConsumeProof(r.Context(), p); e != nil {
		a.AuthFailures.Add(1)
		a.fail(w, 401, "proof replay or revoked device")
		return
	}
	id, e := security.NewID()
	if e != nil {
		a.fail(w, 500, "identity generation failed")
		return
	}
	now := time.Now().UTC()
	ticket := security.Ticket{ID: id, DeviceID: d.ID, DeviceKey: security.Fingerprint(key), RelayID: p.RelayID, IssuedAt: now, ExpiresAt: now.Add(2 * time.Minute)}
	if !ent.TrialUntil.IsZero() && !ent.paidActive(now) {
		if !now.Before(ent.TrialUntil) {
			a.fail(w, 402, "SUBSCRIPTION_EXPIRED")
			return
		}
		ticket.TrialUntil = &ent.TrialUntil
		if ent.TrialUntil.Before(ticket.ExpiresAt) {
			ticket.ExpiresAt = ent.TrialUntil
		}
	}
	raw, e := security.Sign("ticket", a.Settings.KeyID, a.Settings.SigningKey, ticket)
	if e != nil {
		a.fail(w, 500, "signing failed")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(raw)
}
func (a *API) config(w http.ResponseWriter, r *http.Request) {
	raw, e := a.Store.LatestConfig(r.Context())
	if e != nil {
		a.fail(w, 503, "config unavailable")
		return
	}
	var cfg security.Config
	keys := map[string]ed25519.PublicKey{a.Settings.KeyID: a.Settings.SigningKey.Public().(ed25519.PublicKey)}
	if security.Verify("config", keys, raw, &cfg) != nil {
		a.fail(w, 500, "stored config invalid")
		return
	}
	if time.Until(cfg.ExpiresAt) < time.Hour {
		raw, e = a.publish(r.Context())
		if e != nil {
			a.fail(w, 503, "config refresh failed")
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(raw)
}
func (a *API) devices(w http.ResponseWriter, r *http.Request) {
	if !a.admin(r) {
		a.fail(w, 401, "administrator authorization required")
		return
	}
	switch r.Method {
	case "GET":
		all, e := a.Store.Devices(r.Context())
		if e != nil {
			a.fail(w, 503, "database unavailable")
			return
		}
		respond(w, 200, all)
	case "POST":
		var d Device
		if body(r, &d) != nil || len(d.ID) > 128 || d.ID == "" || len(d.Name) > 128 || d.Name == "" {
			a.fail(w, 400, "invalid device")
			return
		}
		pub, e := security.DecodePublicKey(d.PublicKey)
		if e != nil {
			a.fail(w, 400, "invalid device key")
			return
		}
		der, e := issueClientCertificate(a.Settings.CA, a.Settings.CAKey, pub, time.Now())
		if e != nil {
			a.fail(w, 500, "certificate issuance failed")
			return
		}
		if e = a.Store.Register(r.Context(), d); e != nil {
			a.fail(w, 409, "device already registered or database unavailable")
			return
		}
		respond(w, 201, map[string]string{"id": d.ID, "certificate": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))})
	case "DELETE":
		if e := a.Store.Revoke(r.Context(), r.URL.Query().Get("id")); e != nil {
			a.fail(w, 404, "device not found")
			return
		}
		if _, e := a.publish(r.Context()); e != nil {
			a.fail(w, 503, "revoked but config publication failed")
			return
		}
		respond(w, 200, map[string]string{"status": "revoked"})
	default:
		a.fail(w, 405, "method not allowed")
	}
}
func (a *API) relays(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case "GET":
		all, e := a.Store.Relays(r.Context())
		if e != nil {
			a.fail(w, 503, "database unavailable")
			return
		}
		respond(w, 200, all)
	case "POST":
		if !a.admin(r) {
			a.fail(w, 401, "administrator authorization required")
			return
		}
		var node optimizer.RelayCandidate
		if body(r, &node) != nil || node.ID == "" || len(node.ID) > 128 {
			a.fail(w, 400, "invalid relay")
			return
		}
		host, port, e := net.SplitHostPort(node.Address)
		if e != nil || host == "" || port == "" {
			a.fail(w, 400, "invalid relay address")
			return
		}
		if e = a.Store.PutRelay(r.Context(), node); e != nil {
			a.fail(w, 503, "database unavailable")
			return
		}
		if _, e = a.publish(r.Context()); e != nil {
			a.fail(w, 503, "config publication failed")
			return
		}
		token, e := security.NewID()
		if e != nil {
			a.fail(w, 500, "identity generation failed")
			return
		}
		hash := sha256.Sum256([]byte(token))
		if e = a.Store.SetHeartbeatToken(r.Context(), node.ID, hash[:]); e != nil {
			a.fail(w, 503, "database unavailable")
			return
		}
		respond(w, 201, map[string]any{"relay": node, "heartbeat_token": token})
	default:
		a.fail(w, 405, "method not allowed")
	}
}
func (a *API) apps(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case "GET":
		all, e := a.Store.Apps(r.Context())
		if e != nil {
			a.fail(w, 503, "database unavailable")
			return
		}
		respond(w, 200, all)
	case "POST":
		if !a.admin(r) {
			a.fail(w, 401, "administrator authorization required")
			return
		}
		var p profiles.Profile
		if body(r, &p) != nil || p.Validate() != nil {
			a.fail(w, 400, "invalid profile")
			return
		}
		if e := a.Store.PutApp(r.Context(), p); e != nil {
			a.fail(w, 503, "database unavailable")
			return
		}
		if _, e := a.publish(r.Context()); e != nil {
			a.fail(w, 503, "config publication failed")
			return
		}
		respond(w, 201, p)
	default:
		a.fail(w, 405, "method not allowed")
	}
}

type Telemetry struct {
	DeviceID string  `json:"device_id"`
	RTTMS    float64 `json:"rtt_ms"`
	JitterMS float64 `json:"jitter_ms"`
	Loss     float64 `json:"loss"`
	Bytes    uint64  `json:"bytes"`
	Version  string  `json:"version"`
}

func (a *API) telemetry(w http.ResponseWriter, r *http.Request) {
	if !a.admin(r) {
		a.fail(w, 401, "administrator authorization required")
		return
	}
	var t Telemetry
	if body(r, &t) != nil || t.Loss < 0 || t.Loss > 1 || t.RTTMS < 0 || t.JitterMS < 0 || len(t.Version) > 64 {
		a.fail(w, 400, "invalid telemetry")
		return
	}
	a.Telemetry.Add(1)
	respond(w, 202, map[string]string{"status": "accepted"})
}
func (a *API) metrics(w http.ResponseWriter, r *http.Request) {
	var healthy, devices, connected int
	a.Store.DB.QueryRow(r.Context(), "SELECT count(*) FROM relay_nodes WHERE heartbeat_at > now()-interval '60 seconds' AND healthy").Scan(&healthy)
	a.Store.DB.QueryRow(r.Context(), "SELECT count(*) FROM devices WHERE NOT revoked").Scan(&devices)
	a.Store.DB.QueryRow(r.Context(), "SELECT count(*) FROM devices WHERE NOT revoked AND last_authenticated_at > now()-interval '30 minutes'").Scan(&connected)
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	fmt.Fprintf(w, "neexitlag_api_requests_total %d\nneexitlag_api_errors_total %d\nneexitlag_auth_failures_total %d\nneexitlag_api_latency_seconds_sum %g\nneexitlag_healthy_relays %d\nneexitlag_registered_devices %d\n# HELP neexitlag_connected_devices Devices authenticated in the last 30 minutes; lease estimate, not live relay inventory.\nneexitlag_connected_devices %d\nneexitlag_telemetry_accepted_total %d\n", a.Requests.Load(), a.Errors.Load(), a.AuthFailures.Load(), float64(a.LatencyNS.Load())/1e9, healthy, devices, connected, a.Telemetry.Load())
}

// Ed25519 does not use certificate-signing randomness; still use the standard CSPRNG.
type nilReader struct{}

func (nilReader) Read(b []byte) (int, error) { return cryptorand.Read(b) }

func (a *API) heartbeat(w http.ResponseWriter, r *http.Request) {
	var input struct {
		ID      string  `json:"id"`
		Healthy bool    `json:"healthy"`
		Load    float64 `json:"load"`
	}
	if body(r, &input) != nil || input.Load < 0 || input.Load > 1 {
		a.fail(w, 400, "invalid heartbeat")
		return
	}
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if len(token) != 32 {
		a.fail(w, 401, "relay authorization required")
		return
	}
	hash := sha256.Sum256([]byte(token))
	if e := a.Store.Heartbeat(r.Context(), input.ID, hash[:], input.Healthy, input.Load); e != nil {
		a.fail(w, 401, "invalid relay identity")
		return
	}
	raw, e := a.Store.LatestConfig(r.Context())
	if e == nil {
		var cfg security.Config
		keys := map[string]ed25519.PublicKey{a.Settings.KeyID: a.Settings.SigningKey.Public().(ed25519.PublicKey)}
		if security.Verify("config", keys, raw, &cfg) == nil && time.Since(cfg.GeneratedAt) > 30*time.Second {
			if _, e = a.publish(r.Context()); e != nil {
				a.fail(w, 503, "config publication failed")
				return
			}
		}
	}
	respond(w, 200, map[string]string{"status": "accepted"})
}

// ClientCertificateLifetime is the validity of issued device certificates. Devices
// renew through /api/v1/devices/renew well before expiry.
const ClientCertificateLifetime = 30 * 24 * time.Hour

func issueClientCertificate(ca *x509.Certificate, caKey crypto.Signer, pub ed25519.PublicKey, now time.Time) ([]byte, error) {
	serialText, e := security.NewID()
	if e != nil {
		return nil, e
	}
	serial := new(big.Int)
	serial.SetString(serialText, 16)
	cert := &x509.Certificate{SerialNumber: serial, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(ClientCertificateLifetime), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	return x509.CreateCertificate(nilReader{}, cert, ca, pub, caKey)
}

// renewCertificate reissues the certificate for the key the device is already
// registered with. The device proves possession of that key (fresh, single-use
// proof bound to the renewal audience, so ticket proofs cannot be replayed here);
// the key and identity never change and revoked devices are refused.
func (a *API) renewCertificate(w http.ResponseWriter, r *http.Request) {
	var p security.Proof
	if body(r, &p) != nil || p.RelayID != security.RenewalAudience {
		a.fail(w, 400, "invalid renewal proof")
		return
	}
	d, e := a.Store.Device(r.Context(), p.DeviceID)
	if e != nil || d.Revoked {
		a.AuthFailures.Add(1)
		a.fail(w, 401, "device unavailable")
		return
	}
	key, e := security.DecodePublicKey(d.PublicKey)
	if e != nil || p.Verify(key, time.Now()) != nil {
		a.AuthFailures.Add(1)
		a.fail(w, 401, "invalid device proof")
		return
	}
	if e = a.Store.ConsumeProof(r.Context(), p); e != nil {
		a.AuthFailures.Add(1)
		a.fail(w, 401, "proof replay or revoked device")
		return
	}
	der, e := issueClientCertificate(a.Settings.CA, a.Settings.CAKey, key, time.Now())
	if e != nil {
		a.fail(w, 500, "certificate issuance failed")
		return
	}
	respond(w, 200, map[string]string{"id": d.ID, "certificate": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))})
}
