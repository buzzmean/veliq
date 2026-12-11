package browserfixture

import (
	"context"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestDocumentationDNSAnswerAffectsOnlyNamedFixtureOrigin(t *testing.T) {
	f, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	alias := netip.MustParseAddr("192.0.2.87")
	if err := f.SetDocumentationDNSAnswer("ChatGPT.com.", alias); err != nil {
		t.Fatal(err)
	}
	for _, rejected := range []string{"127.0.0.1", "8.8.8.8", "192.168.1.1", "::1"} {
		if err := f.SetDocumentationDNSAnswer("chatgpt.com", netip.MustParseAddr(rejected)); err == nil {
			t.Fatalf("unsafe override accepted: %s", rejected)
		}
	}
	f.PoisonTelegramDNS.Store(true)
	for name, expected := range map[string]netip.Addr{
		"chatgpt.com":      alias,
		"ordinary.example": netip.MustParseAddr("127.0.0.1"),
		"web.telegram.org": netip.MustParseAddr("127.0.0.3"),
	} {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		addrs, err := f.Resolver.LookupNetIP(ctx, "ip4", name)
		cancel()
		if err != nil || len(addrs) != 1 || addrs[0] != expected {
			t.Fatalf("%s: addresses %v, error %v, want %s", name, addrs, err, expected)
		}
	}
}

func TestBootstrapKeepsPassCriteriaAndReportsEachFailedHost(t *testing.T) {
	f, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.ExpectedFailures = map[int][]string{3: {"chatgpt.com", "blocked.example"}}
	res := httptest.NewRecorder()
	f.serve(res, httptest.NewRequest("GET", "https://ordinary.example/bootstrap?stage=3", nil))
	page := res.Body.String()
	for _, check := range []string{
		`const expectedFailures=["chatgpt.com","blocked.example"];`,
		"Promise.allSettled(checks)",
		"throw Error(h+': '+String(e))",
		"throw Error(h+': UNEXPECTED PROTECTED SUCCESS')",
		"throw Error(h+': wrong nonce')",
		"NEEXITLAG_PASS_" + f.Nonce + "_3",
	} {
		if !strings.Contains(page, check) {
			t.Fatalf("bootstrap missing evidence gate %q", check)
		}
	}
}
