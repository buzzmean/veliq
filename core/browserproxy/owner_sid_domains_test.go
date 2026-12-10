package browserproxy

import (
	"fmt"
	"sync"
	"testing"
)

func TestOwnerSIDDomainEvidenceBoundedAndPrivate(t *testing.T) {
	s := &Server{}
	for _, host := range []string{"private.internal", "microsoft.com.attacker.example", "https://login.live.com/?token=secret", "127.0.0.1"} {
		s.observeOwnerSIDDomain(host)
	}
	if len(s.ownerSIDDomains) != 1 || s.ownerSIDDomains["OTHER"] != 4 {
		t.Fatal("private or malformed authority escaped aggregation")
	}
	s.observeOwnerSIDDomain("login.live.com")
	if s.ownerSIDDomains["login.live.com"] != 1 {
		t.Fatal("expected scoped domain evidence")
	}
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(i int) { defer wg.Done(); s.observeOwnerSIDDomain(fmt.Sprintf("host%d.microsoft.com", i)) }(i)
	}
	wg.Wait()
	if len(s.ownerSIDDomains) > 33 || s.ownerSIDDomains["OVERFLOW"] == 0 {
		t.Fatal("unbounded diagnostic domain cardinality")
	}
}
