package browserproxy

import "strings"

// Diagnostic-only, bounded Store investigation scope. This never grants access
// or changes routing. Other public zones retain only their last two labels;
// private/unknown zones are aggregated. No URLs, headers, SID or IP are retained.
func (s *Server) observeOwnerSIDDomain(host string) {
	key := "OTHER"
	canonical, err := CanonicalHost(host)
	if err == nil {
		for _, suffix := range []string{"sfx.ms", "s-microsoft.com", "msedge.net", "windows.com", "akadns.net", "edgesuite.net", "live.com", "microsoft.com", "windowsupdate.com", "msftconnecttest.com", "microsoftonline.com", "windows.net", "msauth.net", "msftauth.net", "msftauthimages.net", "microsoftonline-p.com"} {
			if canonical == suffix || strings.HasSuffix(canonical, "."+suffix) {
				key = canonical
				break
			}
		}
		if key == "OTHER" {
			parts := strings.Split(canonical, ".")
			if len(parts) >= 2 {
				switch parts[len(parts)-1] {
				case "com", "net", "org", "ms":
					key = "OTHER_PUBLIC:" + strings.Join(parts[len(parts)-2:], ".")
				}
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ownerSIDDomains == nil {
		s.ownerSIDDomains = map[string]uint64{}
	}
	if _, exists := s.ownerSIDDomains[key]; !exists && len(s.ownerSIDDomains) >= 32 {
		key = "OVERFLOW"
	}
	s.ownerSIDDomains[key]++
}
