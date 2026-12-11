package clientservice

import "strings"

// The release process may opt a signed service binary into a fallback for
// exactly one previously installed HTTPS endpoint using Go linker -X flags.
// The ordinary/test build leaves both empty. Neither value is read from the
// environment, downloaded from the network, nor written to service.json.
var releaseControlPlaneFallbackPrimary string
var releaseControlPlaneFallbackAddr string

func effectiveControlPlaneFallback(m Manifest) string {
	switch m.ControlPlaneFallbackAddr {
	case "off":
		return ""
	case "":
		// Consult the signed binary's opt-in below.
	default:
		return m.ControlPlaneFallbackAddr
	}
	if releaseControlPlaneFallbackPrimary == "" || releaseControlPlaneFallbackAddr == "" {
		return ""
	}
	// The API client already treats a final slash in a base URL as a
	// separator. Do not equate any other host, port, path or URL form.
	if strings.TrimSuffix(m.ControlPlaneURL, "/") != strings.TrimSuffix(releaseControlPlaneFallbackPrimary, "/") {
		return ""
	}
	return releaseControlPlaneFallbackAddr
}
