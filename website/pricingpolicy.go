// Package website exposes the same pricing policy used by the public website.
package website

import (
	"embed"
	"encoding/json"
)

//go:embed assets/pricing-policy.json
var files embed.FS

type Policy struct {
	Version  string `json:"version"`
	OpenBeta struct {
		Enabled  bool `json:"enabled"`
		Discount int  `json:"discount"`
	} `json:"open_beta"`
}

func PricingPolicy() Policy {
	raw, err := files.ReadFile("assets/pricing-policy.json")
	if err != nil {
		panic(err)
	}
	var p Policy
	if err := json.Unmarshal(raw, &p); err != nil {
		panic(err)
	}
	if p.Version == "" || p.OpenBeta.Discount != 50 {
		panic("invalid pricing policy")
	}
	return p
}
