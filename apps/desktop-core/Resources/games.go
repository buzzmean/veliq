// Package gamecatalog читает тот же встроенный каталог, что и настольный клиент.
package gamecatalog

import (
	_ "embed"
	"encoding/json"
	"strings"
)

//go:embed GameCatalog.json
var catalog []byte

func Executables() (map[string]bool, error) {
	var data struct {
		Games []struct{ Executables []string }
	}
	if err := json.Unmarshal(catalog, &data); err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, g := range data.Games {
		for _, exe := range g.Executables {
			out[strings.ToLower(exe)] = true
		}
	}
	return out, nil
}
