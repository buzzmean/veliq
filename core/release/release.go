// Package release describes a signed VELIQ release published on GitHub Releases.
// The manifest is signed with the control-plane config key (domain "release");
// the Setup binary itself is bound by size and SHA-256.
package release

import (
	"encoding/hex"
	"errors"
	"regexp"
	"strconv"
	"strings"
)

const Domain = "release"
const SilentDomain = "release-silent-v1"
const SilentManifestAsset = "veliq-release-silent-v1.json"

// ManifestAsset and SetupAsset are the GitHub release asset names.
const ManifestAsset = "veliq-release.json"
const SetupAsset = "VELIQ-Setup.exe"

// MaxSetupSize bounds the download; the current Setup is ~100 MiB.
const MaxSetupSize = 512 << 20

type Manifest struct {
	// Build — совместимый монотонный номер из VERSION; clients
	// install only a strictly newer build than their own.
	Build       uint64 `json:"build"`
	Version     string `json:"version"`
	Commit      string `json:"commit"`
	SetupSize   int64  `json:"setup_size"`
	SetupSHA256 string `json:"setup_sha256"`
}

// VersionBuild сохраняет номера 0.3.x и поддерживает следующие ветки semver.
func VersionBuild(version string) (uint64, error) {
	parts := strings.Split(version, ".")
	if len(parts) != 3 {
		return 0, errors.New("invalid release version")
	}
	var n [3]uint64
	for i, p := range parts {
		v, err := strconv.ParseUint(p, 10, 16)
		if err != nil || strconv.FormatUint(v, 10) != p {
			return 0, errors.New("invalid release version")
		}
		n[i] = v
	}
	if n[0] == 0 && n[1] == 3 {
		return n[2], nil
	}
	return n[0]*10000000000 + n[1]*100000 + n[2], nil
}

var commitPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
var versionPattern = regexp.MustCompile(`^[0-9A-Za-z.+-]{1,32}$`)

func (m Manifest) Validate() error {
	sum, e := hex.DecodeString(m.SetupSHA256)
	if m.Build == 0 || !commitPattern.MatchString(m.Commit) || !versionPattern.MatchString(m.Version) || e != nil || len(sum) != 32 || m.SetupSize <= 0 || m.SetupSize > MaxSetupSize {
		return errors.New("invalid release manifest")
	}
	return nil
}
