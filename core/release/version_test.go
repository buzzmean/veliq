package release

import "testing"

func TestVersionBuild(t *testing.T) {
	for _, tc := range []struct {
		version string
		want    uint64
	}{{"0.3.875", 875}, {"0.4.0", 400000}, {"1.0.0", 10000000000}} {
		got, err := VersionBuild(tc.version)
		if err != nil || got != tc.want {
			t.Fatal(tc, got, err)
		}
	}
	for _, version := range []string{"0.3.01", "v0.3.875", "0.3", "0.3.875-beta", "0.3.65536"} {
		if _, err := VersionBuild(version); err == nil {
			t.Fatal(version)
		}
	}
}
