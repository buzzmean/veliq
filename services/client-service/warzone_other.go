//go:build !windows

package clientservice

func cleanupManagedHosts(Manifest) error         { return nil }
func (*Controller) ConfigureWarzone()            {}
func (*Controller) ConfigureContinuity([]string) {}
