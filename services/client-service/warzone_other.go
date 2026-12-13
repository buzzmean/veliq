//go:build !windows

package clientservice

func ResetWarzoneHosts() error                   { return nil }
func (*Controller) ConfigureWarzone()            {}
func (*Controller) ConfigureContinuity([]string) {}
func ResetContinuityHosts() error                { return nil }
