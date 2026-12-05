//go:build !windows

package clientservice

func ResetWarzoneHosts() error        { return nil }
func (*Controller) ConfigureWarzone() {}
