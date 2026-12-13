//go:build !windows

package clientservice

func (*Controller) StartTrialControl() {}
func SendTrialCommand(string) error    { return errContinuityScope }
