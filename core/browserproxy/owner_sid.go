package browserproxy

// CheckOwnerSID classifies a failed owner check without exposing the SID or
// platform error. Only a successful query and two equal, nonempty SIDs pass.
func CheckOwnerSID(expected, actual string, queryErr error) error {
	switch {
	case queryErr != nil || actual == "":
		return ErrOwnerToken
	case expected == "":
		return ErrOwnerUnset
	case actual != expected:
		return ErrOwnerSID
	default:
		return nil
	}
}
