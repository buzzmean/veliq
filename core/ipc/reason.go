package ipc

import "errors"

type reasonError struct {
	code string
	err  error
}

func (e reasonError) Error() string           { return e.err.Error() }
func (e reasonError) Unwrap() error           { return e.err }
func WithReason(code string, err error) error { return reasonError{code, err} }

// Fixed labels only: arbitrary error strings may contain paths or credentials.
func Reason(err error) string {
	var coded reasonError
	if errors.As(err, &coded) {
		return coded.code
	}
	switch err.Error() {
	case "CLUB_ADMIN_MANAGED", "EMERGENCY_STOP_IN_PROGRESS", "ACTIVATION_REQUIRED",
		"GAME_UDP_ENABLED_REQUIRED", "GAME_UDP_SELECT_DIRECT_GAME_PROFILE",
		"GAME_UDP_EXACT_EXECUTABLE_REQUIRED_OR_CAPACITY", "GAME_UDP_ANTICHEAT_COMPATIBILITY_UNVERIFIED",
		"GAME_UDP_CONFIG_LIMIT", "NATIVE_CAPTURE_NOT_READY":
		return err.Error()
	case "service is starting; retry shortly":
		return "SERVICE_STARTING"
	case "profile capacity reached", "profile storage limit reached":
		return "PROFILE_CAPACITY"
	case "invalid application profile", "profile requires .exe identity", "manual mode requires relay", "invalid routing mode":
		return "PROFILE_INVALID"
	default:
		return "REQUEST_FAILED"
	}
}
