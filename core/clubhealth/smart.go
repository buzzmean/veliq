package clubhealth

// Показатели относятся только к собственному процессу службы.
// CPU в сотых долях процента от суммарного времени логических процессоров.
type ResourceMetrics struct {
	CPUBasisPoints  uint32 `json:"cpu_basis_points,omitempty"`
	WorkingSetBytes uint64 `json:"working_set_bytes,omitempty"`
}

func (r ResourceMetrics) valid(e Diagnostic) bool {
	if r == (ResourceMetrics{}) {
		return e.Code != "HIGH_CPU_SUSTAINED" && e.Code != "HIGH_RAM_SUSTAINED"
	}
	return e.Component == "SERVICE" && e.Observer == "RESOURCE_WATCHDOG" && e.State == "failed" && r.CPUBasisPoints <= 10000 && r.WorkingSetBytes <= 1<<60 &&
		(e.Code == "HIGH_CPU_SUSTAINED" && r.CPUBasisPoints > 0 || e.Code == "HIGH_RAM_SUSTAINED" && r.WorkingSetBytes > 0)
}
func CriticalAlert(code string) bool {
	switch code {
	case "VELIQ_PANIC", "HIGH_CPU_SUSTAINED", "HIGH_RAM_SUSTAINED", "DRIVER_STOP_UNCONFIRMED", "UPDATE_ROLLBACK":
		return true
	}
	return false
}
func (e Diagnostic) SmartAlert() bool {
	if CriticalAlert(e.Code) {
		return true
	}
	switch e.Component {
	case "CLUB_LINK":
		return e.Code == "CONNECTION_LOST" || e.Code == "CONNECTION_RESTORED"
	case "LANGAME":
		return e.State == "failed" || e.Code == "LANGAME_CRASH" || e.Code == "LANGAME_ERROR" || e.Code == "LANGAME_START_FAILED"
	case "NETWORK", "INTERNET", "CONTROL_PLANE", "RELAY":
		return e.State == "failed" || e.Code == "NETWORK_ERROR"
	default:
		return e.Code == "VELIQ_CRASH" || e.Code == "VELIQ_START_FAILED" || e.State == "failed" && (e.Component == "WINDIVERT" || e.Component == "CAPTURE")
	}
}
