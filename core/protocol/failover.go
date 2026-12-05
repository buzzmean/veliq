package protocol

import "strings"

const failoverSuffix = "+fo1"
const PathQuery byte = 0xb1
const PathAddress byte = 0xb2

// Расширение согласуется внутри TLS и сохраняет выбор базового протокола и APL.
func FailoverALPNs(base []string) []string {
	out := make([]string, 0, 2*len(base))
	for _, name := range base {
		out = append(out, name+failoverSuffix, name)
	}
	return out
}
func FailoverNegotiated(name string) bool {
	return strings.HasSuffix(withoutResume(name), failoverSuffix)
}
