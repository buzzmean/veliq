package protocol

import (
	"context"
	"strings"
)

const resumeSuffix = "+ur1"
const ResumeDenied byte = 8

type ResumeToken [32]byte

func ResumeALPNs(base []string) []string {
	out := make([]string, 0, len(base)*2)
	for _, p := range base {
		out = append(out, p+resumeSuffix, p)
	}
	return out
}
func ResumeNegotiated(p string) bool { return strings.HasSuffix(p, resumeSuffix) }
func withoutResume(p string) string  { return strings.TrimSuffix(p, resumeSuffix) }

type resumeGameKey struct{}

func WithResumeGame(ctx context.Context) context.Context {
	return context.WithValue(ctx, resumeGameKey{}, true)
}
func ResumeGame(ctx context.Context) bool { return ctx.Value(resumeGameKey{}) == true }
