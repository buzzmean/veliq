package protocol

import (
	"context"
	"strings"
)

// Расширение согласуется только вместе с APL. Старый пир выбирает прежний ALPN.
const voiceSuffix = "+voice1"

func VoiceALPNs(base []string) []string {
	var out []string
	for _, p := range base {
		if BurstNegotiated(p) {
			out = append(out, p+voiceSuffix)
		}
		out = append(out, p)
	}
	return out
}
func VoiceNegotiated(name string) bool {
	return strings.HasSuffix(strings.TrimSuffix(withoutResume(name), failoverSuffix), burstSuffix+voiceSuffix)
}
func withoutVoice(name string) string {
	return strings.TrimSuffix(strings.TrimSuffix(withoutResume(name), failoverSuffix), voiceSuffix)
}

type voiceKey struct{}

func WithVoice(ctx context.Context) context.Context { return context.WithValue(ctx, voiceKey{}, true) }
func VoiceFlow(ctx context.Context) bool            { return ctx.Value(voiceKey{}) == true }
