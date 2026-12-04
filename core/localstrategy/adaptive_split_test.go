package localstrategy

import (
	"bytes"
	"testing"
)

func TestAdaptiveSplitPreservesClientHello(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		p := chainProfile(Action{Kind: "tcp-multisplit", Anchor: "sni", Positions: []uint16{0}})
		p.Preset = "veliq-adaptive-split-v1"
		if reverse {
			p.Actions = append(p.Actions, Action{Kind: "tcp-disorder"})
		}
		e := engine(t, p)
		raw := tlsInput(1000)
		original, _ := packetPayload(raw, "tcp")
		offset, _, ok := tlsSNI(original)
		if !ok {
			t.Fatal("fixture lacks SNI")
		}
		result := e.Process(raw, confirmed(e, 1000), metadata())
		if !result.Modified || result.FakePackets != 0 || len(result.Packets) != 2 {
			t.Fatalf("reverse=%v packets=%d fake=%d", reverse, len(result.Packets), result.FakePackets)
		}
		first, second := result.Packets[0], result.Packets[1]
		if reverse {
			first, second = second, first
		}
		checkPacket(t, first)
		checkPacket(t, second)
		left, _ := packetPayload(first, "tcp")
		right, _ := packetPayload(second, "tcp")
		if !bytes.Equal(left, original[:offset]) || !bytes.Equal(right, original[offset:]) {
			t.Fatal("unexpected boundary or payload")
		}
	}
}
