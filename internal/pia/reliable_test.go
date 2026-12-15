package pia

import "testing"

func TestReliableRoundTrip(t *testing.T) {
	in := ReliableMsg{Flags: RelData | RelLast, Seq: ReliableFirstSeq, Ack: ReliableFirstSeq, Payload: []byte{0, 1}}
	out, err := ParseReliable(in.Marshal())
	if err != nil || !out.IsData() || out.Seq != 0xFFFFF82F || string(out.Payload) != "\x00\x01" {
		t.Fatalf("%v %+v", err, out)
	}
	if _, err := ParseReliable(in.Marshal()[:25]); err == nil {
		t.Fatal("a short message must be refused (len must equal size + 24)")
	}
	// Ack-only (no RelData flag) with 0-byte payload is valid.
	ackOnly := ReliableMsg{Flags: 0, Ack: ReliableFirstSeq}
	if out, err := ParseReliable(ackOnly.Marshal()); err != nil || out.IsData() || len(out.Payload) != 0 {
		t.Fatalf("ack-only frame rejected: %v %+v", err, out)
	}
	// RelData with 0-byte payload is malformed and must be rejected.
	emptyData := ReliableMsg{Flags: RelData | RelLast, Seq: ReliableFirstSeq, Ack: ReliableFirstSeq}
	if _, err := ParseReliable(emptyData.Marshal()); err == nil {
		t.Fatal("0-byte RelData frame must be refused")
	}
}
