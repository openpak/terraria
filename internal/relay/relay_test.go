package relay

import (
	"bytes"
	"context"
	"encoding/hex"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/openpak/terraria/internal/pia"
)

// A simulated Wii U client (the sequence Terraria in Quay sends, prds#145) against the relay in greet mode: station handshake,
// mesh join, then the Terraria greeting: PlayerId from the host, Hello from the client, request-player-info from the host.
func TestWiiUClientReachesTerrariaGreeting(t *testing.T) {
	srv, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer srv.Close()
	public := netip.MustParseAddrPort(srv.LocalAddr().String())
	key := bytes.Repeat([]byte{7}, 32)
	rl := &Relay{Conn: srv, Public: public, Greet: true}
	if _, err := rl.Register(context.Background(), LegSpec{CoreSession: "s", Gathering: 9, HostPID: 4242, SessionKey: hex.EncodeToString(key)}); err != nil {
		t.Fatal(err)
	}
	go rl.Serve(context.Background())

	cl, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer cl.Close()
	me := netip.MustParseAddrPort(cl.LocalAddr().String())
	loc := pia.StationLocation{Addr: me, PID: 1570020176, RVCID: 3, URLType: 1, SID: 15, NATMapping: 1, NATFilter: 2, NATType: 3}
	send := func(conn uint8, msgs ...pia.Message) {
		raw, _ := pia.Encode(pia.Header{Connection: conn}, msgs, key)
		cl.WriteTo(raw, srv.LocalAddr())
	}
	recv := func() []pia.Message {
		buf := make([]byte, 2048)
		cl.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, _, err := cl.ReadFrom(buf)
		if err != nil {
			t.Fatalf("no answer: %v", err)
		}
		p, err := pia.Decode(buf[:n], key)
		if err != nil {
			t.Fatal(err)
		}
		return p.Messages
	}
	st := func(payload []byte) pia.Message { return pia.Message{SrcStation: 0xfd, Protocol: pia.ProtoStation, Payload: payload} }

	send(1, st(pia.ConnRequest{ConnID: 40, Version: 3, Public: loc, Private: loc, AckID: 11}.Marshal()))
	m := recv() // ack + inverse request
	if len(m) != 2 {
		t.Fatalf("want ack + inverse, got %d", len(m))
	}
	inv, _ := pia.ParseStation(m[1].Payload)
	if inv.Request == nil || !inv.Request.Inverse || inv.Request.Public.PID != 4242 {
		t.Fatalf("inverse %+v", inv)
	}
	send(1, st(pia.AckMessage(inv.Request.AckID)), st(pia.ConnResponse{Version: 3, Platform: 3, Player: pia.PlayerInfo{Name: "Wii"}, AckID: 12}.Marshal()))
	m = recv() // ack + our response
	resp, _ := pia.ParseStation(m[len(m)-1].Payload)
	if resp.Response == nil || resp.Response.Result != 0 {
		t.Fatalf("response %+v", resp)
	}
	send(1, st(pia.AckMessage(resp.Response.AckID)), pia.Message{SrcStation: 0xfd, Protocol: pia.ProtoSession, Payload: pia.JoinRequestMessage(loc, 13)})
	m = recv() // join response
	if m[0].Protocol != pia.ProtoSession || m[0].Payload[0] != pia.MeshJoinResp || m[0].Payload[2] != 0 || m[0].Payload[3] != 1 {
		t.Fatalf("join response %x", m[0].Payload)
	}
	send(41, st(pia.AckMessage(13)))
	m = recv() // update mesh
	if m[0].Protocol != pia.ProtoSession || m[0].Payload[0] != pia.MeshUpdate {
		t.Fatalf("want update mesh, got %x", m[0].Payload)
	}
	m = recv() // PlayerId over reliable port 1
	r, err := pia.ParseReliable(m[0].Payload)
	if err != nil || m[0].Protocol != pia.ProtoReliable || m[0].Port != pia.ReliablePort || !bytes.Equal(r.Payload, []byte{0, 1}) || r.Seq != pia.ReliableFirstSeq {
		t.Fatalf("PlayerId %v %+v", err, r)
	}
	hello := pia.ReliableMsg{Flags: 3, Seq: pia.ReliableFirstSeq, Ack: r.Seq + 1, Payload: []byte{1, 13, 1}}
	send(41, pia.Message{SrcStation: 1, Destination: 1, SrcConstant: 3, Protocol: pia.ProtoReliable, Port: 1, Payload: hello.Marshal()})
	for i := 0; i < 4; i++ {
		for _, x := range recv() {
			if x.Protocol != pia.ProtoReliable {
				continue
			}
			if rr, _ := pia.ParseReliable(x.Payload); rr.IsData() && bytes.Equal(rr.Payload, []byte{3, 1}) {
				if got := rl.Legs()[0]["game_in"].(int64); got != 1 {
					t.Fatalf("game_in %d", got)
				}
				return
			}
		}
	}
	t.Fatal("no request-player-info after Hello")
}

func TestUnknownKeyIsIgnored(t *testing.T) {
	srv, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer srv.Close()
	rl := &Relay{Conn: srv, Public: netip.MustParseAddrPort(srv.LocalAddr().String())}
	rl.Register(context.Background(), LegSpec{CoreSession: "s", HostPID: 1, SessionKey: hex.EncodeToString(bytes.Repeat([]byte{1}, 32))})
	raw, _ := pia.Encode(pia.Header{Connection: 1}, []pia.Message{{Protocol: pia.ProtoStation, Payload: []byte{5, 0, 0, 0, 0, 0, 0, 1}}}, bytes.Repeat([]byte{2}, 32))
	if l := rl.legFor(raw, "x:1"); l != nil {
		t.Fatal("a packet signed with another key must not match a leg")
	}
	if _, err := rl.Register(context.Background(), LegSpec{SessionKey: "zz"}); err == nil {
		t.Fatal("bad key accepted")
	}
}

// TestZeroByteRelDataDoesNotPanic verifies that a 0-byte RelData frame is ignored cleanly without panicking,
// and that subsequent valid Terraria messages on the same reliable stream still process normally.
func TestZeroByteRelDataDoesNotPanic(t *testing.T) {
	srv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	public := netip.MustParseAddrPort(srv.LocalAddr().String())
	key := bytes.Repeat([]byte{0x44}, 32)
	h := newHostLeg(srv, key, 4242, public, nil)
	from := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321}
	peer := from.String()

	// Seed reliable state for peer directly so we can exercise reliable() with a 0-byte RelData frame.
	h.mu.Lock()
	h.rel[peer] = &relState{sendSeq: pia.ReliableFirstSeq, recvNext: pia.ReliableFirstSeq, pending: map[uint32][]byte{}}
	h.mu.Unlock()

	emptyRel := pia.ReliableMsg{Flags: pia.RelData | pia.RelLast, Seq: pia.ReliableFirstSeq, Ack: pia.ReliableFirstSeq}
	raw, err := pia.Encode(pia.Header{Connection: 41}, []pia.Message{
		{SrcStation: 1, Destination: 1, SrcConstant: 3, Protocol: pia.ProtoReliable, Port: pia.ReliablePort, Payload: emptyRel.Marshal()},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	// Must not panic.
	h.handle(raw, from)
	if st := h.Stats(); st.GameIn != 0 {
		t.Fatalf("empty RelData incremented GameIn to %d", st.GameIn)
	}

	// Valid Terraria Hello with the same expected seq still succeeds cleanly.
	var got []byte
	h.OnGame = func(_ string, msg []byte) { got = append([]byte(nil), msg...) }
	hello := pia.ReliableMsg{Flags: pia.RelData | pia.RelLast, Seq: pia.ReliableFirstSeq, Ack: pia.ReliableFirstSeq, Payload: []byte{0x01, 13, 1}}
	raw2, err := pia.Encode(pia.Header{Connection: 41}, []pia.Message{
		{SrcStation: 1, Destination: 1, SrcConstant: 3, Protocol: pia.ProtoReliable, Port: pia.ReliablePort, Payload: hello.Marshal()},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	h.handle(raw2, from)
	if st := h.Stats(); st.GameIn != 1 || !bytes.Equal(got, []byte{0x01, 13, 1}) {
		t.Fatalf("subsequent Hello failed: stats=%+v got=%x", st, got)
	}
}

// TestPeerEvictionAndReconnectSameAddrPort verifies idle peer eviction, leg expiration, and reconnecting from the
// exact same NAT ip:port to a newly registered leg (both after idle eviction and immediately before PeerTTL).
func TestPeerEvictionAndReconnectSameAddrPort(t *testing.T) {
	srv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	rl := &Relay{
		Conn:    srv,
		Public:  netip.MustParseAddrPort(srv.LocalAddr().String()),
		LegTTL:  60 * time.Millisecond,
		PeerTTL: 40 * time.Millisecond,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go rl.housekeeping(ctx)

	const peerAddr = "198.51.100.10:50000"
	key1 := bytes.Repeat([]byte{0x11}, 32)
	id1, err := rl.Register(ctx, LegSpec{CoreSession: "s1", Gathering: 1, HostPID: 100, SessionKey: hex.EncodeToString(key1)})
	if err != nil {
		t.Fatal(err)
	}
	pkt1, err := pia.Encode(pia.Header{Connection: 1}, []pia.Message{{Protocol: pia.ProtoStation, Payload: []byte{5, 0, 0, 0, 0, 0, 0, 1}}}, key1)
	if err != nil {
		t.Fatal(err)
	}
	if l := rl.legFor(pkt1, peerAddr); l == nil || l.id != id1 {
		t.Fatalf("expected leg %d, got %v", id1, l)
	}

	// Wait for housekeeping to evict the idle peer and expire leg 1.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(rl.Legs()) == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if legs := rl.Legs(); len(legs) != 0 {
		t.Fatalf("leg 1 did not expire after peer went idle: %+v", legs)
	}

	// Register leg 2 with a new key and reconnect from the exact same ip:port.
	key2 := bytes.Repeat([]byte{0x22}, 32)
	id2, err := rl.Register(ctx, LegSpec{CoreSession: "s2", Gathering: 2, HostPID: 200, SessionKey: hex.EncodeToString(key2)})
	if err != nil {
		t.Fatal(err)
	}
	if id2 == id1 {
		t.Fatalf("new leg reused expired leg id %d", id2)
	}
	pkt2, err := pia.Encode(pia.Header{Connection: 1}, []pia.Message{{Protocol: pia.ProtoStation, Payload: []byte{5, 0, 0, 0, 0, 0, 0, 2}}}, key2)
	if err != nil {
		t.Fatal(err)
	}
	if l := rl.legFor(pkt2, peerAddr); l == nil || l.id != id2 {
		t.Fatalf("reconnecting peer from same ip:port did not match leg %d, got %v", id2, l)
	}

	// Register leg 3 and immediately reconnect from the same ip:port before PeerTTL expires.
	key3 := bytes.Repeat([]byte{0x33}, 32)
	id3, err := rl.Register(ctx, LegSpec{CoreSession: "s3", Gathering: 3, HostPID: 300, SessionKey: hex.EncodeToString(key3)})
	if err != nil {
		t.Fatal(err)
	}
	pkt3, err := pia.Encode(pia.Header{Connection: 1}, []pia.Message{{Protocol: pia.ProtoStation, Payload: []byte{5, 0, 0, 0, 0, 0, 0, 3}}}, key3)
	if err != nil {
		t.Fatal(err)
	}
	if l := rl.legFor(pkt3, peerAddr); l == nil || l.id != id3 {
		t.Fatalf("immediate reconnect to leg %d failed, got %v", id3, l)
	}
}

// TestGreetHelloConcurrentRace exercises the greet goroutine's reads of st.hello concurrently with Hello arrival
// and peer eviction under -race.
func TestGreetHelloConcurrentRace(t *testing.T) {
	srv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	cl, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()

	key := bytes.Repeat([]byte{0x55}, 32)
	h := newHostLeg(srv, key, 4242, netip.MustParseAddrPort(srv.LocalAddr().String()), nil)
	h.Greet = true
	h.greetDelay = 2 * time.Millisecond

	from := cl.LocalAddr()
	me := netip.MustParseAddrPort(from.String())
	loc := pia.StationLocation{Addr: me, PID: 1570020176, RVCID: 3, URLType: 1, SID: 15, NATMapping: 1, NATFilter: 2, NATType: 3}
	send := func(conn uint8, msgs ...pia.Message) {
		raw, err := pia.Encode(pia.Header{Connection: conn}, msgs, key)
		if err != nil {
			t.Fatal(err)
		}
		h.handle(raw, from)
	}
	stMsg := func(payload []byte) pia.Message {
		return pia.Message{SrcStation: 0xfd, Protocol: pia.ProtoStation, Payload: payload}
	}

	send(1, stMsg(pia.ConnRequest{ConnID: 40, Version: 3, Public: loc, Private: loc, AckID: 11}.Marshal()))
	send(1, pia.Message{SrcStation: 0xfd, Protocol: pia.ProtoSession, Payload: pia.JoinRequestMessage(loc, 13)})
	// Triggers the greet goroutine loop reading st.hello under h.mu.
	send(41, stMsg(pia.AckMessage(13)))

	// Let the greet goroutine iterate while concurrently sending Hello and polling Stats().
	time.Sleep(5 * time.Millisecond)
	hello := pia.ReliableMsg{Flags: pia.RelData | pia.RelLast, Seq: pia.ReliableFirstSeq, Ack: pia.ReliableFirstSeq, Payload: []byte{0x01, 13, 1}}
	send(41, pia.Message{SrcStation: 1, Destination: 1, SrcConstant: 3, Protocol: pia.ProtoReliable, Port: pia.ReliablePort, Payload: hello.Marshal()})
	_ = h.Stats()
	time.Sleep(15 * time.Millisecond)

	// Also verify dropPeer while a greet goroutine is running does not race or panic.
	from2 := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 59999}
	loc2 := pia.StationLocation{Addr: netip.MustParseAddrPort(from2.String()), PID: 1570020177, RVCID: 4, URLType: 1, SID: 15, NATMapping: 1, NATFilter: 2, NATType: 3}
	send2 := func(conn uint8, msgs ...pia.Message) {
		raw, _ := pia.Encode(pia.Header{Connection: conn}, msgs, key)
		h.handle(raw, from2)
	}
	send2(1, stMsg(pia.ConnRequest{ConnID: 42, Version: 3, Public: loc2, Private: loc2, AckID: 21}.Marshal()))
	send2(1, pia.Message{SrcStation: 0xfd, Protocol: pia.ProtoSession, Payload: pia.JoinRequestMessage(loc2, 23)})
	send2(42, stMsg(pia.AckMessage(23)))
	time.Sleep(3 * time.Millisecond)
	h.dropPeer(from2.String())
	time.Sleep(15 * time.Millisecond)
}
