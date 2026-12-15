# Changelog

## v0.2.18 - 2026-12-15

- **`internal/pia`, `internal/relay`**: reject and guard against 0-byte `RelData` frames so empty reliable data payloads are dropped cleanly instead of panicking on `r.Payload[0]`.
- **`internal/relay`**: track per-peer last-seen timestamps, evict idle peers after `PeerTTL` (default 60 s), expire legs cleanly once idle, and re-match a reconnecting console from the same NAT `ip:port` to a newly registered leg; also use a monotonic leg ID counter and synchronized `hostLeg.Stats()`.
- **`internal/relay`**: synchronize `st.hello` reads/writes and peer eviction checks under `h.mu` in the greet goroutine.
- **Tests**: added regression and `-race` tests for 0-byte `RelData` frames, idle peer eviction and reconnect from the same `ip:port`, and concurrent `st.hello` access.

## v0.2.16 - 2026-11-13

- `rudp` rebuilt on the first RUDP packets ever captured from a real PS3 (run live10, a Terraria host: its SYN and its reset; research
  matching2 note §43, decoded against librudp.prx). Why the probe never answered: it parsed the datagram without removing the UDPP2P header
  (`rudp: bad frame length 1987`) and its own SYN was a class-1, unframed frame that the console's muxmode-1 context and the kernel both drop.
- Wire layout now: UDPP2P `ff c3 01 01` (kind 3, vports 1/1), class-2 aggregator frame to RUDP port 1, window byte 0x30, SYN block cap word
  0x0201 (mirrored from the console's own SYN: librudp aborts silently unless the peer's cap bits equal its flags), versions 0x0100/0x0100,
  connection id, MSS 0x582. A SYN is answered with a SYN+ACK (ack = its ISN+1), a SYN+ACK with the empty ack that completes the peer's
  SYN-RECEIVED, a data packet with the ack flag completes ours. SYN and SYN+ACK retransmit 1, 2, 4, 8, 16 s (as the console does); received
  data is acked and de-duplicated; unacked data is retransmitted after 1 s; an empty ack goes out every 5 s when idle.
- The console's RESET (type 3, reason u16, its own connection id; reason 3 = its 30 s connect timeout) is recorded and reported, never an error.
  Bad frames, wrong RUDP ports, refused version words, kernel unreachable replies are traced and skipped; nothing aborts the probe.
- `signalprobe` logs every segment in both directions (`RUDP rx|tx <type> flags win seq ack payload(hex)`) and runs the retransmit timers;
  the host's data still reaches the existing `game payload` line after the Hello (version 15).
- Tests replay the two captured datagrams: the reply to the console's SYN is asserted byte for byte (`ff c3 01 01 80 16 00 01 a0 30 10 00 3d 4d 02 01
  01 00 01 00 <connid> 05 82`), the reset is recorded without an answer, plus the back-off schedule, bad-input cases and a loopback simultaneous open.

## v0.2.15 - 2026-11-13

- `signalprobe` (prds#145): an explicit `TERRARIA_SIGNAL_HOST_JID` is pinned, so a console-initiated offer no longer replaces it with
  np-community's stamped `from` (the wrong NpId, rejected by the console).

## v0.2.14 - 2026-11-11

- `rtsig` (prds#145, research §42): an iq `error` (the peer refusing one of our sets, vsh code in `<x code=..>`, `Stanza.ErrCode`) is reported
  through `Participant.OnReject` and never acked or parsed as a fresh offer/accept. On run mc3 the PS3's echoed rejection of our offer was
  taken as its offer and the probe probed its own address 158 times.
- `rtsig`: `Participant.SetHostNpID` / `JIDFromNpID` address the console by the JID of its own NpId (`PS3Test`+`ptnpps3` ->
  `PS3Test@pt.np.np.playstation.net/ps3`) and pin it against np-community's stamped `from` (the console's stream domain `pt.pt`). The
  PS3 rejected mc3's offer with 0x8002a80e because `pt.pt` maps to `ptptps3` and the connection its Matching2 activated holds `ptnpps3`.
- Tests replay the console-initiated mc3 exchange and the probe-initiated mc2 one stanza for stanza (`signal_replay_test.go`).
- Synced with the minecraft copy (`PeerSKey`, `HostCandidate`). `signalprobe` itself is unchanged.

## v0.2.13 - 2026-11-10

`signalprobe`: the joiner Hello sent on RUDP ESTABLISHED carries version 15 (patched PS3 NPEB01270 v01.12, decompile `cmpwi 15`) instead of 1 (the v01.00 disc build), so a real PS3 host does not kick the probe with "not the same version". `terra.Hello` builds it.

## v0.2.12 - 2026-11-10

`terra` (prds#145, #157): `internal/terra.Translate` rewrites the three Terraria messages that differ between the Wii U build (1.08) and the patched PS3 build (1.09), both directions: Hello (version 13 <-> 15), PlayerInfo (hair moves between the u16 and its own byte, three extra PS3 bytes) and InventorySlot (Wii U dye 59-61 <-> PS3 64-66, PS3 equipment slots without a Wii U peer are dropped). The other 82 message types pass through. Tests pin the Wii U bytes from the M3 Quay capture; the PS3 layout is from the static decompile (the extra PlayerInfo bytes and the armour/dye split are inferred), so it is not wired into the relay until a PS3 join capture confirms it. No change to `serve`. Also in this tag: the `rtsig`/`signalprobe` changes below (NpId probes, empty-query acks, type 3-5 decode), instrument-only.

`rtsig`/`signalprobe` (prds#145): the signaling probe now follows the vsh 4.93 layout. +0x04 and +0x24 carry the sender's and the peer's **NpId** (32-byte probe form: online id, opt = JID domain labels 1+2 + resource, reserved[0] = 1). They used to carry the skeys, so the host's NpId lookup (`sceNpUtilCmpNpId`) failed and dropped every probe without answering. Type-2 responses now carry the requester's source IPv4/port XOR the sid pair, and the request's send time is echoed. `signalprobe` ignores its own probes when the shared NAT hairpins them back (every "host probe" on 2026-11-10 was one) and sends `accept` only after a genuine host probe. The field-order permutation mode is gone. Not yet proven live.

`rtsig` (prds#145): our udpp2p acks now carry an empty `<query xmlns="http://playstation.net/np/rt/udpp2p"/>`. np-community (v0.4.8) forwards only iqs that have a signaling query child and silently drops bare results, so the PS3 never received our ack of its offer. It stayed in state 5 (own offer unacked), never entered the probing state 7, and terminated when the offer request timed out (10 s): the zero-PS3-UDP result of the 2026-11-10 runs 2-4. For the same reason the PS3's bare acks never reach us, so `activated` no longer waits for the ack of our accept. Not yet proven live.

## v0.2.11 - 2026-11-09

`rtsig`/`signalprobe` (prds#145): every signaling datagram now carries the lv2 UDPP2P kernel header (`ff 83 ff fe ff fe` for VSH's vport 0xfffe) on send, and received datagrams are validated and stripped; unframed packets and framed non-probe packets (RUDP) are logged raw for the next live run. The PS3 kernel drops bare packets, the likely reason earlier probes never got an answer. Not yet proven live.

## v0.2.2 - 2026-11-07

`signalprobe`: the RT sign-in now speaks the RT front's PS3-era TLS (TLS 1.0–1.2, RSA-CBC suites, verification skipped for this internal participant). First live exchange: signed in as the joiner account and the hosting PS3 answered with its own udpp2p offer within a second (both forwards logged by np-community).

## v0.2.1 - 2026-11-07

PS3 relay leg, RUDP: `internal/rudp` implements the cellRudp wire protocol from the librudp decompile (aggregator frames, simultaneous SYN/SYN+ACK open, cumulative-ack data) with the decompile's first-packet bytes as a golden test, and `signalprobe` now starts RUDP toward the host candidate at mutual activation and sends the joiner Terraria Hello on ESTABLISHED, logging every game payload.

## v0.2.0 - 2026-11-07

PS3 relay leg groundwork (prds#145): `internal/rtsig` implements the NP RT signaling exchange (udpp2p/netinfo stanza codec, the offer → probe → accept → activated participant state machine, the 0x58-byte UDP probe responder, and an RT stream client that signs in as the joiner account), plus a `terraria signalprobe` instrument that activates signaling toward a hosting PS3 and logs every stanza and packet until mutual activation. Not yet wired into `serve`; the librudp handshake after mutual activation is still being decoded.

## v0.1.1 - 2026-11-07

`GET /healthz` (the website's `/healthz/terraria` and the status page read it).

## v0.1.0 - 2026-11-07

First service release (prds#157): `terraria serve` = the cross-play relay's Wii U leg on UDP 22950 (public game transport) and an
internal HTTP surface on 20260 (`/health`; `/internal/legs` POST/GET, bearer `TERRARIA_INTERNAL_KEY`) where the nex Terraria title
registers a leg (session key, host PID, core session) before a Wii U joins a cross room. Legs are matched to a console by the PIA
signature, recorded in Postgres (`relay_legs`: ids, timing, counters; no names, no keys). `TERRARIA_RELAY_GREET=1` makes legs act
as the Terraria host themselves (test mode until the PS3 leg forwards a real host). Image, quadlet sample (`openpak-terraria-core`),
port block 20260 and game port 22950.

## Before v0.1.0

- PIA Reliable protocol (24-byte header, sequences from 0xFFFFF82F, port 1) and update-mesh; host leg greets with Terraria PlayerId [00][slot] and answers Hello with [03][slot].
- M3 reached 2026-11-07 00:45 against Terraria (Wii U) in Quay: after join response + update-mesh + PlayerId the client sends Hello [01][13][01], then player info (4, 16, 50, 62x5) and 6 (request world info); screen "Requesting world information...". The update-mesh is what registers the host station on the joiner.

- PIA packet layer (`internal/pia`): packet header, messages (up to 5.4 format), AES-ECB, HMAC-MD5 keyed with the full session key (confirmed live).
- Station protocol v3 (connection request/response, inverse request, ack) and mesh join request/response; RTT and session-clock answers.
- `terraria join`: client leg (station handshake, NAT probe answers, mesh join) for joining a Wii U host; against Quay the host acks but does not open the inverse connection yet (NEX-side NAT traversal for the relay station not effective).
- `terraria probe -respond`: host leg W. Verified 2026-11-06 against Terraria (Wii U) in Quay: station handshake, mesh join accepted, PIA session held (RTT, clock, keepalive) while the game shows "Resetting game objects..." (prds#145).
