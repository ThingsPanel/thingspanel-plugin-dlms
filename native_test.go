// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// Independently constructed protocol data. The test peer does not import the
// production codec, gosem, Python, or an implementation of the client.
func unhex(s string) []byte {
	b, e := hex.DecodeString(s)
	if e != nil {
		panic(e)
	}
	return b
}
func acceptedAARE() []byte {
	return unhex("6129a109060760857405080101a203020100a305a103020100be10040e0800065f1f0400001010ffff0007")
}
func configFor(port int) map[string]any {
	return map[string]any{"host": "127.0.0.1", "port": port, "timeout_ms": 2000, "points": []any{map[string]any{"key": "energy_wh", "obis": "1.0.1.8.0.255", "class_id": 3}}}
}

type fakePeer struct {
	listener net.Listener
	mu       sync.Mutex
	commands [][]byte
	active   map[net.Conn]bool
	wg       sync.WaitGroup
}

func testPeer(t *testing.T, handler func([]byte) []byte, corrupt string) *fakePeer {
	t.Helper()
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	p := &fakePeer{listener: ln, active: map[net.Conn]bool{}}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			p.mu.Lock()
			p.active[c] = true
			p.mu.Unlock()
			p.wg.Add(1)
			go func() {
				defer p.wg.Done()
				defer c.Close()
				defer func() { p.mu.Lock(); delete(p.active, c); p.mu.Unlock() }()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				for {
					h := make([]byte, 8)
					if _, e := io.ReadFull(c, h); e != nil {
						return
					}
					req := make([]byte, binary.BigEndian.Uint16(h[6:8]))
					if len(req) == 0 {
						return
					}
					if _, e := io.ReadFull(c, req); e != nil {
						return
					}
					p.mu.Lock()
					p.commands = append(p.commands, bytes.Clone(req))
					p.mu.Unlock()
					if corrupt == "hang" {
						_, _ = io.Copy(io.Discard, c)
						return
					}
					response := handler(req)
					if response == nil {
						return
					}
					out := make([]byte, 8+len(response))
					copy(out[0:2], h[0:2])
					copy(out[2:4], h[4:6])
					copy(out[4:6], h[2:4])
					binary.BigEndian.PutUint16(out[6:8], uint16(len(response)))
					copy(out[8:], response)
					switch corrupt {
					case "address":
						out[3] ^= 1
					case "version":
						out[1] = 2
					case "zero":
						out[6] = 0
						out[7] = 0
					case "truncated":
						out = out[:len(out)-1]
					}
					// Force fragmented header/payload delivery, including one-byte reads.
					for _, part := range [][]byte{out[:1], out[1:5], out[5:]} {
						if _, e := c.Write(part); e != nil {
							return
						}
					}
					if corrupt == "truncated" || req[0] == 0x62 {
						return
					}
				}
			}()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		p.mu.Lock()
		for c := range p.active {
			_ = c.Close()
		}
		p.mu.Unlock()
		p.wg.Wait()
	})
	return p
}
func (p *fakePeer) port() int { return p.listener.Addr().(*net.TCPAddr).Port }
func normalReply(req []byte) []byte {
	switch req[0] {
	case 0x60:
		return acceptedAARE()
	case 0x62:
		return unhex("6303800100")
	case 0xc0:
		if len(req) != 13 || req[1] != 1 || req[12] != 0 {
			return nil
		}
		var data []byte
		if bytes.Equal(req[5:11], []byte{0, 0, 96, 1, 0, 255}) {
			data = append([]byte{9, 12}, []byte("TP-DLMS-0001")...)
		} else if req[11] == 3 {
			data = []byte{2, 2, 15, 255, 22, 30}
		} else {
			data = []byte{6, 0, 0, 0x30, 0x39}
		}
		return append([]byte{0xc4, 1, req[2], 0}, data...)
	}
	return nil
}
func TestNativeDiscoverCollectPreservesContract(t *testing.T) {
	peer := testPeer(t, normalReply, "")
	cfg := configFor(peer.port())
	before := marshal(cfg)
	devices, e := Discover(context.Background(), cfg)
	id := "dlms-1-c1b89cbd460ad27a9fe2d646eed53d40"
	if e != nil || len(devices) != 1 || devices[0].ID != id || devices[0].Name != "DLMS TP-DLMS-0001" {
		t.Fatalf("discovery: %v %v", devices, e)
	}
	values, e := Collect(context.Background(), cfg)
	if e != nil || values[id]["energy_wh"] != json.Number("1234.5") {
		t.Fatalf("collection: %v %v", values, e)
	}
	cfg["source_id"] = "other-source"
	again, e := Discover(context.Background(), cfg)
	if e != nil || again[0].ID != id {
		t.Fatalf("identity changed: %v %v", again, e)
	}
	delete(cfg, "source_id")
	if marshal(cfg) != before {
		t.Fatal("config mutated")
	}
	peer.mu.Lock()
	defer peer.mu.Unlock()
	counts := map[byte]int{}
	for _, cmd := range peer.commands {
		counts[cmd[0]]++
		if cmd[0] != 0x60 && cmd[0] != 0xc0 && cmd[0] != 0x62 {
			t.Fatalf("mutating/unsupported command %x", cmd[0])
		}
	}
	if counts[0xc0] != 5 || counts[0x62] != 3 {
		t.Fatalf("traffic: %v", counts)
	}
}
func TestNativeLowAndNoBridgeRuntime(t *testing.T) {
	// These formerly required paths deliberately do not exist.
	t.Setenv("DLMS_PYTHON", "/missing")
	t.Setenv("DLMS_BRIDGE_PATH", "/missing")
	secret := "owner-test-password"
	peer := testPeer(t, func(req []byte) []byte {
		if req[0] == 0x60 && (!bytes.Contains(req, []byte(secret)) || !bytes.Contains(req, unhex("8b0760857405080201"))) {
			return nil
		}
		return normalReply(req)
	}, "")
	cfg := configFor(peer.port())
	cfg["authentication"] = "low"
	cfg["password_env"] = "DLMS_TEST_PASSWORD"
	t.Setenv("DLMS_TEST_PASSWORD", secret)
	if _, e := Collect(context.Background(), cfg); e != nil {
		t.Fatal(e)
	}
	t.Setenv("DLMS_TEST_PASSWORD", "")
	if _, e := Collect(context.Background(), cfg); e == nil || strings.Contains(e.Error(), secret) {
		t.Fatal("password validation")
	}
}
func TestNativeAllFailuresReturnNoTelemetry(t *testing.T) {
	for _, mode := range []string{"address", "version", "zero", "truncated", "rejected", "invoke", "denied", "scaler", "structure", "empty", "trailing"} {
		t.Run(mode, func(t *testing.T) {
			peer := testPeer(t, func(req []byte) []byte {
				out := normalReply(req)
				if req[0] == 0x60 && mode == "rejected" {
					out[17] = 1
				}
				if req[0] == 0xc0 {
					switch mode {
					case "invoke":
						out[2] ^= 1
					case "denied":
						out = []byte{0xc4, 1, req[2], 1, 3}
					case "scaler":
						if req[11] == 3 {
							out = append([]byte{0xc4, 1, req[2], 0}, []byte{2, 2, 17, 0, 22, 30}...)
						}
					case "structure":
						if req[11] == 2 && req[5] == 1 {
							out = append([]byte{0xc4, 1, req[2], 0}, []byte{2, 1, 17, 1}...)
						}
					case "empty":
						out = []byte{0xc4, 1, req[2], 0, 9, 0}
					case "trailing":
						out = append(out, 0)
					}
				}
				return out
			}, mode)
			result, e := Collect(context.Background(), configFor(peer.port()))
			if e == nil || result != nil {
				t.Fatalf("unsafe partial/success: %v %v", result, e)
			}
		})
	}
}
func TestNativeTimeoutAndCancellation(t *testing.T) {
	peer := testPeer(t, normalReply, "hang")
	cfg := configFor(peer.port())
	cfg["timeout_ms"] = 100
	start := time.Now()
	got, e := Collect(context.Background(), cfg)
	if got != nil || !errors.Is(e, context.DeadlineExceeded) || time.Since(start) > time.Second {
		t.Fatalf("deadline: %v %v", got, e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e = Discover(ctx, cfg); !errors.Is(e, context.Canceled) {
		t.Fatalf("cancel: %v", e)
	}
	ctx, cancel = context.WithCancel(context.Background())
	timer := time.AfterFunc(20*time.Millisecond, cancel)
	defer timer.Stop()
	if _, e = Discover(ctx, configFor(peer.port())); !errors.Is(e, context.Canceled) {
		t.Fatalf("inflight cancel: %v", e)
	}
}
func TestReleaseCannotExceedCallDeadline(t *testing.T) {
	peer := testPeer(t, func(req []byte) []byte {
		if req[0] == 0x62 {
			time.Sleep(180 * time.Millisecond)
		}
		return normalReply(req)
	}, "")
	cfg := configFor(peer.port())
	cfg["timeout_ms"] = 100
	values, e := Collect(context.Background(), cfg)
	if values != nil || !errors.Is(e, context.DeadlineExceeded) {
		t.Fatalf("release exceeded deadline but returned success: %v %v", values, e)
	}
}
func TestBlockTransferChecksAndLimits(t *testing.T) {
	for _, mode := range []string{"ok", "sequence", "invoke", "trailing", "access", "limit", "not-negotiated"} {
		t.Run(mode, func(t *testing.T) {
			peer := testPeer(t, func(req []byte) []byte {
				if req[0] == 0x60 {
					out := acceptedAARE()
					if mode == "not-negotiated" {
						out[37] = 0
					}
					return out
				}
				if req[0] != 0xc0 {
					return normalReply(req)
				}
				if req[1] == 1 && req[11] != 2 {
					return normalReply(req)
				}
				if req[1] == 1 && req[5] == 0 {
					return normalReply(req)
				}
				block := uint32(1)
				if req[1] == 2 {
					block = binary.BigEndian.Uint32(req[3:7]) + 1
				}
				last := byte(0)
				chunk := []byte{6, 0}
				if block == 2 {
					last = 1
					chunk = []byte{0, 0x30, 0x39}
				}
				if mode == "limit" {
					last = 0
					chunk = nil
				}
				if mode == "sequence" {
					block++
				}
				out := []byte{0xc4, 2, req[2], last, 0, 0, 0, 0, 0, byte(len(chunk))}
				binary.BigEndian.PutUint32(out[4:8], block)
				out = append(out, chunk...)
				switch mode {
				case "invoke":
					out[2] ^= 1
				case "trailing":
					out = append(out, 0)
				case "access":
					out = out[:10]
					out[8] = 1
					out[9] = 3
				}
				return out
			}, "")
			values, e := Collect(context.Background(), configFor(peer.port()))
			if mode == "ok" {
				if e != nil {
					t.Fatal(e)
				}
				for _, v := range values {
					if v["energy_wh"] != json.Number("1234.5") {
						t.Fatal(v)
					}
				}
			} else if e == nil || values != nil {
				t.Fatalf("block failure accepted: %v %v", values, e)
			}
		})
	}
}
func TestAssociationMandatoryNegotiation(t *testing.T) {
	good := acceptedAARE()
	if blocks, max, e := parseAssociation(good); e != nil || !blocks || max != 65535 {
		t.Fatalf("good AARE %v %v %v", blocks, max, e)
	}
	// Omit result/diagnostic, wrong context/VAA, unsupported version, no GET,
	// truncation and trailing APDUs must not fall through to zero-value acceptance.
	samples := [][]byte{nil, {0x61, 0}, append(bytes.Clone(good), 0), good[:len(good)-1]}
	for _, index := range []int{12, 17, 24, 30, 41, 42} {
		bad := bytes.Clone(good)
		bad[index] ^= 1
		samples = append(samples, bad)
	}
	for _, raw := range samples {
		if _, _, e := parseAssociation(raw); e == nil {
			t.Fatalf("invalid association accepted %x", raw)
		}
	}
	// Long-form BER lengths are valid for this limited profile too.
	extended := append([]byte{0x61, 0x81, good[1]}, good[2:]...)
	if _, _, e := parseAssociation(extended); e != nil {
		t.Fatal(e)
	}
}
func TestScalarNumericAndStringBoundaries(t *testing.T) {
	for _, tc := range []struct {
		hex  string
		want any
	}{
		{"15ffffffffffffffff", json.Number("18446744073709551615")},
		{"148000000000000000", json.Number("-9223372036854775808")},
		{"05ffffffff", json.Number("-1")}, {"0fff", json.Number("-1")}, {"108000", json.Number("-32768")},
		{"0301", true}, {"0300", false}, {"0c03616263", "abc"}, {"0a026f6b", "ok"}, {"090200ff", "hex:00ff"},
		{"1743664000", json.Number("230.25")},
	} {
		v, e := parseScalar(unhex(tc.hex))
		if e != nil {
			t.Fatal(tc.hex, e)
		}
		got, e := v.output(0)
		if e != nil || got != tc.want {
			t.Fatalf("%s got %v want %v (%v)", tc.hex, got, tc.want, e)
		}
	}
	for _, raw := range [][]byte{nil, {0}, {1, 0}, {2, 0}, {3, 2}, {9, 0x82, 0x20, 0}, {12, 1, 0xff}, {21, 1}, {23, 0x7f, 0x80, 0, 0}, {24, 0x7f, 0xf8, 0, 0, 0, 0, 0, 0}, {17, 1, 2}} {
		if _, e := parseScalar(raw); e == nil {
			t.Fatalf("invalid scalar accepted %x", raw)
		}
	}
	max, _ := parseScalar(unhex("15ffffffffffffffff"))
	zero, _ := max.output(0)
	if zero != json.Number("18446744073709551615") {
		t.Fatal("unscaled uint64 rounded")
	}
	huge := dataValue{kind: 24, value: json.Number("1.7976931348623157e308")}
	if _, e := huge.output(127); e == nil {
		t.Fatal("infinite scaled value accepted")
	}
	if _, e := (dataValue{kind: 3, value: true}).identity(); e == nil {
		t.Fatal("bool identity")
	}
	if _, e := (dataValue{kind: 24, value: json.Number("1.0")}).identity(); e == nil {
		t.Fatal("float identity")
	}
	if _, e := (dataValue{kind: 9, value: make([]byte, 129)}).identity(); e == nil {
		t.Fatal("oversized identity")
	}
}
func TestDataValueTypesOverTCP(t *testing.T) {
	for _, tc := range []struct {
		raw  []byte
		want any
	}{
		{unhex("15ffffffffffffffff"), json.Number("18446744073709551615")},
		{[]byte{3, 1}, true}, {[]byte{12, 2, 'o', 'k'}, "ok"}, {[]byte{9, 2, 0, 255}, "hex:00ff"},
	} {
		peer := testPeer(t, func(req []byte) []byte {
			if req[0] == 0xc0 && req[5] == 1 {
				return append([]byte{0xc4, 1, req[2], 0}, tc.raw...)
			}
			return normalReply(req)
		}, "")
		cfg := configFor(peer.port())
		cfg["points"] = []any{map[string]any{"key": "data", "obis": "1.0.1.8.0.255", "class_id": 1}}
		values, e := Collect(context.Background(), cfg)
		if e != nil {
			t.Fatal(e)
		}
		for _, v := range values {
			if v["data"] != tc.want {
				t.Fatalf("%v != %v", v, tc.want)
			}
		}
	}
}
func TestResponseBudgetAndReadOnlyGate(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	s := readSession{conn: client, client: 16, server: 1, sendMax: 65535, received: responseLimit}
	go func() {
		h := make([]byte, 13)
		_, _ = io.ReadFull(server, h)
		_, _ = server.Write([]byte{0, 1, 0, 1, 0, 16, 0, 1})
	}()
	if _, e := s.exchange([]byte{0x62, 3, 0x80, 1, 0}); e == nil {
		t.Fatal("response budget ignored")
	}
	for _, tag := range []byte{0xc1, 0xc3, 0xdb, 0x01} {
		if _, e := s.exchange([]byte{tag}); e == nil {
			t.Fatalf("command %x accepted", tag)
		}
	}
}
func FuzzBoundedWireDecoders(f *testing.F) {
	for _, seed := range [][]byte{acceptedAARE(), {0x61, 0}, {9, 0}, {0xc4, 1, 0xc1, 0}, {0x81, 0xff}, unhex("15ffffffffffffffff")} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > responseLimit {
			return
		}
		_, _, _ = parseAssociation(raw)
		_, _ = parseScalar(raw)
		_, _ = parseScaler(raw)
		c := byteCursor{data: raw}
		_, _ = c.length()
	})
}

func TestExactContinuationBoundary(t *testing.T) {
	for _, total := range []uint32{1, 256, 257, 258} {
		t.Run(string(rune(total)), func(t *testing.T) {
			peer := testPeer(t, func(req []byte) []byte {
				if req[0] != 0xc0 || (req[1] == 1 && (req[5] == 0 || req[11] != 2)) {
					return normalReply(req)
				}
				block := uint32(1)
				if req[1] == 2 {
					block = binary.BigEndian.Uint32(req[3:7]) + 1
				}
				last := byte(0)
				if block == total {
					last = 1
				}
				chunk := []byte{}
				if block == 1 {
					chunk = []byte{6, 0, 0, 0x30, 0x39}
				}
				out := []byte{0xc4, 2, req[2], last, 0, 0, 0, 0, 0, byte(len(chunk))}
				binary.BigEndian.PutUint32(out[4:8], block)
				return append(out, chunk...)
			}, "")
			cfg := configFor(peer.port())
			cfg["timeout_ms"] = 10000
			result, e := Collect(context.Background(), cfg)
			if total <= 257 {
				if e != nil {
					t.Fatal(total, e)
				}
			} else if e == nil || result != nil {
				t.Fatal("258 blocks accepted")
			}
		})
	}
}
func TestLargeBlockResponseBudgetOverTCP(t *testing.T) {
	peer := testPeer(t, func(req []byte) []byte {
		if req[0] != 0xc0 || (req[1] == 1 && (req[5] == 0 || req[11] != 2)) {
			return normalReply(req)
		}
		block := uint32(1)
		if req[1] == 2 {
			block = binary.BigEndian.Uint32(req[3:7]) + 1
		}
		out := []byte{0xc4, 2, req[2], 0, 0, 0, 0, 0, 0, 0x82, 0xff, 0x00}
		binary.BigEndian.PutUint32(out[4:8], block)
		return append(out, make([]byte, 65280)...)
	}, "")
	cfg := configFor(peer.port())
	cfg["timeout_ms"] = 10000
	if result, e := Collect(context.Background(), cfg); e == nil || result != nil {
		t.Fatalf("response limit: %v %v", result, e)
	}
}
func TestConcurrentSessionsAndPartialFailure(t *testing.T) {
	peer := testPeer(t, normalReply, "")
	cfg := configFor(peer.port())
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			result, e := Collect(context.Background(), cfg)
			if e != nil || len(result) != 1 {
				t.Errorf("concurrent collection: %v %v", result, e)
			}
		}()
	}
	wg.Wait()
	bad := testPeer(t, func(req []byte) []byte {
		if req[0] == 0xc0 && req[8] == 7 {
			return []byte{0xc4, 1, req[2], 1, 3}
		}
		return normalReply(req)
	}, "")
	cfg = configFor(bad.port())
	cfg["points"] = []any{map[string]any{"key": "first", "obis": "1.0.1.8.0.255", "class_id": 3}, map[string]any{"key": "last", "obis": "1.0.1.7.0.255", "class_id": 1}}
	if result, e := Collect(context.Background(), cfg); e == nil || result != nil {
		t.Fatalf("partial collection escaped: %v %v", result, e)
	}
}
func TestNonASCIIValidPassword(t *testing.T) {
	password := "计量-test-密钥"
	t.Setenv("DLMS_UTF8_PASSWORD", password)
	peer := testPeer(t, func(req []byte) []byte {
		if req[0] == 0x60 && !bytes.Contains(req, []byte(password)) {
			return nil
		}
		return normalReply(req)
	}, "")
	cfg := configFor(peer.port())
	cfg["authentication"] = "low"
	cfg["password_env"] = "DLMS_UTF8_PASSWORD"
	if _, e := Collect(context.Background(), cfg); e != nil {
		t.Fatal(e)
	}
}
