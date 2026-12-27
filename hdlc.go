// SPDX-License-Identifier: Apache-2.0
package main

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
)

var errHDLC = errors.New("unsupported or invalid HDLC link frame")

type hdlcSession struct {
	conn           net.Conn
	client, server byte
	tx, rx         byte
	maxTX, maxRX   int
}
type hdlcFrame struct {
	ctrl         byte
	data         []byte
	segmentation bool
}

// CRC-16/IBM-SDLC (X-25): ISO 13239 polynomial 0x1021, reflected 0x8408;
// initial and final XOR 0xffff, least-significant octet first.
func hdlcCRC(b []byte) uint16 {
	crc := uint16(0xffff)
	for _, v := range b {
		crc ^= uint16(v)
		for i := 0; i < 8; i++ {
			if crc&1 != 0 {
				crc = (crc >> 1) ^ 0x8408
			} else {
				crc >>= 1
			}
		}
	}
	return ^crc
}
func hdlcBuild(dst, src, ctrl byte, info []byte) []byte {
	n := 7
	if len(info) > 0 {
		n += 2 + len(info)
	}
	body := []byte{0xa0 | byte(n>>8), byte(n), dst<<1 | 1, src<<1 | 1, ctrl}
	body = binary.LittleEndian.AppendUint16(body, hdlcCRC(body))
	if len(info) > 0 {
		body = append(body, info...)
		body = binary.LittleEndian.AppendUint16(body, hdlcCRC(body))
	}
	return append(append([]byte{0x7e}, body...), 0x7e)
}
func hdlcRead(r io.Reader, dst, src byte) (hdlcFrame, error) {
	var f hdlcFrame
	var v [1]byte
	if _, e := io.ReadFull(r, v[:]); e != nil {
		return f, e
	}
	if v[0] != 0x7e {
		return f, errHDLC
	}
	for n := 0; ; n++ {
		if _, e := io.ReadFull(r, v[:]); e != nil {
			return f, e
		}
		if v[0] != 0x7e {
			break
		}
		if n >= 3 {
			return f, errHDLC
		}
	}
	head := []byte{v[0], 0}
	if _, e := io.ReadFull(r, head[1:]); e != nil {
		return f, e
	}
	n := int(head[0]&7)<<8 | int(head[1])
	if head[0]&0xf0 != 0xa0 || n < 7 || n > 2047 {
		return f, errHDLC
	}
	rest := make([]byte, n-1)
	if _, e := io.ReadFull(r, rest); e != nil {
		return f, e
	}
	if rest[len(rest)-1] != 0x7e {
		return f, errHDLC
	}
	b := append(head, rest[:len(rest)-1]...)
	if b[2] != dst<<1|1 || b[3] != src<<1|1 || binary.LittleEndian.Uint16(b[5:7]) != hdlcCRC(b[:5]) {
		return f, errHDLC
	}
	f.ctrl = b[4]
	f.segmentation = head[0]&8 != 0
	if len(b) == 7 {
		return f, nil
	}
	if len(b) < 10 || binary.LittleEndian.Uint16(b[len(b)-2:]) != hdlcCRC(b[:len(b)-2]) {
		return f, errHDLC
	}
	f.data = b[7 : len(b)-2]
	return f, nil
}
func (s *hdlcSession) send(ctrl byte, info []byte) error {
	frame := hdlcBuild(s.server, s.client, ctrl, info)
	for len(frame) > 0 {
		n, e := s.conn.Write(frame)
		if e != nil {
			return e
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		frame = frame[n:]
	}
	return nil
}
func (s *hdlcSession) open() error {
	if e := s.send(0x93, nil); e != nil {
		return e
	}
	f, e := hdlcRead(s.conn, s.client, s.server)
	if e != nil {
		return e
	}
	if f.ctrl != 0x73 || f.segmentation {
		return errHDLC
	}
	// Defaults 128 TX/RX and windows one. Honor smaller server limits and reject
	// negotiated windows greater than one; preview sends a single I-frame per APDU.
	b := f.data
	if len(b) == 0 {
		return nil
	}
	if len(b) < 3 || b[0] != 0x81 || b[1] != 0x80 || int(b[2]) != len(b)-3 {
		return errHDLC
	}
	b = b[3:]
	seen := map[byte]bool{}
	for len(b) > 0 {
		if len(b) < 3 {
			return errHDLC
		}
		tag, n := b[0], int(b[1])
		if n < 1 || n > 4 || len(b) < 2+n || seen[tag] {
			return errHDLC
		}
		seen[tag] = true
		var x int
		for _, v := range b[2 : 2+n] {
			x = x*256 + int(v)
		}
		b = b[2+n:]
		switch tag {
		case 5:
			if x < 32 || x > 2030 {
				return errHDLC
			}
			if x < s.maxRX {
				s.maxRX = x
			}
		case 6:
			if x < 32 || x > 2030 {
				return errHDLC
			}
			if x < s.maxTX {
				s.maxTX = x
			}
		case 7, 8:
			if x != 1 {
				return errHDLC
			}
		default:
			return errHDLC
		}
	}
	return nil
}
func (s *hdlcSession) exchange(apdu []byte) ([]byte, error) {
	// APDUs longer than negotiated frame payload are rejected rather than sending
	// unsupported segmentation; inbound segmented links likewise reject.
	info := append([]byte{0xe6, 0xe6, 0}, apdu...)
	if len(info) > s.maxTX {
		return nil, errHDLC
	}
	ctrl := (s.rx << 5) | (s.tx << 1) | 0x10
	if e := s.send(ctrl, info); e != nil {
		return nil, e
	}
	s.tx = (s.tx + 1) & 7
	f, e := hdlcRead(s.conn, s.client, s.server)
	if e != nil {
		return nil, e
	}
	if f.segmentation || f.ctrl&1 != 0 || f.ctrl&0x10 == 0 || ((f.ctrl>>5)&7) != s.tx || ((f.ctrl>>1)&7) != s.rx || len(f.data) > s.maxRX || len(f.data) < 4 || f.data[0] != 0xe6 || f.data[1] != 0xe7 || f.data[2] != 0 {
		return nil, errHDLC
	}
	s.rx = (s.rx + 1) & 7
	return f.data[3:], nil
}
func (s *hdlcSession) close() {
	if s.send(0x53, nil) == nil {
		_, _ = hdlcRead(s.conn, s.client, s.server)
	}
}
