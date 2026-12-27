// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	wire "gitlab.com/circutor-library/gosem/pkg/dlms"
)

const responseLimit = 1 << 20
const continuationLimit = 256
const requestInvoke byte = 0xc1

// Only encoders for the non-ciphered read service are used from MIT gosem.
// Incoming bytes never enter its general-purpose or high-level decoders.
type meterResult struct {
	SerialHex string
	Values    map[string]any
}

type readSession struct {
	conn           net.Conn
	client, server uint16
	received       int
	blocks         bool
	sendMax        int
	hdlc           *hdlcSession
}

func readMeter(parent context.Context, cfg dlmsConfig, collect bool) (result meterResult, err error) {
	password := ""
	if cfg.Authentication == "low" {
		password = os.Getenv(cfg.PasswordEnv)
		if password == "" || len(password) > 64 || !utf8.ValidString(password) {
			return result, errors.New("Low authentication password environment variable is missing, invalid UTF-8, empty, or longer than 64 bytes")
		}
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(cfg.TimeoutMS)*time.Millisecond)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		return result, callError(ctx, err)
	}
	// Closing a net.Conn is safe concurrently and unblocks every pending read/write.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		if err = conn.SetDeadline(deadline); err != nil {
			return result, callError(ctx, err)
		}
	}
	s := readSession{conn: conn, client: uint16(cfg.ClientAddress), server: uint16(cfg.ServerAddress), sendMax: 65535}
	if cfg.Transport == "hdlc-tcp" {
		s.hdlc = &hdlcSession{conn: conn, client: byte(cfg.ClientAddress), server: byte(cfg.ServerAddress), maxTX: 128, maxRX: 128}
		if e := s.hdlc.open(); e != nil {
			return result, errors.New("HDLC link setup failed")
		}
		defer s.hdlc.close()
	}
	settings := wire.Settings{Authentication: wire.AuthenticationNone, MaxPduRecvSize: 65535, MaxPduSendSize: 65535, ConformanceBlock: wire.ConformanceBlockGet | wire.ConformanceBlockBlockTransferWithGetOrRead}
	if cfg.Authentication == "low" {
		settings.Authentication = wire.AuthenticationLow
		settings.Password = []byte(password)
	}
	aarq, e := wire.EncodeAARQ(&settings)
	if e != nil {
		return result, errors.New("cannot encode DLMS association")
	}
	response, e := s.exchange(aarq)
	if e != nil {
		return result, callError(ctx, e)
	}
	s.blocks, s.sendMax, e = parseAssociation(response)
	if e != nil {
		return result, e
	}
	// Best-effort normal release. It cannot extend the original call deadline.
	defer func() {
		defer func() {
			if ctx.Err() != nil {
				result = meterResult{}
				err = ctx.Err()
			} else if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
				result = meterResult{}
				err = context.DeadlineExceeded
			}
		}()
		if ctx.Err() != nil {
			return
		}
		deadline := time.Now().Add(250 * time.Millisecond)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		_ = conn.SetDeadline(deadline)
		_, _ = s.exchange([]byte{0x62, 0x03, 0x80, 0x01, 0x00})
	}()
	serial, e := s.get(1, cfg.SerialOBIS, 2)
	if e != nil {
		return result, callError(ctx, e)
	}
	serialBytes, e := serial.identity()
	if e != nil {
		return result, e
	}
	result.SerialHex = hex.EncodeToString(serialBytes)
	result.Values = map[string]any{}
	if collect {
		for _, point := range cfg.Points {
			scaler := 0
			if point.ClassID == 3 {
				raw, e := s.getRaw(3, point.OBIS, 3)
				if e != nil {
					return meterResult{}, callError(ctx, e)
				}
				scaler, e = parseScaler(raw)
				if e != nil {
					return meterResult{}, e
				}
			}
			value, e := s.get(uint16(point.ClassID), point.OBIS, 2)
			if e != nil {
				return meterResult{}, callError(ctx, e)
			}
			output, e := value.output(scaler)
			if e != nil {
				return meterResult{}, e
			}
			result.Values[point.Key] = output
		}
	}
	if ctx.Err() != nil {
		return meterResult{}, ctx.Err()
	}
	return result, nil
}

func callError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return context.DeadlineExceeded
	}
	// Do not disclose peer-controlled strings, credentials or full request bytes.
	return errors.New("DLMS transport or WRAPPER/HDLC exchange failed")
}

func (s *readSession) exchange(apdu []byte) ([]byte, error) {
	if len(apdu) == 0 || len(apdu) > s.sendMax || len(apdu) > 65535 {
		return nil, errors.New("invalid outbound DLMS length")
	}
	if apdu[0] != 0x60 && apdu[0] != 0xc0 && apdu[0] != 0x62 {
		return nil, errors.New("DLMS command is outside read-only scope")
	}
	if s.hdlc != nil {
		response, e := s.hdlc.exchange(apdu)
		if e != nil {
			return nil, e
		}
		if len(response) > responseLimit-s.received {
			return nil, errors.New("DLMS cumulative response limit")
		}
		s.received += len(response)
		return response, nil
	}
	frame := make([]byte, 8+len(apdu))
	binary.BigEndian.PutUint16(frame, 1)
	binary.BigEndian.PutUint16(frame[2:4], s.client)
	binary.BigEndian.PutUint16(frame[4:6], s.server)
	binary.BigEndian.PutUint16(frame[6:8], uint16(len(apdu)))
	copy(frame[8:], apdu)
	for len(frame) > 0 {
		n, e := s.conn.Write(frame)
		if e != nil {
			return nil, e
		}
		if n <= 0 {
			return nil, io.ErrShortWrite
		}
		frame = frame[n:]
	}
	header := make([]byte, 8)
	if _, e := io.ReadFull(s.conn, header); e != nil {
		return nil, e
	}
	size := int(binary.BigEndian.Uint16(header[6:8]))
	if binary.BigEndian.Uint16(header) != 1 || binary.BigEndian.Uint16(header[2:4]) != s.server || binary.BigEndian.Uint16(header[4:6]) != s.client || size == 0 {
		return nil, errors.New("invalid WRAPPER header")
	}
	if size > responseLimit-s.received {
		return nil, errors.New("DLMS cumulative response limit")
	}
	s.received += size
	response := make([]byte, size)
	if _, e := io.ReadFull(s.conn, response); e != nil {
		return nil, e
	}
	return response, nil
}

func (s *readSession) get(class uint16, obis string, attribute int8) (dataValue, error) {
	raw, e := s.getRaw(class, obis, attribute)
	if e != nil {
		return dataValue{}, e
	}
	return parseScalar(raw)
}

func (s *readSession) getRaw(class uint16, obis string, attribute int8) ([]byte, error) {
	// Config is validated before connecting. Recheck at the encoder boundary.
	if !validOBIS(obis) || (class != 1 && class != 3) || (attribute != 2 && !(class == 3 && attribute == 3)) {
		return nil, errors.New("invalid read-only attribute")
	}
	desc := wire.CreateAttributeDescriptor(class, obis, attribute)
	request, e := wire.CreateGetRequestNormal(requestInvoke, *desc, nil).Encode()
	if e != nil {
		return nil, errors.New("cannot encode DLMS GET")
	}
	var data []byte
	// One initial block plus at most 256 continuation responses (legacy limit).
	for block := uint32(1); ; block++ {
		pdu, e := s.exchange(request)
		if e != nil {
			return nil, e
		}
		if len(pdu) < 4 || pdu[0] != 0xc4 || pdu[2] != requestInvoke {
			return nil, errors.New("invalid DLMS GET response or invoke ID")
		}
		switch pdu[1] {
		case 1:
			if block != 1 {
				return nil, errors.New("normal response during block transfer")
			}
			if pdu[3] != 0 {
				return nil, errors.New("DLMS association or OBIS read failed")
			}
			return pdu[4:], nil
		case 2:
			if !s.blocks || len(pdu) < 9 || pdu[3] > 1 || binary.BigEndian.Uint32(pdu[4:8]) != block {
				return nil, errors.New("invalid DLMS block sequence or negotiation")
			}
			if pdu[8] != 0 {
				return nil, errors.New("DLMS association or OBIS read failed")
			}
			cursor := byteCursor{data: pdu[9:]}
			count, e := cursor.length()
			if e != nil {
				return nil, e
			}
			chunk, e := cursor.take(count)
			if e != nil || !cursor.done() {
				return nil, errors.New("invalid DLMS block length")
			}
			if len(chunk) > responseLimit-len(data) {
				return nil, errors.New("DLMS block data limit")
			}
			data = append(data, chunk...)
			if pdu[3] == 1 {
				return data, nil
			}
			if block > continuationLimit {
				return nil, errors.New("DLMS continuation limit")
			}
			request, e = wire.CreateGetRequestNext(requestInvoke, block).Encode()
			if e != nil {
				return nil, errors.New("cannot encode next DLMS block")
			}
		default:
			return nil, errors.New("unsupported DLMS GET response")
		}
	}
}

// byteCursor is shared only by the bounded, non-recursive incoming codecs.
type byteCursor struct {
	data   []byte
	offset int
}

func (c *byteCursor) done() bool { return c.offset == len(c.data) }
func (c *byteCursor) take(n int) ([]byte, error) {
	if n < 0 || n > len(c.data)-c.offset {
		return nil, errors.New("truncated DLMS encoding")
	}
	out := c.data[c.offset : c.offset+n]
	c.offset += n
	return out, nil
}
func (c *byteCursor) one() (byte, error) {
	b, e := c.take(1)
	if e != nil {
		return 0, e
	}
	return b[0], nil
}
func (c *byteCursor) length() (int, error) {
	first, e := c.one()
	if e != nil {
		return 0, e
	}
	if first < 128 {
		return int(first), nil
	}
	n := int(first & 0x7f)
	if n == 0 || n > 4 {
		return 0, errors.New("unsupported indefinite or excessive length")
	}
	bytes, e := c.take(n)
	if e != nil {
		return 0, e
	}
	value := uint64(0)
	for _, b := range bytes {
		value = value<<8 | uint64(b)
	}
	if value > responseLimit {
		return 0, errors.New("DLMS encoded length limit")
	}
	return int(value), nil
}
func (c *byteCursor) tlv() (byte, []byte, error) {
	tag, e := c.one()
	if e != nil {
		return 0, nil, e
	}
	n, e := c.length()
	if e != nil {
		return 0, nil, e
	}
	v, e := c.take(n)
	return tag, v, e
}
func onlyTLV(raw []byte, expected byte) ([]byte, error) {
	c := byteCursor{data: raw}
	tag, val, e := c.tlv()
	if e != nil || tag != expected || !c.done() {
		return nil, errors.New("invalid DLMS association field")
	}
	return val, nil
}
func parseAssociation(raw []byte) (bool, int, error) {
	body, e := onlyTLV(raw, 0x61)
	if e != nil {
		return false, 0, e
	}
	c := byteCursor{data: body}
	fields := map[byte][]byte{}
	for !c.done() {
		tag, value, e := c.tlv()
		if e != nil {
			return false, 0, e
		}
		if _, exists := fields[tag]; exists {
			return false, 0, errors.New("duplicate DLMS association field")
		}
		fields[tag] = value
	}
	if version, present := fields[0x80]; present && string(version) != string([]byte{7, 0x80}) {
		return false, 0, errors.New("unsupported ACSE version")
	}
	context, e := onlyTLV(fields[0xa1], 0x06)
	if e != nil || string(context) != string([]byte{0x60, 0x85, 0x74, 0x05, 0x08, 0x01, 0x01}) {
		return false, 0, errors.New("unsupported DLMS association context")
	}
	accepted, e := onlyTLV(fields[0xa2], 0x02)
	if e != nil || len(accepted) != 1 || accepted[0] != 0 {
		return false, 0, errors.New("DLMS association or OBIS read failed")
	}
	diagnostic := byteCursor{data: fields[0xa3]}
	tag, diag, e := diagnostic.tlv()
	if e != nil || (tag != 0xa1 && tag != 0xa2) || !diagnostic.done() {
		return false, 0, errors.New("invalid DLMS association diagnostic")
	}
	code, e := onlyTLV(diag, 0x02)
	if e != nil || len(code) != 1 || code[0] != 0 {
		return false, 0, errors.New("DLMS association or OBIS read failed")
	}
	user, e := onlyTLV(fields[0xbe], 0x04)
	if e != nil {
		return false, 0, e
	}
	u := byteCursor{data: user}
	kind, e := u.one()
	if e != nil || kind != 8 {
		return false, 0, errors.New("missing plain xDLMS initiate response")
	}
	qos, e := u.one()
	if e != nil || qos > 1 {
		return false, 0, errors.New("invalid xDLMS QoS")
	}
	if qos == 1 {
		if _, e = u.one(); e != nil {
			return false, 0, e
		}
	}
	rest, e := u.take(12)
	if e != nil || !u.done() || rest[0] != 6 || string(rest[1:5]) != string([]byte{0x5f, 0x1f, 0x04, 0}) || binary.BigEndian.Uint16(rest[10:12]) != 7 {
		return false, 0, errors.New("invalid xDLMS negotiation")
	}
	conformance := uint32(rest[5])<<16 | uint32(rest[6])<<8 | uint32(rest[7])
	maximum := int(binary.BigEndian.Uint16(rest[8:10]))
	if conformance&0x10 == 0 || maximum < 13 {
		return false, 0, errors.New("DLMS peer did not negotiate GET or sufficient PDU size")
	}
	return conformance&0x1000 != 0, maximum, nil
}

func parseScaler(raw []byte) (int, error) {
	if len(raw) != 6 || raw[0] != 2 || raw[1] != 2 || raw[2] != 15 || raw[4] != 22 {
		return 0, errors.New("invalid Register scaler/unit structure")
	}
	return int(int8(raw[3])), nil
}

type dataValue struct {
	kind  byte
	value any
}

func parseScalar(raw []byte) (dataValue, error) {
	c := byteCursor{data: raw}
	tag, e := c.one()
	if e != nil {
		return dataValue{}, e
	}
	var value any
	size := 0
	signed := false
	switch tag {
	case 3:
		b, e := c.one()
		if e != nil || b > 1 {
			return dataValue{}, errors.New("invalid DLMS boolean")
		}
		value = b == 1
	case 5:
		size = 4
		signed = true
	case 6:
		size = 4
	case 13, 15:
		size = 1
		signed = true
	case 16:
		size = 2
		signed = true
	case 17, 22:
		size = 1
	case 18:
		size = 2
	case 20:
		size = 8
		signed = true
	case 21:
		size = 8
	case 7, 23, 24:
		n := 4
		if tag == 24 {
			n = 8
		}
		bits, e := c.take(n)
		if e != nil {
			return dataValue{}, e
		}
		var f float64
		if n == 4 {
			f = float64(math.Float32frombits(binary.BigEndian.Uint32(bits)))
		} else {
			f = math.Float64frombits(binary.BigEndian.Uint64(bits))
		}
		if math.IsInf(f, 0) || math.IsNaN(f) {
			return dataValue{}, errors.New("DLMS value is empty, non-scalar, or outside supported range")
		}
		value = floatNumber(f)
	case 9, 10, 12:
		n, e := c.length()
		if e != nil {
			return dataValue{}, e
		}
		limit := 4096
		if tag == 9 {
			limit = 2048
		}
		if n > limit {
			return dataValue{}, errors.New("DLMS string size limit")
		}
		bytes, e := c.take(n)
		if e != nil {
			return dataValue{}, e
		}
		if tag == 9 {
			value = append([]byte{}, bytes...)
		} else {
			if !utf8.Valid(bytes) {
				return dataValue{}, errors.New("invalid DLMS UTF-8 string")
			}
			value = string(bytes)
		}
	default:
		return dataValue{}, errors.New("DLMS value is empty, non-scalar, or unsupported")
	}
	if size > 0 {
		bytes, e := c.take(size)
		if e != nil {
			return dataValue{}, e
		}
		number := uint64(0)
		for _, b := range bytes {
			number = number<<8 | uint64(b)
		}
		if signed {
			if size < 8 && bytes[0]&0x80 != 0 {
				number |= ^uint64(0) << uint(size*8)
			}
			value = json.Number(strconv.FormatInt(int64(number), 10))
		} else {
			value = json.Number(strconv.FormatUint(number, 10))
		}
	}
	if !c.done() {
		return dataValue{}, errors.New("trailing DLMS scalar bytes")
	}
	return dataValue{tag, value}, nil
}
func floatNumber(f float64) json.Number {
	text := strconv.FormatFloat(f, 'g', -1, 64)
	if !strings.ContainsAny(text, ".eE") {
		text += ".0"
	}
	return json.Number(text)
}
func (v dataValue) identity() ([]byte, error) {
	var serial []byte
	switch x := v.value.(type) {
	case []byte:
		serial = x
	case string:
		serial = []byte(x)
	case json.Number:
		if v.kind == 7 || v.kind == 23 || v.kind == 24 {
			return nil, errors.New("unsupported floating meter identity")
		}
		serial = []byte(x)
	default:
		return nil, errors.New("unsupported meter identity")
	}
	if len(serial) == 0 || len(serial) > 128 {
		return nil, errors.New("DLMS value is empty or meter identity exceeds 128 bytes")
	}
	return serial, nil
}
func (v dataValue) output(scaler int) (any, error) {
	if scaler != 0 {
		number, ok := v.value.(json.Number)
		if !ok {
			return nil, errors.New("Register scaling requires a numeric value")
		}
		f, e := number.Float64()
		if e != nil {
			return nil, errors.New("invalid Register number")
		}
		f *= math.Pow10(scaler)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, errors.New("scaled Register number is not finite")
		}
		return floatNumber(f), nil
	}
	if bytes, ok := v.value.([]byte); ok {
		return "hex:" + hex.EncodeToString(bytes), nil
	}
	if !validScalar(v.value) {
		return nil, fmt.Errorf("invalid DLMS scalar type")
	}
	return v.value, nil
}
