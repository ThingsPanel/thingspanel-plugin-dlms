package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

type obisPoint struct {
	Key     string `json:"key"`
	OBIS    string `json:"obis"`
	ClassID int    `json:"class_id"`
}

type dlmsConfig struct {
	Transport      string      `json:"transport"`
	Host           string      `json:"host"`
	Port           int         `json:"port"`
	ClientAddress  int         `json:"client_address"`
	ServerAddress  int         `json:"server_address"`
	Authentication string      `json:"authentication"`
	PasswordEnv    string      `json:"password_env"`
	SerialOBIS     string      `json:"serial_obis"`
	TimeoutMS      int         `json:"timeout_ms"`
	Points         []obisPoint `json:"points"`
}

var pointKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
var envKey = regexp.MustCompile(`^DLMS_[A-Z0-9_]+_PASSWORD$`)

func Schema() map[string]any {
	return map[string]any{
		"type": "object", "title": "DLMS/COSEM TCP WRAPPER / HDLC TCP（LN，只读）",
		"required": []string{"host", "points"},
		"properties": map[string]any{
			"transport":      map[string]any{"type": "string", "enum": []string{"wrapper", "hdlc-tcp"}, "default": "wrapper"},
			"host":           map[string]any{"type": "string", "title": "电表或透明 TCP 网关地址"},
			"port":           map[string]any{"type": "integer", "default": 4059, "minimum": 1, "maximum": 65535},
			"client_address": map[string]any{"type": "integer", "default": 16, "minimum": 1, "maximum": 65535},
			"server_address": map[string]any{"type": "integer", "default": 1, "minimum": 1, "maximum": 65535},
			"authentication": map[string]any{"type": "string", "enum": []string{"none", "low"}, "default": "none", "title": "None 或 Low，须由表计所有者授权"},
			"password_env":   map[string]any{"type": "string", "pattern": envKey.String(), "title": "Low 密码环境变量名（DLMS_*_PASSWORD，不填密码本身）"},
			"serial_obis":    map[string]any{"type": "string", "default": "0.0.96.1.0.255", "title": "唯一表号 OBIS（Data class 1，attribute 2）"},
			"timeout_ms":     map[string]any{"type": "integer", "default": 10000, "minimum": 100, "maximum": 120000, "title": "整个发现或采集调用的超时（毫秒）"},
			"points": map[string]any{
				"type": "array", "minItems": 1, "maxItems": 32, "title": "读取点位（attribute 2；Register 自动读取 scaler/unit）",
				"items": map[string]any{
					"type": "object", "required": []string{"key", "obis", "class_id"}, "additionalProperties": false,
					"properties": map[string]any{
						"key":      map[string]any{"type": "string", "pattern": pointKey.String()},
						"obis":     map[string]any{"type": "string", "title": "六段十进制 OBIS，例如 1.0.1.8.0.255"},
						"class_id": map[string]any{"type": "integer", "enum": []int{1, 3}, "title": "1=Data，3=Register"},
					},
				},
			},
		},
	}
}

func parseDLMSConfig(cfg map[string]any) (dlmsConfig, error) {
	c := dlmsConfig{Transport: "wrapper", Port: 4059, ClientAddress: 16, ServerAddress: 1, Authentication: "none", SerialOBIS: "0.0.96.1.0.255", TimeoutMS: 10000}
	b, err := json.Marshal(cfg)
	if err != nil {
		return c, errors.New("DLMS configuration is not JSON serializable")
	}
	if err = json.Unmarshal(b, &c); err != nil {
		return c, errors.New("DLMS configuration has invalid field types")
	}
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" || len(c.Host) > 253 || strings.ContainsAny(c.Host, "\x00\r\n /\\") {
		return c, errors.New("host must be a hostname or unbracketed IP address")
	}
	if c.Transport != "wrapper" && c.Transport != "hdlc-tcp" {
		return c, errors.New("unsupported transport")
	}
	if c.Transport == "hdlc-tcp" && (c.ClientAddress > 126 || c.ServerAddress > 126) {
		return c, errors.New("HDLC preview accepts one-octet unicast SAP 1..126")
	}
	if c.Port < 1 || c.Port > 65535 || c.ClientAddress < 1 || c.ClientAddress > 65535 || c.ServerAddress < 1 || c.ServerAddress > 65535 {
		return c, errors.New("port and client/server addresses must be in 1..65535")
	}
	if c.TimeoutMS < 100 || c.TimeoutMS > 120000 {
		return c, errors.New("timeout_ms must be in 100..120000")
	}
	if c.Authentication != "none" && c.Authentication != "low" {
		return c, errors.New("only none/low authentication is supported")
	}
	if c.Authentication == "low" && !envKey.MatchString(c.PasswordEnv) {
		return c, errors.New("low authentication requires password_env naming a DLMS_*_PASSWORD variable")
	}
	if c.Authentication == "none" && c.PasswordEnv != "" {
		return c, errors.New("password_env must be empty with none authentication")
	}
	if !validOBIS(c.SerialOBIS) {
		return c, errors.New("serial_obis must contain six decimal octets in 0..255")
	}
	if len(c.Points) < 1 || len(c.Points) > 32 {
		return c, errors.New("points must contain 1..32 Data/Register objects")
	}
	seen := map[string]bool{}
	for _, p := range c.Points {
		if !pointKey.MatchString(p.Key) || seen[p.Key] || !validOBIS(p.OBIS) || (p.ClassID != 1 && p.ClassID != 3) {
			return c, errors.New("each point needs a unique key, a six-octet OBIS, and class_id 1 or 3")
		}
		seen[p.Key] = true
	}
	return c, nil
}

func validOBIS(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 6 {
		return false
	}
	for _, part := range parts {
		v, err := strconv.Atoi(part)
		if err != nil || v < 0 || v > 255 || strconv.Itoa(v) != part {
			return false
		}
	}
	return true
}

func Discover(ctx context.Context, cfg map[string]any) ([]Device, error) {
	c, err := parseDLMSConfig(cfg)
	if err != nil {
		return nil, err
	}
	r, err := readMeter(ctx, c, false)
	if err != nil {
		return nil, err
	}
	id, name, err := meterIdentity(c, r.SerialHex)
	if err != nil {
		return nil, err
	}
	return []Device{{ID: id, Name: name, Description: "DLMS/COSEM LN " + c.Transport + "; Data/Register OBIS read-only"}}, nil
}

func Collect(ctx context.Context, cfg map[string]any) (map[string]map[string]any, error) {
	c, err := parseDLMSConfig(cfg)
	if err != nil {
		return nil, err
	}
	r, err := readMeter(ctx, c, true)
	if err != nil {
		return nil, err
	}
	id, _, err := meterIdentity(c, r.SerialHex)
	if err != nil {
		return nil, err
	}
	if len(r.Values) != len(c.Points) {
		return nil, errors.New("DLMS meter did not return every requested point")
	}
	for _, p := range c.Points {
		v, ok := r.Values[p.Key]
		if !ok || !validScalar(v) {
			return nil, fmt.Errorf("DLMS meter returned missing or unsupported value for %s", p.Key)
		}
	}
	return map[string]map[string]any{id: r.Values}, nil
}

func meterIdentity(c dlmsConfig, serialHex string) (string, string, error) {
	serial, err := hex.DecodeString(serialHex)
	if err != nil || len(serial) == 0 || len(serial) > 128 {
		return "", "", errors.New("meter serial must be nonempty and at most 128 bytes")
	}
	hash := sha256.Sum256(serial)
	id := fmt.Sprintf("dlms-%d-%x", c.ServerAddress, hash[:16])
	label := hex.EncodeToString(serial)
	printable := true
	for _, b := range serial {
		if b < 32 || b > 126 {
			printable = false
		}
	}
	if printable {
		label = string(serial)
	}
	return id, "DLMS " + label, nil
}

func validScalar(v any) bool {
	switch x := v.(type) {
	case string:
		return len(x) <= 4096
	case bool:
		return true
	case json.Number:
		f, err := x.Float64()
		return err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	}
	return false
}
