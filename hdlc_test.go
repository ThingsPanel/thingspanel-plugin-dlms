// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bufio"
	"context"
	"fmt"
	"math"
	"net"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"
)

// Independent fixed setup/request frame examples; standard CRC16 check value.
func TestHDLCCRCAndFrames(t *testing.T) {
	if hdlcCRC([]byte("123456789")) != 0x906e {
		t.Fatal("wrong CRC polynomial/check value")
	}
	if fmt.Sprintf("%x", hdlcBuild(1, 16, 0x93, nil)) != "7ea0070321930f017e" {
		t.Fatal("SNRM frame mismatch")
	}
	if fmt.Sprintf("%x", hdlcBuild(1, 16, 0x53, nil)) != "7ea00703215303c77e" {
		t.Fatal("DISC frame mismatch")
	}
}

func TestHDLCNativeTransportExternalFixture(t *testing.T) {
	// Optional independent wire peer, intentionally external to the Apache repo
	// and not part of the install/runtime dependency.
	python, fixture := os.Getenv("DLMS_HDLC_TEST_PYTHON"), os.Getenv("DLMS_HDLC_TEST_FIXTURE")
	if python == "" || fixture == "" {
		t.Skip("independent external HDLC fixture paths not provided")
	}
	for _, mode := range []string{"none", "low"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, python, "-B", fixture, "--port", "0", "--auth", mode)
			out, e := cmd.StdoutPipe()
			if e != nil {
				t.Fatal(e)
			}
			if e = cmd.Start(); e != nil {
				t.Fatal(e)
			}
			defer func() { cmd.Process.Kill(); cmd.Wait() }()
			scanner := bufio.NewScanner(out)
			if !scanner.Scan() {
				t.Fatal("fixture port not emitted")
			}
			port, e := strconv.Atoi(scanner.Text())
			if e != nil {
				t.Fatal(e)
			}
			cfg := configFor(port)
			cfg["transport"] = "hdlc-tcp"
			cfg["authentication"] = mode
			cfg["timeout_ms"] = 12000
			if mode == "low" {
				t.Setenv("DLMS_TEST_HDLC_PASSWORD", "fixture-read-only")
				cfg["password_env"] = "DLMS_TEST_HDLC_PASSWORD"
			}
			dev, e := Discover(ctx, cfg)
			if e != nil || len(dev) != 1 {
				t.Fatalf("discover %v %v", dev, e)
			}
			data, e := Collect(ctx, cfg)
			if e != nil {
				t.Fatal(e)
			}
			n, e := strconv.ParseFloat(fmt.Sprint(data[dev[0].ID]["energy_wh"]), 64)
			if e != nil || math.Abs(n-1234.5) > 0.01 {
				t.Fatalf("unexpected data %v", data)
			}
			if mode == "low" {
				t.Setenv("DLMS_TEST_HDLC_PASSWORD", "bad")
				if _, e := Discover(ctx, cfg); e == nil {
					t.Fatal("wrong password accepted")
				}
			}
		})
	}
}

func TestHDLCNativeInvalidFrame(t *testing.T) {
	s, c := net.Pipe()
	defer s.Close()
	defer c.Close()
	go func() { f := hdlcBuild(16, 1, 0x73, nil); f[5] ^= 1; _, _ = s.Write(f) }()
	_ = c.SetDeadline(time.Now().Add(time.Second))
	if _, e := hdlcRead(c, 16, 1); e == nil {
		t.Fatal("bad HCS/FCS accepted")
	}
	cfg := configFor(4059)
	cfg["transport"] = "hdlc-tcp"
	cfg["client_address"] = 127
	if _, e := parseDLMSConfig(cfg); e == nil {
		t.Fatal("broadcast SAP accepted")
	}
	// Existing configuration defaults to wrapper and preserves integer scalar types.
	old, e := parseDLMSConfig(configFor(4059))
	if e != nil || old.Transport != "wrapper" {
		t.Fatal("old config not preserved")
	}
}
