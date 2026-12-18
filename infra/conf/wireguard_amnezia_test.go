package conf

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/xtls/xray-core/proxy/wireguard"
)

func testKeyBase64(fill byte) string {
	b := make([]byte, 32)
	for i := range b {
		b[i] = fill
	}
	return base64.StdEncoding.EncodeToString(b)
}

func testKeyHex(fill byte) string {
	b := make([]byte, 32)
	for i := range b {
		b[i] = fill
	}
	return hex.EncodeToString(b)
}

func TestWireGuardConfig_PlainWithoutAmnezia(t *testing.T) {
	raw := `{
		"secretKey": "` + testKeyBase64(0x11) + `",
		"address": ["10.66.0.2/32"],
		"peers": [{
			"publicKey": "` + testKeyBase64(0x22) + `",
			"endpoint": "127.0.0.1:51820"
		}]
	}`

	var cfg WireGuardConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	cfg.IsClient = true

	msg, err := cfg.Build()
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	dev := msg.(*wireguard.DeviceConfig)
	if dev.Amnezia != nil {
		t.Fatalf("expected nil Amnezia for plain WireGuard, got %+v", dev.Amnezia)
	}
}

func TestWireGuardConfig_AmneziaFull31JSONToProto(t *testing.T) {
	hpkBase64 := testKeyBase64(0xab)
	hpkHex := testKeyHex(0xab)

	raw := `{
		"secretKey": "` + testKeyBase64(0x11) + `",
		"address": ["10.66.0.2/32"],
		"peers": [{
			"publicKey": "` + testKeyBase64(0x22) + `",
			"endpoint": "127.0.0.1:51820"
		}],
		"amnezia": {
			"jc": 4, "jmin": 40, "jmax": 70,
			"s1": 15, "s2": 68, "s3": 20, "s4": 16,
			"h1": "100-200", "h2": "300-400", "h3": "500-600", "h4": "700-800",
			"i1": "<b 0x0a01><r 8>", "i2": "", "i3": "", "i4": "", "i5": "<t>",
			"headerProtectionKey": "` + hpkBase64 + `",
			"contentPaddingAddition": "0-64",
			"rekeyAfterTime": "120", "rekeyTimeout": "5", "rejectAfterTime": "180",
			"keepaliveTimeout": "10", "maxHandshakeAttempts": "20",
			"randomTrailers": true, "disableCookies": false
		}
	}`

	var cfg WireGuardConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	cfg.IsClient = true

	msg, err := cfg.Build()
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	dev := msg.(*wireguard.DeviceConfig)
	if dev.Amnezia == nil {
		t.Fatal("expected non-nil Amnezia")
	}
	awg := dev.Amnezia
	if awg.Jc != 4 || awg.Jmin != 40 || awg.Jmax != 70 {
		t.Fatalf("unexpected junk params: jc=%d jmin=%d jmax=%d", awg.Jc, awg.Jmin, awg.Jmax)
	}
	if awg.S1 != 15 || awg.S2 != 68 || awg.S3 != 20 || awg.S4 != 16 {
		t.Fatalf("unexpected padding params: s1=%d s2=%d s3=%d s4=%d", awg.S1, awg.S2, awg.S3, awg.S4)
	}
	if awg.H1 != "100-200" || awg.H2 != "300-400" || awg.H3 != "500-600" || awg.H4 != "700-800" {
		t.Fatalf("unexpected header ranges: %q %q %q %q", awg.H1, awg.H2, awg.H3, awg.H4)
	}
	if awg.I1 != "<b 0x0a01><r 8>" || awg.I2 != "" || awg.I5 != "<t>" {
		t.Fatalf("unexpected I-packets: i1=%q i2=%q i5=%q", awg.I1, awg.I2, awg.I5)
	}
	if awg.HeaderProtectionKey != hpkHex {
		t.Fatalf("headerProtectionKey mismatch: got %q, want %q", awg.HeaderProtectionKey, hpkHex)
	}
	if awg.ContentPaddingAddition != "0-64" || awg.RekeyAfterTime != "120" ||
		awg.RekeyTimeout != "5" || awg.RejectAfterTime != "180" ||
		awg.KeepaliveTimeout != "10" || awg.MaxHandshakeAttempts != "20" {
		t.Fatalf("unexpected timing/padding fields: %+v", awg)
	}
	if awg.RandomTrailers == nil || !*awg.RandomTrailers {
		t.Fatalf("expected randomTrailers=true, got %v", awg.RandomTrailers)
	}
	if awg.DisableCookies == nil || *awg.DisableCookies {
		t.Fatalf("expected disableCookies=false, got %v", awg.DisableCookies)
	}

	// Also accept 64-char hex directly for headerProtectionKey.
	cfg.Amnezia.HeaderProtectionKey = strings.ToUpper(hpkHex)
	msg2, err := cfg.Build()
	if err != nil {
		t.Fatalf("Build with hex headerProtectionKey failed: %v", err)
	}
	if got := msg2.(*wireguard.DeviceConfig).Amnezia.HeaderProtectionKey; got != hpkHex {
		t.Fatalf("hex headerProtectionKey mismatch: got %q, want %q", got, hpkHex)
	}
}

func TestWireGuardConfig_AmneziaValidationErrors(t *testing.T) {
	base := func(awg *WireGuardAmneziaConfig) *WireGuardConfig {
		return &WireGuardConfig{
			IsClient:  true,
			SecretKey: testKeyBase64(0x11),
			Address:   []string{"10.66.0.2/32"},
			Peers: []*WireGuardPeerConfig{
				{PublicKey: testKeyBase64(0x22), Endpoint: "127.0.0.1:51820"},
			},
			Amnezia: awg,
		}
	}

	cases := []struct {
		name        string
		cfg         *WireGuardConfig
		wantContain string
	}{
		{
			name:        "jmin greater than jmax",
			cfg:         base(&WireGuardAmneziaConfig{Jc: 3, Jmin: 80, Jmax: 50}),
			wantContain: "amnezia.jmin",
		},
		{
			name:        "s1 exceeds uint16",
			cfg:         base(&WireGuardAmneziaConfig{S1: 70000}),
			wantContain: "amnezia.s1",
		},
		{
			name:        "reversed range in h1",
			cfg:         base(&WireGuardAmneziaConfig{H1: "200-100"}),
			wantContain: "amnezia.h1",
		},
		{
			name:        "malformed range in h2",
			cfg:         base(&WireGuardAmneziaConfig{H2: "100-200-300"}),
			wantContain: "amnezia.h2",
		},
		{
			name:        "overlapping explicit h1 and h2",
			cfg:         base(&WireGuardAmneziaConfig{H1: "100-200", H2: "200-300"}),
			wantContain: "amnezia.h1",
		},
		{
			name:        "h1 overlaps default h2=2",
			cfg:         base(&WireGuardAmneziaConfig{H1: "1-2"}),
			wantContain: "amnezia.h1",
		},
		{
			name:        "short headerProtectionKey",
			cfg:         base(&WireGuardAmneziaConfig{S1: 16, S2: 16, S3: 16, S4: 16, HeaderProtectionKey: base64.StdEncoding.EncodeToString([]byte("short"))}),
			wantContain: "amnezia.headerProtectionKey",
		},
		{
			name:        "headerProtectionKey requires s1-s4 >= 12",
			cfg:         base(&WireGuardAmneziaConfig{S1: 15, S2: 16, S3: 16, S4: 10, HeaderProtectionKey: testKeyBase64(0x42)}),
			wantContain: "amnezia.s4",
		},
		{
			name:        "newline in i1",
			cfg:         base(&WireGuardAmneziaConfig{I1: "<b 0x01>\npublic_key=bad"}),
			wantContain: "amnezia.i1",
		},
		{
			name:        "invalid rekeyAfterTime range",
			cfg:         base(&WireGuardAmneziaConfig{RekeyAfterTime: "200-100"}),
			wantContain: "amnezia.rekeyAfterTime",
		},
		{
			name: "amnezia rejected on inbound",
			cfg: &WireGuardConfig{
				IsClient:  false,
				SecretKey: testKeyBase64(0x11),
				Amnezia:   &WireGuardAmneziaConfig{Jc: 3, Jmin: 10, Jmax: 20},
			},
			wantContain: "outbound",
		},
		{
			name: "reserved together with amnezia",
			cfg: func() *WireGuardConfig {
				cfg := base(&WireGuardAmneziaConfig{Jc: 3, Jmin: 10, Jmax: 20})
				cfg.Reserved = []byte{1, 2, 3}
				return cfg
			}(),
			wantContain: `"reserved" and "amnezia"`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.cfg.Build()
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantContain)
			}
			if !strings.Contains(err.Error(), tc.wantContain) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantContain)
			}
		})
	}
}

func TestWireGuardConfig_ReservedWithoutActiveAmnezia(t *testing.T) {
	for name, awg := range map[string]*WireGuardAmneziaConfig{"no amnezia": nil, "empty amnezia": {}} {
		t.Run(name, func(t *testing.T) {
			cfg := &WireGuardConfig{
				IsClient:  true,
				SecretKey: testKeyBase64(0x11),
				Address:   []string{"10.66.0.2/32"},
				Peers: []*WireGuardPeerConfig{
					{PublicKey: testKeyBase64(0x22), Endpoint: "127.0.0.1:51820"},
				},
				Reserved: []byte{1, 2, 3},
				Amnezia:  awg,
			}
			msg, err := cfg.Build()
			if err != nil {
				t.Fatalf("Build failed: %v", err)
			}
			if got := msg.(*wireguard.DeviceConfig).Reserved; string(got) != "\x01\x02\x03" {
				t.Fatalf("reserved lost: %v", got)
			}
		})
	}
}
