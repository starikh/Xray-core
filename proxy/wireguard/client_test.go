package wireguard

import (
	"strings"
	"testing"
)

func boolPtr(v bool) *bool { return &v }

func TestBuildClientIPC_PlainWireGuard(t *testing.T) {
	conf := &DeviceConfig{
		SecretKey: "0101010101010101010101010101010101010101010101010101010101010101",
		Peers: []*PeerConfig{
			{
				PublicKey:    "0202020202020202020202020202020202020202020202020202020202020202",
				PreSharedKey: "0303030303030303030303030303030303030303030303030303030303030303",
				Endpoint:     "127.0.0.1:51820",
				AllowedIps:   []string{"0.0.0.0/0", "::/0"},
				KeepAlive:    "25",
			},
		},
	}

	got := buildClientIPC(conf)
	want := strings.Join([]string{
		"private_key=0101010101010101010101010101010101010101010101010101010101010101",
		"public_key=0202020202020202020202020202020202020202020202020202020202020202",
		"preshared_key=0303030303030303030303030303030303030303030303030303030303030303",
		"endpoint=127.0.0.1:51820",
		"allowed_ip=0.0.0.0/0",
		"allowed_ip=::/0",
		"persistent_keepalive_interval=25",
		"",
	}, "\n")

	if got != want {
		t.Fatalf("plain WireGuard UAPI mismatch:\ngot:\n%s\nwant:\n%s", got, want)
	}
	if hasAmneziaParams(conf.Amnezia) {
		t.Fatal("expected hasAmneziaParams(nil) == false")
	}
}

func TestBuildClientIPC_AmneziaWG31(t *testing.T) {
	conf := &DeviceConfig{
		SecretKey: "1111111111111111111111111111111111111111111111111111111111111111",
		Amnezia: &AmneziaConfig{
			Jc:                     4,
			Jmin:                   40,
			Jmax:                   70,
			S1:                     15,
			S2:                     68,
			S3:                     20,
			S4:                     16,
			H1:                     "100-200",
			H2:                     "300-400",
			H3:                     "500-600",
			H4:                     "700-800",
			I1:                     "<b 0x0a01><r 8>",
			I2:                     "<t>",
			I3:                     "",
			I4:                     "",
			I5:                     "<c>",
			HeaderProtectionKey:    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			ContentPaddingAddition: "0-64",
			RekeyAfterTime:         "120",
			RekeyTimeout:           "5",
			RejectAfterTime:        "180",
			KeepaliveTimeout:       "10",
			MaxHandshakeAttempts:   "20",
			RandomTrailers:         boolPtr(true),
			DisableCookies:         boolPtr(false),
		},
		Peers: []*PeerConfig{
			{
				PublicKey:  "2222222222222222222222222222222222222222222222222222222222222222",
				Endpoint:   "127.0.0.1:51820",
				AllowedIps: []string{"10.66.0.0/24"},
			},
		},
	}

	got := buildClientIPC(conf)
	want := strings.Join([]string{
		"private_key=1111111111111111111111111111111111111111111111111111111111111111",
		"jc=4",
		"jmin=40",
		"jmax=70",
		"s1=15",
		"s2=68",
		"s3=20",
		"s4=16",
		"h1=100-200",
		"h2=300-400",
		"h3=500-600",
		"h4=700-800",
		"i1=<b 0x0a01><r 8>",
		"i2=<t>",
		"i5=<c>",
		"header_protection_key=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"content_padding_addition=0-64",
		"rekey_after_time=120",
		"rekey_timeout=5",
		"reject_after_time=180",
		"keepalive_timeout=10",
		"max_handshake_attempts=20",
		"random_trailers=true",
		"disable_cookies=false",
		"public_key=2222222222222222222222222222222222222222222222222222222222222222",
		"endpoint=127.0.0.1:51820",
		"allowed_ip=10.66.0.0/24",
		"",
	}, "\n")

	if got != want {
		t.Fatalf("AWG 3.1 UAPI mismatch:\ngot:\n%s\nwant:\n%s", got, want)
	}
	if !hasAmneziaParams(conf.Amnezia) {
		t.Fatal("expected hasAmneziaParams(awg) == true")
	}
	if hasAmneziaParams(&AmneziaConfig{}) {
		t.Fatal("expected hasAmneziaParams(empty) == false")
	}
}
