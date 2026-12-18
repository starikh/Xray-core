package wireguard

import (
	"strings"
	"testing"
)

func boolPtr(v bool) *bool { return &v }

func TestAmneziaUAPI_PlainWireGuard(t *testing.T) {
	var awg *AmneziaConfig
	if got := amneziaUAPI(awg); got != "" {
		t.Fatalf("plain WireGuard must add no UAPI lines, got:\n%s", got)
	}
	if awg.IsActive() {
		t.Fatal("expected nil config to be inactive")
	}
	if got := amneziaUAPI(&AmneziaConfig{}); got != "" {
		t.Fatalf("an empty config must add no UAPI lines, got:\n%s", got)
	}
}

func TestAmneziaUAPI_AmneziaWG31(t *testing.T) {
	awg := &AmneziaConfig{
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
	}

	got := amneziaUAPI(awg)
	want := strings.Join([]string{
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
		"",
	}, "\n")

	if got != want {
		t.Fatalf("AWG 3.1 UAPI mismatch:\ngot:\n%s\nwant:\n%s", got, want)
	}
	if !awg.IsActive() {
		t.Fatal("expected the full config to be active")
	}
	if (&AmneziaConfig{}).IsActive() {
		t.Fatal("expected an empty config to be inactive")
	}
}
