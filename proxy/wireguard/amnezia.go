package wireguard

import (
	"strconv"
	"strings"

	awgtun "github.com/amnezia-vpn/amneziawg-go/v3/tun"
	wgtun "golang.zx2c4.com/wireguard/tun"
)

// This file is not part of upstream Xray-core. It holds the AmneziaWG 3.1 side of the WireGuard proxy:
// the device comes from amneziawg-go, while proxy/tun, proxy/masque and CreateNetTUN stay on wireguard-go.
//
// Hooks in the upstream files:
//   - bind.go: with AmneziaWG active, bytes 1..3 of a packet are neither cleared nor replaced by "reserved";
//   - client.go, server.go: the device import, wrapTunForAWG, amneziaUAPI.

// IsActive reports whether at least one AmneziaWG parameter is set.
func (a *AmneziaConfig) IsActive() bool {
	if a == nil {
		return false
	}
	return a.Jc != 0 || a.Jmin != 0 || a.Jmax != 0 ||
		a.S1 != 0 || a.S2 != 0 || a.S3 != 0 || a.S4 != 0 ||
		a.H1 != "" || a.H2 != "" || a.H3 != "" || a.H4 != "" ||
		a.I1 != "" || a.I2 != "" || a.I3 != "" || a.I4 != "" || a.I5 != "" ||
		a.HeaderProtectionKey != "" || a.ContentPaddingAddition != "" ||
		a.RekeyAfterTime != "" || a.RekeyTimeout != "" ||
		a.RejectAfterTime != "" || a.KeepaliveTimeout != "" ||
		a.MaxHandshakeAttempts != "" ||
		a.RandomTrailers != nil || a.DisableCookies != nil
}

// amneziaUAPI returns the device-level UAPI lines of AmneziaWG. They must precede the first public_key line.
func amneziaUAPI(awg *AmneziaConfig) string {
	if awg == nil {
		return ""
	}
	var cfg strings.Builder
	writeUint := func(key string, val uint32) {
		if val != 0 {
			cfg.WriteString(key + "=" + strconv.FormatUint(uint64(val), 10) + "\n")
		}
	}
	writeStr := func(key, val string) {
		if val != "" {
			cfg.WriteString(key + "=" + val + "\n")
		}
	}
	writeBool := func(key string, val *bool) {
		if val != nil {
			cfg.WriteString(key + "=" + strconv.FormatBool(*val) + "\n")
		}
	}
	writeUint("jc", awg.Jc)
	writeUint("jmin", awg.Jmin)
	writeUint("jmax", awg.Jmax)
	writeUint("s1", awg.S1)
	writeUint("s2", awg.S2)
	writeUint("s3", awg.S3)
	writeUint("s4", awg.S4)
	writeStr("h1", awg.H1)
	writeStr("h2", awg.H2)
	writeStr("h3", awg.H3)
	writeStr("h4", awg.H4)
	writeStr("i1", awg.I1)
	writeStr("i2", awg.I2)
	writeStr("i3", awg.I3)
	writeStr("i4", awg.I4)
	writeStr("i5", awg.I5)
	writeStr("header_protection_key", awg.HeaderProtectionKey)
	writeStr("content_padding_addition", awg.ContentPaddingAddition)
	writeStr("rekey_after_time", awg.RekeyAfterTime)
	writeStr("rekey_timeout", awg.RekeyTimeout)
	writeStr("reject_after_time", awg.RejectAfterTime)
	writeStr("keepalive_timeout", awg.KeepaliveTimeout)
	writeStr("max_handshake_attempts", awg.MaxHandshakeAttempts)
	writeBool("random_trailers", awg.RandomTrailers)
	writeBool("disable_cookies", awg.DisableCookies)
	return cfg.String()
}

// awgTunAdapter gives a wireguard-go TUN device the event type of amneziawg-go.
type awgTunAdapter struct {
	wgtun.Device
	ch chan awgtun.Event
}

func wrapTunForAWG(t wgtun.Device) awgtun.Device {
	ch := make(chan awgtun.Event, cap(t.Events()))
	go func() {
		for e := range t.Events() {
			ch <- mapTunEvent(e)
		}
		close(ch)
	}()
	return &awgTunAdapter{Device: t, ch: ch}
}

func (a *awgTunAdapter) Events() <-chan awgtun.Event {
	return a.ch
}

func mapTunEvent(e wgtun.Event) awgtun.Event {
	var out awgtun.Event
	if e&wgtun.EventUp != 0 {
		out |= awgtun.EventUp
	}
	if e&wgtun.EventDown != 0 {
		out |= awgtun.EventDown
	}
	if e&wgtun.EventMTUUpdate != 0 {
		out |= awgtun.EventMTUUpdate
	}
	return out
}
