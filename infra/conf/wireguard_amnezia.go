package conf

import (
	"encoding/base64"
	"encoding/hex"
	"math"
	"strconv"
	"strings"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/proxy/wireguard"
	"google.golang.org/protobuf/proto"
)

// This file is not part of upstream Xray-core: it parses and checks "settings.amnezia" of the WireGuard
// outbound (AmneziaWG 3.1). WireGuardConfig.Build in wireguard.go only calls withAmnezia.

type WireGuardAmneziaConfig struct {
	Jc                     uint32 `json:"jc,omitempty"`
	Jmin                   uint32 `json:"jmin,omitempty"`
	Jmax                   uint32 `json:"jmax,omitempty"`
	S1                     uint32 `json:"s1,omitempty"`
	S2                     uint32 `json:"s2,omitempty"`
	S3                     uint32 `json:"s3,omitempty"`
	S4                     uint32 `json:"s4,omitempty"`
	H1                     string `json:"h1,omitempty"`
	H2                     string `json:"h2,omitempty"`
	H3                     string `json:"h3,omitempty"`
	H4                     string `json:"h4,omitempty"`
	I1                     string `json:"i1,omitempty"`
	I2                     string `json:"i2,omitempty"`
	I3                     string `json:"i3,omitempty"`
	I4                     string `json:"i4,omitempty"`
	I5                     string `json:"i5,omitempty"`
	HeaderProtectionKey    string `json:"headerProtectionKey,omitempty"`
	ContentPaddingAddition string `json:"contentPaddingAddition,omitempty"`
	RekeyAfterTime         string `json:"rekeyAfterTime,omitempty"`
	RekeyTimeout           string `json:"rekeyTimeout,omitempty"`
	RejectAfterTime        string `json:"rejectAfterTime,omitempty"`
	KeepaliveTimeout       string `json:"keepaliveTimeout,omitempty"`
	MaxHandshakeAttempts   string `json:"maxHandshakeAttempts,omitempty"`
	RandomTrailers         *bool  `json:"randomTrailers,omitempty"`
	DisableCookies         *bool  `json:"disableCookies,omitempty"`
}

const amneziaHeaderCipherNonceSize = 12

type uint32Range struct {
	lo uint32
	hi uint32
}

func parseAmneziaUintRange(field, raw string) (uint32Range, error) {
	parts := strings.Split(raw, "-")
	if len(parts) < 1 || len(parts) > 2 {
		return uint32Range{}, errors.New("invalid ", field, ": expected \"a\" or \"a-b\"")
	}
	lo, err := strconv.ParseUint(parts[0], 10, 32)
	if err != nil {
		return uint32Range{}, errors.New("invalid ", field, ": ", err)
	}
	hi := lo
	if len(parts) == 2 {
		hi, err = strconv.ParseUint(parts[1], 10, 32)
		if err != nil {
			return uint32Range{}, errors.New("invalid ", field, ": ", err)
		}
	}
	if lo > hi {
		return uint32Range{}, errors.New("invalid ", field, ": range start ", lo, " must be <= end ", hi)
	}
	return uint32Range{lo: uint32(lo), hi: uint32(hi)}, nil
}

func rangesOverlap(a, b uint32Range) bool {
	return a.lo <= b.hi && b.lo <= a.hi
}

// parseAmneziaKey32 decodes a 32-byte key from standard/URL base64 (as in AmneziaWG .conf)
// or 64-character hex, returning lowercase hex for amneziawg-go UAPI and whether the key is non-zero.
func parseAmneziaKey32(field, raw string) (string, bool, error) {
	var dat []byte
	var err error

	if len(raw) == 64 {
		dat, err = hex.DecodeString(raw)
		if err != nil {
			dat = nil
		}
	}
	if dat == nil {
		trimmed := strings.TrimRight(raw, "=")
		if strings.ContainsRune(trimmed, '+') || strings.ContainsRune(trimmed, '/') {
			dat, err = base64.RawStdEncoding.DecodeString(trimmed)
		} else {
			dat, err = base64.RawURLEncoding.DecodeString(trimmed)
		}
		if err != nil {
			return "", false, errors.New("invalid ", field, ": failed to decode key").Base(err)
		}
	}
	if len(dat) != 32 {
		return "", false, errors.New("invalid ", field, ": expected 32 bytes, got ", len(dat))
	}
	nonZero := false
	for _, b := range dat {
		if b != 0 {
			nonZero = true
			break
		}
	}
	return hex.EncodeToString(dat), nonZero, nil
}

func (a *WireGuardAmneziaConfig) Build() (*wireguard.AmneziaConfig, error) {
	if a.Jmin > a.Jmax {
		return nil, errors.New("invalid amnezia.jmin: ", a.Jmin, " must be <= amnezia.jmax (", a.Jmax, ")")
	}

	sFields := []struct {
		name string
		val  uint32
	}{
		{"amnezia.s1", a.S1},
		{"amnezia.s2", a.S2},
		{"amnezia.s3", a.S3},
		{"amnezia.s4", a.S4},
	}
	for _, s := range sFields {
		if s.val > math.MaxUint16 {
			return nil, errors.New("invalid ", s.name, ": ", s.val, " exceeds uint16 max (65535)")
		}
	}

	hFields := []struct {
		name       string
		raw        string
		defaultVal uint32
	}{
		{"amnezia.h1", a.H1, 1},
		{"amnezia.h2", a.H2, 2},
		{"amnezia.h3", a.H3, 3},
		{"amnezia.h4", a.H4, 4},
	}
	effectiveHeaders := make([]uint32Range, len(hFields))
	for i, hf := range hFields {
		if hf.raw == "" {
			effectiveHeaders[i] = uint32Range{lo: hf.defaultVal, hi: hf.defaultVal}
			continue
		}
		r, err := parseAmneziaUintRange(hf.name, hf.raw)
		if err != nil {
			return nil, err
		}
		effectiveHeaders[i] = r
	}
	for i := 0; i < len(effectiveHeaders); i++ {
		for j := i + 1; j < len(effectiveHeaders); j++ {
			if rangesOverlap(effectiveHeaders[i], effectiveHeaders[j]) {
				return nil, errors.New("invalid ", hFields[i].name, " / ", hFields[j].name, ": header ranges must not overlap")
			}
		}
	}

	iFields := []struct {
		name string
		val  string
	}{
		{"amnezia.i1", a.I1},
		{"amnezia.i2", a.I2},
		{"amnezia.i3", a.I3},
		{"amnezia.i4", a.I4},
		{"amnezia.i5", a.I5},
	}
	for _, f := range iFields {
		if strings.ContainsAny(f.val, "\r\n") {
			return nil, errors.New("invalid ", f.name, ": must not contain newline characters")
		}
	}

	var hpkHex string
	if a.HeaderProtectionKey != "" {
		var nonZero bool
		var err error
		hpkHex, nonZero, err = parseAmneziaKey32("amnezia.headerProtectionKey", a.HeaderProtectionKey)
		if err != nil {
			return nil, err
		}
		if nonZero {
			for _, s := range sFields {
				if s.val < amneziaHeaderCipherNonceSize {
					return nil, errors.New("invalid ", s.name, ": must be at least ", amneziaHeaderCipherNonceSize, " when amnezia.headerProtectionKey is set, got ", s.val)
				}
			}
		}
	}

	rangeFields := []struct {
		name string
		val  string
	}{
		{"amnezia.contentPaddingAddition", a.ContentPaddingAddition},
		{"amnezia.rekeyAfterTime", a.RekeyAfterTime},
		{"amnezia.rekeyTimeout", a.RekeyTimeout},
		{"amnezia.rejectAfterTime", a.RejectAfterTime},
		{"amnezia.keepaliveTimeout", a.KeepaliveTimeout},
		{"amnezia.maxHandshakeAttempts", a.MaxHandshakeAttempts},
	}
	for _, rf := range rangeFields {
		if rf.val == "" {
			continue
		}
		if _, err := parseAmneziaUintRange(rf.name, rf.val); err != nil {
			return nil, err
		}
	}

	out := &wireguard.AmneziaConfig{
		Jc:                     a.Jc,
		Jmin:                   a.Jmin,
		Jmax:                   a.Jmax,
		S1:                     a.S1,
		S2:                     a.S2,
		S3:                     a.S3,
		S4:                     a.S4,
		H1:                     a.H1,
		H2:                     a.H2,
		H3:                     a.H3,
		H4:                     a.H4,
		I1:                     a.I1,
		I2:                     a.I2,
		I3:                     a.I3,
		I4:                     a.I4,
		I5:                     a.I5,
		HeaderProtectionKey:    hpkHex,
		ContentPaddingAddition: a.ContentPaddingAddition,
		RekeyAfterTime:         a.RekeyAfterTime,
		RekeyTimeout:           a.RekeyTimeout,
		RejectAfterTime:        a.RejectAfterTime,
		KeepaliveTimeout:       a.KeepaliveTimeout,
		MaxHandshakeAttempts:   a.MaxHandshakeAttempts,
		RandomTrailers:         a.RandomTrailers,
		DisableCookies:         a.DisableCookies,
	}
	return out, nil
}

// withAmnezia finishes WireGuardConfig.Build: it adds the AmneziaWG parameters to config.
func (c *WireGuardConfig) withAmnezia(config *wireguard.DeviceConfig) (proto.Message, error) {
	if c.Amnezia == nil {
		return config, nil
	}
	if !c.IsClient {
		return nil, errors.New("amnezia is only supported for wireguard outbound")
	}
	awg, err := c.Amnezia.Build()
	if err != nil {
		return nil, err
	}
	// "reserved" overwrites bytes 1..3 of every packet, AmneziaWG needs them for its own headers.
	if len(c.Reserved) != 0 && awg.IsActive() {
		return nil, errors.New(`"reserved" and "amnezia" cannot be used together`)
	}
	config.Amnezia = awg
	return config, nil
}
