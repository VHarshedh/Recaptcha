package main

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
)

// ClientHelloInfo holds parsed metadata and the normalized JA4 fingerprint
// extracted from the initial TLS ClientHello record.
type ClientHelloInfo struct {
	Parsed      bool
	HasGREASE   bool
	SupportsH2  bool
	TLSVersion  string
	CipherCount int
	ExtCount    int
	JA4         string
	FPHash      string
}

func fallbackClientHelloInfo() ClientHelloInfo {
	return ClientHelloInfo{
		Parsed:     false,
		TLSVersion: "unknown",
		FPHash:     sha256HexPrefix("invalid-clienthello", 16),
	}
}

func isGREASE(v uint16) bool {
	return (v & 0x0f0f) == 0x0a0a
}

func sha256HexPrefix(input string, hexChars int) string {
	sum := sha256.Sum256([]byte(input))
	var b strings.Builder
	b.Grow(64)
	for _, v := range sum {
		fmt.Fprintf(&b, "%02x", v)
	}
	full := b.String()
	if hexChars >= len(full) {
		return full
	}
	return full[:hexChars]
}

// ParseClientHello safely parses a raw TLS ClientHello record (5-byte record
// header + handshake payload) and computes JA4 metadata without panicking on
// truncated or malformed input.
func ParseClientHello(record []byte) ClientHelloInfo {
	if len(record) < tlsRecordHeaderLen || record[0] != 0x16 {
		return fallbackClientHelloInfo()
	}
	recLen := int(binary.BigEndian.Uint16(record[3:5]))
	if recLen < 4 || tlsRecordHeaderLen+recLen > len(record) {
		return fallbackClientHelloInfo()
	}

	hs := record[tlsRecordHeaderLen : tlsRecordHeaderLen+recLen]
	if hs[0] != 0x01 {
		return fallbackClientHelloInfo()
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if hsLen < 38 || 4+hsLen > len(hs) {
		return fallbackClientHelloInfo()
	}
	body := hs[4 : 4+hsLen]

	if len(body) < 35 {
		return fallbackClientHelloInfo()
	}
	effVer := binary.BigEndian.Uint16(body[0:2])
	pos := 34

	sidLen := int(body[pos])
	pos++
	if pos+sidLen+2 > len(body) {
		return fallbackClientHelloInfo()
	}
	pos += sidLen

	csLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if csLen == 0 || csLen%2 != 0 || pos+csLen+1 > len(body) {
		return fallbackClientHelloInfo()
	}

	var hasGREASE bool
	var ciphers []uint16
	for i := 0; i < csLen; i += 2 {
		cs := binary.BigEndian.Uint16(body[pos+i : pos+i+2])
		if isGREASE(cs) {
			hasGREASE = true
			continue
		}
		ciphers = append(ciphers, cs)
	}
	pos += csLen

	cmLen := int(body[pos])
	pos++
	if cmLen == 0 || pos+cmLen > len(body) {
		return fallbackClientHelloInfo()
	}
	pos += cmLen

	var hasSNI bool
	var supportsH2 bool
	var firstALPN string
	var allExts []uint16
	var ja4Exts []uint16

	if pos < len(body) {
		if pos+2 > len(body) {
			return fallbackClientHelloInfo()
		}
		extTotal := int(binary.BigEndian.Uint16(body[pos : pos+2]))
		pos += 2
		if pos+extTotal > len(body) {
			return fallbackClientHelloInfo()
		}
		extEnd := pos + extTotal

		for pos < extEnd {
			if pos+4 > extEnd {
				return fallbackClientHelloInfo()
			}
			extType := binary.BigEndian.Uint16(body[pos : pos+2])
			extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
			pos += 4
			if pos+extLen > extEnd {
				return fallbackClientHelloInfo()
			}
			extData := body[pos : pos+extLen]
			pos += extLen

			if isGREASE(extType) {
				hasGREASE = true
				continue
			}

			allExts = append(allExts, extType)
			switch extType {
			case 0x0000: // server_name
				if extLen > 0 {
					hasSNI = true
				}
			case 0x0010: // application_layer_protocol_negotiation
				alpnList, ok := parseALPNExtension(extData)
				if !ok {
					return fallbackClientHelloInfo()
				}
				for idx, proto := range alpnList {
					if idx == 0 {
						firstALPN = proto
					}
					if proto == "h2" {
						supportsH2 = true
					}
				}
			case 0x002b: // supported_versions
				maxVer, greaseVer, ok := parseSupportedVersions(extData)
				if !ok {
					return fallbackClientHelloInfo()
				}
				if greaseVer {
					hasGREASE = true
				}
				if maxVer > effVer {
					effVer = maxVer
				}
			}
			if extType != 0x0000 && extType != 0x0010 {
				ja4Exts = append(ja4Exts, extType)
			}
		}
	}

	tlsVerLabel, ja4Ver := formatTLSVersion(effVer)
	sniChar := 'i'
	if hasSNI {
		sniChar = 'd'
	}
	cipherCount := len(ciphers)
	extCount := len(allExts)
	cappedCiphers := cipherCount
	if cappedCiphers > 99 {
		cappedCiphers = 99
	}
	cappedExts := extCount
	if cappedExts > 99 {
		cappedExts = 99
	}

	ja4 := fmt.Sprintf(
		"t%s%c%02d%02d%s_%s_%s",
		ja4Ver,
		sniChar,
		cappedCiphers,
		cappedExts,
		alpnFirstLast(firstALPN),
		hashSortedHexIDs(ciphers),
		hashSortedHexIDs(ja4Exts),
	)

	return ClientHelloInfo{
		Parsed:      true,
		HasGREASE:   hasGREASE,
		SupportsH2:  supportsH2,
		TLSVersion:  tlsVerLabel,
		CipherCount: cipherCount,
		ExtCount:    extCount,
		JA4:         ja4,
		FPHash:      sha256HexPrefix(ja4, 16),
	}
}

func parseALPNExtension(extData []byte) ([]string, bool) {
	if len(extData) < 2 {
		return nil, false
	}
	listLen := int(binary.BigEndian.Uint16(extData[0:2]))
	if listLen == 0 || 2+listLen > len(extData) {
		return nil, false
	}
	var protos []string
	pos := 2
	end := 2 + listLen
	for pos < end {
		pLen := int(extData[pos])
		pos++
		if pLen == 0 || pos+pLen > end {
			return nil, false
		}
		protos = append(protos, string(extData[pos:pos+pLen]))
		pos += pLen
	}
	return protos, true
}

func parseSupportedVersions(extData []byte) (maxVer uint16, sawGREASE bool, ok bool) {
	if len(extData) < 1 {
		return 0, false, false
	}
	listLen := int(extData[0])
	if listLen == 0 || listLen%2 != 0 || 1+listLen > len(extData) {
		return 0, false, false
	}
	for i := 0; i < listLen; i += 2 {
		v := binary.BigEndian.Uint16(extData[1+i : 1+i+2])
		if isGREASE(v) {
			sawGREASE = true
			continue
		}
		if v > maxVer {
			maxVer = v
		}
	}
	return maxVer, sawGREASE, true
}

func formatTLSVersion(v uint16) (label string, ja4Code string) {
	switch v {
	case 0x0304:
		return "1.3", "13"
	case 0x0303:
		return "1.2", "12"
	case 0x0302:
		return "1.1", "11"
	case 0x0301:
		return "1.0", "10"
	default:
		return fmt.Sprintf("0x%04x", v), "00"
	}
}

func alpnFirstLast(proto string) string {
	if len(proto) == 0 {
		return "00"
	}
	first := proto[0]
	last := proto[len(proto)-1]
	isAlphaNum := func(c byte) bool {
		return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
	}
	if !isAlphaNum(first) || !isAlphaNum(last) {
		return "00"
	}
	return string([]byte{first, last})
}

func hashSortedHexIDs(values []uint16) string {
	if len(values) == 0 {
		return "000000000000"
	}
	sorted := make([]uint16, len(values))
	copy(sorted, values)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	parts := make([]string, len(sorted))
	for i, v := range sorted {
		parts[i] = fmt.Sprintf("%04x", v)
	}
	return sha256HexPrefix(strings.Join(parts, ","), 12)
}
