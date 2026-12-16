package main

import (
	"encoding/base64"
	"strings"
	"testing"
)

// The vectors below are the cases the parser audit found the three
// parsers disagreeing on. main.go and converter.go now share
// internal/sharelink for them; these tests pin main.go's side.

func TestVMessFingerprintUnpadded(t *testing.T) {
	jsonBody := `{"add":"example.com","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":0,"net":"ws","tls":"tls","host":"cdn.example.com","path":"/ray","sni":"sni.example.com"}`
	unpadded := "vmess://" + base64.RawURLEncoding.EncodeToString([]byte(jsonBody))
	fp := getConfigFingerprint(unpadded)
	if fp == "" {
		t.Fatal("unpadded VMess produced empty fingerprint")
	}
	if !strings.HasPrefix(fp, "vmess|example.com|443|") {
		t.Errorf("fingerprint = %q", fp)
	}
	// Same config, padded standard encoding: same fingerprint.
	padded := "vmess://" + base64.StdEncoding.EncodeToString([]byte(jsonBody))
	if got := getConfigFingerprint(padded); got != fp {
		t.Errorf("padded fingerprint %q != unpadded %q", got, fp)
	}
}

func TestIsValidShadowsocksForms(t *testing.T) {
	classic := "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:secret")) + "@1.2.3.4:8388"
	if !isValidShadowsocks(classic) {
		t.Error("classic base64 form rejected")
	}
	if !isValidShadowsocks("ss://aes-256-gcm:secret@1.2.3.4:8388") {
		t.Error("plain form rejected")
	}
	if isValidShadowsocks("ss://justapassword@1.2.3.4:8388") {
		t.Error("method-less userinfo accepted")
	}
	unknown := "ss://" + base64.RawURLEncoding.EncodeToString([]byte("rc4-md5:secret")) + "@1.2.3.4:8388"
	if isValidShadowsocks(unknown) {
		t.Error("rc4-md5 accepted (not a known method)")
	}
}

func TestExtractHostVMessUnpadded(t *testing.T) {
	jsonBody := `{"add":"example.org","port":"443","id":"x"}`
	link := "vmess://" + base64.RawURLEncoding.EncodeToString([]byte(jsonBody))
	if got := extractHost(link); got != "example.org" {
		t.Errorf("extractHost = %q, want example.org", got)
	}
}

func TestParsePythonCheckpoints(t *testing.T) {
	// Current format: one channel=id line per channel.
	got := parsePythonCheckpoints([]byte("persianvpnhub=12345\nShadowProxy66=678\n"))
	if got["persianvpnhub"] != 12345 || got["ShadowProxy66"] != 678 {
		t.Fatalf("channel=id lines parsed wrong: %v", got)
	}

	// Legacy format: a single bare ID belongs to persianvpnhub.
	got = parsePythonCheckpoints([]byte("999\n"))
	if len(got) != 1 || got["persianvpnhub"] != 999 {
		t.Fatalf("legacy bare ID parsed wrong: %v", got)
	}

	// Junk lines are ignored, blanks are skipped, and a repeated
	// channel keeps its highest ID.
	got = parsePythonCheckpoints([]byte("\nnot a checkpoint\npersianvpnhub=10\npersianvpnhub=25\npersianvpnhub=oops\n"))
	if len(got) != 1 || got["persianvpnhub"] != 25 {
		t.Fatalf("junk/duplicate handling wrong: %v", got)
	}

	// Empty file parses to an empty map.
	if got = parsePythonCheckpoints(nil); len(got) != 0 {
		t.Fatalf("empty input parsed wrong: %v", got)
	}
}

func TestFingerprintVariantDedupe(t *testing.T) {
	base := "vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&security=tls&type=ws&host=cdn.example.com&path=%2Fray"
	variants := []string{
		base + "&fp=chrome",
		base + "&fp=safari&path=%2Fray",
		"vless://11111111-2222-3333-4444-555555555555@EXAMPLE.com.:443?type=WS&security=TLS&encryption=none&host=cdn.example.com&path=%2Fray&sni=",
	}
	fp := getConfigFingerprint(base)
	for _, v := range variants {
		if got := getConfigFingerprint(v); got != fp {
			t.Errorf("variant fingerprint %q != base %q (%s)", got, fp, v)
		}
	}
	// A different path is a different proxy and must not dedupe.
	other := "vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&security=tls&type=ws&host=cdn.example.com&path=%2Fother"
	if getConfigFingerprint(other) == fp {
		t.Error("different path deduped into base")
	}
	// SS credential forms: base64 padded, base64 unpadded and plain
	// method:password are one proxy.
	ssB64 := "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@example.com:8388"
	ssRaw := "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@example.com:8388"
	ssPlain := "ss://aes-256-gcm:password@example.com:8388"
	if getConfigFingerprint(ssB64) != getConfigFingerprint(ssRaw) ||
		getConfigFingerprint(ssB64) != getConfigFingerprint(ssPlain) {
		t.Errorf("SS forms differ: %q %q %q",
			getConfigFingerprint(ssB64), getConfigFingerprint(ssRaw), getConfigFingerprint(ssPlain))
	}
}

func TestLabelWithGeoEdgeHostStaysCloud(t *testing.T) {
	got := labelWithGeo("vless://u@abc.workers.dev:443?security=tls&type=ws", 1)
	if !strings.Contains(got, "#☁️ Cloudflare") {
		t.Errorf("workers.dev label = %q; want cloud", got)
	}
}
