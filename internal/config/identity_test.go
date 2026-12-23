package config

import (
	"encoding/base64"
	"testing"
)

func TestCanonicalDeduplicationAcrossProtocolVariants(t *testing.T) {
	legacySS := "ss://" + base64.StdEncoding.EncodeToString([]byte("AES-256-GCM:secret123@Example.COM:8388")) + "#Legacy"
	sip002SS := "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:secret123")) + "@example.com:8388#SIP002"
	plainSS := "shadowsocks://aes-256-gcm:secret123@example.com:8388#Plain"

	vmessA := "vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"v":"2","ps":"Node1","add":"VM.Example.com","port":443,"id":"11111111-1111-1111-1111-111111111111","aid":"0","scy":"auto","net":"tcp","type":"none","tls":""}`))
	vmessB := "vmess://" + base64.RawURLEncoding.EncodeToString([]byte(`{"add":"vm.example.com","port":"443","id":"11111111-1111-1111-1111-111111111111","ps":"Node2"}`))

	hy2A := "hy2://pass@HY.Example.COM?sni=hy.example.com&insecure=1#A"
	hy2B := "hysteria2://pass@hy.example.com:443?insecure=1&sni=hy.example.com&remarks=foo#B"

	vlessA := "VLESS://uuid-1@Edge.Example.com?security=tls&type=ws&path=/ws#First"
	vlessB := "vless://uuid-1@edge.example.com:443?path=/ws&type=ws&security=tls#Second"
	vlessDifferent := "vless://uuid-1@edge.example.com:443?path=/other&type=ws&security=tls#Different"

	input := []NodeConfig{
		{URI: legacySS},
		{URI: sip002SS},
		{URI: plainSS},
		{URI: vmessA},
		{URI: vmessB},
		{URI: hy2A},
		{URI: hy2B},
		{URI: vlessA},
		{URI: vlessB},
		{URI: vlessDifferent},
	}

	got, deduped := DedupeNodesByKey(input)
	if len(got) != 5 || deduped != 5 {
		t.Fatalf("DedupeNodesByKey kept=%d deduped=%d, want kept=5 deduped=5", len(got), deduped)
	}
}
