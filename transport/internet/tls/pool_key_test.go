package tls

import "testing"

func TestClientHandshakeKeyFollowsEffectiveParameters(t *testing.T) {
	config := &Config{ServerName: "example.com"}
	plain := config.GetTLSConfig()
	base := ClientHandshakeKey(config, plain, "tcp")

	if got := ClientHandshakeKey(config, config.GetTLSConfig(), "tcp"); got != base {
		t.Fatalf("identical handshakes produced different keys: %s != %s", got, base)
	}

	if ClientHandshakeKey(config, plain, "websocket") == base {
		t.Fatal("different handshake modes share a key")
	}

	if ClientHandshakeKey(config, config.GetTLSConfig(WithNextProto("http/1.1")), "tcp") == base {
		t.Fatal("different ALPN lists share a key")
	}

	// MITM rewrites the SNI per session; those handshakes must not be shared.
	mitmConfig := &Config{ServerName: "frommitm"}
	sniA := ClientHandshakeKey(mitmConfig, mitmConfig.GetTLSConfig(WithOverrideName("a.example.com")), "tcp")
	sniB := ClientHandshakeKey(mitmConfig, mitmConfig.GetTLSConfig(WithOverrideName("b.example.com")), "tcp")
	if sniA == sniB {
		t.Fatal("different SNI values share a key")
	}
}

func TestClientHandshakeKeyFollowsVerificationState(t *testing.T) {
	config := &Config{ServerName: "example.com"}
	base := ClientHandshakeKey(config, config.GetTLSConfig(), "tcp")

	mitm := config.GetTLSConfig()
	mitm.Rand.(*RandCarrier).VerifyPeerCertByName = []string{"mitm.example.net"}
	if ClientHandshakeKey(config, mitm, "tcp") == base {
		t.Fatal("a per-session MITM verification list does not change the key")
	}

	other := config.GetTLSConfig()
	other.Rand.(*RandCarrier).VerifyPeerCertByName = []string{"other.example.net"}
	if ClientHandshakeKey(config, other, "tcp") == ClientHandshakeKey(config, mitm, "tcp") {
		t.Fatal("different verification lists share a key")
	}

	pinned := config.GetTLSConfig()
	pinned.Rand.(*RandCarrier).PinnedPeerCertSha256 = [][]byte{{1, 2, 3}}
	if ClientHandshakeKey(config, pinned, "tcp") == base {
		t.Fatal("different pinned certificates share a key")
	}
}

func TestClientHandshakeKeyFollowsConfiguration(t *testing.T) {
	config := &Config{ServerName: "example.com"}
	base := ClientHandshakeKey(config, config.GetTLSConfig(), "tcp")

	other := &Config{ServerName: "example.com", MinVersion: "1.2"}
	if ClientHandshakeKey(other, other.GetTLSConfig(), "tcp") == base {
		t.Fatal("different TLS configurations share a key")
	}
}
