package tcp

import (
	"context"
	gotls "crypto/tls"
	"slices"
	"strings"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

// Dial dials a new TCP connection to the given destination.
func Dial(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig) (stat.Connection, error) {
	errors.LogInfo(ctx, "dialing TCP to ", dest)

	var conn net.Conn
	var err error
	if config := tls.ConfigFromStreamSettings(streamSettings); config != nil {
		conn, err = dialWithTLS(ctx, dest, streamSettings, config)
	} else {
		conn, err = dialRaw(ctx, dest, streamSettings)
		if err == nil {
			if realityConfig := reality.ConfigFromStreamSettings(streamSettings); realityConfig != nil {
				conn, err = reality.UClient(conn, realityConfig, ctx, dest)
			}
		}
	}
	if err != nil {
		return nil, err
	}

	tcpSettings := streamSettings.ProtocolSettings.(*Config)
	if tcpSettings.HeaderSettings != nil {
		headerConfig, err := tcpSettings.HeaderSettings.GetInstance()
		if err != nil {
			return nil, errors.New("failed to get header settings").Base(err)
		}
		auth, err := internet.CreateConnectionAuthenticator(headerConfig)
		if err != nil {
			return nil, errors.New("failed to create header authenticator").Base(err)
		}
		conn = auth.Client(conn)
	}
	return stat.Connection(conn), nil
}

// dialRaw establishes the plain TCP connection under a transport, before any
// security layer is applied.
func dialRaw(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig) (net.Conn, error) {
	if streamSettings.FinalMask != nil {
		conn, err := streamSettings.FinalMask.DialTCP(ctx, dest)
		if err != nil {
			return nil, errors.New("failed to dial to dest").Base(err)
		}
		return conn, nil
	}
	conn, err := internet.DialSystem(ctx, dest, streamSettings.SocketSettings)
	if err != nil {
		return nil, errors.New("failed to dial to dest").Base(err)
	}
	return conn, nil
}

// dialWithTLS wraps the TCP connection in a TLS client. The handshake is
// handed to the warm pool so that connections it dialed ahead of time arrive
// already handshaken; connections that bypass the pool still complete the
// handshake here.
func dialWithTLS(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig, config *tls.Config) (net.Conn, error) {
	mitmServerName := session.MitmServerNameFromContext(ctx)
	mitmAlpn11 := session.MitmAlpn11FromContext(ctx)
	var tlsConfig *gotls.Config
	if tls.IsFromMitm(config.ServerName) {
		tlsConfig = config.GetTLSConfig(tls.WithOverrideName(mitmServerName))
	} else {
		tlsConfig = config.GetTLSConfig(tls.WithDestination(dest))
	}

	isFromMitmVerify := false
	if r, ok := tlsConfig.Rand.(*tls.RandCarrier); ok && len(r.VerifyPeerCertByName) > 0 {
		for i, name := range r.VerifyPeerCertByName {
			if tls.IsFromMitm(name) {
				isFromMitmVerify = true
				r.VerifyPeerCertByName[0], r.VerifyPeerCertByName[i] = r.VerifyPeerCertByName[i], r.VerifyPeerCertByName[0]
				r.VerifyPeerCertByName = r.VerifyPeerCertByName[1:]
				after := mitmServerName
				for {
					if len(after) > 0 {
						r.VerifyPeerCertByName = append(r.VerifyPeerCertByName, after)
					}
					_, after, _ = strings.Cut(after, ".")
					if !strings.Contains(after, ".") {
						break
					}
				}
				slices.Reverse(r.VerifyPeerCertByName)
				break
			}
		}
	}
	isFromMitmAlpn := len(tlsConfig.NextProtos) == 1 && tls.IsFromMitm(tlsConfig.NextProtos[0])
	if isFromMitmAlpn {
		if mitmAlpn11 {
			tlsConfig.NextProtos[0] = "http/1.1"
		} else {
			tlsConfig.NextProtos = []string{"h2", "http/1.1"}
		}
	}

	warm := tls.ClientHandshake(config, tlsConfig)

	warmKey := tls.ConfigPoolKey(config)
	if tls.IsFromMitm(config.ServerName) || isFromMitmAlpn {
		// MITM rewrites SNI and ALPN per request, so those connections must not
		// share pre-dialed connections with regular ones.
		warmKey += "|mitm:" + mitmServerName
		if mitmAlpn11 {
			warmKey += "|h1"
		} else {
			warmKey += "|h2"
		}
	}

	var conn net.Conn
	var err error
	if streamSettings.FinalMask != nil {
		conn, err = streamSettings.FinalMask.DialTCP(ctx, dest)
		if err != nil {
			return nil, errors.New("failed to dial to dest").Base(err)
		}
		conn, err = warm(ctx, conn)
	} else {
		conn, err = internet.DialSystem(internet.WithTCPPoolHandshake(ctx, warmKey, warm), dest, streamSettings.SocketSettings)
	}
	if err != nil {
		if isFromMitmVerify {
			return nil, errors.New("MITM freedom RAW TLS: failed to verify Domain Fronting certificate from " + mitmServerName).Base(err)
		}
		return nil, err
	}

	negotiatedProtocol := conn.(tls.Interface).NegotiatedProtocol()
	if isFromMitmAlpn && !mitmAlpn11 && negotiatedProtocol != "h2" {
		conn.Close()
		return nil, errors.New("MITM freedom RAW TLS: unexpected Negotiated Protocol (" + negotiatedProtocol + ") with " + mitmServerName)
	}
	return conn, nil
}

func init() {
	common.Must(internet.RegisterTransportDialer(protocolName, Dial))
}
