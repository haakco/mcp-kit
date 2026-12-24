package oauth

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestClientMetadataTargetMustBePublic(t *testing.T) {
	blocked := map[string]string{
		"this network":        "0.0.0.0",
		"private":             "10.0.0.1",
		"shared address":      "100.64.0.1",
		"loopback":            "127.0.0.1",
		"cloud metadata":      "169.254.169.254",
		"protocol assignment": "192.0.0.1",
		"documentation":       "192.0.2.1",
		"benchmarking":        "198.18.0.1",
		"multicast":           "224.0.0.1",
		"reserved":            "240.0.0.1",
		"broadcast":           "255.255.255.255",
		"mapped private":      "::ffff:10.0.0.1",
		"IPv6 unspecified":    "::",
		"IPv6 loopback":       "::1",
		"NAT64":               "64:ff9b::a00:1",
		"6to4":                "2002:a00:1::",
		"unique local":        "fd00::1",
		"link local":          "fe80::1%lo0",
		"site local":          "fec0::1",
		"IPv6 multicast":      "ff02::1",
	}
	for name, address := range blocked {
		t.Run(name, func(t *testing.T) {
			if err := checkClientMetadataTarget(net.JoinHostPort(address, "443"), false); !errors.Is(err, errBlockedTarget) {
				t.Fatalf("%s: error = %v, want blocked", address, err)
			}
		})
	}
	for _, address := range []string{"93.184.215.14", "2606:4700::1111"} {
		if err := checkClientMetadataTarget(net.JoinHostPort(address, "443"), false); err != nil {
			t.Errorf("public %s refused: %v", address, err)
		}
	}
}

func TestClientMetadataLoopbackOptInAllowsOnlyLoopback(t *testing.T) {
	for _, address := range []string{"127.0.0.1", "::1", "::ffff:127.0.0.1"} {
		if err := checkClientMetadataTarget(net.JoinHostPort(address, "80"), true); err != nil {
			t.Errorf("loopback %s refused with the opt-in: %v", address, err)
		}
	}
	for _, address := range []string{"10.0.0.1", "169.254.169.254", "fd00::1", "0.0.0.0"} {
		if err := checkClientMetadataTarget(net.JoinHostPort(address, "80"), true); !errors.Is(err, errBlockedTarget) {
			t.Errorf("%s: error = %v, want blocked", address, err)
		}
	}
}

// TestClientMetadataFetchResistsDNSRebinding uses a name that looks public to a
// caller that checks it first, and points at loopback when it is dialled.
func TestClientMetadataFetchResistsDNSRebinding(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer target.Close()
	targetURL, err := url.Parse(target.URL)
	if err != nil {
		t.Fatalf("parse target URL: %v", err)
	}

	resolver := rebindingResolver(t, "93.184.215.14", "127.0.0.1")
	const host = "client.example.com"
	first, err := resolver.LookupNetIP(t.Context(), "ip4", host)
	if err != nil {
		t.Fatalf("first lookup: %v", err)
	}
	if got := first[0].Unmap().String(); got != "93.184.215.14" {
		t.Fatalf("first lookup = %s, want the public address", got)
	}

	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+host+":"+targetURL.Port()+"/client.json", nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	response, err := newClientMetadataHTTPClientWithResolver(false, resolver).Do(request)
	if response != nil {
		_ = response.Body.Close()
	}
	if !errors.Is(err, errBlockedTarget) {
		t.Fatalf("error = %v, want blocked target", err)
	}
	if hits.Load() != 0 {
		t.Fatal("the request reached loopback")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }

// TestClientMetadataBlockedTargetIsNotAnOutage moves a client's host to a
// blocked address after a good fetch. The last good copy must not be used.
func TestClientMetadataBlockedTargetIsNotAnOutage(t *testing.T) {
	const clientID = "https://127.0.0.1:1/client.json"
	now := time.Now()
	moved := false
	blocking := newClientMetadataHTTPClient(false).Transport
	fetcher := NewClientIDMetadataFetcher(ClientIDMetadataConfig{
		HTTPClient: &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
			if moved {
				return blocking.RoundTrip(request)
			}
			body := `{"client_id":"` + clientID + `","client_name":"x","redirect_uris":["http://127.0.0.1/callback"]}`
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Request: request}, nil
		})},
	}, ClientMetadataPolicy{AllowedScopes: []string{"mcp.read"}}, func() time.Time { return now })

	if _, err := fetcher.ResolveClient(t.Context(), clientID); err != nil {
		t.Fatalf("first ResolveClient: %v", err)
	}
	moved = true
	now = now.Add(10 * time.Minute)
	if _, err := fetcher.ResolveClient(t.Context(), clientID); !errors.Is(err, errBlockedTarget) {
		t.Fatalf("error = %v, want blocked target", err)
	}
}

// rebindingResolver answers the first A query with one address and later ones
// with another.
func rebindingResolver(t *testing.T, first, later string) *net.Resolver {
	t.Helper()
	server, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for DNS: %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })
	go func() {
		answer := first
		buffer := make([]byte, 512)
		for {
			n, peer, err := server.ReadFrom(buffer)
			if err != nil {
				return
			}
			response, isA := dnsAnswer(buffer[:n], netip.MustParseAddr(answer))
			if isA {
				answer = later
			}
			if _, err := server.WriteTo(response, peer); err != nil {
				return
			}
		}
	}()
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "udp", server.LocalAddr().String())
		},
	}
}

// dnsAnswer answers an A query with addr and any other query with no records.
func dnsAnswer(query []byte, addr netip.Addr) (response []byte, isA bool) {
	const headerLength = 12
	end := headerLength + strings.IndexByte(string(query[headerLength:]), 0) + 5
	question := query[headerLength:end]
	isA = binary.BigEndian.Uint16(question[len(question)-4:]) == 1

	answers := byte(0)
	if isA {
		answers = 1
	}
	response = append(response, query[0], query[1], 0x81, 0x80, 0, 1, 0, answers, 0, 0, 0, 0)
	response = append(response, question...)
	if isA {
		response = append(response, 0xc0, headerLength, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4)
		response = append(response, addr.AsSlice()...)
	}
	return response, isA
}
