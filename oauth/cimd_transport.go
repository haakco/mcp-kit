package oauth

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"

	"authelia.com/provider/oauth2"
)

// errBlockedTarget reports that a client metadata URL resolved to a network
// location the authorization server must not fetch from.
var errBlockedTarget = errors.New("client metadata: blocked network target")

const (
	clientMetadataFetchTimeout = 5 * time.Second
	// clientMetadataRefetchTimeout applies when a last good copy can stand in for
	// a hung host, so that callers get it before their own deadline.
	clientMetadataRefetchTimeout = 2 * time.Second
	clientMetadataMaxBytes       = 64 << 10
	clientMetadataDialTimeout    = 5 * time.Second
)

// newClientMetadataHTTPClient returns an HTTP client for fetching client
// metadata documents.
//
// The server fetches a URL supplied by an unauthenticated caller, so the client
// connects only to public addresses, ignores proxy settings, follows no
// redirects, and applies a total timeout. Response size is bounded by the
// caller.
func newClientMetadataHTTPClient(allowLoopback bool) *http.Client {
	return newClientMetadataHTTPClientWithResolver(allowLoopback, nil)
}

func newClientMetadataHTTPClientWithResolver(allowLoopback bool, resolver *net.Resolver) *http.Client {
	dialer := &net.Dialer{
		Timeout:  clientMetadataDialTimeout,
		Resolver: resolver,
		// Control runs on the socket after name resolution, for every address
		// tried. DNS cannot swap in another address after this check.
		Control: func(_, address string, _ syscall.RawConn) error {
			return checkClientMetadataTarget(address, allowLoopback)
		},
	}
	return &http.Client{
		Transport: &http.Transport{
			DialContext:         dialer.DialContext,
			DisableKeepAlives:   true,
			TLSHandshakeTimeout: clientMetadataDialTimeout,
		},
		Timeout: clientMetadataFetchTimeout,
		// An open redirect on a client's host would let anyone publish metadata
		// under that host's identity.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// checkClientMetadataTarget refuses a dialled ip:port that is not public.
// Loopback is permitted only when the deployment has explicitly opted into
// local development.
func checkClientMetadataTarget(address string, allowLoopback bool) error {
	target, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: %q", errBlockedTarget, address)
	}
	addr := target.Addr().Unmap()
	if allowLoopback && addr.IsLoopback() {
		return nil
	}
	if oauth2.IsSpecialUseAddress(addr) {
		return fmt.Errorf("%w: %s", errBlockedTarget, addr)
	}
	return nil
}
