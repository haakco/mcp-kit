package oauth

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
)

const (
	authMethodNone              = "none"
	authMethodClientSecretBasic = "client_secret_basic"
	authMethodClientSecretPost  = "client_secret_post"
	maxClientNameLen            = 200
)

// clientScopes returns the scopes a client claims, or every allowed scope when
// it claims none.
func clientScopes(claimed string, allowed []string) ([]string, error) {
	scopes := strings.Fields(claimed)
	if len(scopes) == 0 {
		return slices.Clone(allowed), nil
	}
	for _, scope := range scopes {
		if !slices.Contains(allowed, scope) {
			return nil, fmt.Errorf("scope %q is not allowed", scope)
		}
	}
	return scopes, nil
}

func validateRedirectURI(raw string) error {
	if raw == "" {
		return fmt.Errorf("redirect_uri is empty")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("redirect_uri %q: %w", raw, err)
	}
	if !parsed.IsAbs() {
		return fmt.Errorf("redirect_uri %q must be absolute", raw)
	}
	if parsed.Fragment != "" {
		return fmt.Errorf("redirect_uri %q must not contain a fragment", raw)
	}
	if parsed.Scheme == "https" {
		return nil
	}
	if parsed.Scheme == "http" && isLoopbackHost(parsed.Hostname()) {
		return nil
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("redirect_uri %q: scheme %q is not supported", raw, parsed.Scheme)
	}
	return fmt.Errorf("redirect_uri %q: http is only allowed for loopback hosts", raw)
}

func validateLogoURI(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	if len(raw) > 2048 {
		return fmt.Errorf("logo_uri exceeds 2048 characters")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("logo_uri %q: %w", raw, err)
	}
	if parsed.Scheme != "https" || parsed.Hostname() == "" {
		return fmt.Errorf("logo_uri must be an absolute https URL")
	}
	if parsed.User != nil || parsed.Fragment != "" {
		return fmt.Errorf("logo_uri must not include user info or fragment")
	}
	return nil
}

func isLoopbackHost(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}
