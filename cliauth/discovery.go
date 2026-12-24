package cliauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

type serverMetadata struct {
	Issuer                        string   `json:"issuer"`
	AuthorizationEndpoint         string   `json:"authorization_endpoint"`
	TokenEndpoint                 string   `json:"token_endpoint"`
	RevocationEndpoint            string   `json:"revocation_endpoint"`
	RegistrationEndpoint          string   `json:"registration_endpoint"`
	CodeChallengeMethodsSupported []string `json:"code_challenge_methods_supported"`
	IssuerParameterSupported      bool     `json:"authorization_response_iss_parameter_supported"`
}

func (m serverMetadata) endpoints() Endpoints {
	return Endpoints{
		Authorization: m.AuthorizationEndpoint,
		Token:         m.TokenEndpoint,
		Revocation:    m.RevocationEndpoint,
		Registration:  m.RegistrationEndpoint,
	}
}

// validate refuses metadata that names another issuer or does not advertise
// PKCE, as MCP requires. The configured issuer has no trailing slash, so the
// document may add one.
func (m serverMetadata) validate(issuer string) error {
	if m.Issuer != issuer && m.Issuer != issuer+"/" {
		return fmt.Errorf("issuer metadata names issuer %q, want %q", m.Issuer, issuer)
	}
	if !slices.Contains(m.CodeChallengeMethodsSupported, "S256") {
		return errors.New("issuer metadata does not advertise PKCE with S256")
	}
	return nil
}

// discoverMetadata returns the first usable metadata document, in the order MCP
// sets for authorization server discovery.
func discoverMetadata(ctx context.Context, httpClient *http.Client, issuer string) (serverMetadata, error) {
	issuer = strings.TrimRight(issuer, "/")
	urls, err := metadataURLs(issuer)
	if err != nil {
		return serverMetadata{}, err
	}
	var failures []error
	for _, metadataURL := range urls {
		metadata, err := fetchMetadata(ctx, httpClient, metadataURL)
		if err == nil {
			err = metadata.validate(issuer)
		}
		if err == nil {
			return metadata, nil
		}
		failures = append(failures, fmt.Errorf("%s: %w", metadataURL, err))
	}
	return serverMetadata{}, errors.Join(failures...)
}

func metadataURLs(issuer string) ([]string, error) {
	const (
		oauthServer = "/.well-known/oauth-authorization-server"
		openID      = "/.well-known/openid-configuration"
	)
	parsed, err := url.Parse(issuer)
	if err != nil {
		return nil, fmt.Errorf("parse issuer: %w", err)
	}
	path := parsed.EscapedPath()
	origin := parsed.Scheme + "://" + parsed.Host
	urls := []string{origin + oauthServer + path, origin + openID + path}
	if path != "" {
		urls = append(urls, issuer+openID)
	}
	return urls, nil
}

func fetchMetadata(ctx context.Context, httpClient *http.Client, metadataURL string) (serverMetadata, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metadataURL, nil)
	if err != nil {
		return serverMetadata{}, fmt.Errorf("build issuer metadata request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return serverMetadata{}, fmt.Errorf("issuer metadata request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		return serverMetadata{}, fmt.Errorf("issuer metadata failed: %s", resp.Status)
	}
	var metadata serverMetadata
	if err := json.NewDecoder(resp.Body).Decode(&metadata); err != nil {
		return serverMetadata{}, fmt.Errorf("decode issuer metadata: %w", err)
	}
	return metadata, nil
}

func (e Endpoints) complete() bool {
	return e.Authorization != "" && e.Token != "" && e.Registration != ""
}

func (e Endpoints) validate(issuer string) error {
	for name, endpoint := range map[string]string{
		"authorization_endpoint": e.Authorization,
		"token_endpoint":         e.Token,
		"revocation_endpoint":    e.Revocation,
		"registration_endpoint":  e.Registration,
	} {
		if endpoint == "" && name == "revocation_endpoint" {
			continue
		}
		if err := validateEndpoint(issuer, endpoint); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}

func (e Endpoints) merge(fallback Endpoints) Endpoints {
	if e.Authorization == "" {
		e.Authorization = fallback.Authorization
	}
	if e.Token == "" {
		e.Token = fallback.Token
	}
	if e.Revocation == "" {
		e.Revocation = fallback.Revocation
	}
	if e.Registration == "" {
		e.Registration = fallback.Registration
	}
	return e
}

func validateEndpoint(issuer string, endpoint string) error {
	issuerURL, err := url.Parse(strings.TrimRight(issuer, "/"))
	if err != nil {
		return fmt.Errorf("parse issuer: %w", err)
	}
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return fmt.Errorf("parse endpoint: %w", err)
	}
	if !parsed.IsAbs() || parsed.Host == "" {
		return fmt.Errorf("endpoint %q must be absolute", endpoint)
	}
	if parsed.Fragment != "" {
		return fmt.Errorf("endpoint %q must not contain a fragment", endpoint)
	}
	if parsed.Scheme != issuerURL.Scheme || !strings.EqualFold(parsed.Host, issuerURL.Host) {
		return fmt.Errorf("endpoint %q must share issuer origin", endpoint)
	}
	if parsed.Scheme == "https" {
		return nil
	}
	if parsed.Scheme == "http" && isLoopbackEndpointHost(parsed.Hostname()) {
		return nil
	}
	return fmt.Errorf("endpoint %q must use https or loopback http", endpoint)
}

func isLoopbackEndpointHost(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}
