package oidc

import (
	"testing"

	"github.com/pocket-id/pocket-id/backend/internal/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Claude Code publishes these portless callbacks in its client metadata document and redirects to http://localhost:<ephemeral>/callback
var claudeCodeMetadataCallbacks = []string{"http://localhost/callback", "http://127.0.0.1/callback"}

func TestMatchExactOrLoopbackRedirectURI_LoopbackHosts(t *testing.T) {
	cases := []struct {
		name       string
		registered []string
		requested  string
		want       bool
	}{
		// RFC 8252 section 7.3 ephemeral port variation on every loopback host
		{"localhost ephemeral port", claudeCodeMetadataCallbacks, "http://localhost:53122/callback", true},
		{"localhost without port", claudeCodeMetadataCallbacks, "http://localhost/callback", true},
		{"ipv4 ephemeral port", claudeCodeMetadataCallbacks, "http://127.0.0.1:53122/callback", true},
		{"ipv6 ephemeral port", []string{"http://[::1]/callback"}, "http://[::1]:53122/callback", true},
		{"registered port differs", []string{"http://localhost:8080/callback"}, "http://localhost:9090/callback", true},

		// The loopback host must match literally rather than by resolution
		{"localhost request against ip-only registration", []string{"http://127.0.0.1/callback"}, "http://localhost:53122/callback", false},
		{"ip request against localhost-only registration", []string{"http://localhost/callback"}, "http://127.0.0.1:53122/callback", false},
		{"uppercase localhost", claudeCodeMetadataCallbacks, "http://LOCALHOST:53122/callback", false},
		{"localhost subdomain", claudeCodeMetadataCallbacks, "http://app.localhost:53122/callback", false},
		{"localhost suffix domain", claudeCodeMetadataCallbacks, "http://localhost.evil.example:53122/callback", false},
		{"localhost trailing dot", claudeCodeMetadataCallbacks, "http://localhost.:53122/callback", false},

		// Only the port may vary
		{"https localhost", claudeCodeMetadataCallbacks, "https://localhost:53122/callback", false},
		{"different path", claudeCodeMetadataCallbacks, "http://localhost:53122/callback/extra", false},
		{"added query", claudeCodeMetadataCallbacks, "http://localhost:53122/callback?next=x", false},
		{"userinfo", claudeCodeMetadataCallbacks, "http://user@localhost:53122/callback", false},
		{"fragment", claudeCodeMetadataCallbacks, "http://localhost:53122/callback#x", false},
		{"zero port", claudeCodeMetadataCallbacks, "http://localhost:0/callback", false},
		{"out-of-range port", claudeCodeMetadataCallbacks, "http://localhost:65536/callback", false},
		{"zero-padded port", claudeCodeMetadataCallbacks, "http://localhost:08080/callback", false},

		// Parser differentials between Go and browsers must not reach a non-loopback host or another path
		{"empty userinfo", claudeCodeMetadataCallbacks, "http://@localhost:53122/callback", false},
		{"localhost as userinfo", claudeCodeMetadataCallbacks, "http://localhost:53122@evil.example/callback", false},
		{"backslash authority", claudeCodeMetadataCallbacks, "http://localhost\\@evil.example:53122/callback", false},
		{"percent-encoded host", claudeCodeMetadataCallbacks, "http://loc%61lhost:53122/callback", false},
		{"bracketed localhost", claudeCodeMetadataCallbacks, "http://[localhost]:53122/callback", false},
		{"percent-encoded path", claudeCodeMetadataCallbacks, "http://localhost:53122/%63allback", false},
		{"dot-segment path", claudeCodeMetadataCallbacks, "http://localhost:53122/callback/../callback", false},
		{"non-loopback host keeps exact port", []string{"http://example.com/callback"}, "http://example.com:8080/callback", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			matched := matchExactOrLoopbackRedirectURI(tc.registered, tc.requested)
			if !tc.want {
				assert.Nil(t, matched)
				return
			}
			require.NotNil(t, matched)
			// The authorization response must go back to the exact callback the client is listening on
			assert.Equal(t, tc.requested, matched.String())
		})
	}
}

func TestMatchRedirectURI_ClaudeCodeMetadataClientLocalhostPort(t *testing.T) {
	metadataClient := Client{OidcClient: model.OidcClient{
		Base:         model.Base{ID: "https://claude.ai/oauth/claude-code-client-metadata"},
		ClientType:   model.OidcClientTypeCIMD,
		CallbackURLs: claudeCodeMetadataCallbacks,
	}}
	require.True(t, metadataClient.IsMetadataDocument())

	matched, err := matchRedirectURI("http://localhost:53122/callback", metadataClient)
	require.NoError(t, err)
	assert.Equal(t, "http://localhost:53122/callback", matched.String())

	_, err = matchRedirectURI("http://localhost:53122/other", metadataClient)
	assert.Error(t, err)
}

func TestMatchRedirectURI_DynamicClientLocalhostPort(t *testing.T) {
	dcrClient := Client{OidcClient: model.OidcClient{
		Base:               model.Base{ID: dcrClientIDPrefix + "localhost-test"},
		CallbackURLs:       []string{"http://localhost/auth/callback"},
		MetadataGrantTypes: []string{"authorization_code"},
	}}
	require.True(t, dcrClient.isDynamicallyRegistered())

	matched, err := matchRedirectURI("http://localhost:41234/auth/callback", dcrClient)
	require.NoError(t, err)
	assert.Equal(t, "http://localhost:41234/auth/callback", matched.String())

	_, err = matchRedirectURI("http://127.0.0.1:41234/auth/callback", dcrClient)
	assert.Error(t, err)
}
