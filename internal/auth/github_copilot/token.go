// Package github_copilot provides authentication and token management functionality
// for GitHub Copilot services. It handles OAuth2 Device Flow token storage, serialization,
// and retrieval for maintaining authenticated sessions with the GitHub Copilot API.
package github_copilot

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/router-for-me/CLIProxyAPI/v6/internal/misc"
)

// GithubCopilotTokenStorage stores OAuth2 token information for GitHub Copilot API authentication.
// It maintains compatibility with the existing auth system while adding Copilot-specific fields
// for managing OAuth tokens, Copilot API tokens, and user account information.
//
// GitHub Copilot uses a two-token system:
//   - OAuthToken: Long-lived GitHub OAuth token obtained via Device Flow (doesn't expire)
//   - AccessToken: Short-lived Copilot API token (~30 minutes) that needs periodic refresh
type GithubCopilotTokenStorage struct {
	// Type indicates the authentication provider type, always "github-copilot" for this storage.
	Type string `json:"type"`

	// OAuthToken is the long-lived GitHub OAuth token obtained via Device Flow.
	// This token does not expire and is used to refresh the short-lived Copilot API token.
	OAuthToken string `json:"oauth_token"`

	// AccessToken is the short-lived Copilot API token used for authenticating API requests.
	// This token expires in approximately 30 minutes and needs periodic refresh.
	AccessToken string `json:"access_token"`

	// ExpiresAt is the Unix timestamp when the current Copilot API token expires.
	ExpiresAt int64 `json:"expires_at"`

	// Email is the GitHub account email address associated with this token.
	Email string `json:"email,omitempty"`

	// GitHubLogin is the GitHub username associated with this token.
	GitHubLogin string `json:"github_login,omitempty"`

	// EnterpriseURL is the optional GitHub Enterprise URL for enterprise accounts.
	EnterpriseURL string `json:"enterprise_url,omitempty"`

	// LastRefresh is the RFC3339 timestamp of the last token refresh operation.
	LastRefresh string `json:"last_refresh,omitempty"`

	// ProxyURL is the optional proxy URL for network requests.
	ProxyURL string `json:"proxy_url,omitempty"`
}

// SaveTokenToFile serializes the GitHub Copilot token storage to a JSON file.
// This method creates the necessary directory structure and writes the token
// data in JSON format to the specified file path for persistent storage.
//
// Parameters:
//   - authFilePath: The full path where the token file should be saved
//
// Returns:
//   - error: An error if the operation fails, nil otherwise
func (ts *GithubCopilotTokenStorage) SaveTokenToFile(authFilePath string) error {
	misc.LogSavingCredentials(authFilePath)
	ts.Type = "github-copilot"
	if err := os.MkdirAll(filepath.Dir(authFilePath), 0700); err != nil {
		return fmt.Errorf("failed to create directory: %v", err)
	}

	f, err := os.Create(authFilePath)
	if err != nil {
		return fmt.Errorf("failed to create token file: %w", err)
	}
	defer func() {
		_ = f.Close()
	}()

	encoder := json.NewEncoder(f)
	encoder.SetIndent("", "  ")
	if err = encoder.Encode(ts); err != nil {
		return fmt.Errorf("failed to write token to file: %w", err)
	}
	return nil
}

// CopilotTokenData represents the response from the GitHub Copilot token endpoint.
// This is the short-lived token used for API requests.
type CopilotTokenData struct {
	// Token is the Copilot API token string.
	Token string `json:"token"`

	// ExpiresAt is the Unix timestamp when this token expires.
	ExpiresAt int64 `json:"expires_at"`

	// RefreshIn is the number of seconds after which the token should be refreshed.
	RefreshIn int `json:"refresh_in,omitempty"`

	// Annotations contains additional metadata about the token.
	Annotations map[string]interface{} `json:"annotations,omitempty"`

	// ErrorDetails contains error information if the token request failed.
	ErrorDetails *CopilotTokenError `json:"error_details,omitempty"`
}

// CopilotTokenError represents an error response from the Copilot token endpoint.
type CopilotTokenError struct {
	Message          string `json:"message,omitempty"`
	DocumentationURL string `json:"documentation_url,omitempty"`
}

// DeviceCodeResponse represents the response from GitHub's device code endpoint.
type DeviceCodeResponse struct {
	DeviceCode      string `json:"device_code"`
	UserCode        string `json:"user_code"`
	VerificationURI string `json:"verification_uri"`
	ExpiresIn       int    `json:"expires_in"`
	Interval        int    `json:"interval"`
}

// OAuthTokenResponse represents the response from GitHub's OAuth token endpoint.
type OAuthTokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	Scope       string `json:"scope"`
	Error       string `json:"error,omitempty"`
	ErrorDesc   string `json:"error_description,omitempty"`
}

// GithubCopilotAuthBundle contains all authentication data after a successful login.
type GithubCopilotAuthBundle struct {
	// OAuthToken is the long-lived GitHub OAuth token.
	OAuthToken string

	// CopilotToken is the short-lived Copilot API token.
	CopilotToken *CopilotTokenData

	// Email is the GitHub account email.
	Email string

	// GitHubLogin is the GitHub username.
	GitHubLogin string

	// LastRefresh is the RFC3339 timestamp of the last token operation.
	LastRefresh string
}
