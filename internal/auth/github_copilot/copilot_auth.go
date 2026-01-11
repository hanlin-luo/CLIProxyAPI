// Package github_copilot provides authentication and token management for GitHub Copilot API.
// It handles the OAuth2 Device Flow, including generating device codes, polling for authorization,
// and refreshing expired Copilot API tokens. The package also defines data structures for storing
// and managing GitHub Copilot authentication credentials.
package github_copilot

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v6/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v6/internal/util"
	log "github.com/sirupsen/logrus"
)

const (
	// GitHub OAuth endpoints
	githubDeviceCodeURL = "https://github.com/login/device/code"
	githubTokenURL      = "https://github.com/login/oauth/access_token"

	// GitHub Copilot API endpoints
	copilotTokenURL = "https://api.github.com/copilot_internal/v2/token"
	copilotAPIBase  = "https://api.githubcopilot.com"

	// OAuth client ID for GitHub Copilot (from opencode-copilot-auth plugin)
	githubCopilotClientID = "Iv1.b507a08c87ecfe98"

	// OAuth scopes required for Copilot access
	githubCopilotScopes = "read:user"

	// Default polling interval for device flow (seconds)
	defaultPollInterval = 5
)

// GithubCopilotAuth handles the GitHub Copilot OAuth2 Device Flow authentication.
// It manages the HTTP client and provides methods for initiating device flow,
// polling for authorization, and refreshing Copilot API tokens.
type GithubCopilotAuth struct {
	httpClient *http.Client
}

// NewGithubCopilotAuth creates a new GithubCopilotAuth service instance.
// It initializes an HTTP client with proxy settings from the provided configuration.
func NewGithubCopilotAuth(cfg *config.Config) *GithubCopilotAuth {
	return &GithubCopilotAuth{
		httpClient: util.SetProxy(&cfg.SDKConfig, &http.Client{
			Timeout: 30 * time.Second,
		}),
	}
}

// InitiateDeviceFlow starts the OAuth Device Flow by requesting a device code from GitHub.
// The user must then visit the verification URI and enter the user code to authorize.
//
// Returns:
//   - *DeviceCodeResponse: Contains the device code, user code, and verification URI
//   - error: An error if the request fails
func (g *GithubCopilotAuth) InitiateDeviceFlow(ctx context.Context) (*DeviceCodeResponse, error) {
	data := url.Values{
		"client_id": {githubCopilotClientID},
		"scope":     {githubCopilotScopes},
	}

	req, err := http.NewRequestWithContext(ctx, "POST", githubDeviceCodeURL, strings.NewReader(data.Encode()))
	if err != nil {
		return nil, fmt.Errorf("failed to create device code request: %w", err)
	}

	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := g.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("device code request failed: %w", err)
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read device code response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("device code request failed with status %d: %s", resp.StatusCode, string(body))
	}

	var deviceCode DeviceCodeResponse
	if err = json.Unmarshal(body, &deviceCode); err != nil {
		return nil, fmt.Errorf("failed to parse device code response: %w", err)
	}

	// Use default interval if not provided
	if deviceCode.Interval == 0 {
		deviceCode.Interval = defaultPollInterval
	}

	return &deviceCode, nil
}

// PollForToken polls GitHub's token endpoint until the user authorizes the device
// or the device code expires. This implements the polling phase of the Device Flow.
//
// Parameters:
//   - ctx: Context for cancellation
//   - deviceCode: The device code from InitiateDeviceFlow
//
// Returns:
//   - *OAuthTokenResponse: Contains the OAuth access token on success
//   - error: An error if polling fails or times out
func (g *GithubCopilotAuth) PollForToken(ctx context.Context, deviceCode *DeviceCodeResponse) (*OAuthTokenResponse, error) {
	if deviceCode == nil {
		return nil, fmt.Errorf("device code is required")
	}

	data := url.Values{
		"client_id":   {githubCopilotClientID},
		"device_code": {deviceCode.DeviceCode},
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
	}

	pollInterval := time.Duration(deviceCode.Interval) * time.Second
	expiresAt := time.Now().Add(time.Duration(deviceCode.ExpiresIn) * time.Second)

	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}

		if time.Now().After(expiresAt) {
			return nil, fmt.Errorf("device code expired")
		}

		req, err := http.NewRequestWithContext(ctx, "POST", githubTokenURL, strings.NewReader(data.Encode()))
		if err != nil {
			return nil, fmt.Errorf("failed to create token poll request: %w", err)
		}

		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")

		resp, err := g.httpClient.Do(req)
		if err != nil {
			log.Warnf("Token poll request failed: %v, retrying...", err)
			time.Sleep(pollInterval)
			continue
		}

		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			log.Warnf("Failed to read token poll response: %v, retrying...", err)
			time.Sleep(pollInterval)
			continue
		}

		var tokenResp OAuthTokenResponse
		if err = json.Unmarshal(body, &tokenResp); err != nil {
			return nil, fmt.Errorf("failed to parse token response: %w", err)
		}

		// Check for errors in the response
		switch tokenResp.Error {
		case "":
			// Success - we got a token
			if tokenResp.AccessToken != "" {
				return &tokenResp, nil
			}
			return nil, fmt.Errorf("empty access token in response")

		case "authorization_pending":
			// User hasn't authorized yet, keep polling
			log.Debug("Authorization pending, continuing to poll...")
			time.Sleep(pollInterval)
			continue

		case "slow_down":
			// We're polling too fast, increase interval
			pollInterval += 5 * time.Second
			log.Debugf("Slowing down poll interval to %v", pollInterval)
			time.Sleep(pollInterval)
			continue

		case "expired_token":
			return nil, fmt.Errorf("device code expired")

		case "access_denied":
			return nil, fmt.Errorf("user denied authorization")

		default:
			desc := tokenResp.ErrorDesc
			if desc == "" {
				desc = tokenResp.Error
			}
			return nil, fmt.Errorf("authorization failed: %s", desc)
		}
	}
}

// GetCopilotToken exchanges a GitHub OAuth token for a short-lived Copilot API token.
// This token is required for making requests to the GitHub Copilot API.
//
// Parameters:
//   - ctx: Context for cancellation
//   - oauthToken: The GitHub OAuth access token
//
// Returns:
//   - *CopilotTokenData: Contains the Copilot API token and expiration
//   - error: An error if the exchange fails
func (g *GithubCopilotAuth) GetCopilotToken(ctx context.Context, oauthToken string) (*CopilotTokenData, error) {
	if oauthToken == "" {
		return nil, fmt.Errorf("oauth token is required")
	}

	req, err := http.NewRequestWithContext(ctx, "GET", copilotTokenURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create copilot token request: %w", err)
	}

	req.Header.Set("Authorization", "token "+oauthToken)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "CLIProxyAPI/6.0")
	// Add headers that the Copilot API expects
	req.Header.Set("Editor-Version", "vscode/1.85.0")
	req.Header.Set("Editor-Plugin-Version", "copilot/1.0.0")

	resp, err := g.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("copilot token request failed: %w", err)
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read copilot token response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("copilot token request failed with status %d: %s", resp.StatusCode, string(body))
	}

	var tokenData CopilotTokenData
	if err = json.Unmarshal(body, &tokenData); err != nil {
		return nil, fmt.Errorf("failed to parse copilot token response: %w", err)
	}

	if tokenData.Token == "" {
		return nil, fmt.Errorf("empty copilot token in response")
	}

	return &tokenData, nil
}

// GetUserInfo fetches the authenticated user's information from GitHub API.
// This is used to get the email and username after OAuth authentication.
//
// Parameters:
//   - ctx: Context for cancellation
//   - oauthToken: The GitHub OAuth access token
//
// Returns:
//   - email: The user's primary email
//   - login: The user's GitHub username
//   - error: An error if the request fails
func (g *GithubCopilotAuth) GetUserInfo(ctx context.Context, oauthToken string) (email, login string, err error) {
	req, err := http.NewRequestWithContext(ctx, "GET", "https://api.github.com/user", nil)
	if err != nil {
		return "", "", fmt.Errorf("failed to create user info request: %w", err)
	}

	req.Header.Set("Authorization", "token "+oauthToken)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "CLIProxyAPI/6.0")

	resp, err := g.httpClient.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("user info request failed: %w", err)
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", "", fmt.Errorf("failed to read user info response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		log.Warnf("User info request failed with status %d: %s", resp.StatusCode, string(body))
		return "", "", nil // Non-fatal, continue without user info
	}

	var userInfo struct {
		Email string `json:"email"`
		Login string `json:"login"`
	}
	if err = json.Unmarshal(body, &userInfo); err != nil {
		log.Warnf("Failed to parse user info: %v", err)
		return "", "", nil // Non-fatal
	}

	return userInfo.Email, userInfo.Login, nil
}

// RefreshCopilotToken refreshes an expired Copilot API token using the OAuth token.
// Since the OAuth token is long-lived, we just need to call GetCopilotToken again.
//
// Parameters:
//   - ctx: Context for cancellation
//   - oauthToken: The GitHub OAuth access token
//
// Returns:
//   - *CopilotTokenData: Contains the new Copilot API token and expiration
//   - error: An error if the refresh fails
func (g *GithubCopilotAuth) RefreshCopilotToken(ctx context.Context, oauthToken string) (*CopilotTokenData, error) {
	return g.GetCopilotToken(ctx, oauthToken)
}

// RefreshCopilotTokenWithRetry refreshes tokens with a built-in retry mechanism.
// It attempts to refresh the tokens up to a specified maximum number of retries,
// with an exponential backoff strategy to handle transient network errors.
func (g *GithubCopilotAuth) RefreshCopilotTokenWithRetry(ctx context.Context, oauthToken string, maxRetries int) (*CopilotTokenData, error) {
	var lastErr error

	for attempt := 0; attempt < maxRetries; attempt++ {
		if attempt > 0 {
			// Wait before retry with exponential backoff
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt) * time.Second):
			}
		}

		tokenData, err := g.RefreshCopilotToken(ctx, oauthToken)
		if err == nil {
			return tokenData, nil
		}

		lastErr = err
		log.Warnf("Copilot token refresh attempt %d failed: %v", attempt+1, err)
	}

	return nil, fmt.Errorf("copilot token refresh failed after %d attempts: %w", maxRetries, lastErr)
}

// CreateTokenStorage creates a new GithubCopilotTokenStorage from an auth bundle.
// It populates the storage struct with token data, user information, and timestamps.
func (g *GithubCopilotAuth) CreateTokenStorage(bundle *GithubCopilotAuthBundle) *GithubCopilotTokenStorage {
	storage := &GithubCopilotTokenStorage{
		Type:        "github-copilot",
		OAuthToken:  bundle.OAuthToken,
		AccessToken: bundle.CopilotToken.Token,
		ExpiresAt:   bundle.CopilotToken.ExpiresAt,
		Email:       bundle.Email,
		GitHubLogin: bundle.GitHubLogin,
		LastRefresh: bundle.LastRefresh,
	}

	return storage
}

// UpdateTokenStorage updates an existing GithubCopilotTokenStorage with new token data.
// This is typically called after a successful token refresh to persist the new credentials.
func (g *GithubCopilotAuth) UpdateTokenStorage(storage *GithubCopilotTokenStorage, tokenData *CopilotTokenData) {
	storage.AccessToken = tokenData.Token
	storage.ExpiresAt = tokenData.ExpiresAt
	storage.LastRefresh = time.Now().Format(time.RFC3339)
}

// CopilotAPIBaseURL returns the base URL for the GitHub Copilot API.
func CopilotAPIBaseURL() string {
	return copilotAPIBase
}
