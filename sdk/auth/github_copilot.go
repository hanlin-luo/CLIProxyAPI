package auth

import (
	"context"
	"fmt"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v6/internal/auth/github_copilot"
	"github.com/router-for-me/CLIProxyAPI/v6/internal/browser"
	"github.com/router-for-me/CLIProxyAPI/v6/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v6/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// GithubCopilotAuthenticator implements the OAuth Device Flow login for GitHub Copilot.
type GithubCopilotAuthenticator struct{}

// NewGithubCopilotAuthenticator constructs a GitHub Copilot authenticator.
func NewGithubCopilotAuthenticator() *GithubCopilotAuthenticator {
	return &GithubCopilotAuthenticator{}
}

func (a *GithubCopilotAuthenticator) Provider() string {
	return "github-copilot"
}

// RefreshLead returns the time before expiry when refresh should start.
// GitHub Copilot API tokens expire in ~30 minutes, so we start refreshing 5 minutes before expiry.
func (a *GithubCopilotAuthenticator) RefreshLead() *time.Duration {
	d := 5 * time.Minute
	return &d
}

// Login performs the OAuth Device Flow authentication for GitHub Copilot.
// This involves:
// 1. Requesting a device code from GitHub
// 2. Instructing the user to visit the verification URL and enter the code
// 3. Polling for the OAuth token
// 4. Exchanging the OAuth token for a Copilot API token
func (a *GithubCopilotAuthenticator) Login(ctx context.Context, cfg *config.Config, opts *LoginOptions) (*coreauth.Auth, error) {
	if cfg == nil {
		return nil, fmt.Errorf("github-copilot auth: configuration is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if opts == nil {
		opts = &LoginOptions{}
	}

	authSvc := github_copilot.NewGithubCopilotAuth(cfg)

	// Step 1: Initiate device flow
	fmt.Println("Initiating GitHub Copilot authentication...")
	deviceCode, err := authSvc.InitiateDeviceFlow(ctx)
	if err != nil {
		return nil, github_copilot.NewAuthenticationError(github_copilot.ErrDeviceFlowFailed, err)
	}

	// Step 2: Display instructions to user
	fmt.Printf("\n")
	fmt.Printf("To authenticate with GitHub Copilot:\n")
	fmt.Printf("  1. Visit: %s\n", deviceCode.VerificationURI)
	fmt.Printf("  2. Enter code: %s\n", deviceCode.UserCode)
	fmt.Printf("\n")

	// Try to open browser automatically
	if !opts.NoBrowser && browser.IsAvailable() {
		if err = browser.OpenURL(deviceCode.VerificationURI); err != nil {
			log.Warnf("Failed to open browser automatically: %v", err)
		} else {
			fmt.Println("Browser opened automatically. Please enter the code shown above.")
		}
	}

	fmt.Println("Waiting for authorization...")

	// Step 3: Poll for OAuth token
	oauthToken, err := authSvc.PollForToken(ctx, deviceCode)
	if err != nil {
		return nil, github_copilot.NewAuthenticationError(github_copilot.ErrAuthorizationFailed, err)
	}

	fmt.Println("GitHub authorization successful!")

	// Step 4: Get Copilot API token
	copilotToken, err := authSvc.GetCopilotToken(ctx, oauthToken.AccessToken)
	if err != nil {
		return nil, github_copilot.NewAuthenticationError(github_copilot.ErrCopilotTokenFailed, err)
	}

	// Step 5: Get user info (optional, for labeling)
	email, login, _ := authSvc.GetUserInfo(ctx, oauthToken.AccessToken)

	// Create auth bundle
	bundle := &github_copilot.GithubCopilotAuthBundle{
		OAuthToken:   oauthToken.AccessToken,
		CopilotToken: copilotToken,
		Email:        email,
		GitHubLogin:  login,
		LastRefresh:  time.Now().Format(time.RFC3339),
	}

	// Create token storage
	tokenStorage := authSvc.CreateTokenStorage(bundle)

	// Determine filename
	label := login
	if label == "" {
		label = email
	}
	if label == "" {
		label = "user"
	}
	fileName := fmt.Sprintf("github-copilot-%s.json", label)

	metadata := map[string]any{
		"email":        email,
		"github_login": login,
		"type":         "github-copilot",
	}

	fmt.Printf("GitHub Copilot authentication successful for %s\n", label)

	return &coreauth.Auth{
		ID:       fileName,
		Provider: a.Provider(),
		FileName: fileName,
		Storage:  tokenStorage,
		Metadata: metadata,
	}, nil
}
