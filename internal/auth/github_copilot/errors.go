// Package github_copilot provides authentication error handling for GitHub Copilot.
package github_copilot

import (
	"fmt"
	"net/http"
)

// Error codes for GitHub Copilot authentication
const (
	ErrDeviceFlowFailed    = "device_flow_failed"
	ErrAuthorizationFailed = "authorization_failed"
	ErrCopilotTokenFailed  = "copilot_token_failed"
	ErrUserInfoFailed      = "user_info_failed"
	ErrInvalidToken        = "invalid_token"
	ErrTokenExpired        = "token_expired"
	ErrAccessDenied        = "access_denied"
	ErrNotAuthorized       = "not_authorized"
)

// AuthenticationError represents a GitHub Copilot authentication error.
type AuthenticationError struct {
	Code       string
	Message    string
	StatusCode int
	Cause      error
}

// Error implements the error interface.
func (e *AuthenticationError) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("github-copilot auth error [%s]: %s: %v", e.Code, e.Message, e.Cause)
	}
	return fmt.Sprintf("github-copilot auth error [%s]: %s", e.Code, e.Message)
}

// Unwrap returns the underlying error.
func (e *AuthenticationError) Unwrap() error {
	return e.Cause
}

// NewAuthenticationError creates a new AuthenticationError with the given code and cause.
func NewAuthenticationError(code string, cause error) *AuthenticationError {
	msg := getErrorMessage(code)
	return &AuthenticationError{
		Code:       code,
		Message:    msg,
		StatusCode: getStatusCode(code),
		Cause:      cause,
	}
}

// NewAuthenticationErrorWithMessage creates a new AuthenticationError with a custom message.
func NewAuthenticationErrorWithMessage(code, message string, cause error) *AuthenticationError {
	return &AuthenticationError{
		Code:       code,
		Message:    message,
		StatusCode: getStatusCode(code),
		Cause:      cause,
	}
}

// getErrorMessage returns a human-readable message for the given error code.
func getErrorMessage(code string) string {
	switch code {
	case ErrDeviceFlowFailed:
		return "Failed to initiate device flow authentication"
	case ErrAuthorizationFailed:
		return "Failed to complete authorization"
	case ErrCopilotTokenFailed:
		return "Failed to obtain Copilot API token"
	case ErrUserInfoFailed:
		return "Failed to fetch user information"
	case ErrInvalidToken:
		return "Invalid or malformed token"
	case ErrTokenExpired:
		return "Token has expired"
	case ErrAccessDenied:
		return "Access denied - user may not have Copilot access"
	case ErrNotAuthorized:
		return "Not authorized for GitHub Copilot"
	default:
		return "Unknown authentication error"
	}
}

// getStatusCode returns an HTTP status code for the given error code.
func getStatusCode(code string) int {
	switch code {
	case ErrDeviceFlowFailed, ErrCopilotTokenFailed:
		return http.StatusServiceUnavailable
	case ErrAuthorizationFailed:
		return http.StatusBadRequest
	case ErrInvalidToken:
		return http.StatusUnauthorized
	case ErrTokenExpired:
		return http.StatusUnauthorized
	case ErrAccessDenied, ErrNotAuthorized:
		return http.StatusForbidden
	default:
		return http.StatusInternalServerError
	}
}
