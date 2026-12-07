package auth

import (
	"errors"
	"net/http"
	"strings"
)

func GetAPIKey(headers http.Header) (string, error) {
	authHeader := headers.Get("Authorization")
	if authHeader == "" {
		return "", errors.New("authorization header not found")
	} else if !strings.HasPrefix(authHeader, "ApiKey ") {
		return "", errors.New("malformed authorization header")
	}

	apiKey := strings.TrimSpace(strings.TrimPrefix(authHeader, "ApiKey "))
	if apiKey == "" {
		return "", errors.New("no token provided")
	}

	return apiKey, nil
}
