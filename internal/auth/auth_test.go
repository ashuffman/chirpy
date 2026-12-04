package auth

import (
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestCheckPasswordHash(t *testing.T) {
	// First, we need to create some hashed passwords for testing
	password1 := "correctPassword123!"
	password2 := "anotherPassword456!"
	hash1, _ := HashPassword(password1)
	hash2, _ := HashPassword(password2)

	tests := []struct {
		name          string
		password      string
		hash          string
		wantErr       bool
		matchPassword bool
	}{
		{
			name:          "Correct password",
			password:      password1,
			hash:          hash1,
			wantErr:       false,
			matchPassword: true,
		},
		{
			name:          "Incorrect password",
			password:      "wrongPassword",
			hash:          hash1,
			wantErr:       false,
			matchPassword: false,
		},
		{
			name:          "Password doesn't match different hash",
			password:      password1,
			hash:          hash2,
			wantErr:       false,
			matchPassword: false,
		},
		{
			name:          "Empty password",
			password:      "",
			hash:          hash1,
			wantErr:       false,
			matchPassword: false,
		},
		{
			name:          "Invalid hash",
			password:      password1,
			hash:          "invalidhash",
			wantErr:       true,
			matchPassword: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			match, err := CheckPasswordHash(tt.password, tt.hash)
			if (err != nil) != tt.wantErr {
				t.Errorf("CheckPasswordHash() error = %v, wantErr %v", err, tt.wantErr)
			}
			if !tt.wantErr && match != tt.matchPassword {
				t.Errorf("CheckPasswordHash() expects %v, got %v", tt.matchPassword, match)
			}
		})
	}
}

func TestJWTRoundTrip(t *testing.T) {
	tests := []struct {
		name             string
		signingSecret    string
		validationSecret string
		expiresIn        time.Duration
		expectError      bool
	}{
		{
			name:             "creates and validates JWT",
			signingSecret:    "correct-secret",
			validationSecret: "correct-secret",
			expiresIn:        5 * time.Minute,
			expectError:      false,
		},
		{
			name:             "expired tokens are rejected",
			signingSecret:    "correct-secret",
			validationSecret: "correct-secret",
			expiresIn:        -5 * time.Minute,
			expectError:      true,
		},
		{
			name:             "incorrect secrets are rejected",
			signingSecret:    "correct-secret",
			validationSecret: "incorrect-secret",
			expiresIn:        5 * time.Minute,
			expectError:      true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id := uuid.New()
			tokenString, err := MakeJWT(id, tt.signingSecret, tt.expiresIn)
			if err != nil {
				t.Fatalf("Error making jwt: %v", err)
			}

			result, err := ValidateJWT(tokenString, tt.validationSecret)
			if !tt.expectError && err != nil {
				t.Errorf("Recieved unexpected error: %v", err)
				return
			} else if tt.expectError && err == nil {
				t.Errorf("Expected error, received none")
				return
			} else if !tt.expectError && id != result {
				t.Errorf("ID mismatch detected")
			}
		})
	}
}

func TestInvalidTokenRejection(t *testing.T) {
	_, err := ValidateJWT("not.a.jwt", "not a jwt")
	if err == nil {
		t.Errorf("Expected validation error, recieved none.")
	}
}

func TestGetBearerToken(t *testing.T) {
	validHeader := http.Header{
		"Authorization": {"Bearer test-token"},
	}
	malformedHeader := http.Header{
		"Authorization": {"test-token"},
	}
	missingHeader := http.Header{}
	missingToken := http.Header{
		"Authorization": {"Bearer "},
	}
	extraSpaces := http.Header{
		"Authorization": {"Bearer  test-token "},
	}

	tests := []struct {
		name        string
		header      http.Header
		expectError bool
	}{
		{
			name:        "correctly formed auth header succeeds",
			header:      validHeader,
			expectError: false,
		},
		{
			name:        "malformed header returns error",
			header:      malformedHeader,
			expectError: true,
		},
		{
			name:        "missing header returns error",
			header:      missingHeader,
			expectError: true,
		}, {
			name:        "missing token from auth header",
			header:      missingToken,
			expectError: true,
		},
		{
			name:        "extra spaces in auth header",
			header:      extraSpaces,
			expectError: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := GetBearerToken(tt.header)
			if !tt.expectError && err != nil {
				t.Errorf("Encountered unexpected error: %v\n", err)
			} else if tt.expectError && err == nil {
				t.Error("Error expected but none returned\n")
			}
		})
	}
}
