package main

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/ashuffman/chirpy/internal/auth"
	"github.com/ashuffman/chirpy/internal/database"
)

func (cfg *apiConfig) handlerUsersUpdate(w http.ResponseWriter, r *http.Request) {
	bearer, err := auth.GetBearerToken(r.Header)
	if err != nil {
		respondWithError(w, http.StatusUnauthorized, "No bearer token present", err)
		return
	}

	id, err := auth.ValidateJWT(bearer, cfg.secret)
	if err != nil {
		respondWithError(w, http.StatusUnauthorized, "Error validating token", err)
		return
	}

	type parameters struct {
		Password string `json:"password"`
		Email    string `json:"email"`
	}

	decoder := json.NewDecoder(r.Body)
	params := parameters{}
	err = decoder.Decode(&params)
	if err != nil {
		respondWithError(w, http.StatusBadRequest, "Unable to parse request", err)
		return
	}

	params.Email = strings.TrimSpace(params.Email)

	if params.Email == "" || params.Password == "" {
		respondWithError(w, http.StatusBadRequest, "Email and password are required", err)
		return
	}

	hashedPassword, err := auth.HashPassword(params.Password)
	if err != nil {
		respondWithError(w, http.StatusInternalServerError, "Error encoding password", err)
		return
	}

	credentials := database.UpdateUserCredentialsParams{
		ID:             id,
		Email:          params.Email,
		HashedPassword: hashedPassword,
	}

	user, err := cfg.db.UpdateUserCredentials(r.Context(), credentials)
	if err != nil {
		respondWithError(w, http.StatusInternalServerError, "Error updating user credentials", err)
		return
	}

	respondWithJSON(w, http.StatusOK, User{
		ID:          user.ID,
		CreatedAt:   user.CreatedAt,
		UpdatedAt:   user.UpdatedAt,
		Email:       user.Email,
		IsChirpyRed: user.IsChirpyRed.Bool,
	})
}
