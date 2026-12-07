package main

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/ashuffman/chirpy/internal/auth"
	"github.com/ashuffman/chirpy/internal/database"
)

func (cfg *apiConfig) handlerLogin(w http.ResponseWriter, r *http.Request) {
	type parameters struct {
		Password string `json:"password"`
		Email    string `json:"email"`
	}
	type response struct {
		User
	}

	decoder := json.NewDecoder(r.Body)
	params := parameters{}
	err := decoder.Decode(&params)
	if err != nil {
		respondWithError(w, http.StatusInternalServerError, "Couldn't decode parameters", err)
		return
	}

	user, err := cfg.db.LookupUserByEmail(r.Context(), params.Email)
	if err != nil {
		respondWithError(w, http.StatusUnauthorized, "Incorrect email or password", err)
		return
	}

	match, err := auth.CheckPasswordHash(params.Password, user.HashedPassword)
	if err != nil {
		respondWithError(w, http.StatusInternalServerError, "Login error occured:", err)
		return
	} else if !match {
		respondWithError(w, http.StatusUnauthorized, "Incorrect username or password", nil)
	}

	token, err := auth.MakeJWT(user.ID, cfg.secret, time.Duration(cfg.defaultExp)*time.Second)
	if err != nil {
		respondWithError(w, http.StatusUnauthorized, "Unable to create token", err)
		return
	}

	refreshTokenParams := database.CreateRefreshTokenParams{
		Token:  auth.MakeRefreshToken(),
		UserID: user.ID,
	}
	refreshToken, err := cfg.db.CreateRefreshToken(r.Context(), refreshTokenParams)
	if err != nil {
		respondWithError(w, http.StatusInternalServerError, "Could not create refresh token", err)
	}

	respondWithJSON(w, http.StatusOK, response{
		User: User{
			ID:           user.ID,
			Email:        user.Email,
			CreatedAt:    user.CreatedAt,
			UpdatedAt:    user.UpdatedAt,
			Token:        token,
			RefreshToken: refreshToken.Token,
			IsChirpyRed:  user.IsChirpyRed.Bool,
		},
	})
}
