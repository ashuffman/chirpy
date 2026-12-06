package main

import (
	"net/http"
	"time"

	"github.com/ashuffman/chirpy/internal/auth"
)

func (cfg *apiConfig) handlerRefreshToken(w http.ResponseWriter, r *http.Request) {
	type response struct {
		Token string `json:"token"`
	}

	bearer, err := auth.GetBearerToken(r.Header)
	if err != nil {
		respondWithError(w, http.StatusUnauthorized, "No bearer token present", err)
		return
	}

	dbToken, err := cfg.db.LookUpRefreshToken(r.Context(), bearer)
	if err != nil {
		respondWithError(w, http.StatusUnauthorized, "Invalid token", err)
		return
	} else if dbToken.RevokedAt.Valid || dbToken.ExpiresAt.Before(time.Now()) {
		respondWithError(w, http.StatusUnauthorized, "Invalid token", err)
		return
	}

	accessToken, err := auth.MakeJWT(dbToken.UserID, cfg.secret, time.Duration(cfg.defaultExp)*time.Second)
	if err != nil {
		respondWithError(w, http.StatusInternalServerError, "Couldn't generate access token", err)
		return
	}

	respondWithJSON(w, http.StatusOK, response{
		Token: accessToken,
	})
}
