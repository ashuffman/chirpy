package main

import (
	"net/http"

	"github.com/ashuffman/chirpy/internal/auth"
)

func (cfg *apiConfig) handlerRevokeToken(w http.ResponseWriter, r *http.Request) {
	bearer, err := auth.GetBearerToken(r.Header)
	if err != nil {
		respondWithError(w, http.StatusUnauthorized, "No bearer token present", err)
		return
	}

	_, err = cfg.db.LookUpRefreshToken(r.Context(), bearer)
	if err != nil {
		respondWithError(w, http.StatusUnauthorized, "No such token", err)
	}

	err = cfg.db.RevokeRefreshToken(r.Context(), bearer)
	if err != nil {
		respondWithError(w, http.StatusInternalServerError, "Failed to revoke token", err)
		return
	}

	respondWithJSON(w, http.StatusNoContent, nil)
}
