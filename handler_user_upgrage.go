package main

import (
	"encoding/json"
	"net/http"

	"github.com/ashuffman/chirpy/internal/auth"
	"github.com/google/uuid"
)

func (cfg *apiConfig) handlerUserUpgrade(w http.ResponseWriter, r *http.Request) {
	apiKey, err := auth.GetAPIKey(r.Header)
	if err != nil {
		respondWithError(w, http.StatusUnauthorized, "Error retrieving key", err)
		return
	} else if apiKey != cfg.polkaKey {
		respondWithError(w, http.StatusUnauthorized, "Invalid API key", err)
		return
	}

	type webhook struct {
		Event string `json:"event"`
		Data  struct {
			UserID string `json:"user_id"`
		} `json:"data"`
	}

	decoder := json.NewDecoder(r.Body)
	hook := webhook{}
	err = decoder.Decode(&hook)
	if err != nil {
		respondWithError(w, http.StatusInternalServerError, "Couldn't decode webhook", err)
		return
	}

	if hook.Event != "user.upgraded" {
		respondWithError(w, http.StatusNoContent, "Event type must be user.upgraded", err)
		return
	}

	userID, err := uuid.Parse(hook.Data.UserID)
	if err != nil {
		respondWithError(w, http.StatusBadRequest, "user_id must be a valid uuid", err)
		return
	}

	err = cfg.db.UpgradeUser(r.Context(), userID)
	if err != nil {
		respondWithError(w, http.StatusBadRequest, "No such user", err)
		return
	}

	respondWithJSON(w, http.StatusNoContent, nil)

}
