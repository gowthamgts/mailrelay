package webui

import (
	"encoding/json"
	"log/slog"
	"net/http"
)

func (h *Handler) handleUpdateStatus(w http.ResponseWriter, r *http.Request) {
	if h.updater == nil {
		http.Error(w, "Update checks are off", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(h.updater.Status())
}

// handleUpdateStart begins an update in the background. The page then polls
// handleUpdateStatus until the new version answers.
func (h *Handler) handleUpdateStart(w http.ResponseWriter, r *http.Request) {
	if h.updater == nil {
		http.Error(w, "Update checks are off", http.StatusNotFound)
		return
	}
	if err := h.updater.Start(); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	slog.Info("update requested via web UI")
	w.WriteHeader(http.StatusAccepted)
}
