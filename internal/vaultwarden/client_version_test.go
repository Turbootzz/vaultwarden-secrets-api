package vaultwarden

import (
	"net/http"
	"net/url"
	"testing"
)

func TestDoTokenRequest_SendsClientVersion(t *testing.T) {
	// Like Vaultwarden 1.38.0+: no Bitwarden-Client-Version header, no login.
	mux := http.NewServeMux()
	mux.HandleFunc("/identity/connect/token", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Bitwarden-Client-Version") == "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"version_header_missing"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"new-token","expires_in":3600,"token_type":"Bearer"}`))
	})

	ac := newSyncTestClient(t, mux)

	if _, err := ac.doTokenRequest(t.Context(), url.Values{"grant_type": {"client_credentials"}}); err != nil {
		t.Fatalf("doTokenRequest() error: %v", err)
	}
}
