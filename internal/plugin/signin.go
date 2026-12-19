package plugin

import (
	"context"
	"net/http"
	"time"
)

const signInStateTimeout = 2 * time.Second

// refreshSignInState reads CPA's v8 credential summary because the plugin
// host's auth listing does not include RequiresSignIn. Failure is deliberately
// non-fatal and leaves the safe default (no re-login button) in place.
func refreshSignInState(accounts []credential) {
	if len(accounts) == 0 || key() == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), signInStateTimeout)
	defer cancel()
	var result struct {
		Files []struct {
			ID             string `json:"id"`
			Name           string `json:"name"`
			RequiresSignIn bool   `json:"requires_sign_in"`
		} `json:"files"`
	}
	if err := managementAt(ctx, http.MethodGet, "/v8/management/credentials", nil, &result); err != nil {
		return
	}
	byID := make(map[string]bool, len(result.Files))
	byName := make(map[string]bool, len(result.Files))
	for _, file := range result.Files {
		if file.ID != "" {
			byID[file.ID] = file.RequiresSignIn
		}
		if file.Name != "" {
			byName[file.Name] = file.RequiresSignIn
		}
	}
	for i := range accounts {
		if required, ok := byID[accounts[i].ID]; ok {
			accounts[i].RequiresSignIn = required
		} else if required, ok := byName[accounts[i].Name]; ok {
			accounts[i].RequiresSignIn = required
		}
	}
}
