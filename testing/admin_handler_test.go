package integration_test

import (
	"context"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/password-manager/password-manager/internal/api"
	"github.com/password-manager/password-manager/internal/auth"
)

func TestAccessUserVault_MasterKeyOnlyFromBody(t *testing.T) {
	adminSvc, userRepo, _, _, _ := setupAdminService(t)
	adminUser, err := registerTestUser(userRepo, "admin@org.com", hex.EncodeToString([]byte("authhashadmintestuser1234")))
	if err != nil {
		t.Fatal(err)
	}
	caller, err := registerTestUser(userRepo, "member@org.com", hex.EncodeToString([]byte("authhashmembertestuser12")))
	if err != nil {
		t.Fatal(err)
	}
	masterKey := [32]byte{1, 2, 3}
	org, err := adminSvc.CreateOrg(context.Background(), adminUser.ID, "Test Org", masterKey)
	if err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	r.Post("/orgs/{id}/vault/{uid}", api.NewAdminHandler(adminSvc, userRepo).AccessUserVault)
	keyHex := hex.EncodeToString(masterKey[:])
	path := "/orgs/" + org.ID + "/vault/" + adminUser.ID

	for name, tc := range map[string]struct {
		query, body string
		want        int
	}{
		// The caller is not an admin, so 403 means the key was accepted and the service was reached.
		"body":       {"", `{"master_key":"` + keyHex + `"}`, http.StatusForbidden},
		"query only": {"?master_key=" + keyHex, `{}`, http.StatusBadRequest},
		"no body":    {"", "", http.StatusBadRequest},
		"short key":  {"", `{"master_key":"abcd"}`, http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, path+tc.query, strings.NewReader(tc.body))
			claims := &auth.Claims{UserID: caller.ID}
			req = req.WithContext(context.WithValue(req.Context(), api.UserContextKey, claims))
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Errorf("got %d, want %d: %s", rec.Code, tc.want, rec.Body.String())
			}
		})
	}
}
