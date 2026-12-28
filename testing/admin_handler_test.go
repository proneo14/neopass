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
		badRequest  bool
	}{
		"body":       {"", `{"master_key":"` + keyHex + `"}`, false},
		"query only": {"?master_key=" + keyHex, `{}`, true},
		"no body":    {"", "", true},
		"short key":  {"", `{"master_key":"abcd"}`, true},
	} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, path+tc.query, strings.NewReader(tc.body))
			claims := &auth.Claims{UserID: adminUser.ID}
			req = req.WithContext(context.WithValue(req.Context(), api.UserContextKey, claims))
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req)
			// The mock repo cannot open escrow, so an accepted key ends in a later error, not a 400.
			if (rec.Code == http.StatusBadRequest) != tc.badRequest {
				t.Errorf("got %d, want 400: %v: %s", rec.Code, tc.badRequest, rec.Body.String())
			}
		})
	}
}
