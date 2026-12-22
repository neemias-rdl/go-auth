package handlers

import (
	"context"
	"net/http"
	"testing"

	"github.com/google/uuid"

	"go-auth/internal/authz"
)

func (h *harness) admin(email string) (*http.Client, string) {
	h.t.Helper()
	c := h.client()
	reg := h.signup(c, email, "secret")
	if err := h.authz.GrantByEmail(context.Background(), email, authz.PermManage); err != nil {
		h.t.Fatal(err)
	}
	h.expect(c, "POST", "/auth/login", creds(email, "secret"), http.StatusOK)
	return c, reg["id"].(string)
}

func permissionsOf(t *testing.T, data map[string]any) []string {
	t.Helper()
	raw, ok := data["permissions"].([]any)
	if !ok {
		t.Fatalf("permissions missing in %v", data)
	}
	out := make([]string, len(raw))
	for i, v := range raw {
		out[i] = v.(string)
	}
	return out
}

func TestAdminRoutesRequirePermission(t *testing.T) {
	h := newHarness(t)
	anon := h.client()
	user := h.client()
	reg := h.signup(user, "user@example.com", "secret")
	h.expect(user, "POST", "/auth/login", creds("user@example.com", "secret"), http.StatusOK)
	id := reg["id"].(string)

	routes := []struct {
		method, path string
		body         any
	}{
		{"GET", "/admin/permissions", nil},
		{"POST", "/admin/permissions", map[string]string{"key": "users.read"}},
		{"DELETE", "/admin/permissions/users.read", nil},
		{"GET", "/admin/users", nil},
		{"GET", "/admin/users?q=user", nil},
		{"GET", "/admin/users/" + id + "/permissions", nil},
		{"PUT", "/admin/users/" + id + "/permissions/permissions.manage", nil},
		{"DELETE", "/admin/users/" + id + "/permissions/permissions.manage", nil},
	}
	for _, rt := range routes {
		h.expect(anon, rt.method, rt.path, rt.body, http.StatusUnauthorized)
		h.expect(user, rt.method, rt.path, rt.body, http.StatusForbidden)
	}
}

func TestAdminManagesPermissions(t *testing.T) {
	h := newHarness(t)
	admin, adminID := h.admin("admin@example.com")
	user := h.client()
	reg := h.signup(user, "user@example.com", "secret")
	h.expect(user, "POST", "/auth/login", creds("user@example.com", "secret"), http.StatusOK)
	userPerms := "/admin/users/" + reg["id"].(string) + "/permissions"

	me := h.expect(admin, "GET", "/auth/me", nil, http.StatusOK)
	if got := permissionsOf(t, me); len(got) != 1 || got[0] != authz.PermManage || me["id"] != adminID {
		t.Fatalf("admin me = %v", me)
	}

	h.expect(admin, "POST", "/admin/permissions", map[string]string{"key": "users.read"}, http.StatusCreated)
	h.expect(admin, "POST", "/admin/permissions", map[string]string{"key": "users.read"}, http.StatusConflict)
	h.expect(admin, "POST", "/admin/permissions", map[string]string{"key": "Bad"}, http.StatusBadRequest)
	if got := permissionsOf(t, h.expect(admin, "GET", "/admin/permissions", nil, http.StatusOK)); len(got) != 2 {
		t.Fatalf("permissions = %v", got)
	}

	h.expect(admin, "PUT", userPerms+"/users.read", nil, http.StatusNoContent)
	h.expect(admin, "PUT", userPerms+"/users.read", nil, http.StatusNoContent)
	if got := permissionsOf(t, h.expect(admin, "GET", userPerms, nil, http.StatusOK)); len(got) != 1 || got[0] != "users.read" {
		t.Fatalf("user permissions = %v", got)
	}
	if got := permissionsOf(t, h.expect(user, "GET", "/auth/me", nil, http.StatusOK)); len(got) != 1 {
		t.Fatalf("user me permissions = %v", got)
	}

	// Granting permissions.manage takes effect on the user's existing session.
	h.expect(user, "GET", "/admin/permissions", nil, http.StatusForbidden)
	h.expect(admin, "PUT", userPerms+"/permissions.manage", nil, http.StatusNoContent)
	h.expect(user, "GET", "/admin/permissions", nil, http.StatusOK)
	h.expect(admin, "DELETE", userPerms+"/permissions.manage", nil, http.StatusNoContent)
	h.expect(user, "GET", "/admin/permissions", nil, http.StatusForbidden)

	h.expect(admin, "DELETE", "/admin/permissions/users.read", nil, http.StatusNoContent)
	if got := permissionsOf(t, h.expect(admin, "GET", userPerms, nil, http.StatusOK)); len(got) != 0 {
		t.Fatalf("user permissions after delete = %v", got)
	}

	h.expect(admin, "DELETE", "/admin/permissions/"+authz.PermManage, nil, http.StatusConflict)
	h.expect(admin, "DELETE", "/admin/permissions/users.read", nil, http.StatusNotFound)
	h.expect(admin, "PUT", userPerms+"/users.read", nil, http.StatusNotFound)
	h.expect(admin, "PUT", "/admin/users/"+uuid.NewString()+"/permissions/"+authz.PermManage, nil, http.StatusNotFound)
	h.expect(admin, "GET", "/admin/users/"+uuid.NewString()+"/permissions", nil, http.StatusNotFound)
	h.expect(admin, "GET", "/admin/users/not-a-uuid/permissions", nil, http.StatusBadRequest)
}

func TestAdminListsUsers(t *testing.T) {
	h := newHarness(t)
	admin, _ := h.admin("admin@example.com")
	h.signup(h.client(), "bob@example.com", "secret")
	carol := h.client()
	h.signup(carol, "carol@other.com", "secret")
	h.expect(carol, "POST", "/auth/login", creds("carol@other.com", "secret"), http.StatusOK)
	h.expect(carol, "POST", "/auth/deactivate", map[string]string{"password": "secret"}, http.StatusNoContent)

	check := func(query, next string, emails ...string) []any {
		t.Helper()
		data := h.expect(admin, "GET", "/admin/users"+query, nil, http.StatusOK)
		users, ok := data["users"].([]any)
		if !ok || len(users) != len(emails) || data["next"] != next {
			t.Fatalf("%q: got %v, want %v, next %q", query, data, emails, next)
		}
		for i, u := range users {
			if got := u.(map[string]any)["email"]; got != emails[i] {
				t.Fatalf("%q: user %d = %v, want %s", query, i, got, emails[i])
			}
		}
		return users
	}

	users := check("", "", "admin@example.com", "bob@example.com", "carol@other.com")
	if bob := users[1].(map[string]any); bob["deactivated_at"] != nil || len(bob) != 5 {
		t.Fatalf("bob = %v", bob)
	}
	if carol := users[2].(map[string]any); carol["deactivated_at"] == nil {
		t.Fatalf("carol = %v", carol)
	}
	check("?limit=2", "bob@example.com", "admin@example.com", "bob@example.com")
	check("?limit=2&after=bob@example.com", "", "carol@other.com")
	check("?q=EXAMPLE&limit=1", "admin@example.com", "admin@example.com")
	check("?q=EXAMPLE&limit=1&after=admin@example.com", "", "bob@example.com")
	check("?q=nobody", "")

	for _, query := range []string{"?q=", "?q=%00", "?after=%00", "?limit=", "?limit=0", "?limit=x"} {
		h.expect(admin, "GET", "/admin/users"+query, nil, http.StatusBadRequest)
	}
}

func TestMeListsNoPermissions(t *testing.T) {
	h := newHarness(t)
	c := h.client()
	h.signup(c, "user@example.com", "secret")
	h.expect(c, "POST", "/auth/login", creds("user@example.com", "secret"), http.StatusOK)
	if got := permissionsOf(t, h.expect(c, "GET", "/auth/me", nil, http.StatusOK)); len(got) != 0 {
		t.Fatalf("permissions = %v", got)
	}
}
