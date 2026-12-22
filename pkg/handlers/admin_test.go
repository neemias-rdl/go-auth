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

func TestMeListsNoPermissions(t *testing.T) {
	h := newHarness(t)
	c := h.client()
	h.signup(c, "user@example.com", "secret")
	h.expect(c, "POST", "/auth/login", creds("user@example.com", "secret"), http.StatusOK)
	if got := permissionsOf(t, h.expect(c, "GET", "/auth/me", nil, http.StatusOK)); len(got) != 0 {
		t.Fatalf("permissions = %v", got)
	}
}
