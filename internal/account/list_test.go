package account

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"go-auth/internal/pageable"
	"go-auth/internal/store/db"
)

func (h *harness) addUsers(t *testing.T, emails ...string) {
	t.Helper()
	for _, email := range emails {
		if _, err := h.store.CreateUser(context.Background(), db.CreateUserParams{Email: email, HashedPassword: "x"}); err != nil {
			t.Fatal(err)
		}
	}
}

func emailsOf(p pageable.Page[Account]) []string {
	out := []string{}
	for _, a := range p.Items {
		out = append(out, a.Email)
	}
	return out
}

func wantPage(t *testing.T, p pageable.Page[Account], err error, next string, emails ...string) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	if got := emailsOf(p); !slices.Equal(got, emails) || p.Next != next {
		t.Fatalf("got %v, next %q; want %v, next %q", got, p.Next, emails, next)
	}
}

func TestListPages(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	p, err := h.svc.List(ctx, pageable.PageParams{})
	wantPage(t, p, err, "")

	h.addUsers(t, "c@example.com", "a@example.com", "d@example.com", "b@example.com")
	p, err = h.svc.List(ctx, pageable.PageParams{Limit: 2})
	wantPage(t, p, err, "b@example.com", "a@example.com", "b@example.com")
	p, err = h.svc.List(ctx, pageable.PageParams{Limit: 2, After: p.Next})
	wantPage(t, p, err, "", "c@example.com", "d@example.com")
}

func TestListIncludesDeactivated(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.addUsers(t, "a@example.com")
	u, err := h.store.GetUserByEmail(ctx, "a@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.svc.Deactivate(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	p, err := h.svc.List(ctx, pageable.PageParams{})
	wantPage(t, p, err, "", "a@example.com")
	if p.Items[0].Active() {
		t.Fatal("want deactivated account")
	}
}

func TestListLimits(t *testing.T) {
	h := newHarness(t)
	for i := range pageable.MaxPageSize + 1 {
		h.addUsers(t, fmt.Sprintf("user%03d@example.com", i))
	}
	for limit, want := range map[int]int{-1: pageable.DefaultPageSize, 0: pageable.DefaultPageSize, 7: 7, pageable.MaxPageSize + 1: pageable.MaxPageSize} {
		p, err := h.svc.List(context.Background(), pageable.PageParams{Limit: limit})
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Items) != want || p.Next == "" {
			t.Errorf("limit %d: got %d accounts, next %q; want %d", limit, len(p.Items), p.Next, want)
		}
	}
}

func TestSearch(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.addUsers(t, "alice@example.com", "malice@other.com", "bob@example.com")

	p, err := h.svc.Search(ctx, " ALICE ", pageable.PageParams{Limit: 1})
	wantPage(t, p, err, "alice@example.com", "alice@example.com")
	p, err = h.svc.Search(ctx, "alice", pageable.PageParams{Limit: 1, After: p.Next})
	wantPage(t, p, err, "", "malice@other.com")
	p, err = h.svc.Search(ctx, "nobody", pageable.PageParams{})
	wantPage(t, p, err, "")

	for _, query := range []string{"", "  ", "a\x00b", "\xff"} {
		if _, err := h.svc.Search(ctx, query, pageable.PageParams{}); !errors.Is(err, ErrInvalidQuery) {
			t.Errorf("query %q: got %v, want ErrInvalidQuery", query, err)
		}
	}
	bad := pageable.PageParams{After: "a\x00b"}
	if _, err := h.svc.Search(ctx, "a", bad); !errors.Is(err, ErrInvalidCursor) {
		t.Errorf("search: got %v, want ErrInvalidCursor", err)
	}
	if _, err := h.svc.List(ctx, bad); !errors.Is(err, ErrInvalidCursor) {
		t.Errorf("list: got %v, want ErrInvalidCursor", err)
	}
}
