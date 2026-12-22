package account

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"go-auth/internal/pageable"
	"go-auth/internal/store/db"
)

var (
	ErrInvalidQuery  = errors.New("account: invalid search query")
	ErrInvalidCursor = errors.New("account: invalid page cursor")
)

func (s *Service) List(ctx context.Context, params pageable.PageParams) (pageable.Page[Account], error) {
	if !validText(params.After) {
		return pageable.Page[Account]{}, ErrInvalidCursor
	}
	users, err := s.store.ListUsers(ctx, db.ListUsersParams{AfterEmail: params.After, MaxRows: params.FetchSize()})
	if err != nil {
		return pageable.Page[Account]{}, fmt.Errorf("account: list: %w", err)
	}
	return toPage(users, params), nil
}

func (s *Service) Search(ctx context.Context, query string, params pageable.PageParams) (pageable.Page[Account], error) {
	query = strings.TrimSpace(query)
	if query == "" || !validText(query) {
		return pageable.Page[Account]{}, ErrInvalidQuery
	}
	if !validText(params.After) {
		return pageable.Page[Account]{}, ErrInvalidCursor
	}
	users, err := s.store.SearchUsers(ctx, db.SearchUsersParams{Query: query, AfterEmail: params.After, MaxRows: params.FetchSize()})
	if err != nil {
		return pageable.Page[Account]{}, fmt.Errorf("account: search: %w", err)
	}
	return toPage(users, params), nil
}

// validText reports whether Postgres accepts s as text.
func validText(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}

func toPage(users []db.User, params pageable.PageParams) pageable.Page[Account] {
	accounts := make([]Account, len(users))
	for i, u := range users {
		accounts[i] = toAccount(u)
	}
	return pageable.NewPage(accounts, params, func(a Account) string { return a.Email })
}
