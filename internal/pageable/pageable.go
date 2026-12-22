// Package pageable holds the cursor pagination types shared by every listing.
package pageable

const (
	DefaultPageSize = 50
	MaxPageSize     = 100
)

type PageParams struct {
	Limit int
	After string
}

func (p PageParams) PageSize() int {
	if p.Limit <= 0 {
		return DefaultPageSize
	}
	return min(p.Limit, MaxPageSize)
}

func (p PageParams) FetchSize() int32 {
	return int32(p.PageSize() + 1)
}

type Page[T any] struct {
	Items []T
	Next  string
}

func NewPage[T any](items []T, params PageParams, cursor func(T) string) Page[T] {
	size := params.PageSize()
	if len(items) <= size {
		return Page[T]{Items: items}
	}
	return Page[T]{Items: items[:size], Next: cursor(items[size-1])}
}
