package middleware

import (
	"errors"
	"net/http/httptest"
	"testing"
)

func TestParseTrustedProxies(t *testing.T) {
	got, err := ParseTrustedProxies(" 172.18.0.0/16, 10.0.0.5 ,::1,192.168.1.77/24,")
	if err != nil {
		t.Fatalf("ParseTrustedProxies: %v", err)
	}
	want := []string{"172.18.0.0/16", "10.0.0.5/32", "::1/128", "192.168.1.0/24"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Fatalf("got[%d] = %s, want %s", i, got[i], want[i])
		}
	}

	for _, bad := range []string{"nope", "10.0.0.0/99", "10.0.0.1, x"} {
		if _, err := ParseTrustedProxies(bad); !errors.Is(err, ErrInvalidProxyRange) {
			t.Errorf("ParseTrustedProxies(%q) err = %v", bad, err)
		}
	}
}

func TestClientIP(t *testing.T) {
	trusted, _ := ParseTrustedProxies("172.18.0.0/16, 10.0.0.0/8")

	tests := []struct {
		name    string
		remote  string
		xff     []string
		trusted bool
		want    string
	}{
		{"no proxy", "203.0.113.7:5000", nil, true, "203.0.113.7"},
		{"untrusted remote ignores header", "203.0.113.7:5000", []string{"1.2.3.4"}, true, "203.0.113.7"},
		{"no trusted list ignores header", "172.18.0.2:5000", []string{"1.2.3.4"}, false, "172.18.0.2"},
		{"single proxy", "172.18.0.2:5000", []string{"198.51.100.9"}, true, "198.51.100.9"},
		{"chain of proxies", "172.18.0.2:5000", []string{"198.51.100.9, 10.1.2.3"}, true, "198.51.100.9"},
		{"spoofed left entries", "172.18.0.2:5000", []string{"6.6.6.6, 198.51.100.9"}, true, "198.51.100.9"},
		{"multiple headers", "172.18.0.2:5000", []string{"6.6.6.6", "198.51.100.9"}, true, "198.51.100.9"},
		{"garbage stops the walk", "172.18.0.2:5000", []string{"6.6.6.6, garbage, 10.1.2.3"}, true, "10.1.2.3"},
		{"all hops trusted", "172.18.0.2:5000", []string{"10.1.2.3"}, true, "10.1.2.3"},
		{"ipv6 remote", "[2001:db8::1]:5000", nil, true, "2001:db8::1"},
		{"ipv4-mapped header", "172.18.0.2:5000", []string{"::ffff:198.51.100.9"}, true, "198.51.100.9"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = tc.remote
			for _, h := range tc.xff {
				r.Header.Add("X-Forwarded-For", h)
			}
			list := trusted
			if !tc.trusted {
				list = nil
			}
			if got := ClientIP(r, list).String(); got != tc.want {
				t.Fatalf("ClientIP = %s, want %s", got, tc.want)
			}
		})
	}
}
