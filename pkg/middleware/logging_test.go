package middleware

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func serveLogged(t *testing.T, h http.HandlerFunc) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	req := httptest.NewRequest("POST", "/auth/login", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	rec := httptest.NewRecorder()
	Logging(logger, nil)(h).ServeHTTP(rec, req)

	var entry map[string]any
	if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
		t.Fatalf("log is not one JSON line: %q", buf.String())
	}
	if strings.Contains(buf.String(), "secret-token") {
		t.Fatal("token leaked into the log")
	}
	return rec, entry
}

func TestLoggingSuccess(t *testing.T) {
	_, entry := serveLogged(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	})
	if entry["level"] != "INFO" || entry["status"] != float64(200) || entry["method"] != "POST" || entry["path"] != "/auth/login" {
		t.Fatalf("entry = %v", entry)
	}
	if _, ok := entry["err"]; ok {
		t.Fatalf("unexpected err: %v", entry)
	}
}

func TestLoggingRecordsInternalError(t *testing.T) {
	_, entry := serveLogged(t, func(w http.ResponseWriter, r *http.Request) {
		RecordError(r.Context(), errors.New("store: lookup: connection refused"))
		writeError(w, http.StatusInternalServerError, "internal error")
	})
	if entry["level"] != "ERROR" || entry["status"] != float64(500) || entry["err"] != "store: lookup: connection refused" {
		t.Fatalf("entry = %v", entry)
	}
}

func TestLoggingWarnsOnAuthFailures(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		_, entry := serveLogged(t, func(w http.ResponseWriter, r *http.Request) {
			RecordError(r.Context(), errors.New("account: invalid credentials"))
			w.WriteHeader(status)
		})
		if entry["level"] != "WARN" || entry["err"] != "account: invalid credentials" {
			t.Fatalf("status %d entry = %v", status, entry)
		}
	}
}

func TestLoggingRecoversPanics(t *testing.T) {
	rec, entry := serveLogged(t, func(w http.ResponseWriter, r *http.Request) {
		panic("boom")
	})
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "internal error") {
		t.Fatalf("response = %d %q", rec.Code, rec.Body.String())
	}
	if entry["level"] != "ERROR" || entry["err"] != "panic: boom" {
		t.Fatalf("entry = %v", entry)
	}
}

func TestRecordErrorWithoutLoggingIsNoop(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	RecordError(req.Context(), errors.New("x"))
}

func TestLoggingQuiet(t *testing.T) {
	_, entry := serveLogged(t, func(w http.ResponseWriter, r *http.Request) {
		Quiet(r.Context())
		w.WriteHeader(http.StatusOK)
	})
	if entry["level"] != "DEBUG" {
		t.Fatalf("quiet success level = %v", entry["level"])
	}

	_, entry = serveLogged(t, func(w http.ResponseWriter, r *http.Request) {
		Quiet(r.Context())
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	if entry["level"] != "ERROR" {
		t.Fatalf("quiet failure level = %v", entry["level"])
	}
}
