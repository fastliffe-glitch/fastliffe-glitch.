package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestSSRFVerificationURLValidation(t *testing.T) {
	for _, raw := range []string{"", "https://src.example/verify?a=1&a=2&x=%2f", "http://10.1.2.3:8080/check", "http://[::1]:8080/check", "https://verify.example/path?", "http://internal/verify", "https://src.example./verify"} {
		if err := validateSSRFVerificationURL(raw); err != nil {
			t.Errorf("valid URL %q: %v", raw, err)
		}
	}
	for _, raw := range []string{"@host", "http://[::1%25lo]/", "http://[127.0.0.1]/", "https://src.example:+80", "https://src.example:00080", "https://src.example/%00", "https://src.example/?x=%00", "https://src.example/\u202e", "https://src.example/?x=%E2%80%AE", "http://0177.0.0.1/", "http://2130706433/", "http://0x7f000001/", "http://127.1/", "http://2130706433./", "http://0x7f000001./", "http://0177.0.0.1./", "http://127.1./", "//src.example", "/verify", "ftp://src.example/", "https://user:pass@src.example/", "https://src.example/#", "https://src.example/#x", " https://src.example/", "https://src.example/\nignore", "https://src.example/ has space", "https://", "https://src.example:0", "https://src.example:65536", "https://src.example:", "https://src.example:abc", "https://a,b/", "https://-host/", "http://[not-ip]/", "http://[not-ip]:80/", "https://src.example\\evil/", "https://src.example/%zz", "https://src.example/" + strings.Repeat("a", 2048)} {
		if validateSSRFVerificationURL(raw) == nil {
			t.Errorf("accepted invalid URL %q", raw)
		}
	}
}

func TestSSRFVerificationSettingsAndGuidance(t *testing.T) {
	oldAugment, oldResolve := agent.ToolAugment(), agent.ToolResolve()
	t.Cleanup(func() { agent.SetToolAugment(oldAugment); agent.SetToolResolve(oldResolve) })
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg
	old, present, err := pg.GetSetting(settingSSRFVerificationURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if present {
			_ = pg.SetSetting(settingSSRFVerificationURL, old)
		} else {
			_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, settingSSRFVerificationURL)
		}
	})
	_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, settingSSRFVerificationURL)
	if w := request("GET", "/api/settings/ssrf-verification", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"url":""`) {
		t.Fatalf("default: %d %s", w.Code, w.Body.String())
	}
	if ssrfVerificationGuidance(pg) != "" {
		t.Fatal("unset setting changed the prompt")
	}
	var hits atomic.Int32
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.WriteHeader(204) }))
	defer endpoint.Close()
	raw := endpoint.URL + "/SRC/%2fcheck?a=1&a=2&b=%2B&empty="
	payload, _ := json.Marshal(map[string]string{"url": raw})
	if w := request("PUT", "/api/settings/ssrf-verification", string(payload)); w.Code != 200 {
		t.Fatalf("save: %d %s", w.Code, w.Body.String())
	}
	// A separate DB handle sees the stored exact URL; no process-local cache.
	dsn, _, err := db.DSN()
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if got, _, err := reopened.GetSetting(settingSSRFVerificationURL); err != nil || got != raw {
		t.Fatalf("persisted %q, %v", got, err)
	}
	for _, role := range []string{"worker", "planner", "mainagent", "auto", "pentest", "assistant", "custom-agent"} {
		_, def, cleanup := agent.AugmentTools(context.Background(), role, nil)
		cleanup()
		if !strings.Contains(def.SSRFVerificationGuidance, "/SRC/%2fcheck?a=1&a=2&b=%2B&empty=") || strings.Contains(def.SSRFVerificationGuidance, `\u0026`) {
			t.Fatal("query separators were escaped or changed")
		}
		for _, want := range []string{raw, "use ONLY", "Do not substitute", "direct request from ARTEX is not proof"} {
			if !strings.Contains(def.SSRFVerificationGuidance, want) {
				t.Errorf("%s missing %q", role, want)
			}
		}
	}
	for _, body := range []string{`{}`, `{"url":null}`, `{"url":4}`, `{"url":"https://user:pass@src.example"}`, `{"url":"//src.example"}`, `invalid`} {
		if w := request("PUT", "/api/settings/ssrf-verification", body); w.Code != 400 {
			t.Errorf("invalid body returned %d", w.Code)
		}
		if got, _, _ := pg.GetSetting(settingSSRFVerificationURL); got != raw {
			t.Fatal("invalid save changed the URL")
		}
	}
	for _, method := range []string{"GET", "PUT"} {
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequest(method, "/api/settings/ssrf-verification", strings.NewReader(`{"url":""}`)))
		if w.Code != 401 {
			t.Errorf("unauthenticated %s returned %d", method, w.Code)
		}
	}
	replacement := "https://second.example/check?marker=%3C/script%3E"
	data, _ := json.Marshal(map[string]string{"url": replacement})
	if w := request("PUT", "/api/settings/ssrf-verification", string(data)); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if got := ssrfVerificationGuidance(pg); strings.Contains(got, raw) || !strings.Contains(got, replacement) {
		t.Fatal("new run kept old URL")
	}
	if w := request("PUT", "/api/settings/ssrf-verification", `{"url":""}`); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if ssrfVerificationGuidance(pg) != "" {
		t.Fatal("cleared setting still affects agents")
	}
	if hits.Load() != 0 {
		t.Fatal("configuration or prompt assembly contacted the verification endpoint")
	}
	_ = pg.SetSetting(settingSSRFVerificationURL, "javascript:invalid")
	if got := ssrfVerificationGuidance(pg); !strings.Contains(got, "pause SSRF verification") || strings.Contains(got, "javascript") {
		t.Fatal("invalid stored setting did not fail closed")
	}
	reopened.Close()
	if got := ssrfVerificationGuidance(reopened); !strings.Contains(got, "pause SSRF verification") {
		t.Fatal("database failure removed policy")
	}
}
