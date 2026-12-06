package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestWsSearchExcludesInternalAndDeniedSubtrees(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Allowed user workspace files.
	mustWrite("reports/report-2026.pdf", "%PDF-1.4")
	mustWrite("exfil/docs/report-summary.txt", "ok")

	// Platform-internal and denied subtrees that must never be indexed.
	denied := []string{
		"egress-audit/report-audit.log",
		"exec-home/report-home.txt",
		"exec-scripts/report-script.sh",
		"sessions/report-session.json",
		"spill/report-spill.txt",
		"tasks/99/report-task.txt",
		"transcripts/report-transcript.jsonl",
		"traffic/_ca/report-secret.pem",
		"archives/report-archive.tar.gz",
		".exec-permissions-v1/report-perm.json",
		".delete-staging/report-trash.txt",
	}
	for _, rel := range denied {
		mustWrite(rel, "internal")
	}

	s := &Server{m: &Manager{dir: dir}}
	hits, _ := s.wsSearch(context.Background(), "report", 20, 20)

	got := make(map[string]bool, len(hits))
	for _, h := range hits {
		got[h.Path] = true
	}

	if !got["reports"] || !got["reports/report-2026.pdf"] || !got["exfil/docs/report-summary.txt"] {
		t.Fatalf("expected user workspace hits, got %+v", hits)
	}
	for _, rel := range denied {
		if got[rel] {
			t.Fatalf("internal/denied path %q leaked into workspace search results: %+v", rel, hits)
		}
	}
}

func TestWsSearchRejectsSymlinkSwapAfterIndexing(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("top-secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "guarda-notes.txt")
	if err := os.WriteFile(target, []byte("normal"), 0o644); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: &Manager{dir: dir}}

	// Prime the index while target is a regular file.
	hits, _ := s.wsSearch(context.Background(), "guarda", 10, 10)
	if len(hits) != 1 || hits[0].Path != "guarda-notes.txt" {
		t.Fatalf("expected regular file hit before swap, got %+v", hits)
	}

	// Swap the cached file for a symlink within the TTL window.
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, target); err != nil {
		t.Skipf("symlink creation unavailable on this OS/privilege level: %v", err)
	}

	// Subsequent search using the cached index must reject the symlink via Lstat.
	afterHits, _ := s.wsSearch(context.Background(), "guarda", 10, 10)
	for _, h := range afterHits {
		if h.Path == "guarda-notes.txt" {
			t.Fatalf("symlink-swapped file leaked through cached search: %+v", afterHits)
		}
	}
}

func TestWsSearchEnforcesMemoryByteBound(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 200; i++ {
		name := fmt.Sprintf("bounded_document_%04d_payload_name.txt", i)
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	const capBytes = 2048
	s := &Server{
		m: &Manager{dir: dir},
		wsSearchIdx: wsSearchIndexCache{
			maxBytes: capBytes,
		},
	}

	hits, _ := s.wsSearch(context.Background(), "bounded_document", 10, 10)
	if len(hits) == 0 {
		t.Fatalf("expected some hits before hitting byte cap")
	}
	if s.wsSearchIdx.idx == nil {
		t.Fatalf("expected index to be built")
	}
	if s.wsSearchIdx.idx.totalBytes > capBytes {
		t.Fatalf("index totalBytes = %d exceeds cap %d", s.wsSearchIdx.idx.totalBytes, capBytes)
	}
	totalIndexed := 0
	for _, ch := range s.wsSearchIdx.idx.chunks {
		totalIndexed += len(ch.entries)
	}
	if totalIndexed >= 200 {
		t.Fatalf("expected byte cap to stop indexing before all 200 files, indexed=%d", totalIndexed)
	}
}

func TestWsSearchTopKPrefersExactAndPrefixOverWeakFuzzy(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 120; i++ {
		name := fmt.Sprintf("g_u_a_r_d_a_%03d.txt", i)
		if err := os.WriteFile(filepath.Join(dir, name), []byte("weak"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	deep := filepath.Join(dir, "exfil", "DATEN-SERVER", "misc", "documents")
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, fname := range []string{
		"guarda-backup-25-06-19-02-29.txt",
		"guarda-backup-25-06-19-02-30.txt",
	} {
		if err := os.WriteFile(filepath.Join(deep, fname), []byte("backup"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	s := &Server{m: &Manager{dir: dir}}
	hits, _ := s.wsSearch(context.Background(), "guarda", 10, 12)

	found := map[string]bool{}
	for _, h := range hits {
		found[h.Name] = true
	}
	for _, want := range []string{
		"guarda-backup-25-06-19-02-29.txt",
		"guarda-backup-25-06-19-02-30.txt",
	} {
		if !found[want] {
			t.Fatalf("expected deep prefix match %q to beat shallow weak fuzzy matches, got %+v", want, hits)
		}
	}
}

func TestGlobalSearchHTTPIncludesWorkspaceFilesAndIndexing(t *testing.T) {
	s, tok := newTestSearchServer(t)
	if err := os.WriteFile(filepath.Join(s.m.dir, "guarda-backup.txt"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	h := s.Handler()

	req := httptest.NewRequest(http.MethodGet, "/api/search?q=guarda", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}

	var body struct {
		Files    []fileSearchHit `json:"files"`
		Indexing bool            `json:"indexing"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(body.Files) != 1 || body.Files[0].Name != "guarda-backup.txt" {
		t.Fatalf("expected guarda-backup.txt in HTTP search response, got %+v", body.Files)
	}
	if body.Indexing {
		t.Fatalf("expected indexing=false for tiny test workspace")
	}
}
