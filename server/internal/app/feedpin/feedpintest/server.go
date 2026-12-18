// Package feedpintest serves feed releases the way a release host does, for
// tests: each release under /releases/download/<tag>/, the newest one also
// under /releases/latest/download/, and "latest" can move at any request.
package feedpintest

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// Server is a release host.
type Server struct {
	*httptest.Server

	t        *testing.T
	mu       sync.Mutex
	releases map[string]map[string][]byte // tag -> file name -> content
	latest   string
	requests []string
	// Before runs before each request is answered (without the lock), with
	// the release path segment ("latest" or a tag) and the file name; it may
	// move latest or remove a release.
	Before func(s *Server, release, name string)
}

// New starts a server; it is closed when the test ends.
func New(t *testing.T) *Server {
	t.Helper()
	s := &Server{t: t, releases: map[string]map[string][]byte{}}
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.Close)
	return s
}

// Publish adds release tag (the files of dir, read now) and makes it the
// latest.
func (s *Server) Publish(tag, dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		s.t.Error(err)
		return
	}
	files := map[string][]byte{}
	for _, e := range entries {
		if e.Type().IsRegular() {
			b, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				s.t.Error(err)
				return
			}
			files[e.Name()] = b
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.releases[tag], s.latest = files, tag
}

// SetLatest makes tag the latest release.
func (s *Server) SetLatest(tag string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.latest = tag
}

// Remove deletes release tag (as retention does); latest is unchanged.
func (s *Server) Remove(tag string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.releases, tag)
}

// LatestURL is the "latest" origin of the server.
func (s *Server) LatestURL() string { return s.URL + "/releases/latest/download" }

// BaseURL is the release base URL of the server.
func (s *Server) BaseURL() string { return s.URL + "/releases" }

// Requests returns the paths requested so far.
func (s *Server) Requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.requests...)
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.Path, "/releases/")
	if !ok {
		http.NotFound(w, r)
		return
	}
	var release, name string
	if n, ok := strings.CutPrefix(rest, "latest/download/"); ok {
		release, name = "latest", n
	} else if n, ok := strings.CutPrefix(rest, "download/"); ok {
		release, name, _ = strings.Cut(n, "/")
	}
	if name == "" || strings.Contains(name, "/") || strings.Contains(name, "..") {
		http.NotFound(w, r)
		return
	}
	if s.Before != nil {
		s.Before(s, release, name)
	}
	s.mu.Lock()
	s.requests = append(s.requests, r.URL.Path)
	tag := release
	if tag == "latest" {
		tag = s.latest
	}
	files, ok := s.releases[tag]
	s.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	b, ok := files[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(b)
}
