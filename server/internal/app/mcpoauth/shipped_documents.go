package mcpoauth

import (
	"embed"
	"encoding/json"
	"fmt"
	"path"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
)

// maxShippedDocuments bounds the copies a release carries.
const maxShippedDocuments = 32

// documents holds the published descriptions of well-known applications, byte
// for byte, and index.json with the address of each and the day it was last
// compared. They serve where this server cannot read the publisher
// (docs/specs/mcp-inside-a-network.md). A new one needs a reviewed change.
//
//go:embed documents/*.json
var documents embed.FS

// shippedEntry is one line of index.json.
type shippedEntry struct {
	ClientID string `json:"client_id"`
	File     string `json:"file"`
	Compared string `json:"compared"`
}

// shippedDocuments returns the copies of this release by client_id.
var shippedDocuments = sync.OnceValues(func() (map[string]*mcpoauth.Client, error) {
	raw, err := documents.ReadFile("documents/index.json")
	if err != nil {
		return nil, err
	}
	var entries []shippedEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, fmt.Errorf("shipped client documents: %w", err)
	}
	return readShipped(entries, func(file string) ([]byte, error) { return documents.ReadFile(path.Join("documents", file)) })
})

// readShipped checks each copy as a document read from its publisher.
// FetchedAt is the day it was compared; without ExpiresAt it never counts as
// read by this server.
func readShipped(entries []shippedEntry, read func(file string) ([]byte, error)) (map[string]*mcpoauth.Client, error) {
	if len(entries) > maxShippedDocuments {
		return nil, fmt.Errorf("shipped client documents: %d, at most %d", len(entries), maxShippedDocuments)
	}
	out := make(map[string]*mcpoauth.Client, len(entries))
	for _, e := range entries {
		body, err := read(e.File)
		if err != nil {
			return nil, fmt.Errorf("shipped client document %s: %w", e.ClientID, err)
		}
		if _, err := ValidateMetadataDocumentURL(e.ClientID); err != nil {
			return nil, fmt.Errorf("shipped client document %s: %w", e.ClientID, err)
		}
		if len(body) > cimdMaxBytes || out[e.ClientID] != nil {
			return nil, fmt.Errorf("shipped client document %s: too large or listed twice", e.ClientID)
		}
		c, err := parseClientMetadataDocument(e.ClientID, body)
		if err != nil {
			return nil, fmt.Errorf("shipped client document %s: %w", e.ClientID, err)
		}
		compared, err := time.Parse(time.DateOnly, e.Compared)
		if err != nil {
			return nil, fmt.Errorf("shipped client document %s: day compared: %w", e.ClientID, err)
		}
		c.FetchedAt = &compared
		out[e.ClientID] = c
	}
	return out, nil
}
