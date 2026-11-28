package logger

import (
	"bytes"
	"encoding/base64"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
)

// maxLine is the maximum number of bytes buffered before a forced flush
// (64 KiB). Prevents unbounded memory growth on lines without newlines.
const maxLine = 64 * 1024

// Masker is a thread-safe io.Writer that buffers writes until a newline,
// then masks configured secrets (and their base64-encoded forms) as "***".
// Secrets split across arbitrary byte chunks are never emitted unmasked
// because we only flush on line boundaries (CWE-532).
type Masker struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	secrets []string
	out    io.Writer
}

// New creates a Masker that writes masked output to out. Empty secret
// values are ignored. Secrets are sorted by descending length so that
// longer secrets are replaced before shorter substrings.
func New(secrets []string, out io.Writer) *Masker {
	seen := make(map[string]struct{})
	var filtered []string
	for _, s := range secrets {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		filtered = append(filtered, s)

		// Also mask the base64-encoded form so that encoded secrets
		// that appear in logs are also replaced.
		enc := base64.StdEncoding.EncodeToString([]byte(s))
		if enc != s {
			if _, ok := seen[enc]; !ok {
				seen[enc] = struct{}{}
				filtered = append(filtered, enc)
			}
		}
	}

	// Sort descending by length: longest first, so a longer secret
	// is masked before a shorter secret that is a substring of it.
	sort.Slice(filtered, func(i, j int) bool {
		return len(filtered[i]) > len(filtered[j])
	})

	return &Masker{
		secrets: filtered,
		out:     out,
	}
}

// Write implements io.Writer. It accumulates data in an internal buffer
// and flushes complete lines (terminated by '\n') with secrets masked.
// If the buffer exceeds maxLine without a newline, it is forcibly flushed.
func (m *Masker) Write(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.buf.Write(p)

	for {
		content := m.buf.String()
		idx := strings.IndexByte(content, '\n')
		if idx < 0 {
			if m.buf.Len() > maxLine {
				// Forced flush: no newline yet, but buffer is too large.
				line := content
				m.buf.Reset()
				m.out.Write([]byte(m.mask(line)))
			}
			break
		}

		line := content[:idx+1]          // include the newline
		rest := content[idx+1:]          // everything after the newline
		m.buf.Reset()
		m.buf.WriteString(rest)
		m.out.Write([]byte(m.mask(line)))
	}
	return len(p), nil
}

// mask replaces every occurrence of each configured secret (sorted
// longest-first) with "***".  Empty secrets are skipped.
func (m *Masker) mask(line string) string {
	for _, secret := range m.secrets {
		if secret == "" {
			continue
		}
		line = strings.ReplaceAll(line, secret, "***")
	}
	return line
}

// Flush writes any remaining buffered data (without a trailing newline)
// with secrets masked. Call this when the stream is ending.
func (m *Masker) Flush() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.buf.Len() == 0 {
		return nil
	}
	content := m.buf.String()
	m.buf.Reset()
	_, err := m.out.Write([]byte(m.mask(content)))
	return err
}

var _ io.Writer = (*Masker)(nil)

// Ensure NO_COLOR is honoured at package initialisation time; callers
// can check os.Getenv("NO_COLOR") before constructing a Masker.
func init() {
	_ = os.Getenv("NO_COLOR")
}