package logger

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"strings"
	"sync"
	"testing"
)

// TestBasicMasking verifies that a complete secret on a single line is
// replaced with "***".
func TestBasicMasking(t *testing.T) {
	var buf bytes.Buffer
	m := New([]string{"my-secret-token"}, &buf)

	_, err := m.Write([]byte("The token is my-secret-token and it is secret\n"))
	if err != nil {
		t.Fatalf("Write returned error: %v", err)
	}

	if err := m.Flush(); err != nil {
		t.Fatalf("Flush returned error: %v", err)
	}

	output := buf.String()
	if strings.Contains(output, "my-secret-token") {
		t.Errorf("secret was not masked: %q", output)
	}
	if !strings.Contains(output, "***") {
		t.Errorf("expected '***' in output: %q", output)
	}
}

// TestSplitChunk verifies that a secret split across multiple Write calls
// (simulating arbitrary stdcopy byte chunks) is never emitted unmasked.
func TestSplitChunk(t *testing.T) {
	var buf bytes.Buffer
	m := New([]string{"SUPERSECRET"}, &buf)

	// Write the secret in small pieces across multiple calls.
	chunks := []string{"SU", "PER", "SECRET", " is here\n"}
	for _, c := range chunks {
		if _, err := m.Write([]byte(c)); err != nil {
			t.Fatalf("Write returned error: %v", err)
		}
	}

	if err := m.Flush(); err != nil {
		t.Fatalf("Flush returned error: %v", err)
	}

	output := buf.String()
	if strings.Contains(output, "SUPERSECRET") {
		t.Errorf("split-chunk secret was not masked: %q", output)
	}
	if !strings.Contains(output, "***") {
		t.Errorf("expected '***' in output: %q", output)
	}
}

// TestBase64SecretMasking verifies that the base64-encoded form of a
// secret is also masked when it appears in logs.
func TestBase64SecretMasking(t *testing.T) {
	var buf bytes.Buffer
	m := New([]string{"password123"}, &buf)

	enc := base64.StdEncoding.EncodeToString([]byte("password123"))
	line := "Auth: " + enc + "\n"
	if _, err := m.Write([]byte(line)); err != nil {
		t.Fatalf("Write returned error: %v", err)
	}
	if err := m.Flush(); err != nil {
		t.Fatalf("Flush returned error: %v", err)
	}

	output := buf.String()
	if strings.Contains(output, enc) {
		t.Errorf("base64-encoded secret was not masked: %q", output)
	}
	if !strings.Contains(output, "***") {
		t.Errorf("expected '***' in output: %q", output)
	}
}

// TestEmptySecretIgnored verifies that empty secret values are skipped.
func TestEmptySecretIgnored(t *testing.T) {
	var buf bytes.Buffer
	m := New([]string{"", "   ", "valid-secret"}, &buf)

	if _, err := m.Write([]byte("valid-secret appears here\n")); err != nil {
		t.Fatalf("Write returned error: %v", err)
	}
	if err := m.Flush(); err != nil {
		t.Fatalf("Flush returned error: %v", err)
	}

	output := buf.String()
	if strings.Contains(output, "valid-secret") {
		t.Errorf("secret was not masked: %q", output)
	}
}

// TestDescendingLengthSort verifies that a longer secret is masked
// before a shorter secret that is a substring of it.
func TestDescendingLengthSort(t *testing.T) {
	var buf bytes.Buffer
	m := New([]string{"secret", "my-secret"}, &buf)

	if _, err := m.Write([]byte("Value: my-secret and secret\n")); err != nil {
		t.Fatalf("Write returned error: %v", err)
	}
	if err := m.Flush(); err != nil {
		t.Fatalf("Flush returned error: %v", err)
	}

	output := buf.String()
	// "my-secret" must be masked first (longer), then standalone "secret".
	if strings.Contains(output, "my-secret") {
		t.Errorf("longer secret 'my-secret' was not masked: %q", output)
	}
	if strings.Contains(output, " and secret") {
		t.Errorf("shorter secret 'secret' was not masked: %q", output)
	}
	if !strings.Contains(output, "***") {
		t.Errorf("expected '***' in output: %q", output)
	}
}

// TestConcurrentWrites verifies that the Masker is safe for concurrent use.
func TestConcurrentWrites(t *testing.T) {
	var buf bytes.Buffer
	m := New([]string{"concurrent-secret"}, &buf)

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			line := fmt.Sprintf("line %d: concurrent-secret\n", n)
			if _, err := m.Write([]byte(line)); err != nil {
				t.Errorf("goroutine %d Write error: %v", n, err)
			}
		}(i)
	}
	wg.Wait()

	if err := m.Flush(); err != nil {
		t.Fatalf("Flush returned error: %v", err)
	}

	output := buf.String()
	if strings.Contains(output, "concurrent-secret") {
		t.Errorf("secret leaked under concurrent writes: %q", output)
	}
}

// TestMaxLineFlush verifies that a line longer than maxLine without a
// newline is forcibly flushed.
func TestMaxLineFlush(t *testing.T) {
	var buf bytes.Buffer
	m := New([]string{"secret"}, &buf)

	// Write more than maxLine bytes without a newline.
	big := strings.Repeat("x", maxLine+1)
	if _, err := m.Write([]byte(big)); err != nil {
		t.Fatalf("Write returned error: %v", err)
	}

	// Now write a newline to terminate the stream.
	if _, err := m.Write([]byte("\n")); err != nil {
		t.Fatalf("Write returned error: %v", err)
	}
	if err := m.Flush(); err != nil {
		t.Fatalf("Flush returned error: %v", err)
	}

	// Output should not be empty (data was flushed at the cap).
	if buf.Len() == 0 {
		t.Error("expected forced flush at maxLine cap, got no output")
	}
}

// TestNoNewlineFlush verifies Flush emits buffered data without newline.
func TestNoNewlineFlush(t *testing.T) {
	var buf bytes.Buffer
	m := New([]string{"mysecret"}, &buf)

	if _, err := m.Write([]byte("mysecret is in the buffer")); err != nil {
		t.Fatalf("Write returned error: %v", err)
	}
	if err := m.Flush(); err != nil {
		t.Fatalf("Flush returned error: %v", err)
	}

	output := buf.String()
	if strings.Contains(output, "mysecret") {
		t.Errorf("secret was not masked on flush: %q", output)
	}
	if !strings.Contains(output, "***") {
		t.Errorf("expected '***' on flush: %q", output)
	}
}