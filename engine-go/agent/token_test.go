package agent

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLoadTokenFromEnvironment(t *testing.T) {
	t.Setenv("CERTTIDE_AGENT_TOKEN_TEST", "synthetic-token\n")
	token, err := LoadToken("", "CERTTIDE_AGENT_TOKEN_TEST")
	if err != nil {
		t.Fatalf("LoadToken: %v", err)
	}
	if token != "synthetic-token" {
		t.Fatalf("token = %q, want the trailing newline trimmed", token)
	}
}

func TestLoadTokenMissingOrInvalid(t *testing.T) {
	if _, err := LoadToken("", "CERTTIDE_AGENT_TOKEN_TEST_UNSET"); !errors.Is(err, ErrTokenMissing) {
		t.Fatalf("missing env = %v, want ErrTokenMissing", err)
	}
	t.Setenv("CERTTIDE_AGENT_TOKEN_TEST", "has space")
	if _, err := LoadToken("", "CERTTIDE_AGENT_TOKEN_TEST"); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("space in token = %v, want ErrTokenInvalid", err)
	}
	t.Setenv("CERTTIDE_AGENT_TOKEN_TEST", strings.Repeat("a", 4097))
	if _, err := LoadToken("", "CERTTIDE_AGENT_TOKEN_TEST"); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("oversized token = %v, want ErrTokenInvalid", err)
	}
}

func TestLoadTokenFromPrivateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("file-token\r\n"), 0o600); err != nil {
		t.Fatalf("write token: %v", err)
	}
	token, err := LoadToken(path, "")
	if err != nil {
		t.Fatalf("LoadToken: %v", err)
	}
	if token != "file-token" {
		t.Fatalf("token = %q, want the trailing CRLF trimmed", token)
	}
}

func TestLoadTokenRejectsReadableFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits")
	}
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("file-token"), 0o644); err != nil {
		t.Fatalf("write token: %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatalf("chmod token: %v", err)
	}
	if _, err := LoadToken(path, ""); !errors.Is(err, ErrTokenInsecure) {
		t.Fatalf("group/world readable file = %v, want ErrTokenInsecure", err)
	}
}

func TestLoadTokenRejectsMissingOrDirectory(t *testing.T) {
	if _, err := LoadToken(filepath.Join(t.TempDir(), "absent"), ""); !errors.Is(err, ErrTokenMissing) {
		t.Fatalf("missing file = %v, want ErrTokenMissing", err)
	}
	dir := t.TempDir()
	if _, err := LoadToken(dir, ""); !errors.Is(err, ErrTokenUnreadable) {
		t.Fatalf("directory = %v, want ErrTokenUnreadable", err)
	}
}
