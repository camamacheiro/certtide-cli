package agent

import (
	"errors"
	"io"
	"os"
	"runtime"
	"strings"
)

// DefaultTokenEnv is the environment variable the agent reads by default.
const DefaultTokenEnv = "CERTTIDE_AGENT_TOKEN"

var (
	ErrTokenMissing    = errors.New("agent token missing: set the token environment variable or --token-file")
	ErrTokenUnreadable = errors.New("agent token file could not be read")
	ErrTokenInsecure   = errors.New("agent token file must not be group or world readable")
	ErrTokenInvalid    = errors.New("agent token must be printable ASCII without whitespace")
)

// LoadToken reads the bearer token from tokenFile when set, otherwise from the
// named environment variable (default CERTTIDE_AGENT_TOKEN). There is
// deliberately no raw token argument: a secret in os.Args is visible in the
// process table. A trailing CR/LF is trimmed; the value is otherwise used
// exactly as supplied.
func LoadToken(tokenFile, tokenEnv string) (string, error) {
	if tokenEnv == "" {
		tokenEnv = DefaultTokenEnv
	}
	var raw string
	if tokenFile != "" {
		// Open first, then inspect the open descriptor: permissions cannot be
		// swapped between the check and the read.
		file, err := os.Open(tokenFile)
		if err != nil {
			return "", ErrTokenMissing
		}
		defer file.Close()
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() {
			return "", ErrTokenUnreadable
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
			return "", ErrTokenInsecure
		}
		contents, err := io.ReadAll(io.LimitReader(file, 4097))
		if err != nil {
			return "", ErrTokenUnreadable
		}
		raw = string(contents)
	} else {
		value, ok := os.LookupEnv(tokenEnv)
		if !ok {
			return "", ErrTokenMissing
		}
		raw = value
	}

	token := strings.TrimRight(raw, "\r\n")
	if token == "" {
		return "", ErrTokenMissing
	}
	if len(token) > 4096 {
		return "", ErrTokenInvalid
	}
	for i := 0; i < len(token); i++ {
		if token[i] < 0x21 || token[i] > 0x7e {
			return "", ErrTokenInvalid
		}
	}
	return token, nil
}
