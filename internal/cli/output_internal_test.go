package cli

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// failAfterWriter accepts n writes and rejects every later one, so a test can
// fail a specific write in a multi-write command.
type failAfterWriter struct{ n int }

func (w *failAfterWriter) Write(p []byte) (int, error) {
	if w.n <= 0 {
		return 0, errors.New("forced write failure")
	}
	w.n--
	return len(p), nil
}

// TestKeys_StdoutWriteFailureFails proves the stateless commands exit non-zero
// with a diagnostic when their output was not delivered, instead of silently
// losing a signature or a public view.
func TestKeys_StdoutWriteFailureFails(t *testing.T) {
	signInput := testMnemonic + "\nmessage"
	cases := []struct {
		name  string
		args  []string
		stdin string
		ok    int // writes accepted before stdout fails
		want  string
	}{
		{"show text", []string{"keys", "show"}, testMnemonic, 0, "keys show: write output"},
		{"show json", []string{"keys", "show", "--json"}, testMnemonic, 0, "keys show: write output"},
		{"sign view", []string{"keys", "sign"}, signInput, 0, "keys sign: write output"},
		{"sign signature", []string{"keys", "sign"}, signInput, 1, "keys sign: write signature"},
		{"sign json", []string{"keys", "sign", "--json"}, signInput, 0, "keys sign: encode"},
		{"new view", []string{"keys", "new"}, "", 1, "keys new: write output"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			code := Run(tc.args, strings.NewReader(tc.stdin), &failAfterWriter{n: tc.ok}, &stderr)
			if code != ExitFail {
				t.Fatalf("exit code = %d, want %d; stderr=%q", code, ExitFail, stderr.String())
			}
			if !strings.Contains(stderr.String(), tc.want) {
				t.Fatalf("stderr = %q, want it to contain %q", stderr.String(), tc.want)
			}
			if strings.Contains(stderr.String(), "abandon") {
				t.Fatal("stderr echoes the mnemonic")
			}
		})
	}
}

// TestCurrentVersion_LdflagsWins covers the release path: an injected Version
// is reported unchanged.
func TestCurrentVersion_LdflagsWins(t *testing.T) {
	orig := Version
	t.Cleanup(func() { Version = orig })
	Version = "v9.9.9"
	if got := currentVersion(); got != "v9.9.9" {
		t.Fatalf("currentVersion() = %q, want the injected version", got)
	}
}

// TestModuleVersion covers the `go install ...@vX.Y.Z` path and the markers the
// toolchain records when it knows no version.
func TestModuleVersion(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"v0.2.0":  "v0.2.0",
		"(devel)": devVersion,
		"":        devVersion,
	} {
		if got := moduleVersion(in); got != want {
			t.Errorf("moduleVersion(%q) = %q, want %q", in, got, want)
		}
	}
}
