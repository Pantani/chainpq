package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/keyring"
)

// metadataView is the non-secret, print-safe projection of a keyring
// entry. It mirrors publicView from the keys group but adds the stored
// entry's name and created_at so list/show/add can share one renderer.
type metadataView struct {
	Name          string    `json:"name"`
	Scheme        string    `json:"scheme"`
	Path          string    `json:"path"`
	Fingerprint   string    `json:"fingerprint"`
	CreatedAt     time.Time `json:"created_at"`
	Derivation    string    `json:"derivation"`
	FormatVersion uint32    `json:"format_version"`
}

// viewOfMetadata projects a keyring.Metadata into a metadataView. The
// derivation path is rebuilt from the stored fields so the CLI can
// print it next to the scheme without the caller doing the math.
func viewOfMetadata(md keyring.Metadata) metadataView {
	return metadataView{
		Name:          md.Name,
		Scheme:        md.Scheme.String(),
		Path:          formatPQHDPath(pathParams(md)),
		Fingerprint:   md.Fingerprint,
		CreatedAt:     md.CreatedAt,
		Derivation:    md.Derivation,
		FormatVersion: md.FormatVersion,
	}
}

// pathParams rebuilds a derivation.Params from Metadata for the sole
// purpose of formatting the PQHD path. The result is non-secret.
func pathParams(md keyring.Metadata) derivation.Params {
	return derivation.Params{
		CoinType: md.CoinType,
		Scheme:   md.Scheme,
		Account:  md.Account,
		Index:    md.Index,
	}
}

// writeMetadata renders a single view as human-readable text or JSON.
// Text-mode write errors are surfaced to the caller so `add`, `show`,
// and `sign` can report ExitFail when stdout rejects their output
// instead of claiming success with a truncated or empty result.
func writeMetadata(w io.Writer, v metadataView, asJSON bool) error {
	if asJSON {
		return writeJSON(w, v)
	}
	rows := []struct{ label, value string }{
		{"name:           ", v.Name},
		{"scheme:         ", v.Scheme},
		{"path:           ", v.Path},
		{"fingerprint:    ", v.Fingerprint},
		{"created_at:     ", v.CreatedAt.Format(time.RFC3339)},
		{"derivation:     ", derivationLabel(v.Derivation)},
		{"format_version: ", fmt.Sprintf("%d", v.FormatVersion)},
	}
	for _, r := range rows {
		if _, err := fmt.Fprintf(w, "%s%s\n", r.label, r.value); err != nil {
			return err
		}
	}
	return nil
}

// derivationLabel renders the stored derivation identifier for display,
// marking a legacy v0 entry (empty identifier) explicitly instead of
// printing a blank field.
func derivationLabel(d string) string {
	if d == "" {
		return "(legacy v0)"
	}
	return d
}

// emitMetadata writes one metadataView and reports an exit code.
// Factored out so add/show share the same renderer and the same
// JSON-encode failure handling.
func emitMetadata(md keyring.Metadata, asJSON bool, stdout, stderr io.Writer) int {
	v := viewOfMetadata(md)
	if err := writeMetadata(stdout, v, asJSON); err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keyring: encode: %v\n", err)
		return ExitFail
	}
	return ExitOK
}

// emitMetadataList writes a slice of metadataView values. Text mode
// prints a short header followed by one row per entry; JSON mode emits
// a single array. Both modes surface write errors as ExitFail so a
// closed pipe does not leave the operator thinking they got the full
// listing when they did not.
func emitMetadataList(mds []keyring.Metadata, asJSON bool, stdout, stderr io.Writer) int {
	views := make([]metadataView, 0, len(mds))
	for _, md := range mds {
		views = append(views, viewOfMetadata(md))
	}
	if asJSON {
		if err := json.NewEncoder(stdout).Encode(views); err != nil {
			_, _ = fmt.Fprintf(stderr, "chainpq keyring list: encode: %v\n", err)
			return ExitFail
		}
		return ExitOK
	}
	if err := writeMetadataTable(stdout, views); err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keyring list: write: %v\n", err)
		return ExitFail
	}
	return ExitOK
}

// writeMetadataTable renders views as a fixed-column text table. Column
// widths are chosen so the common ML-DSA-65 name, a 32-char fingerprint,
// and an RFC-3339 timestamp all fit without wrapping. Errors are
// surfaced rather than discarded so callers can distinguish a closed
// pipe from a successful listing.
func writeMetadataTable(w io.Writer, views []metadataView) error {
	if len(views) == 0 {
		_, err := fmt.Fprintln(w, "(no entries)")
		return err
	}
	if _, err := fmt.Fprintf(w, "%-20s  %-10s  %-32s  %s\n", "NAME", "SCHEME", "FINGERPRINT", "CREATED_AT"); err != nil {
		return err
	}
	for _, v := range views {
		if _, err := fmt.Fprintf(w, "%-20s  %-10s  %-32s  %s\n",
			v.Name, v.Scheme, v.Fingerprint, v.CreatedAt.Format(time.RFC3339)); err != nil {
			return err
		}
	}
	return nil
}
