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
	Name        string    `json:"name"`
	Scheme      string    `json:"scheme"`
	Path        string    `json:"path"`
	Fingerprint string    `json:"fingerprint"`
	CreatedAt   time.Time `json:"created_at"`
}

// viewOfMetadata projects a keyring.Metadata into a metadataView. The
// derivation path is rebuilt from the stored fields so the CLI can
// print it next to the scheme without the caller doing the math.
func viewOfMetadata(md keyring.Metadata) metadataView {
	return metadataView{
		Name:        md.Name,
		Scheme:      md.Scheme.String(),
		Path:        formatPQHDPath(pathParams(md)),
		Fingerprint: md.Fingerprint,
		CreatedAt:   md.CreatedAt,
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
func writeMetadata(w io.Writer, v metadataView, asJSON bool) error {
	if asJSON {
		return writeJSON(w, v)
	}
	_, _ = fmt.Fprintf(w, "name:        %s\n", v.Name)
	_, _ = fmt.Fprintf(w, "scheme:      %s\n", v.Scheme)
	_, _ = fmt.Fprintf(w, "path:        %s\n", v.Path)
	_, _ = fmt.Fprintf(w, "fingerprint: %s\n", v.Fingerprint)
	_, _ = fmt.Fprintf(w, "created_at:  %s\n", v.CreatedAt.Format(time.RFC3339))
	return nil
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
// a single array.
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
	writeMetadataTable(stdout, views)
	return ExitOK
}

// writeMetadataTable renders views as a fixed-column text table. Column
// widths are chosen so the common ML-DSA-65 name, a 32-char fingerprint,
// and an RFC-3339 timestamp all fit without wrapping.
func writeMetadataTable(w io.Writer, views []metadataView) {
	if len(views) == 0 {
		_, _ = fmt.Fprintln(w, "(no entries)")
		return
	}
	_, _ = fmt.Fprintf(w, "%-20s  %-10s  %-32s  %s\n", "NAME", "SCHEME", "FINGERPRINT", "CREATED_AT")
	for _, v := range views {
		_, _ = fmt.Fprintf(w, "%-20s  %-10s  %-32s  %s\n",
			v.Name, v.Scheme, v.Fingerprint, v.CreatedAt.Format(time.RFC3339))
	}
}
