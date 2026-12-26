// Package detect is the interface of a detector of sensitive data and of attacks in a text. This program has none, so
// the checks that need one do not run.
package detect

// Origin says where a text came from.
type Origin string

const (
	OriginUser      Origin = "user"
	OriginTool      Origin = "tool"
	OriginRetrieved Origin = "retrieved"
	OriginToolDef   Origin = "tool_def"
)

// Finding is one detection. Start and End are byte offsets into the text.
type Finding struct {
	Class       string `json:"class"`
	Start       int    `json:"start"`
	End         int    `json:"end"`
	Confidence  string `json:"confidence"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

// Engine scans text.
type Engine interface {
	Scan(text []byte) ([]Finding, error)
	Threats(text []byte, origin Origin) ([]Finding, error)
	Version() string
	Close() error
}
