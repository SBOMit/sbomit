package resolve

// Options controls resolution. The zero value is valid.
type Options struct {
	// AttestationTypes is the list of attestation types to parse.
	// If empty, defaults to: material, command-run, product, network-trace.
	AttestationTypes []string

	// ExcludePaths are path.Match globs (slash-normalized across platforms)
	// applied on top of the built-in filter that already removes caches, build
	// scratch and other noise.
	ExcludePaths []string
}

// defaultAttestationTypes are the attestation types parsed when
// Options.AttestationTypes is nil or empty.
var defaultAttestationTypes = []string{
	"material",
	"command-run",
	"product",
	"network-trace",
}

// attestationTypes returns the configured types, or the defaults.
func (o *Options) attestationTypes() []string {
	if len(o.AttestationTypes) > 0 {
		return o.AttestationTypes
	}
	return defaultAttestationTypes
}
