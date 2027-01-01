package webbundle

// Pin identifies the exact signed web client selected for this server.
type Pin struct {
	Version   string `json:"version"`
	Build     int    `json:"build"`
	Contract  string `json:"contract"`
	Signature string `json:"signature"`
	// SignatureMLDSA is the text of the bundle's ML-DSA signature file
	// (pqsig.File), absent for a bundle without one.
	SignatureMLDSA string `json:"signatureMldsa,omitempty"`
}

// ArchiveName limits release pins to the server's major and minor. Never
// turn a free-form manifest or checkout value into a path or URL.
func (p Pin) ArchiveName(serverContract string) (string, error) {
	if _, ok := dotted(p.Version); !ok || !Serves(p.Contract, serverContract) || !Serves(serverContract, p.Contract) {
		return "", ErrMalformed
	}
	return "hyperdrop-web-" + p.Version + ".tar.gz", nil
}
