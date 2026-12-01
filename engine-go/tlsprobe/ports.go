package tlsprobe

// AllowedProbePorts are the only TCP ports the prober may dial: the standard
// implicit-TLS ports plus 8443.
var AllowedProbePorts = []int{443, 465, 636, 993, 995, 8443}

// IsAllowedProbePort reports whether port is an allow-listed TLS probe port.
func IsAllowedProbePort(port int) bool {
	for _, allowed := range AllowedProbePorts {
		if port == allowed {
			return true
		}
	}
	return false
}

// MaxProbeTimeout mirrors the per-address timeout cap enforced by Probe so the
// HTTP layer can derive an overall request deadline.
const MaxProbeTimeout = maxTimeout
