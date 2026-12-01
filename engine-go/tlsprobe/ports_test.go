package tlsprobe

import "testing"

func TestIsAllowedProbePort(t *testing.T) {
	for _, port := range []int{443, 465, 636, 993, 995, 8443} {
		if !IsAllowedProbePort(port) {
			t.Errorf("IsAllowedProbePort(%d) = false, want true", port)
		}
	}
	for _, port := range []int{0, 22, 25, 80, 8080, 65535} {
		if IsAllowedProbePort(port) {
			t.Errorf("IsAllowedProbePort(%d) = true, want false", port)
		}
	}
}
