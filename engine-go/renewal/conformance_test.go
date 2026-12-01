package renewal

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

// Conformance runs every shared case in spec/vectors/tls_renewal.json through
// Classify and asserts the result matches the hand-recorded expectation. This is
// the same set the TypeScript reference (spec/test/renewal.test.ts) runs.
func TestSharedVectorConformance(t *testing.T) {
	data, err := os.ReadFile("../../spec/vectors/tls_renewal.json")
	if err != nil {
		t.Fatalf("read shared vectors: %v", err)
	}
	var v struct {
		Now        string     `json:"now"`
		Hostname   string     `json:"hostname"`
		ServedBase servedBase `json:"servedBase"`
		Certs      []TlsCert  `json:"certs"`
		Cases      []struct {
			Name     string           `json:"name"`
			Now      string           `json:"now"`
			Served   []servedOverride `json:"served"`
			Issued   []IssuedCert     `json:"issued"`
			Ari      *AriInput        `json:"ari"`
			Expected RenewalResult    `json:"expected"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatalf("unmarshal shared vectors: %v", err)
	}
	if len(v.Cases) == 0 {
		t.Fatal("no cases in shared vectors")
	}

	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			now := c.Now
			if now == "" {
				now = v.Now
			}
			input := RenewalInput{
				Now:      now,
				Hostname: v.Hostname,
				Certs:    v.Certs,
				Served:   materialize(v.ServedBase, c.Served),
				Issued:   c.Issued,
				Ari:      c.Ari,
			}
			got, err := Classify(input, nil)
			if err != nil {
				t.Fatalf("Classify: %v", err)
			}
			if !reflect.DeepEqual(got, c.Expected) {
				t.Errorf("\n got  %+v\n want %+v", got, c.Expected)
			}
		})
	}
}

type servedBase struct {
	ObservedAt    string `json:"observedAt"`
	ChainValid    bool   `json:"chainValid"`
	HostnameValid bool   `json:"hostnameValid"`
}

type servedOverride struct {
	IP            string  `json:"ip"`
	CertID        string  `json:"certId"`
	ObservedAt    *string `json:"observedAt"`
	ChainValid    *bool   `json:"chainValid"`
	HostnameValid *bool   `json:"hostnameValid"`
}

func materialize(base servedBase, overrides []servedOverride) []ServedObservation {
	out := make([]ServedObservation, 0, len(overrides))
	for _, o := range overrides {
		s := ServedObservation{
			IP:            o.IP,
			CertID:        o.CertID,
			ObservedAt:    base.ObservedAt,
			ChainValid:    base.ChainValid,
			HostnameValid: base.HostnameValid,
		}
		if o.ObservedAt != nil {
			s.ObservedAt = *o.ObservedAt
		}
		if o.ChainValid != nil {
			s.ChainValid = *o.ChainValid
		}
		if o.HostnameValid != nil {
			s.HostnameValid = *o.HostnameValid
		}
		out = append(out, s)
	}
	return out
}
