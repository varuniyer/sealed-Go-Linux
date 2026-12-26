package resources

import (
	"slices"
	"testing"
)

func TestReportRecordsChangeTheReportAddressTagsAlone(t *testing.T) {
	const reportURI = "mailto:reports@example.org"
	dmarc := appendReportPolicy(nil, "_dmarc.example.org", reportPolicy{dmarcVersion, reportURI}, "; p=none")[0]
	tls := appendReportPolicy(nil, "_smtp._tls.example.org", reportPolicy{tlsReportVersion, reportURI}, "")[0]
	cleared := clearedRRsets([]plannedRRset{dmarc, tls}, nil)
	for _, tc := range []struct {
		name    string
		planned plannedRRset
		current []string
		want    []string
	}{
		{"new DMARC policy", dmarc, nil, []string{`"v=DMARC1; p=none; rua=mailto:reports@example.org"`}},
		{"new TLS policy", tls, []string{`"other=value"`}, []string{`"other=value"`, `"v=TLSRPTv1; rua=mailto:reports@example.org"`}},
		{"other addresses go", dmarc, []string{`"v=DMARC1; p=reject; rua=mailto:a@other.example!10m,mailto:b@other.example; ruf=mailto:a@other.example; adkim=s"`},
			[]string{`"v=DMARC1; p=reject; adkim=s; rua=mailto:reports@example.org"`}},
		{"another address beside the held one goes", tls, []string{`"v=TLSRPTv1; rua=mailto:reports@example.org,mailto:a@other.example"`},
			[]string{`"v=TLSRPTv1; rua=mailto:reports@example.org"`}},
		{"a policy without rua", dmarc, []string{`"v=DMARC1; " "p=quarantine;"`}, []string{`"v=DMARC1; p=quarantine; rua=mailto:reports@example.org"`}},
		{"a held address changes nothing", dmarc, []string{`"v=DMARC1;p=reject;rua=MAILTO:reports@example.org"`}, []string{`"v=DMARC1;p=reject;rua=MAILTO:reports@example.org"`}},
		{"taken out of DMARC", cleared[0], []string{`"v=DMARC1; p=reject; rua=mailto:reports@example.org,mailto:a@other.example"`},
			[]string{`"v=DMARC1; p=reject; rua=mailto:a@other.example"`}},
		{"the last DMARC address", cleared[0], []string{`"v=DMARC1; p=none; rua=mailto:reports@example.org"`}, []string{`"v=DMARC1; p=none"`}},
		{"the last TLS address", cleared[1], []string{`"v=TLSRPTv1; rua=mailto:reports@example.org"`, `"other=value"`}, []string{`"other=value"`}},
		{"nothing to take out", cleared[0], nil, nil},
	} {
		if got := reportRecords(tc.current, tc.planned); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}
