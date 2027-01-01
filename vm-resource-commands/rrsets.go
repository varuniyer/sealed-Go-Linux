package resources

import (
	"commands"
	"encoding/hex"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"vm-resources/desec"
	"vm-resources/machine"
)

// plannedRRset names an RRset in full. An SPF plannedRRset holds one SPF value and keeps the TXT
// set's other values. A plannedRRset with a report holds the TXT set of a DMARC or TLS reporting policy: it makes
// the report's address the policy's one report address, or takes it out when records is empty.
type plannedRRset struct {
	name    string
	Type    string
	records []string
	spf     bool
	report  *reportPolicy
}

// The versions that start a DMARC policy (RFC 7489) and a TLS reporting policy (RFC 8460).
const (
	dmarcVersion     = "v=DMARC1"
	tlsReportVersion = "v=TLSRPTv1"
)

// A reportPolicy is the version of a reporting policy and the URI that takes its reports.
type reportPolicy struct {
	version   string
	reportURI string
}

// deploymentNames holds the names and values that the records derive from.
type deploymentNames struct {
	domain              string
	address             string
	dkimSelector        string
	dkimPublicKey       string
	mtaSTSPolicy        string
	websiteAliasDomains []string
	mailAliasDomains    []string
	publishesPGPKey     bool
}

// mtaSTSPolicy returns the policy that solomail serves, which httpsd proxies at mta-sts.<DOMAIN> and
// at mta-sts.<alias> for each mail alias domain. It must match solomail's text byte for byte.
func mtaSTSPolicy(domain string, mode string, maxAge int) string {
	return "version: STSv1\r\nmode: " + mode + "\r\nmx: " + mailNameOf(domain) + "\r\nmax_age: " + strconv.Itoa(maxAge) + "\r\n"
}

func appendRRset(rrsets []plannedRRset, name string, qtype string, value string) []plannedRRset {
	return append(rrsets, plannedRRset{name: name, Type: qtype, records: []string{value}})
}

// appendSPF returns rrsets with the SPF value of name's TXT set, which keeps the set's other values.
func appendSPF(rrsets []plannedRRset, name string, value string) []plannedRRset {
	return append(rrsets, plannedRRset{name: name, Type: "TXT", records: []string{`"` + value + `"`}, spf: true})
}

// txtRecord returns the TXT record that holds value, in strings of at most 255 characters each.
func txtRecord(value string) string {
	var parts []string
	for start := 0; start < len(value); start += 255 {
		parts = append(parts, `"`+value[start:min(start+255, len(value))]+`"`)
	}
	return strings.Join(parts, " ")
}

// appendReportPolicy returns rrsets with policy's reportURI as the rua tag of name's policy, which takes
// tags when name holds no policy of the version.
func appendReportPolicy(rrsets []plannedRRset, name string, policy reportPolicy, tags string) []plannedRRset {
	return append(rrsets, plannedRRset{name: name, Type: "TXT", records: []string{txtRecord(policy.version + tags + "; rua=" + policy.reportURI)}, report: &policy})
}

// reportRecords returns the TXT records of a policy's name after planned. In the record of planned's version,
// the rua tag holds the report address alone and the ruf tag, which asks for a report of each failed message,
// goes. Taking the address out keeps every other address. Every other tag and TXT record stays.
func reportRecords(current []string, planned plannedRRset) []string {
	var records []string
	found := false
	for _, record := range current {
		value := ""
		for _, part := range regexp.MustCompile(`"((?:[^"\\]|\\.)*)"`).FindAllStringSubmatch(record, -1) {
			value += part[1]
		}
		tags := strings.Split(value, ";")
		if strings.ReplaceAll(tags[0], " ", "") != planned.report.version {
			records = append(records, record)
			continue
		}
		found = true
		var kept []string
		var addresses []string
		held, others := false, false
		adding := len(planned.records) > 0
		for _, tag := range tags {
			name, list, _ := strings.Cut(tag, "=")
			if strings.TrimSpace(name) == "ruf" && adding {
				others = true
				continue
			}
			if strings.TrimSpace(name) != "rua" {
				if strings.TrimSpace(tag) != "" {
					kept = append(kept, strings.TrimSpace(tag))
				}
				continue
			}
			for _, address := range strings.Split(list, ",") {
				// A DMARC address may end in "!" and a size limit (RFC 7489 section 6.2).
				uri, _, _ := strings.Cut(strings.TrimSpace(address), "!")
				switch {
				case strings.EqualFold(uri, planned.report.reportURI):
					held = true
				case adding:
					others = true
				default:
					addresses = append(addresses, strings.TrimSpace(address))
				}
			}
		}
		if held == adding && !others {
			records = append(records, record)
			continue
		}
		if adding {
			addresses = append(addresses, planned.report.reportURI)
		}
		if len(addresses) > 0 {
			kept = append(kept, "rua="+strings.Join(addresses, ","))
		} else if planned.report.version == tlsReportVersion {
			// A TLS reporting policy without an address is none (RFC 8460 section 3).
			continue
		}
		records = append(records, txtRecord(strings.Join(kept, "; ")))
	}
	if !found {
		records = append(records, planned.records...)
	}
	return records
}

// rrsetsOf returns the RRsets of names that provision and apply-settings write and deprovision clears.
// Senders fetch the MTA-STS policy again whenever the _mta-sts id changes, so the id hashes the policy.
func rrsetsOf(names deploymentNames) []plannedRRset {
	var rrsets []plannedRRset
	// One TXT string holds at most 255 characters, and the DKIM record exceeds that.
	// DKIM verifiers look up <selector>._domainkey.<DOMAIN> for the public key.
	rrsets = appendRRset(rrsets, names.dkimSelector+"._domainkey."+names.domain, "TXT", txtRecord("v=DKIM1; k=rsa; p="+names.dkimPublicKey))
	// SES's servers send the domain's mail, and its alias domains send none.
	rrsets = appendSPF(rrsets, names.domain, "v=spf1 include:amazonses.com -all")
	mailDomains := append([]string{names.domain}, names.mailAliasDomains...)
	for i := 0; i < len(mailDomains); i++ {
		rrsets = appendRRset(rrsets, mailDomains[i], "MX", "10 "+mailNameOf(names.domain)+".")
	}
	for i := 0; i < len(names.mailAliasDomains); i++ {
		rrsets = appendSPF(rrsets, names.mailAliasDomains[i], "v=spf1 -all")
	}
	// The A records point every served name at the address before httpsd's first certificate
	// requests. The CAA records admit Let's Encrypt alone, through the HTTP-01 challenges that httpsd answers
	// for its names and the DNS-01 challenges that solomail answers for mail.<DOMAIN>.
	httpsdNames := append([]string{names.domain, "mta-sts." + names.domain}, names.websiteAliasDomains...)
	for i := 0; i < len(names.mailAliasDomains); i++ {
		httpsdNames = append(httpsdNames, "mta-sts."+names.mailAliasDomains[i])
	}
	if names.publishesPGPKey {
		httpsdNames = append(httpsdNames, commands.PGPKeyNameOf(names.domain))
	}
	for i := 0; i < len(httpsdNames); i++ {
		rrsets = appendRRset(rrsets, httpsdNames[i], "A", names.address)
		rrsets = appendRRset(rrsets, httpsdNames[i], "CAA", `0 issue "letsencrypt.org; validationmethods=http-01"`)
	}
	rrsets = appendRRset(rrsets, mailNameOf(names.domain), "A", names.address)
	rrsets = appendRRset(rrsets, mailNameOf(names.domain), "CAA", `0 issue "letsencrypt.org; validationmethods=dns-01"`)
	// A website alias domain that receives no mail refuses it with a null MX and sends none.
	for i := 0; i < len(names.websiteAliasDomains); i++ {
		receivesMail := false
		for k := 0; k < len(mailDomains); k++ {
			if mailDomains[k] == names.websiteAliasDomains[i] {
				receivesMail = true
			}
		}
		if !receivesMail {
			rrsets = appendRRset(rrsets, names.websiteAliasDomains[i], "MX", "0 .")
			rrsets = appendSPF(rrsets, names.websiteAliasDomains[i], "v=spf1 -all")
		}
	}
	// solomail derives the id the same way, from the first 16 bytes of the policy's SHA-256.
	policyID := hex.EncodeToString(machine.SHA256([]byte(names.mtaSTSPolicy))[:16])
	for i := 0; i < len(mailDomains); i++ {
		rrsets = appendRRset(rrsets, "_mta-sts."+mailDomains[i], "TXT", `"v=STSv1; id=`+policyID+`"`)
	}
	// Each mail domain's DMARC and TLS reports go to reports@<DOMAIN>. A new DMARC policy asks for reports alone.
	reportURI := "mailto:" + commands.ReportAddressOf(names.domain)
	for _, mailDomain := range mailDomains {
		rrsets = appendReportPolicy(rrsets, "_dmarc."+mailDomain, reportPolicy{dmarcVersion, reportURI}, "; p=none")
		rrsets = appendReportPolicy(rrsets, "_smtp._tls."+mailDomain, reportPolicy{tlsReportVersion, reportURI}, "")
	}
	// A DMARC report about another domain reaches <DOMAIN> only where <DOMAIN> accepts it (RFC 7489 section 7.1).
	for _, alias := range names.mailAliasDomains {
		rrsets = appendRRset(rrsets, alias+"._report._dmarc."+names.domain, "TXT", `"`+dmarcVersion+`"`)
	}
	return rrsets
}

// clearedRRsets returns each RRset of previous whose name and type current lacks, with no values,
// so that writing it deletes the RRset, or removes the SPF value alone from a TXT set.
func clearedRRsets(previous []plannedRRset, current []plannedRRset) []plannedRRset {
	var removed []plannedRRset
	for i := 0; i < len(previous); i++ {
		kept := false
		for _, candidate := range current {
			if candidate.name == previous[i].name && candidate.Type == previous[i].Type {
				kept = true
			}
		}
		if !kept {
			removed = append(removed, plannedRRset{name: previous[i].name, Type: previous[i].Type, records: []string{}, spf: previous[i].spf, report: previous[i].report})
		}
	}
	return removed
}

// writeRRsets writes rrsets through runToken, one PATCH per zone in the order of the zones' names,
// after one read of the account's zones and one of each zone's RRsets. It returns the account's zones
// and whether it wrote any RRset.
func writeRRsets(runToken desec.RunToken, rrsets []plannedRRset) ([]string, bool, string) {
	// deSEC refuses a PATCH that names one RRset twice.
	for i := 0; i < len(rrsets); i++ {
		for k := 0; k < i; k++ {
			if rrsets[k].name == rrsets[i].name && rrsets[k].Type == rrsets[i].Type {
				return nil, false, "the deployment names the " + rrsets[i].Type + " RRset of " + rrsets[i].name + " twice, because an alias domain in settings.toml repeats a name that the deployment already uses"
			}
		}
	}
	zones, failure := runToken.FetchZones()
	if failure != "" {
		return nil, false, failure
	}
	// The three slices share their indexes: a zone, the RRsets it holds now, and the ones to write.
	var zoneNames []string
	var current [][]desec.RRset
	var planned [][]desec.RRset
	for i := 0; i < len(rrsets); i++ {
		zone, failure := desec.ZoneOf(zones, rrsets[i].name)
		if failure != "" {
			return nil, false, failure
		}
		index := slices.Index(zoneNames, zone)
		if index < 0 {
			fetched, failure := runToken.FetchRRsets(zone)
			if failure != "" {
				return nil, false, failure
			}
			index = len(zoneNames)
			zoneNames = append(zoneNames, zone)
			current = append(current, fetched)
			planned = append(planned, []desec.RRset{})
		}
		subname := desec.Subname(rrsets[i].name, zone)
		var values []string
		if rrsets[i].spf {
			for _, record := range desec.Records(current[index], subname, "TXT") {
				if !strings.HasPrefix(record, `"v=spf1`) {
					values = append(values, record)
				}
			}
		}
		// deSEC takes no TXT set beside a CNAME, under which another party holds the name's policy.
		if rrsets[i].report != nil && len(desec.Records(current[index], subname, "CNAME")) > 0 {
			machine.Log("The CNAME record of " + rrsets[i].name + " stays, so its reports go where its target says.")
			continue
		}
		if rrsets[i].report != nil {
			values = reportRecords(desec.Records(current[index], subname, "TXT"), rrsets[i])
		} else {
			values = append(values, rrsets[i].records...)
		}
		planned[index] = append(planned[index], desec.RRset{Subname: subname, Type: rrsets[i].Type, Records: values})
	}
	sortedNames := slices.Sorted(slices.Values(zoneNames))
	written := false
	for i := 0; i < len(sortedNames); i++ {
		for k := 0; k < len(zoneNames); k++ {
			if zoneNames[k] == sortedNames[i] {
				wrote, failure := runToken.WriteRRsets(zoneNames[k], current[k], planned[k])
				if failure != "" {
					return nil, written, failure
				}
				written = written || wrote
			}
		}
	}
	return zones, written, ""
}
