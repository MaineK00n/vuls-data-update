package cvrf_test

import (
	"encoding/json/v2"
	"encoding/xml"
	"reflect"
	"strings"
	"testing"
	"unicode"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/cvrf"
)

// every holds every element and attribute the types know, so that each field
// is set by its tag at least once: those of CVRF 1.2, the ScoreSet of CVRF 1.1,
// and a branch with several products, as SUSE writes.
const every = `<?xml version="1.0" encoding="UTF-8"?>
<cvrfdoc xmlns="http://docs.oasis-open.org/csaf/ns/csaf-cvrf/v1.2/cvrf">
	<DocumentTitle xml:lang="en">Example security update</DocumentTitle>
	<DocumentType xml:lang="en">Security Advisory</DocumentType>
	<DocumentPublisher Type="Vendor" VendorID="EX">
		<ContactDetails xml:lang="en">security@example.com</ContactDetails>
		<IssuingAuthority xml:lang="en">Example Security Team</IssuingAuthority>
	</DocumentPublisher>
	<DocumentTracking>
		<Identification>
			<ID xml:lang="en">EXSA-2025:0001</ID>
			<Alias xml:lang="en">EX-2025-0001</Alias>
		</Identification>
		<Status>Final</Status>
		<Version>2</Version>
		<RevisionHistory>
			<Revision>
				<Number>1</Number>
				<Date>2025-01-01T00:00:00Z</Date>
				<Description xml:lang="en">Initial</Description>
			</Revision>
			<Revision>
				<Number>2</Number>
				<Date>2025-01-02T00:00:00Z</Date>
				<Description>Updated</Description>
			</Revision>
		</RevisionHistory>
		<InitialReleaseDate>2025-01-01T00:00:00Z</InitialReleaseDate>
		<CurrentReleaseDate>2025-01-02T00:00:00Z</CurrentReleaseDate>
		<Generator>
			<Engine xml:lang="en">Example CVRF Generator 1.0</Engine>
			<Date>2025-01-02T00:00:00Z</Date>
		</Generator>
	</DocumentTracking>
	<DocumentNotes>
		<Note Title="Topic" Audience="All" Type="Summary" Ordinal="1" xml:lang="en">An update for example is now available.</Note>
	</DocumentNotes>
	<DocumentDistribution xml:lang="en">Public</DocumentDistribution>
	<AggregateSeverity Namespace="https://example.com/severity" xml:lang="en">Important</AggregateSeverity>
	<DocumentReferences>
		<Reference Type="Self">
			<URL>https://example.com/EXSA-2025:0001</URL>
			<Description xml:lang="en">EXSA-2025:0001</Description>
		</Reference>
	</DocumentReferences>
	<Acknowledgments>
		<Acknowledgment>
			<Name xml:lang="en">Alice</Name>
			<Organization xml:lang="en">Example Research</Organization>
			<Description xml:lang="en">Reported the issue.</Description>
			<URL>https://example.com/alice</URL>
		</Acknowledgment>
	</Acknowledgments>
	<ProductTree xmlns="http://docs.oasis-open.org/csaf/ns/csaf-cvrf/v1.2/prod">
		<Branch Type="Vendor" Name="Example">
			<Branch Type="Product Name" Name="Example Linux 9">
				<FullProductName ProductID="EL9" CPE="cpe:/o:example:linux:9">Example Linux 9</FullProductName>
			</Branch>
			<Branch Type="Product Name" Name="Example Linux 9 Images">
				<FullProductName ProductID="image:el9-v20250101" CPE="cpe:/o:example:linux:9:image:el9-v20250101">Example Linux 9 Images el9-v20250101</FullProductName>
				<FullProductName ProductID="image:el9-v20250102" CPE="cpe:/o:example:linux:9:image:el9-v20250102">Example Linux 9 Images el9-v20250102</FullProductName>
			</Branch>
		</Branch>
		<FullProductName ProductID="example-1.0-1" CPE="cpe:/a:example:example:1.0">example-1.0-1</FullProductName>
		<Relationship ProductReference="example-1.0-1" RelationType="Default Component Of" RelatesToProductReference="EL9">
			<FullProductName ProductID="EL9:example-1.0-1">example-1.0-1 as a component of Example Linux 9</FullProductName>
		</Relationship>
		<ProductGroups>
			<Group GroupID="G1">
				<Description xml:lang="en">Every product</Description>
				<ProductID>EL9</ProductID>
				<ProductID>EL9:example-1.0-1</ProductID>
			</Group>
		</ProductGroups>
	</ProductTree>
	<Vulnerability xmlns="http://docs.oasis-open.org/csaf/ns/csaf-cvrf/v1.2/vuln" Ordinal="1">
		<Title xml:lang="en">example: buffer overflow</Title>
		<ID SystemName="Example Bug">1234</ID>
		<Notes>
			<Note Title="Vulnerability Description" Type="General" Ordinal="1" xml:lang="en">A buffer overflow.</Note>
		</Notes>
		<DiscoveryDate>2024-12-01T00:00:00Z</DiscoveryDate>
		<ReleaseDate>2025-01-01T00:00:00Z</ReleaseDate>
		<Involvements>
			<Involvement Party="Vendor" Status="Completed">
				<Description xml:lang="en">Fixed.</Description>
			</Involvement>
		</Involvements>
		<CVE>CVE-2025-0001</CVE>
		<CWE ID="CWE-120" xml:lang="en">Buffer Copy without Checking Size of Input ('Classic Buffer Overflow')</CWE>
		<ProductStatuses>
			<Status Type="Fixed">
				<ProductID>EL9:example-1.0-1</ProductID>
			</Status>
		</ProductStatuses>
		<Threats>
			<Threat Type="Impact" Date="2025-01-01T00:00:00Z">
				<Description xml:lang="en">Important</Description>
				<ProductID>EL9:example-1.0-1</ProductID>
				<GroupID>G1</GroupID>
			</Threat>
		</Threats>
		<CVSSScoreSets>
			<ScoreSetV2>
				<BaseScoreV2>6.8</BaseScoreV2>
				<TemporalScoreV2>5.0</TemporalScoreV2>
				<EnvironmentalScoreV2>5.0</EnvironmentalScoreV2>
				<VectorV2>AV:N/AC:M/Au:N/C:P/I:P/A:P/E:U/RL:OF/RC:C/CDP:N/TD:H/CR:M/IR:M/AR:M</VectorV2>
				<ProductID>EL9:example-1.0-1</ProductID>
			</ScoreSetV2>
			<ScoreSetV3>
				<BaseScoreV3>7.8</BaseScoreV3>
				<TemporalScoreV3>6.8</TemporalScoreV3>
				<EnvironmentalScoreV3>6.8</EnvironmentalScoreV3>
				<VectorV3>CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H/E:U/RL:O/RC:C</VectorV3>
				<ProductID>EL9:example-1.0-1</ProductID>
			</ScoreSetV3>
			<ScoreSet>
				<BaseScore>6.8</BaseScore>
				<TemporalScore>5.0</TemporalScore>
				<EnvironmentalScore>5.0</EnvironmentalScore>
				<Vector>AV:N/AC:M/Au:N/C:P/I:P/A:P</Vector>
				<ProductID>EL9:example-1.0-1</ProductID>
			</ScoreSet>
		</CVSSScoreSets>
		<Remediations>
			<Remediation Type="Vendor Fix" Date="2025-01-01T00:00:00Z">
				<Description xml:lang="en">Update to example-1.0-1.</Description>
				<Entitlement xml:lang="en">Example Linux 9 subscription</Entitlement>
				<URL>https://example.com/EXSA-2025:0001</URL>
				<ProductID>EL9:example-1.0-1</ProductID>
				<GroupID>G1</GroupID>
			</Remediation>
		</Remediations>
		<References>
			<Reference Type="External">
				<URL>https://www.cve.org/CVERecord?id=CVE-2025-0001</URL>
				<Description xml:lang="en">CVE-2025-0001</Description>
			</Reference>
		</References>
		<Acknowledgments>
			<Acknowledgment>
				<Name>Bob</Name>
			</Acknowledgment>
		</Acknowledgments>
	</Vulnerability>
</cvrfdoc>`

// TestCVRF reads a document with every element and attribute the types know,
// sees each field set, and writes it to JSON and back with nothing lost.
func TestCVRF(t *testing.T) {
	var doc cvrf.CVRF
	if err := xml.Unmarshal([]byte(every), &doc); err != nil {
		t.Fatal("unexpected error:", err)
	}

	set := make(map[reflect.Type][]bool)
	mark(reflect.ValueOf(doc), set)
	for typ, name := range types(reflect.TypeFor[cvrf.CVRF]()) {
		fs, ok := set[typ]
		if !ok {
			t.Errorf("%s: no value", name)
			continue
		}
		for i, ok := range fs {
			if !ok {
				t.Errorf("%s.%s: never set", name, typ.Field(i).Name)
			}
		}
	}

	bs, err := json.Marshal(doc)
	if err != nil {
		t.Fatal("unexpected error:", err)
	}
	var got cvrf.CVRF
	if err := json.Unmarshal(bs, &got, json.RejectUnknownMembers(true)); err != nil {
		t.Fatal("unexpected error:", err)
	}
	if diff := cmp.Diff(doc, got); diff != "" {
		t.Errorf("(-expected +got):\n%s", diff)
	}
}

// TestVersions reads a document of each version: the namespace of the root
// says which, and each has its own score sets.
func TestVersions(t *testing.T) {
	tests := []struct {
		name    string
		doc     string
		want    cvrf.CVRF
		wantErr bool
	}{
		{
			name: "CVRF 1.2",
			doc:  `<cvrfdoc xmlns="http://docs.oasis-open.org/csaf/ns/csaf-cvrf/v1.2/cvrf"><DocumentTitle xml:lang="en">CVE-2025-0001</DocumentTitle><Vulnerability xmlns="http://docs.oasis-open.org/csaf/ns/csaf-cvrf/v1.2/vuln" Ordinal="1"><CVSSScoreSets><ScoreSetV3><BaseScoreV3>9.8</BaseScoreV3><VectorV3>CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H</VectorV3></ScoreSetV3></CVSSScoreSets></Vulnerability></cvrfdoc>`,
			want: cvrf.CVRF{
				XMLName:       xml.Name{Space: "http://docs.oasis-open.org/csaf/ns/csaf-cvrf/v1.2/cvrf", Local: "cvrfdoc"},
				DocumentTitle: cvrf.LocalizedString{Lang: "en", Text: "CVE-2025-0001"},
				Vulnerability: []cvrf.Vulnerability{{
					Ordinal:       "1",
					CVSSScoreSets: &cvrf.CVSSScoreSets{ScoreSetV3: []cvrf.ScoreSetV3{{BaseScoreV3: "9.8", VectorV3: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}},
				}},
			},
		},
		{
			name: "CVRF 1.1",
			doc:  `<cvrfdoc xmlns="http://www.icasi.org/CVRF/schema/cvrf/1.1"><DocumentTitle xml:lang="en">CVE-2025-0001</DocumentTitle><Vulnerability xmlns="http://www.icasi.org/CVRF/schema/vuln/1.1" Ordinal="1"><CVSSScoreSets><ScoreSet><BaseScore>7.5</BaseScore><Vector>AV:N/AC:L/Au:N/C:P/I:P/A:P</Vector></ScoreSet></CVSSScoreSets></Vulnerability></cvrfdoc>`,
			want: cvrf.CVRF{
				XMLName:       xml.Name{Space: "http://www.icasi.org/CVRF/schema/cvrf/1.1", Local: "cvrfdoc"},
				DocumentTitle: cvrf.LocalizedString{Lang: "en", Text: "CVE-2025-0001"},
				Vulnerability: []cvrf.Vulnerability{{
					Ordinal:       "1",
					CVSSScoreSets: &cvrf.CVSSScoreSets{ScoreSet: []cvrf.ScoreSet{{BaseScore: "7.5", Vector: "AV:N/AC:L/Au:N/C:P/I:P/A:P"}}},
				}},
			},
		},
		{
			name:    "not a cvrfdoc",
			doc:     `<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"/>`,
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got cvrf.CVRF
			err := xml.Unmarshal([]byte(tt.doc), &got)
			if (err != nil) != tt.wantErr {
				t.Fatalf("xml.Unmarshal() error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("(-expected +got):\n%s", diff)
			}
		})
	}
}

// TestJSONNames holds the JSON names to the XML names in snake case.
func TestJSONNames(t *testing.T) {
	for typ, tname := range types(reflect.TypeFor[cvrf.CVRF]()) {
		if typ == reflect.TypeFor[xml.Name]() {
			continue
		}
		for f := range typ.Fields() {
			tag, opts, _ := strings.Cut(f.Tag.Get("xml"), ",")
			// An attribute in a namespace is tagged "<namespace> <name>".
			name := tag[strings.LastIndex(tag, " ")+1:]
			want := snake(name)
			switch {
			case f.Name == "XMLName":
				want = "xml_name"
			case opts == "chardata":
				want = "text"
			}
			if got, _, _ := strings.Cut(f.Tag.Get("json"), ","); got != want {
				t.Errorf("%s.%s: json name %q, want %q", tname, f.Name, got, want)
			}
		}
	}
}

// snake writes a name in snake case, a run of capitals as one word:
// CVSSScoreSets is cvss_score_sets, ProductID product_id and ScoreSetV2
// score_set_v2.
func snake(name string) string {
	rs := []rune(name)
	var b strings.Builder
	for i, r := range rs {
		if i > 0 && unicode.IsUpper(r) && (unicode.IsLower(rs[i-1]) || unicode.IsDigit(rs[i-1]) || i+1 < len(rs) && unicode.IsLower(rs[i+1])) {
			b.WriteByte('_')
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

// types yields the struct types reachable from typ, typ first, each with a
// name to report it by: its own, or the fields that lead to it.
func types(typ reflect.Type) func(func(reflect.Type, string) bool) {
	return func(yield func(reflect.Type, string) bool) {
		seen := make(map[reflect.Type]bool)
		var walk func(reflect.Type, string) bool
		walk = func(t reflect.Type, name string) bool {
			for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
				t = t.Elem()
			}
			if t.Kind() != reflect.Struct || seen[t] {
				return true
			}
			if t.Name() != "" {
				name = t.String()
			}
			seen[t] = true
			if !yield(t, name) {
				return false
			}
			for f := range t.Fields() {
				if !walk(f.Type, name+"."+f.Name) {
					return false
				}
			}
			return true
		}
		walk(typ, typ.String())
	}
}

// mark records, for each struct type met in v, which of its fields hold a
// value in any of its values.
func mark(v reflect.Value, set map[reflect.Type][]bool) {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			mark(v.Elem(), set)
		}
	case reflect.Slice:
		for i := range v.Len() {
			mark(v.Index(i), set)
		}
	case reflect.Struct:
		fs, ok := set[v.Type()]
		if !ok {
			fs = make([]bool, v.NumField())
			set[v.Type()] = fs
		}
		for i := range v.NumField() {
			if !v.Field(i).IsZero() {
				fs[i] = true
			}
			mark(v.Field(i), set)
		}
	}
}
