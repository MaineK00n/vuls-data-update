package cvrf_cve_test

import (
	"encoding/json/v2"
	"encoding/xml"
	"testing"

	"github.com/google/go-cmp/cmp"

	cvrfTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/cvrf"
	"github.com/MaineK00n/vuls-data-update/pkg/fetch/suse/cvrf_cve"
)

// TestCVRF reads a document with what SUSE writes against CVRF, and writes it
// to JSON and back with nothing lost.
func TestCVRF(t *testing.T) {
	tests := []struct {
		name string
		doc  string
		want cvrf_cve.CVRF
	}{
		{
			name: "a branch with several products",
			doc: `<cvrfdoc xmlns="http://docs.oasis-open.org/csaf/ns/csaf-cvrf/v1.2/cvrf">
	<DocumentTitle xml:lang="en">CVE-2025-0001</DocumentTitle>
	<ProductTree xmlns="http://docs.oasis-open.org/csaf/ns/csaf-cvrf/v1.2/prod">
		<Branch Type="Vendor" Name="SUSE">
			<Branch Type="Product Name" Name="SLES 15 SP4 CHOST Images for Amazon EC2">
				<FullProductName ProductID="SLES 15 SP4 CHOST Images for Amazon EC2:image-v20250101">image-v20250101</FullProductName>
				<FullProductName ProductID="SLES 15 SP4 CHOST Images for Amazon EC2:image-v20250102">image-v20250102</FullProductName>
			</Branch>
		</Branch>
		<FullProductName ProductID="example-1.0-1">example-1.0-1</FullProductName>
	</ProductTree>
</cvrfdoc>`,
			want: cvrf_cve.CVRF{
				XMLName: xml.Name{Space: "http://docs.oasis-open.org/csaf/ns/csaf-cvrf/v1.2/cvrf", Local: "cvrfdoc"},
				CVRF: cvrfTypes.CVRF{
					DocumentTitle: cvrfTypes.LocalizedString{Lang: "en", Text: "CVE-2025-0001"},
				},
				ProductTree: &cvrf_cve.ProductTree{
					ProductTree: cvrfTypes.ProductTree{
						FullProductName: []cvrfTypes.FullProductName{{ProductID: "example-1.0-1", Text: "example-1.0-1"}},
					},
					Branch: []cvrf_cve.Branch{{
						Type: "Vendor",
						Name: "SUSE",
						Branch: []cvrf_cve.Branch{{
							Type: "Product Name",
							Name: "SLES 15 SP4 CHOST Images for Amazon EC2",
							FullProductName: []cvrfTypes.FullProductName{
								{ProductID: "SLES 15 SP4 CHOST Images for Amazon EC2:image-v20250101", Text: "image-v20250101"},
								{ProductID: "SLES 15 SP4 CHOST Images for Amazon EC2:image-v20250102", Text: "image-v20250102"},
							},
						}},
					}},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var doc cvrf_cve.CVRF
			if err := xml.Unmarshal([]byte(tt.doc), &doc); err != nil {
				t.Fatal("unexpected error:", err)
			}
			if diff := cmp.Diff(tt.want, doc); diff != "" {
				t.Errorf("(-expected +got):\n%s", diff)
			}

			bs, err := json.Marshal(doc)
			if err != nil {
				t.Fatal("unexpected error:", err)
			}
			var got cvrf_cve.CVRF
			if err := json.Unmarshal(bs, &got, json.RejectUnknownMembers(true)); err != nil {
				t.Fatal("unexpected error:", err)
			}
			if diff := cmp.Diff(doc, got); diff != "" {
				t.Errorf("(-expected +got):\n%s", diff)
			}
		})
	}
}
