package oval_test

import (
	"encoding/json/v2"
	"encoding/xml"
	"reflect"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/oval"
)

// every holds every element and attribute the types know, so that each field
// is set by its tag at least once.
const every = `<?xml version="1.0" encoding="UTF-8"?>
<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:oval="http://oval.mitre.org/XMLSchema/oval-common-5" xmlns:linux-def="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux" xmlns:ind-def="http://oval.mitre.org/XMLSchema/oval-definitions-5#independent" xmlns:unix-def="http://oval.mitre.org/XMLSchema/oval-definitions-5#unix">
	<generator>
		<oval:product_name>Example OVAL Generator</oval:product_name>
		<oval:product_version>1.0</oval:product_version>
		<oval:schema_version>5.11.2</oval:schema_version>
		<oval:schema_version platform="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux">5.11.2</oval:schema_version>
		<oval:timestamp>2025-01-02T03:04:05</oval:timestamp>
		<content_version>2025-01-02T03:04:05</content_version>
		<terms_of_use>Copyright Example</terms_of_use>
	</generator>
	<definitions>
		<definition id="oval:com.example:def:1" version="2" class="patch" deprecated="false">
			<metadata>
				<title>EXSA-2025:0001: example security update (Important)</title>
				<affected family="unix">
					<platform>Example Linux 9</platform>
					<product>example</product>
				</affected>
				<reference source="CVE" ref_id="CVE-2025-0001" ref_url="https://example.com/CVE-2025-0001"/>
				<description>An example.</description>
				<advisory from="security@example.com">
					<severity>Important</severity>
					<rights>Copyright 2025 Example</rights>
					<issued date="2025-01-01"/>
					<updated date="2025-01-02"/>
					<cve href="https://example.com/CVE-2025-0001" public="20250101" impact="important" cwe="CWE-79" cvss="5.0" cvss2="5.0/AV:N/AC:L/Au:N/C:N/I:P/A:N" cvss3="6.1/CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N" cvss4="5.1/CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N" priority="medium" severity="medium" cvss_score="6.1" cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N" cvss_severity="medium" usns="7000-1" test_ref="oval:com.example:tst:1">CVE-2025-0001</cve>
					<bdu href="https://bdu.fstec.ru/vul/2025-00001" public="20250101" impact="High" cwe="CWE-79" cvss="AV:N/AC:L/Au:N/C:N/I:P/A:N" cvss3="AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N">BDU:2025-00001</bdu>
					<vuln href="https://github.com/advisories/GHSA-xxxx-xxxx-xxxx" public="20250101" impact="Moderate" cwe="CWE-79">GHSA-xxxx-xxxx-xxxx</vuln>
					<bugzilla href="https://bugzilla.example.com/1" id="1">CVE-2025-0001 example: cross-site scripting</bugzilla>
					<affected>
						<resolution state="Affected">
							<component>example</component>
						</resolution>
					</affected>
					<affected_cpe_list>
						<cpe>cpe:/o:example:linux:9</cpe>
					</affected_cpe_list>
					<bug>https://launchpad.net/bugs/1</bug>
					<ref>https://example.com/ref</ref>
					<public_date>2025-01-01</public_date>
					<public_date_at_usn>2025-01-01</public_date_at_usn>
					<crd>2025-01-01</crd>
					<assigned_to>someone</assigned_to>
					<discovered_by>someone</discovered_by>
					<discoverd_by>someone</discoverd_by>
					<component>main</component>
					<current_version>1.0-1</current_version>
				</advisory>
				<debian>
					<moreinfo>An example.</moreinfo>
					<dsa>DSA-5000-1</dsa>
					<date>2025-01-01</date>
				</debian>
				<patchable>true</patchable>
				<advisory_date>2025-01-01T00:00:00Z</advisory_date>
				<advisory_id>1-1</advisory_id>
				<severity>High</severity>
			</metadata>
			<notes>
				<note>A note.</note>
			</notes>
			<criteria applicability_check="true" operator="AND" negate="false" comment="Example Linux 9 is installed">
				<criteria operator="OR">
					<criterion test_ref="oval:com.example:tst:2" comment="example is earlier than 0:1.0-2"/>
				</criteria>
				<criterion applicability_check="true" test_ref="oval:com.example:tst:1" negate="false" comment="example is installed"/>
				<extend_definition applicability_check="true" definition_ref="oval:com.example:def:2" negate="false" comment="Example Linux 9 is installed"/>
			</criteria>
		</definition>
	</definitions>
	<tests>
		<linux-def:rpminfo_test id="oval:com.example:tst:1" version="1" check_existence="at_least_one_exists" check="at least one" state_operator="AND" comment="example is earlier than 0:1.0-2" deprecated="false">
			<oval:notes><oval:note>A note.</oval:note></oval:notes>
			<linux-def:object object_ref="oval:com.example:obj:1"/>
			<linux-def:state state_ref="oval:com.example:ste:1"/>
		</linux-def:rpminfo_test>
		<linux-def:rpmverifyfile_test id="oval:com.example:tst:2" version="1" check_existence="at_least_one_exists" check="at least one" state_operator="AND" comment="Example Linux 9 is installed" deprecated="false">
			<oval:notes><oval:note>A note.</oval:note></oval:notes>
			<linux-def:object object_ref="oval:com.example:obj:2"/>
			<linux-def:state state_ref="oval:com.example:ste:2"/>
		</linux-def:rpmverifyfile_test>
		<linux-def:dpkginfo_test id="oval:com.example:tst:3" version="1" check_existence="at_least_one_exists" check="at least one" state_operator="AND" comment="example is earlier than 0:1.0-2" deprecated="false">
			<oval:notes><oval:note>A note.</oval:note></oval:notes>
			<linux-def:object object_ref="oval:com.example:obj:3"/>
			<linux-def:state state_ref="oval:com.example:ste:3"/>
		</linux-def:dpkginfo_test>
		<ind-def:textfilecontent54_test id="oval:com.example:tst:4" version="1" check_existence="at_least_one_exists" check="at least one" state_operator="AND" comment="Example Linux 9 is installed" deprecated="false">
			<oval:notes><oval:note>A note.</oval:note></oval:notes>
			<ind-def:object object_ref="oval:com.example:obj:4"/>
			<ind-def:state state_ref="oval:com.example:ste:4"/>
		</ind-def:textfilecontent54_test>
		<unix-def:uname_test id="oval:com.example:tst:5" version="1" check_existence="at_least_one_exists" check="at least one" state_operator="AND" comment="kernel earlier than 0:1.0-2 is currently running" deprecated="false">
			<oval:notes><oval:note>A note.</oval:note></oval:notes>
			<unix-def:object object_ref="oval:com.example:obj:5"/>
			<unix-def:state state_ref="oval:com.example:ste:5"/>
		</unix-def:uname_test>
	</tests>
	<objects>
		<linux-def:rpminfo_object id="oval:com.example:obj:1" version="1" comment="example" deprecated="false">
			<oval:notes><oval:note>A note.</oval:note></oval:notes>
			<set set_operator="UNION">
				<set set_operator="INTERSECTION">
					<object_reference>oval:com.example:obj:3</object_reference>
				</set>
				<object_reference>oval:com.example:obj:2</object_reference>
				<filter action="exclude">oval:com.example:ste:1</filter>
			</set>
			<linux-def:behaviors filepaths="true"/>
			<linux-def:name datatype="string" operation="equals" mask="false" var_ref="oval:com.example:var:1" var_check="at least one">example</linux-def:name>
			<filter action="include">oval:com.example:ste:1</filter>
		</linux-def:rpminfo_object>
		<linux-def:rpmverifyfile_object id="oval:com.example:obj:2" version="1" comment="example" deprecated="false">
			<oval:notes><oval:note>A note.</oval:note></oval:notes>
			<set><object_reference>oval:com.example:obj:1</object_reference></set>
			<linux-def:behaviors nolinkto="true" nomd5="true" nosize="true" nouser="true" nogroup="true" nomtime="true" nomode="true" nordev="true" noconfigfiles="true" noghostfiles="true" nofiledigest="true" nocaps="true"/>
			<linux-def:name operation="pattern match">example</linux-def:name>
			<linux-def:epoch operation="pattern match">0</linux-def:epoch>
			<linux-def:version operation="pattern match">1.0</linux-def:version>
			<linux-def:release operation="pattern match">1</linux-def:release>
			<linux-def:arch operation="pattern match">x86_64</linux-def:arch>
			<linux-def:filepath>/etc/example-release</linux-def:filepath>
			<filter>oval:com.example:ste:2</filter>
		</linux-def:rpmverifyfile_object>
		<linux-def:dpkginfo_object id="oval:com.example:obj:3" version="1" comment="example" deprecated="false">
			<oval:notes><oval:note>A note.</oval:note></oval:notes>
			<set><object_reference>oval:com.example:obj:1</object_reference></set>
			<linux-def:name>example</linux-def:name>
			<filter>oval:com.example:ste:3</filter>
		</linux-def:dpkginfo_object>
		<ind-def:textfilecontent54_object id="oval:com.example:obj:4" version="1" comment="example" deprecated="false">
			<oval:notes><oval:note>A note.</oval:note></oval:notes>
			<set><object_reference>oval:com.example:obj:1</object_reference></set>
			<ind-def:behaviors max_depth="-1" recurse="symlinks and directories" recurse_direction="none" recurse_file_system="all" windows_view="64_bit" ignore_case="false" multiline="true" singleline="false"/>
			<ind-def:filepath>/etc/example-release</ind-def:filepath>
			<ind-def:path>/etc</ind-def:path>
			<ind-def:filename>example-release</ind-def:filename>
			<ind-def:pattern operation="pattern match">^Example Linux 9</ind-def:pattern>
			<ind-def:instance datatype="int">1</ind-def:instance>
			<filter>oval:com.example:ste:4</filter>
		</ind-def:textfilecontent54_object>
		<unix-def:uname_object id="oval:com.example:obj:5" version="1" comment="example" deprecated="false">
			<oval:notes><oval:note>A note.</oval:note></oval:notes>
		</unix-def:uname_object>
	</objects>
	<states>
		<linux-def:rpminfo_state id="oval:com.example:ste:1" version="1" operator="AND" comment="example" deprecated="false">
			<oval:notes><oval:note>A note.</oval:note></oval:notes>
			<linux-def:name>example</linux-def:name>
			<linux-def:arch operation="pattern match">aarch64|x86_64</linux-def:arch>
			<linux-def:epoch>0</linux-def:epoch>
			<linux-def:release>2</linux-def:release>
			<linux-def:version>1.0</linux-def:version>
			<linux-def:evr datatype="evr_string" operation="less than" mask="false" var_ref="oval:com.example:var:2" var_check="all" entity_check="all" check_existence="at_least_one_exists">0:1.0-2</linux-def:evr>
			<linux-def:signature_keyid operation="equals">199e2f91fd431d51</linux-def:signature_keyid>
			<linux-def:extended_name>example-0:1.0-2.x86_64</linux-def:extended_name>
			<linux-def:filepath>/usr/bin/example</linux-def:filepath>
		</linux-def:rpminfo_state>
		<linux-def:rpmverifyfile_state id="oval:com.example:ste:2" version="1" operator="AND" comment="example" deprecated="false">
			<oval:notes><oval:note>A note.</oval:note></oval:notes>
			<linux-def:name operation="pattern match">^example-release</linux-def:name>
			<linux-def:epoch>0</linux-def:epoch>
			<linux-def:version operation="pattern match">^9[^\d]</linux-def:version>
			<linux-def:release>1</linux-def:release>
			<linux-def:arch>x86_64</linux-def:arch>
			<linux-def:filepath>/etc/example-release</linux-def:filepath>
			<linux-def:extended_name>example-release-0:9-1.x86_64</linux-def:extended_name>
			<linux-def:size_differs>pass</linux-def:size_differs>
			<linux-def:mode_differs>pass</linux-def:mode_differs>
			<linux-def:md5_differs>pass</linux-def:md5_differs>
			<linux-def:filedigest_differs>pass</linux-def:filedigest_differs>
			<linux-def:device_differs>pass</linux-def:device_differs>
			<linux-def:link_mismatch>pass</linux-def:link_mismatch>
			<linux-def:ownership_differs>pass</linux-def:ownership_differs>
			<linux-def:group_differs>pass</linux-def:group_differs>
			<linux-def:mtime_differs>pass</linux-def:mtime_differs>
			<linux-def:capabilities_differ>pass</linux-def:capabilities_differ>
			<linux-def:configuration_file datatype="boolean">true</linux-def:configuration_file>
			<linux-def:documentation_file datatype="boolean">false</linux-def:documentation_file>
			<linux-def:ghost_file datatype="boolean">false</linux-def:ghost_file>
			<linux-def:license_file datatype="boolean">false</linux-def:license_file>
			<linux-def:readme_file datatype="boolean">false</linux-def:readme_file>
		</linux-def:rpmverifyfile_state>
		<linux-def:dpkginfo_state id="oval:com.example:ste:3" version="1" operator="AND" comment="example" deprecated="false">
			<oval:notes><oval:note>A note.</oval:note></oval:notes>
			<linux-def:name>example</linux-def:name>
			<linux-def:arch>amd64</linux-def:arch>
			<linux-def:epoch>0</linux-def:epoch>
			<linux-def:release>2</linux-def:release>
			<linux-def:version>1.0</linux-def:version>
			<linux-def:evr datatype="debian_evr_string" operation="less than">0:1.0-2</linux-def:evr>
		</linux-def:dpkginfo_state>
		<ind-def:textfilecontent54_state id="oval:com.example:ste:4" version="1" operator="AND" comment="example" deprecated="false">
			<oval:notes><oval:note>A note.</oval:note></oval:notes>
			<ind-def:filepath>/etc/example-release</ind-def:filepath>
			<ind-def:path>/etc</ind-def:path>
			<ind-def:filename>example-release</ind-def:filename>
			<ind-def:pattern>^Example Linux 9</ind-def:pattern>
			<ind-def:instance datatype="int">1</ind-def:instance>
			<ind-def:text operation="pattern match">^Example Linux 9</ind-def:text>
			<ind-def:subexpression operation="less than" datatype="debian_evr_string">0:1.0-2</ind-def:subexpression>
			<ind-def:windows_view>64_bit</ind-def:windows_view>
		</ind-def:textfilecontent54_state>
		<unix-def:uname_state id="oval:com.example:ste:5" version="1" operator="AND" comment="example" deprecated="false">
			<oval:notes><oval:note>A note.</oval:note></oval:notes>
			<unix-def:machine_class>x86_64</unix-def:machine_class>
			<unix-def:node_name>example</unix-def:node_name>
			<unix-def:os_name>Linux</unix-def:os_name>
			<unix-def:os_release operation="pattern match">^5\.14\.0</unix-def:os_release>
			<unix-def:os_version>#1 SMP</unix-def:os_version>
			<unix-def:processor_type>x86_64</unix-def:processor_type>
		</unix-def:uname_state>
	</states>
	<variables>
		<constant_variable id="oval:com.example:var:1" version="1" datatype="string" comment="example binaries" deprecated="false">
			<oval:notes><oval:note>A note.</oval:note></oval:notes>
			<value>example</value>
			<value>example-libs</value>
		</constant_variable>
		<external_variable id="oval:com.example:var:2" version="1" datatype="int" comment="example" deprecated="false">
			<oval:notes><oval:note>A note.</oval:note></oval:notes>
			<possible_value hint="one">1</possible_value>
			<possible_restriction operator="AND" hint="small">
				<restriction operation="less than">10</restriction>
			</possible_restriction>
		</external_variable>
		<local_variable id="oval:com.example:var:3" version="1" datatype="string" comment="every component" deprecated="false">
			<oval:notes><oval:note>A note.</oval:note></oval:notes>
			<concat>
				<object_component object_ref="oval:com.example:obj:1" item_field="version" record_field="none"/>
				<variable_component var_ref="oval:com.example:var:1"/>
				<literal_component datatype="string">-</literal_component>
				<arithmetic arithmetic_operation="add"><literal_component datatype="int">1</literal_component><literal_component datatype="int">2</literal_component></arithmetic>
				<begin character="/"><literal_component>etc</literal_component></begin>
				<concat><literal_component>a</literal_component><literal_component>b</literal_component></concat>
				<end character="/"><literal_component>/etc</literal_component></end>
				<escape_regex><literal_component>a.b</literal_component></escape_regex>
				<split delimiter=","><literal_component>a,b</literal_component></split>
				<substring substring_start="1" substring_length="2"><literal_component>abc</literal_component></substring>
				<time_difference format_1="year_month_day" format_2="seconds_since_epoch"><literal_component>20250101</literal_component><literal_component>0</literal_component></time_difference>
				<regex_capture pattern="^(\d+)"><literal_component>1.0</literal_component></regex_capture>
				<unique><literal_component>a</literal_component></unique>
				<count><literal_component>a</literal_component></count>
				<glob_to_regex glob_noescape="false"><literal_component>*.conf</literal_component></glob_to_regex>
			</concat>
		</local_variable>
		<local_variable id="oval:com.example:var:4" version="1" datatype="int" comment="one component" deprecated="false">
			<object_component object_ref="oval:com.example:obj:1" item_field="epoch"/>
		</local_variable>
		<local_variable id="oval:com.example:var:5" version="1" datatype="int" comment="one component" deprecated="false">
			<variable_component var_ref="oval:com.example:var:1"/>
		</local_variable>
		<local_variable id="oval:com.example:var:6" version="1" datatype="int" comment="one component" deprecated="false">
			<literal_component>1</literal_component>
		</local_variable>
		<local_variable id="oval:com.example:var:7" version="1" datatype="int" comment="one function" deprecated="false">
			<arithmetic arithmetic_operation="multiply"><literal_component>1</literal_component><literal_component>2</literal_component></arithmetic>
		</local_variable>
		<local_variable id="oval:com.example:var:8" version="1" datatype="string" comment="one function" deprecated="false">
			<begin character="/"><literal_component>etc</literal_component></begin>
		</local_variable>
		<local_variable id="oval:com.example:var:9" version="1" datatype="string" comment="one function" deprecated="false">
			<end character="/"><literal_component>/etc</literal_component></end>
		</local_variable>
		<local_variable id="oval:com.example:var:10" version="1" datatype="string" comment="one function" deprecated="false">
			<escape_regex><literal_component>a.b</literal_component></escape_regex>
		</local_variable>
		<local_variable id="oval:com.example:var:11" version="1" datatype="string" comment="one function" deprecated="false">
			<split delimiter=","><literal_component>a,b</literal_component></split>
		</local_variable>
		<local_variable id="oval:com.example:var:12" version="1" datatype="string" comment="one function" deprecated="false">
			<substring substring_start="1" substring_length="2"><literal_component>abc</literal_component></substring>
		</local_variable>
		<local_variable id="oval:com.example:var:13" version="1" datatype="int" comment="one function" deprecated="false">
			<time_difference format_1="year_month_day" format_2="year_month_day"><literal_component>20250101</literal_component></time_difference>
		</local_variable>
		<local_variable id="oval:com.example:var:14" version="1" datatype="string" comment="one function" deprecated="false">
			<regex_capture pattern="^(\d+)"><literal_component>1.0</literal_component></regex_capture>
		</local_variable>
		<local_variable id="oval:com.example:var:15" version="1" datatype="string" comment="one function" deprecated="false">
			<unique><literal_component>a</literal_component></unique>
		</local_variable>
		<local_variable id="oval:com.example:var:16" version="1" datatype="int" comment="one function" deprecated="false">
			<count><literal_component>a</literal_component></count>
		</local_variable>
		<local_variable id="oval:com.example:var:17" version="1" datatype="string" comment="one function" deprecated="false">
			<glob_to_regex glob_noescape="true"><literal_component>*.conf</literal_component></glob_to_regex>
		</local_variable>
	</variables>
</oval_definitions>`

// TestOvalDefinitions reads a document with every element and attribute the
// types know, finds each field of every type set by it, and writes the value
// to JSON and back with nothing lost.
func TestOvalDefinitions(t *testing.T) {
	var doc oval.OvalDefinitions
	if err := xml.Unmarshal([]byte(every), &doc); err != nil {
		t.Fatal("unexpected error:", err)
	}

	set := make(map[reflect.Type][]bool)
	mark(reflect.ValueOf(doc), set)
	for typ, name := range types(reflect.TypeFor[oval.OvalDefinitions]()) {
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
	var got oval.OvalDefinitions
	if err := json.Unmarshal(bs, &got, json.RejectUnknownMembers(true)); err != nil {
		t.Fatal("unexpected error:", err)
	}
	if diff := cmp.Diff(doc, got); diff != "" {
		t.Errorf("(-expected +got):\n%s", diff)
	}
}

// TestComponents reads the components of a function in the order they are
// written, and fails on an element that is not a component.
func TestComponents(t *testing.T) {
	tests := []struct {
		name    string
		doc     string
		want    oval.LocalVariable
		wantErr bool
	}{
		{
			name: "order",
			doc:  `<local_variable id="oval:com.example:var:1" version="1" datatype="string" comment="version-release"><concat><object_component object_ref="oval:com.example:obj:1" item_field="version"/><literal_component>-</literal_component><object_component object_ref="oval:com.example:obj:1" item_field="release"/></concat></local_variable>`,
			want: oval.LocalVariable{
				ID:       "oval:com.example:var:1",
				Version:  "1",
				Datatype: "string",
				Comment:  "version-release",
				Component: oval.Component{
					Concat: &struct {
						Components oval.Components `xml:",any" json:"components,omitempty"`
					}{
						Components: oval.Components{
							{ObjectComponent: &oval.ObjectComponent{ObjectRef: "oval:com.example:obj:1", ItemField: "version"}},
							{LiteralComponent: &oval.LiteralComponent{Text: "-"}},
							{ObjectComponent: &oval.ObjectComponent{ObjectRef: "oval:com.example:obj:1", ItemField: "release"}},
						},
					},
				},
			},
		},
		{
			name:    "not a component",
			doc:     `<local_variable id="oval:com.example:var:1" version="1" datatype="string" comment="example"><concat><literal_component>a</literal_component><value>b</value></concat></local_variable>`,
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got oval.LocalVariable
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

// TestStateEntities tells an entity a state names, even one with nothing in it,
// from an entity it does not name.
func TestStateEntities(t *testing.T) {
	var s oval.RpminfoState
	if err := xml.Unmarshal([]byte(`<rpminfo_state id="oval:com.example:ste:1" version="1"><evr/></rpminfo_state>`), &s); err != nil {
		t.Fatal("unexpected error:", err)
	}
	bs, err := json.Marshal(s)
	if err != nil {
		t.Fatal("unexpected error:", err)
	}
	if want := `{"id":"oval:com.example:ste:1","attr_version":"1","evr":{}}`; string(bs) != want {
		t.Errorf("json.Marshal() = %s, want %s", bs, want)
	}
	var got oval.RpminfoState
	if err := json.Unmarshal(bs, &got); err != nil {
		t.Fatal("unexpected error:", err)
	}
	if diff := cmp.Diff(oval.RpminfoState{ID: "oval:com.example:ste:1", AttrVersion: "1", Evr: &oval.EntityState{}}, got); diff != "" {
		t.Errorf("(-expected +got):\n%s", diff)
	}
}

// TestJSONNames holds the JSON names to the XML names: chardata is text, the
// components of a function are components, the children of a criteria keep
// their names of old, and a version attribute is attr_version beside a version
// element.
func TestJSONNames(t *testing.T) {
	for typ, tname := range types(reflect.TypeFor[oval.OvalDefinitions]()) {
		element := make(map[string]bool)
		for f := range typ.Fields() {
			if name, opts, _ := strings.Cut(f.Tag.Get("xml"), ","); opts == "" {
				element[name] = true
			}
		}
		for f := range typ.Fields() {
			if f.Anonymous {
				continue
			}
			name, opts, _ := strings.Cut(f.Tag.Get("xml"), ",")
			want := name
			switch {
			case opts == "chardata":
				want = "text"
			case opts == "any":
				want = "components"
			case typ == reflect.TypeFor[oval.Criteria]() && opts == "":
				want = map[string]string{"criteria": "criterias", "criterion": "criterions", "extend_definition": "extend_definitions"}[name]
			case name == "version" && opts == "attr" && element["version"]:
				want = "attr_version"
			}
			if got, _, _ := strings.Cut(f.Tag.Get("json"), ","); got != want {
				t.Errorf("%s.%s: json name %q, want %q", tname, f.Name, got, want)
			}
		}
	}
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
