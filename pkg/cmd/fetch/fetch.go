package fetch

import (
	"path/filepath"
	"strings"
	"time"

	"github.com/MakeNowJust/heredoc"
	"github.com/pkg/errors"
	"github.com/spf13/cobra"

	almaErrata "github.com/MaineK00n/vuls-data-update/pkg/fetch/alma/errata"
	almaOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/alma/osv"
	almaOVAL "github.com/MaineK00n/vuls-data-update/pkg/fetch/alma/oval"
	almaUpdateinfo "github.com/MaineK00n/vuls-data-update/pkg/fetch/alma/updateinfo"
	alpineOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/alpine/osv"
	alpineSecDB "github.com/MaineK00n/vuls-data-update/pkg/fetch/alpine/secdb"
	altOVAL "github.com/MaineK00n/vuls-data-update/pkg/fetch/alt/oval"
	"github.com/MaineK00n/vuls-data-update/pkg/fetch/amazon"
	anchoreEnrichment "github.com/MaineK00n/vuls-data-update/pkg/fetch/anchore/enrichment"
	androidOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/android/osv"
	anolisOVAL "github.com/MaineK00n/vuls-data-update/pkg/fetch/anolis/oval"
	appleSecurityReleases "github.com/MaineK00n/vuls-data-update/pkg/fetch/apple/security-releases"
	"github.com/MaineK00n/vuls-data-update/pkg/fetch/arch"
	bellsoftAlpaquitaOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/bellsoft/alpaquita/osv"
	bellsoftHardenedContainersOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/bellsoft/hardened-containers/osv"
	bitnamiOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/bitnami/osv"
	"github.com/MaineK00n/vuls-data-update/pkg/fetch/bottlerocket"
	cargoGHSA "github.com/MaineK00n/vuls-data-update/pkg/fetch/cargo/ghsa"
	cargoOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/cargo/osv"
	certBundCSAF "github.com/MaineK00n/vuls-data-update/pkg/fetch/cert-bund/csaf"
	chainguardOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/chainguard/osv"
	chainguardSecDB "github.com/MaineK00n/vuls-data-update/pkg/fetch/chainguard/secdb"
	cisaCOUN7ER "github.com/MaineK00n/vuls-data-update/pkg/fetch/cisa/coun7er"
	cisaCSAF "github.com/MaineK00n/vuls-data-update/pkg/fetch/cisa/csaf"
	cisaKEV "github.com/MaineK00n/vuls-data-update/pkg/fetch/cisa/kev"
	ciscoCSAF "github.com/MaineK00n/vuls-data-update/pkg/fetch/cisco/csaf"
	ciscoCVRF "github.com/MaineK00n/vuls-data-update/pkg/fetch/cisco/cvrf"
	ciscoJSON "github.com/MaineK00n/vuls-data-update/pkg/fetch/cisco/json"
	composerGHSA "github.com/MaineK00n/vuls-data-update/pkg/fetch/composer/ghsa"
	composerGLSA "github.com/MaineK00n/vuls-data-update/pkg/fetch/composer/glsa"
	composerOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/composer/osv"
	conanGLSA "github.com/MaineK00n/vuls-data-update/pkg/fetch/conan/glsa"
	debianOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/debian/osv"
	debianOVAL "github.com/MaineK00n/vuls-data-update/pkg/fetch/debian/oval"
	debianSecurityTrackerAPI "github.com/MaineK00n/vuls-data-update/pkg/fetch/debian/tracker/api"
	debianSecurityTrackerSalsa "github.com/MaineK00n/vuls-data-update/pkg/fetch/debian/tracker/salsa"
	echoData "github.com/MaineK00n/vuls-data-update/pkg/fetch/echo/data"
	echoOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/echo/osv"
	endOfLifeDateAPI "github.com/MaineK00n/vuls-data-update/pkg/fetch/endoflife-date/api"
	endOfLifeDateProducts "github.com/MaineK00n/vuls-data-update/pkg/fetch/endoflife-date/products"
	enisaEUVDDetail "github.com/MaineK00n/vuls-data-update/pkg/fetch/enisa/euvd/detail"
	enisaEUVDList "github.com/MaineK00n/vuls-data-update/pkg/fetch/enisa/euvd/list"
	enisaKEV "github.com/MaineK00n/vuls-data-update/pkg/fetch/enisa/kev"
	"github.com/MaineK00n/vuls-data-update/pkg/fetch/epss"
	erlangGHSA "github.com/MaineK00n/vuls-data-update/pkg/fetch/erlang/ghsa"
	erlangOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/erlang/osv"
	exploitExploitDB "github.com/MaineK00n/vuls-data-update/pkg/fetch/exploit/exploitdb"
	exploitGitHub "github.com/MaineK00n/vuls-data-update/pkg/fetch/exploit/github"
	exploitInTheWild "github.com/MaineK00n/vuls-data-update/pkg/fetch/exploit/inthewild"
	exploitTrickest "github.com/MaineK00n/vuls-data-update/pkg/fetch/exploit/trickest"
	fedoraAPI "github.com/MaineK00n/vuls-data-update/pkg/fetch/fedora/api"
	fedoraUpdateinfo "github.com/MaineK00n/vuls-data-update/pkg/fetch/fedora/updateinfo"
	fortinetCSAF "github.com/MaineK00n/vuls-data-update/pkg/fetch/fortinet/csaf"
	fortinetCVRF "github.com/MaineK00n/vuls-data-update/pkg/fetch/fortinet/cvrf"
	"github.com/MaineK00n/vuls-data-update/pkg/fetch/freebsd"
	freexianELTSTrackerAPI "github.com/MaineK00n/vuls-data-update/pkg/fetch/freexian/elts/tracker/api"
	"github.com/MaineK00n/vuls-data-update/pkg/fetch/gentoo"
	ghactionsOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/ghactions/osv"
	gitOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/git/osv"
	golangGHSA "github.com/MaineK00n/vuls-data-update/pkg/fetch/golang/ghsa"
	golangGLSA "github.com/MaineK00n/vuls-data-update/pkg/fetch/golang/glsa"
	golangOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/golang/osv"
	haskellGHCOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/haskell/ghc/osv"
	haskellHackageOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/haskell/hackage/osv"
	juliaOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/julia/osv"
	jvnFeedDetail "github.com/MaineK00n/vuls-data-update/pkg/fetch/jvn/feed/detail"
	jvnFeedProduct "github.com/MaineK00n/vuls-data-update/pkg/fetch/jvn/feed/product"
	jvnFeedRSS "github.com/MaineK00n/vuls-data-update/pkg/fetch/jvn/feed/rss"
	k8sJSON "github.com/MaineK00n/vuls-data-update/pkg/fetch/k8s/json"
	k8sOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/k8s/osv"
	linuxKbuild "github.com/MaineK00n/vuls-data-update/pkg/fetch/linux/kbuild"
	linuxOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/linux/osv"
	linuxVulns "github.com/MaineK00n/vuls-data-update/pkg/fetch/linux/vulns"
	mageiaOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/mageia/osv"
	mavenGHSA "github.com/MaineK00n/vuls-data-update/pkg/fetch/maven/ghsa"
	mavenGLSA "github.com/MaineK00n/vuls-data-update/pkg/fetch/maven/glsa"
	mavenOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/maven/osv"
	microsoftAdvisory "github.com/MaineK00n/vuls-data-update/pkg/fetch/microsoft/advisory"
	microsoftAzureOVAL "github.com/MaineK00n/vuls-data-update/pkg/fetch/microsoft/azure/oval"
	microsoftBulletin "github.com/MaineK00n/vuls-data-update/pkg/fetch/microsoft/bulletin"
	microsoftCSAF "github.com/MaineK00n/vuls-data-update/pkg/fetch/microsoft/csaf"
	microsoftCVRF "github.com/MaineK00n/vuls-data-update/pkg/fetch/microsoft/cvrf"
	microsoftDeployment "github.com/MaineK00n/vuls-data-update/pkg/fetch/microsoft/deployment"
	microsoftMSUC "github.com/MaineK00n/vuls-data-update/pkg/fetch/microsoft/msuc"
	microsoftOfficeC2R "github.com/MaineK00n/vuls-data-update/pkg/fetch/microsoft/officec2r"
	microsoftProduct "github.com/MaineK00n/vuls-data-update/pkg/fetch/microsoft/product"
	microsoftReleaseInfo "github.com/MaineK00n/vuls-data-update/pkg/fetch/microsoft/releaseinfo"
	microsoftServicing "github.com/MaineK00n/vuls-data-update/pkg/fetch/microsoft/servicing"
	microsoftVEX "github.com/MaineK00n/vuls-data-update/pkg/fetch/microsoft/vex"
	microsoftVulnerability "github.com/MaineK00n/vuls-data-update/pkg/fetch/microsoft/vulnerability"
	microsoftWSUSSCN2 "github.com/MaineK00n/vuls-data-update/pkg/fetch/microsoft/wsusscn2"
	minimOSOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/minimos/osv"
	minimOSSecDB "github.com/MaineK00n/vuls-data-update/pkg/fetch/minimos/secdb"
	mitreATTACK "github.com/MaineK00n/vuls-data-update/pkg/fetch/mitre/attack"
	mitreCAPEC "github.com/MaineK00n/vuls-data-update/pkg/fetch/mitre/capec"
	mitreCVRF "github.com/MaineK00n/vuls-data-update/pkg/fetch/mitre/cve/cvrf"
	mitreV4 "github.com/MaineK00n/vuls-data-update/pkg/fetch/mitre/cve/v4"
	mitreV5 "github.com/MaineK00n/vuls-data-update/pkg/fetch/mitre/cve/v5"
	mitreCWE "github.com/MaineK00n/vuls-data-update/pkg/fetch/mitre/cwe"
	mitreEMB3D "github.com/MaineK00n/vuls-data-update/pkg/fetch/mitre/emb3d"
	"github.com/MaineK00n/vuls-data-update/pkg/fetch/msf"
	ncscCSAF "github.com/MaineK00n/vuls-data-update/pkg/fetch/ncsc/csaf"
	"github.com/MaineK00n/vuls-data-update/pkg/fetch/netbsd"
	nozominetworksCSAF "github.com/MaineK00n/vuls-data-update/pkg/fetch/nozominetworks/csaf"
	npmGHSA "github.com/MaineK00n/vuls-data-update/pkg/fetch/npm/ghsa"
	npmGLSA "github.com/MaineK00n/vuls-data-update/pkg/fetch/npm/glsa"
	npmOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/npm/osv"
	nucleiAPI "github.com/MaineK00n/vuls-data-update/pkg/fetch/nuclei/api"
	nucleiRepository "github.com/MaineK00n/vuls-data-update/pkg/fetch/nuclei/repository"
	nugetGHSA "github.com/MaineK00n/vuls-data-update/pkg/fetch/nuget/ghsa"
	nugetGLSA "github.com/MaineK00n/vuls-data-update/pkg/fetch/nuget/glsa"
	nugetOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/nuget/osv"
	nvdAPICPE "github.com/MaineK00n/vuls-data-update/pkg/fetch/nvd/api/cpe"
	nvdAPICPEMatch "github.com/MaineK00n/vuls-data-update/pkg/fetch/nvd/api/cpematch"
	nvdAPICVE "github.com/MaineK00n/vuls-data-update/pkg/fetch/nvd/api/cve"
	nvdAPICVEHistory "github.com/MaineK00n/vuls-data-update/pkg/fetch/nvd/api/cvehistory"
	nvdFeedCPEv1 "github.com/MaineK00n/vuls-data-update/pkg/fetch/nvd/feed/cpe/v1"
	nvdFeedCPEv2 "github.com/MaineK00n/vuls-data-update/pkg/fetch/nvd/feed/cpe/v2"
	nvdFeedCPEMATCHv1 "github.com/MaineK00n/vuls-data-update/pkg/fetch/nvd/feed/cpematch/v1"
	nvdFeedCPEMATCHv2 "github.com/MaineK00n/vuls-data-update/pkg/fetch/nvd/feed/cpematch/v2"
	nvdFeedCVEv1 "github.com/MaineK00n/vuls-data-update/pkg/fetch/nvd/feed/cve/v1"
	nvdFeedCVEv2 "github.com/MaineK00n/vuls-data-update/pkg/fetch/nvd/feed/cve/v2"
	ocamlOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/ocaml/osv"
	openeulerCSAF "github.com/MaineK00n/vuls-data-update/pkg/fetch/openeuler/csaf"
	openeulerCVRF "github.com/MaineK00n/vuls-data-update/pkg/fetch/openeuler/cvrf"
	openeulerOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/openeuler/osv"
	opensshSecurity "github.com/MaineK00n/vuls-data-update/pkg/fetch/openssh/security"
	opensslSecJSON "github.com/MaineK00n/vuls-data-update/pkg/fetch/openssl/secjson"
	oracleLinux "github.com/MaineK00n/vuls-data-update/pkg/fetch/oracle/linux"
	oracleOLAM "github.com/MaineK00n/vuls-data-update/pkg/fetch/oracle/olam"
	oracleOpenStack "github.com/MaineK00n/vuls-data-update/pkg/fetch/oracle/openstack"
	oracleVM "github.com/MaineK00n/vuls-data-update/pkg/fetch/oracle/vm"
	ossFuzzOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/oss-fuzz/osv"
	oxCSAF "github.com/MaineK00n/vuls-data-update/pkg/fetch/ox/csaf"
	paloaltoCSAF "github.com/MaineK00n/vuls-data-update/pkg/fetch/paloalto/csaf"
	paloaltoJSON "github.com/MaineK00n/vuls-data-update/pkg/fetch/paloalto/json"
	paloaltoList "github.com/MaineK00n/vuls-data-update/pkg/fetch/paloalto/list"
	photonCVE "github.com/MaineK00n/vuls-data-update/pkg/fetch/photon/cve"
	photonOVAL "github.com/MaineK00n/vuls-data-update/pkg/fetch/photon/oval"
	pipGHSA "github.com/MaineK00n/vuls-data-update/pkg/fetch/pip/ghsa"
	pipGLSA "github.com/MaineK00n/vuls-data-update/pkg/fetch/pip/glsa"
	pipOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/pip/osv"
	pubGHSA "github.com/MaineK00n/vuls-data-update/pkg/fetch/pub/ghsa"
	pubOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/pub/osv"
	rOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/r/osv"
	redhatAppstreamLifecycle "github.com/MaineK00n/vuls-data-update/pkg/fetch/redhat/appstream-lifecycle"
	redhatCSAF "github.com/MaineK00n/vuls-data-update/pkg/fetch/redhat/csaf"
	redhatCVE "github.com/MaineK00n/vuls-data-update/pkg/fetch/redhat/cve"
	redhatCVRF "github.com/MaineK00n/vuls-data-update/pkg/fetch/redhat/cvrf"
	redhatOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/redhat/osv"
	redhatOVALv1 "github.com/MaineK00n/vuls-data-update/pkg/fetch/redhat/oval/v1"
	redhatOVALv2 "github.com/MaineK00n/vuls-data-update/pkg/fetch/redhat/oval/v2"
	redhatPackageManifest "github.com/MaineK00n/vuls-data-update/pkg/fetch/redhat/package-manifest"
	redhatRepositoryToCPE "github.com/MaineK00n/vuls-data-update/pkg/fetch/redhat/repository2cpe"
	redhatVEXv1 "github.com/MaineK00n/vuls-data-update/pkg/fetch/redhat/vex/v1"
	redhatVEXv2 "github.com/MaineK00n/vuls-data-update/pkg/fetch/redhat/vex/v2"
	rockyErrata "github.com/MaineK00n/vuls-data-update/pkg/fetch/rocky/errata"
	rockyOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/rocky/osv"
	rockyUpdateinfo "github.com/MaineK00n/vuls-data-update/pkg/fetch/rocky/updateinfo"
	"github.com/MaineK00n/vuls-data-update/pkg/fetch/rootio"
	rubygemsGHSA "github.com/MaineK00n/vuls-data-update/pkg/fetch/rubygems/ghsa"
	rubygemsGLSA "github.com/MaineK00n/vuls-data-update/pkg/fetch/rubygems/glsa"
	rubygemsOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/rubygems/osv"
	sealOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/seal/osv"
	sickCSAF "github.com/MaineK00n/vuls-data-update/pkg/fetch/sick/csaf"
	siemensCSAF "github.com/MaineK00n/vuls-data-update/pkg/fetch/siemens/csaf"
	"github.com/MaineK00n/vuls-data-update/pkg/fetch/snort"
	suseCSAF "github.com/MaineK00n/vuls-data-update/pkg/fetch/suse/csaf"
	suseCSAFVEX "github.com/MaineK00n/vuls-data-update/pkg/fetch/suse/csaf_vex"
	suseCVRF "github.com/MaineK00n/vuls-data-update/pkg/fetch/suse/cvrf"
	suseCVRFCVE "github.com/MaineK00n/vuls-data-update/pkg/fetch/suse/cvrf_cve"
	suseOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/suse/osv"
	suseOVAL "github.com/MaineK00n/vuls-data-update/pkg/fetch/suse/oval"
	swiftGHSA "github.com/MaineK00n/vuls-data-update/pkg/fetch/swift/ghsa"
	swiftOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/swift/osv"
	ubuntuCVE "github.com/MaineK00n/vuls-data-update/pkg/fetch/ubuntu/cve"
	ubuntuNotice "github.com/MaineK00n/vuls-data-update/pkg/fetch/ubuntu/notice"
	ubuntuOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/ubuntu/osv"
	ubuntuOVAL "github.com/MaineK00n/vuls-data-update/pkg/fetch/ubuntu/oval"
	ubuntuCVETracker "github.com/MaineK00n/vuls-data-update/pkg/fetch/ubuntu/tracker"
	ubuntuUSNDB "github.com/MaineK00n/vuls-data-update/pkg/fetch/ubuntu/usndb"
	ubuntuVEX "github.com/MaineK00n/vuls-data-update/pkg/fetch/ubuntu/vex"
	variotExploits "github.com/MaineK00n/vuls-data-update/pkg/fetch/variot/exploits"
	variotVulns "github.com/MaineK00n/vuls-data-update/pkg/fetch/variot/vulns"
	vscodeOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/vscode/osv"
	vulncheckKEV "github.com/MaineK00n/vuls-data-update/pkg/fetch/vulncheck/kev"
	vulncheckNISTNVD "github.com/MaineK00n/vuls-data-update/pkg/fetch/vulncheck/nist-nvd"
	vulncheckNISTNVD2 "github.com/MaineK00n/vuls-data-update/pkg/fetch/vulncheck/nist-nvd2"
	wolfiOSV "github.com/MaineK00n/vuls-data-update/pkg/fetch/wolfi/osv"
	wolfiSecDB "github.com/MaineK00n/vuls-data-update/pkg/fetch/wolfi/secdb"
	"github.com/MaineK00n/vuls-data-update/pkg/fetch/wrlinux"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
)

type base struct {
	dir   string
	retry int
}

func NewCmdFetch() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "fetch <data source>",
		Short: "Fetch data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch debian-security-tracker-salsa
			$ vuls-data-update fetch cargo-db
			$ vuls-data-update fetch nvd-feed-cve
		`),
	}

	cmd.AddCommand(
		newCmdAlmaErrata(), newCmdAlmaOSV(), newCmdAlmaOVAL(), newCmdAlmaUpdateinfo(),
		newCmdAlpineSecDB(), newCmdAlpineOSV(),
		newCmdAltOVAL(),
		newCmdAmazon(),
		newCmdAnchoreEnrichment(),
		newCmdAndroidOSV(),
		newCmdAnolisOVAL(),
		newCmdAppleSecurityReleases(),
		newCmdArch(),
		newCmdBellSoftAlpaquitaOSV(), newCmdBellSoftHardenedContainersOSV(),
		newCmdBitnamiOSV(),
		newCmdBottlerocket(),
		newCmdCargoGHSA(), newCmdCargoOSV(), newCmdCargoDB(),
		newCmdCertBundCSAF(),
		newCmdChainguardSecDB(), newCmdChainguardOSV(),
		newCmdCISACOUN7ER(), newCmdCISACSAF(), newCmdCISAKEV(),
		newCmdCiscoJSON(), newCmdCiscoCVRF(), newCmdCiscoCSAF(),
		newCmdComposerGHSA(), newCmdComposerGLSA(), newCmdComposerOSV(), newCmdComposerDB(),
		newCmdConanGLSA(),
		newCmdDebianOVAL(), newCmdDebianSecurityTrackerAPI(), newCmdDebianSecurityTrackerSalsa(), newCmdDebianOSV(),
		newCmdEchoData(), newCmdEchoOSV(),
		newCmdEndOfLifeDateAPI(), newCmdEndOfLifeDateProducts(),
		newCmdENISAEUVDDetail(), newCmdENISAEUVDList(), newCmdENISAKEV(),
		newCmdEPSS(),
		newCmdErlangGHSA(), newCmdErlangOSV(),
		newCmdExploitExploitDB(), newCmdExploitGitHub(), newCmdExploitInTheWild(), newCmdExploitExploitTrickest(),
		newCmdFedoraAPI(), newCmdFedoraUpdateinfo(),
		newCmdFortinetCSAF(), newCmdFortinetCVRF(),
		newCmdFreeBSD(),
		newCmdFreexianELTSTrackerAPI(),
		newCmdGentoo(),
		newCmdGHActionsOSV(),
		newCmdGitOSV(),
		newCmdGolangGHSA(), newCmdGolangGLSA(), newCmdGolangOSV(), newCmdGolangDB(), newCmdGolangVulnDB(),
		newCmdHaskellGHCOSV(), newCmdHaskellHackageOSV(),
		newCmdJuliaOSV(),
		newCmdJVNFeedDetailJa(), newCmdJVNFeedDetailEn(), newCmdJVNFeedProductJa(), newCmdJVNFeedProductEn(), newCmdJVNFeedRSSJa(), newCmdJVNFeedRSSEn(),
		newCmdK8sJSON(), newCmdK8sOSV(),
		newCmdLinuxKbuild(), newCmdLinuxOSV(), newCmdLinuxVulns(),
		newCmdMageiaOSV(),
		newCmdMavenGHSA(), newCmdMavenGLSA(), newCmdMavenOSV(),
		newCmdMicrosoftBulletin(), newCmdMicrosoftCVRF(), newCmdMicrosoftCSAF(), newCmdMicrosoftMSUC(), newCmdMicrosoftOfficeC2R(), newCmdMicrosoftReleaseInfo(), newCmdMicrosoftServicing(), newCmdMicrosoftAdvisory(), newCmdMicrosoftVulnerability(), newCmdMicrosoftProduct(), newCmdMicrosoftDeployment(), newCmdMicrosoftVEX(), newCmdMicrosoftWSUSSCN2(), newCmdMicrosoftAzureOVAL(),
		newCmdMinimOSOSV(), newCmdMinimOSSecDB(),
		newCmdMitreATTACK(), newCmdMitreCAPEC(), newCmdMitreCVRF(), newCmdMitreCWE(), newCmdMitreEMB3D(), newCmdMitreV4(), newCmdMitreV5(),
		newCmdMSF(),
		newCmdNCSCCSAF(),
		newCmdNetBSD(),
		newCmdNozomiNetworksCSAF(),
		newCmdNpmGHSA(), newCmdNpmGLSA(), newCmdNpmOSV(), newCmdNpmDB(),
		newCmdNucleiAPI(), newCmdNucleiRepository(),
		newCmdNugetGHSA(), newCmdNugetGLSA(), newCmdNugetOSV(),
		newCmdNVDAPICVE(), newCmdNVDAPICVEHistory(), newCmdNVDAPICPE(), newCmdNVDAPICPEMatch(), newCmdNVDFeedCVEv1(), newCmdNVDFeedCPEv1(), newCmdNVDFeedCPEMATCHv1(), newCmdNVDFeedCVEv2(), newCmdNVDFeedCPEv2(), newCmdNVDFeedCPEMATCHv2(),
		newCmdOcamlOSV(),
		newCmdOpenEulerCVRF(), newCmdOpenEulerCSAF(), newCmdOpenEulerOSV(),
		newCmdOpenSSHSecurity(),
		newCmdOpenSSLSecJSON(),
		newCmdOracleLinux(), newCmdOracleOLAM(), newCmdOracleOpenStack(), newCmdOracleVM(),
		newCmdOSSFuzzOSV(),
		newCmdOXCSAF(),
		newCmdPaloAltoList(), newCmdPaloAltoJSON(), newCmdPaloAltoCSAF(),
		newCmdPerlDB(),
		newCmdPhotonCVE(), newCmdPhotonOVAL(),
		newCmdPipGHSA(), newCmdPipGLSA(), newCmdPipOSV(), newCmdPipDB(),
		newCmdPubGHSA(), newCmdPubOSV(),
		newCmdROSV(),
		newCmdRedHatOVALRepositoryToCPE(), newCmdRedHatOVALV1(), newCmdRedHatOVALV2(), newCmdRedHatCVE(), newCmdRedHatCVRF(), newCmdRedHatCSAF(), newCmdRedHatVEXV1(), newCmdRedHatVEXV2(), newCmdRedHatOSV(), newCmdRedHatAppstreamLifecycle(), newCmdRedHatPackageManifest(),
		newCmdRockyErrata(), newCmdRockyOSV(), newCmdRockyUpdateinfo(),
		newCmdRootio(),
		newCmdRubygemsGHSA(), newCmdRubygemsGLSA(), newCmdRubygemsOSV(), newCmdRubygemsDB(),
		newCmdSealOSV(),
		newCmdSICKCSAF(),
		newCmdSiemensCSAF(),
		newCmdSnort(),
		newCmdSUSEOVAL(), newCmdSUSECVRF(), newCmdSUSECVRFCVE(), newCmdSUSECSAF(), newCmdSUSECSAFVEX(), newCmdSUSEOSV(),
		newCmdSwiftGHSA(), newCmdSwiftOSV(),
		newCmdUbuntuOVAL(), newCmdUbuntuCVETracker(), newCmdUbuntuUSNDB(), newCmdUbuntuOSV(), newCmdUbuntuVEX(), newCmdUbuntuCVE(), newCmdUbuntuNotice(),
		newCmdVARIoTExploits(), newCmdVARIoTVulns(),
		newCmdVSCodeOSV(),
		newCmdVulnCheckKEV(), newCmdVulnCheckNISTNVD(), newCmdVulnCheckNISTNVD2(),
		newCmdWolfiSecDB(), newCmdWolfiOSV(),
		newCmdWRLinux(),
	)

	return cmd
}

func newCmdAlmaErrata() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "alma", "errata"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "alma-errata",
		Short: "Fetch AlmaLinux Errata data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch alma-errata
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := almaErrata.Fetch(almaErrata.WithDir(options.dir), almaErrata.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch almalinux")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdAlmaOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "alma", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "alma-osv",
		Short: "Fetch AlmaLinux OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch alma-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := almaOSV.Fetch(almaOSV.WithDir(options.dir), almaOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch almalinux")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdAlmaOVAL() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "alma", "oval"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "alma-oval",
		Short: "Fetch AlmaLinux OVAL data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch alma-oval
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := almaOVAL.Fetch(almaOVAL.WithDir(options.dir), almaOVAL.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch almalinux")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdAlmaUpdateinfo() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "alma", "updateinfo"),
		retry:       3,
		concurrency: 5,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "alma-updateinfo",
		Short: "Fetch AlmaLinux Updateinfo data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch alma-updateinfo
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := almaUpdateinfo.Fetch(almaUpdateinfo.WithDir(options.dir), almaUpdateinfo.WithRetry(options.retry), almaUpdateinfo.WithConcurrency(options.concurrency), almaUpdateinfo.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch almalinux updateinfo")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent processes")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdAlpineSecDB() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "alpine", "secdb"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "alpine-secdb",
		Short: "Fetch Alpine Linux SecDB data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch alpine-secdb
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := alpineSecDB.Fetch(alpineSecDB.WithDir(options.dir), alpineSecDB.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch alpine linux")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdAlpineOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "alpine", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "alpine-osv",
		Short: "Fetch Alpine Linux OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch alpine-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := alpineOSV.Fetch(alpineOSV.WithDir(options.dir), alpineOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch alpine linux")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdAltOVAL() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "alt", "oval"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "alt-oval",
		Short: "Fetch ALT Linux OVAL data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch alt-oval
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := altOVAL.Fetch(altOVAL.WithDir(options.dir), altOVAL.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch alt oval")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdAmazon() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "amazon"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "amazon",
		Short: "Fetch Amazon Linux data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch amzon
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := amazon.Fetch(amazon.WithDir(options.dir), amazon.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch amazon linux")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdAnchoreEnrichment() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "anchore", "enrichment"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "anchore-enrichment",
		Short: "Fetch Anchore Enrichment data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch anchore-enrichment
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := anchoreEnrichment.Fetch(anchoreEnrichment.WithDir(options.dir), anchoreEnrichment.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch anchore enrichment")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdAndroidOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "android", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "android-osv",
		Short: "Fetch Android OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch android-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := androidOSV.Fetch(androidOSV.WithDir(options.dir), androidOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch android")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdAnolisOVAL() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "anolis", "oval"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "anolis-oval",
		Short: "Fetch Anolis OS OVAL data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch anolis-oval
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := anolisOVAL.Fetch(anolisOVAL.WithDir(options.dir), anolisOVAL.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch anolis oval")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdAppleSecurityReleases() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "apple", "security-releases"),
		retry:       3,
		concurrency: 5,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "apple-security-releases",
		Short: "Fetch Apple Security Releases data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch apple-security-releases
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := appleSecurityReleases.Fetch(appleSecurityReleases.WithDir(options.dir), appleSecurityReleases.WithRetry(options.retry), appleSecurityReleases.WithConcurrency(options.concurrency), appleSecurityReleases.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch apple security releases")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrency http request")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdArch() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "arch"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "arch",
		Short: "Fetch Arch Linux data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch arch
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := arch.Fetch(arch.WithDir(options.dir), arch.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch arch linux")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdBellSoftAlpaquitaOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "bellsoft", "alpaquita", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "bellsoft-alpaquita-osv",
		Short: "Fetch BellSoft Alpaquita OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch bellsoft-alpaquita-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := bellsoftAlpaquitaOSV.Fetch(bellsoftAlpaquitaOSV.WithDir(options.dir), bellsoftAlpaquitaOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch bellsoft alpaquita")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdBellSoftHardenedContainersOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "bellsoft", "hardened-containers", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "bellsoft-hardened-containers-osv",
		Short: "Fetch BellSoft Hardened Containers OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch bellsoft-hardened-containers-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := bellsoftHardenedContainersOSV.Fetch(bellsoftHardenedContainersOSV.WithDir(options.dir), bellsoftHardenedContainersOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch bellsoft hardened containers")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdBitnamiOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "bitnami", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "bitnami-osv",
		Short: "Fetch Bitnami OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch bitnami-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := bitnamiOSV.Fetch(bitnamiOSV.WithDir(options.dir), bitnamiOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch bitnami")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdBottlerocket() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "bottlerocket"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "bottlerocket",
		Short: "Fetch Bottlerocket data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch bottlerocket
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := bottlerocket.Fetch(bottlerocket.WithDir(options.dir), bottlerocket.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch bottlerocket")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdCargoDB() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "cargo", "db"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "cargo-db",
		Short: "Fetch Cargo DB data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch cargo-db
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			// 	if err := cargoDB.Fetch(cargoDB.WithDir(options.dir), cargoDB.WithRetry(options.retry)); err != nil {
			// 		return errors.Wrap(err, "failed to fetch cargo db")
			// 	}
			return errors.New("not yet implemented")
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdCargoGHSA() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "cargo", "ghsa"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "cargo-ghsa",
		Short: "Fetch Cargo GitHub Security Advisory data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch cargo-ghsa
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := cargoGHSA.Fetch(cargoGHSA.WithDir(options.dir), cargoGHSA.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch cargo ghsa")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdCargoOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "cargo", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "cargo-osv",
		Short: "Fetch Cargo Open Source Vulnerabilities Database data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch cargo-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := cargoOSV.Fetch(cargoOSV.WithDir(options.dir), cargoOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch cargo osv")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdCertBundCSAF() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "cert-bund", "csaf"),
		retry:       3,
		concurrency: 5,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "cert-bund-csaf",
		Short: "Fetch Cert-Bund CSAF data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch cert-bund-csaf
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := certBundCSAF.Fetch(certBundCSAF.WithDir(options.dir), certBundCSAF.WithRetry(options.retry), certBundCSAF.WithConcurrency(options.concurrency), certBundCSAF.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch cert-bund csaf")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdChainguardSecDB() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "chainguard", "secdb"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "chainguard-secdb",
		Short: "Fetch Chainguard SecDB data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch chainguard-secdb
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := chainguardSecDB.Fetch(chainguardSecDB.WithDir(options.dir), chainguardSecDB.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch chainguard secdb")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdChainguardOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "chainguard", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "chainguard-osv",
		Short: "Fetch Chainguard Open Source Vulnerabilities Database data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch chainguard-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := chainguardOSV.Fetch(chainguardOSV.WithDir(options.dir), chainguardOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch chainguard osv")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdCISACOUN7ER() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "cisa", "coun7er"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "cisa-coun7er",
		Short: "Fetch CISA COUN7ER data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch cisa-coun7er
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := cisaCOUN7ER.Fetch(cisaCOUN7ER.WithDir(options.dir), cisaCOUN7ER.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch cisa coun7er")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdCISACSAF() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "cisa", "csaf"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "cisa-csaf",
		Short: "Fetch CISA CSAF data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch cisa-csaf
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := cisaCSAF.Fetch(cisaCSAF.WithDir(options.dir), cisaCSAF.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch cisa csaf")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdCISAKEV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "cisa", "kev"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "cisa-kev",
		Short: "Fetch CISA KEV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch cisa-kev
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := cisaKEV.Fetch(cisaKEV.WithDir(options.dir), cisaKEV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch cisa kev")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdCiscoJSON() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "cisco", "json"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "cisco-json <Cisco Client Key> <Cisco Client Secret>",
		Short: "Fetch Cisco JSON data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch cisco-json client_key client_secret
		`),
		Args: cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := ciscoJSON.Fetch(args[0], args[1], ciscoJSON.WithDir(options.dir), ciscoJSON.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch cisco json")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdCiscoCVRF() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "cisco", "cvrf"),
		retry:       3,
		concurrency: 5,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "cisco-cvrf <Cisco Security Advisory ID>...",
		Short: "Fetch Cisco CVRF data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch cisco-cvrf cisco-sa-xwork-xss-KCcg7WwU cisco-sa-tms-xss-vuln-WbTcYwxG
		`),
		Args: cobra.MinimumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := ciscoCVRF.Fetch(args, ciscoCVRF.WithDir(options.dir), ciscoCVRF.WithRetry(options.retry), ciscoCVRF.WithConcurrency(options.concurrency), ciscoCVRF.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch cisco cvrf")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdCiscoCSAF() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "cisco", "csaf"),
		retry:       3,
		concurrency: 5,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "cisco-csaf <Cisco Security Advisory ID>...",
		Short: "Fetch Cisco CSAF data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch cisco-csaf cisco-sa-xwork-xss-KCcg7WwU cisco-sa-tms-xss-vuln-WbTcYwxG
		`),
		Args: cobra.MinimumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := ciscoCSAF.Fetch(args, ciscoCSAF.WithDir(options.dir), ciscoCSAF.WithRetry(options.retry), ciscoCSAF.WithConcurrency(options.concurrency), ciscoCSAF.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch cisco csaf")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdComposerDB() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "composer", "db"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "composer-db",
		Short: "Fetch Composer DB data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch composer-db
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			// 	if err := composerDB.Fetch(composerDB.WithDir(options.dir), composerDB.WithRetry(options.retry)); err != nil {
			// 		return errors.Wrap(err, "failed to fetch composer db")
			// 	}
			return errors.New("not yet implemented")
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdComposerGHSA() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "composer", "ghsa"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "composer-ghsa",
		Short: "Fetch Composer GitHub Security Advisory data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch composer-ghsa
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := composerGHSA.Fetch(composerGHSA.WithDir(options.dir), composerGHSA.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch composer ghsa")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdComposerGLSA() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "composer", "glsa"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "composer-glsa",
		Short: "Fetch Composer GitLab Security Advisory data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch composer-glsa
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := composerGLSA.Fetch(composerGLSA.WithDir(options.dir), composerGLSA.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch composer glsa")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdComposerOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "composer", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "composer-osv",
		Short: "Fetch Composer OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch composer-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := composerOSV.Fetch(composerOSV.WithDir(options.dir), composerOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch composer osv")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdConanGLSA() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "conan", "glsa"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "conan-glsa",
		Short: "Fetch Conan GitLab Security Advisory data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch conan-glsa
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := conanGLSA.Fetch(conanGLSA.WithDir(options.dir), conanGLSA.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch conan glsa")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdDebianOVAL() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "debian", "oval"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "debian-oval",
		Short: "Fetch Debian OVAL data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch debian-oval
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := debianOVAL.Fetch(debianOVAL.WithDir(options.dir), debianOVAL.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch debian oval")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdDebianSecurityTrackerAPI() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "debian", "tracker", "api"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "debian-security-tracker-api",
		Short: "Fetch Debian Security Tracker API data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch debian-security-tracker-api
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := debianSecurityTrackerAPI.Fetch(debianSecurityTrackerAPI.WithDir(options.dir), debianSecurityTrackerAPI.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch debian security tracker api")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdDebianSecurityTrackerSalsa() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "debian", "tracker", "salsa"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "debian-security-tracker-salsa",
		Short: "Fetch Debian Security Tracker Salsa repository data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch debian-security-tracker-salsa
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := debianSecurityTrackerSalsa.Fetch(debianSecurityTrackerSalsa.WithDir(options.dir), debianSecurityTrackerSalsa.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch debian security tracker salsa repository")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdDebianOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "debian", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "debian-osv",
		Short: "Fetch Debian OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch debian-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := debianOSV.Fetch(debianOSV.WithDir(options.dir), debianOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch debian osv")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdEchoData() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "echo", "data"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "echo-data",
		Short: "Fetch Echo data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch echo-data
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := echoData.Fetch(echoData.WithDir(options.dir), echoData.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch echo data")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdEchoOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "echo", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "echo-osv",
		Short: "Fetch Echo OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch echo-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := echoOSV.Fetch(echoOSV.WithDir(options.dir), echoOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch echo osv")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdEndOfLifeDateAPI() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "endoflife-date", "api"),
		retry:       3,
		concurrency: 3,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "endoflife-date-api",
		Short: "Fetch endoflife.date API data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch endoflife-date-api
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := endOfLifeDateAPI.Fetch(endOfLifeDateAPI.WithDir(options.dir), endOfLifeDateAPI.WithRetry(options.retry), endOfLifeDateAPI.WithConcurrency(options.concurrency), endOfLifeDateAPI.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch endoflife-date api")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdEndOfLifeDateProducts() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "endoflife-date", "products"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "endoflife-date-products",
		Short: "Fetch endoflife.date products data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch endoflife-date-products
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := endOfLifeDateProducts.Fetch(endOfLifeDateProducts.WithDir(options.dir), endOfLifeDateProducts.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch endoflife-date products")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdENISAEUVDDetail() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "enisa", "euvd", "detail"),
		retry:       5,
		concurrency: 2,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "enisa-euvd-detail <EUVD ID>...",
		Short: "Fetch ENISA EUVD Detail data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch enisa-euvd-detail EUVD-2025-0001
		`),
		RunE: func(cmd *cobra.Command, args []string) error {
			r := cmd.InOrStdin()
			if len(args) > 0 && args[0] != "-" {
				r = strings.NewReader(strings.Join(args, "\n"))
			}
			if err := enisaEUVDDetail.Fetch(r, enisaEUVDDetail.WithDir(options.dir), enisaEUVDDetail.WithRetry(options.retry), enisaEUVDDetail.WithConcurrency(options.concurrency), enisaEUVDDetail.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch enisa euvd detail")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdENISAEUVDList() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "enisa", "euvd", "list"),
		retry:       5,
		concurrency: 2,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "enisa-euvd-list",
		Short: "Fetch ENISA EUVD List data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch enisa-euvd-list
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := enisaEUVDList.Fetch(enisaEUVDList.WithDir(options.dir), enisaEUVDList.WithRetry(options.retry), enisaEUVDList.WithConcurrency(options.concurrency), enisaEUVDList.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch enisa euvd")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdENISAKEV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "enisa", "kev"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "enisa-kev",
		Short: "Fetch ENISA KEV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch enisa-kev
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := enisaKEV.Fetch(enisaKEV.WithDir(options.dir), enisaKEV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch enisa kev")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdEPSS() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "epss"),
		retry:       3,
		concurrency: 4,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "epss <date>...",
		Short: "Fetch EPSS data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch epss 2025-01-01
		`),
		Args: cobra.MinimumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := epss.Fetch(args, epss.WithDir(options.dir), epss.WithRetry(options.retry), epss.WithConcurrency(options.concurrency), epss.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch epss")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdErlangGHSA() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "erlang", "ghsa"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "erlang-ghsa",
		Short: "Fetch Erlang GitHub Security Advisory data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch erlang-ghsa
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := erlangGHSA.Fetch(erlangGHSA.WithDir(options.dir), erlangGHSA.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch erlang-ghsa")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdErlangOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "erlang", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "erlang-osv",
		Short: "Fetch Erlang Open Source Vulnerabilities Database data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch erlang-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := erlangOSV.Fetch(erlangOSV.WithDir(options.dir), erlangOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch erlang osv")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdExploitExploitDB() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "exploit", "exploitdb"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "exploit-exploitdb",
		Short: "Fetch Exploit ExploitDB data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch exploit-exploitdb
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := exploitExploitDB.Fetch(exploitExploitDB.WithDir(options.dir), exploitExploitDB.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch exploit exploitdb")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdExploitGitHub() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "exploit", "github"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "exploit-github",
		Short: "Fetch Exploit GitHub data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch exploit-github
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := exploitGitHub.Fetch(exploitGitHub.WithDir(options.dir), exploitGitHub.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch exploit github")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdExploitInTheWild() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "exploit", "inthewild"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "exploit-inthewild",
		Short: "Fetch Exploit InTheWild data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch exploit-inthewild
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := exploitInTheWild.Fetch(exploitInTheWild.WithDir(options.dir), exploitInTheWild.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch exploit inthewild")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdExploitExploitTrickest() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "exploit", "trickest"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "exploit-trickest",
		Short: "Fetch Exploit Trickest data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch exploit-trickest
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := exploitTrickest.Fetch(exploitTrickest.WithDir(options.dir), exploitTrickest.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch exploit trickest")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdFedoraAPI() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
		allowEmpty  bool
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "fedora", "api"),
		retry:       3,
		concurrency: 5,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "fedora-api <release>...",
		Short: "Fetch Fedora API data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch fedora-api F39
		`),
		Args: cobra.MinimumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := fedoraAPI.Fetch(args, fedoraAPI.WithDir(options.dir), fedoraAPI.WithRetry(options.retry), fedoraAPI.WithConcurrency(options.concurrency), fedoraAPI.WithWait(options.wait), fedoraAPI.WithAllowEmpty(options.allowEmpty)); err != nil {
				return errors.Wrap(err, "failed to fetch fedora api")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent processes")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")
	cmd.Flags().BoolVarP(&options.allowEmpty, "allow-empty", "", options.allowEmpty, "succeed even when nothing is written, for a run over one release of several whose results are merged")

	return cmd
}

func newCmdFedoraUpdateinfo() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "fedora", "updateinfo"),
		retry:       3,
		concurrency: 5,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "fedora-updateinfo",
		Short: "Fetch Fedora Updateinfo data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch fedora-updateinfo
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := fedoraUpdateinfo.Fetch(fedoraUpdateinfo.WithDir(options.dir), fedoraUpdateinfo.WithRetry(options.retry), fedoraUpdateinfo.WithConcurrency(options.concurrency), fedoraUpdateinfo.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch fedora updateinfo")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent processes")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdFortinetCSAF() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "fortinet", "csaf"),
		retry:       3,
		concurrency: 3,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "fortinet-csaf <Fortinet Advisory ID>[=<title>]...",
		Short: "Fetch Fortinet CSAF data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch fortinet-csaf FG-IR-25-756
			$ vuls-data-update fetch fortinet-csaf "FG-IR-25-756=Authenticated Heap Overflow in SSL-VPN bookmarks"
		`),
		Args: cobra.MinimumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := fortinetCSAF.Fetch(args, fortinetCSAF.WithDir(options.dir), fortinetCSAF.WithRetry(options.retry), fortinetCSAF.WithConcurrency(options.concurrency), fortinetCSAF.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch fortinet csaf")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdFortinetCVRF() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "fortinet", "cvrf"),
		retry:       3,
		concurrency: 4,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "fortinet-cvrf <Fortinet Advisory ID>...",
		Short: "Fetch Fortinet CVRF data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch fortinet-cvrf FG-IR-24-371
		`),
		Args: cobra.MinimumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := fortinetCVRF.Fetch(args, fortinetCVRF.WithDir(options.dir), fortinetCVRF.WithRetry(options.retry), fortinetCVRF.WithConcurrency(options.concurrency), fortinetCVRF.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch fortinet cvrf")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdFreeBSD() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "freebsd"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "freebsd",
		Short: "Fetch FreeBSD data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch freebsd
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := freebsd.Fetch(freebsd.WithDir(options.dir), freebsd.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch freebsd")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdFreexianELTSTrackerAPI() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "freexian", "elts", "tracker", "api"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "freexian-elts-tracker-api",
		Short: "Fetch Freexian ELTS Tracker API data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch freexian-elts-tracker-api
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := freexianELTSTrackerAPI.Fetch(freexianELTSTrackerAPI.WithDir(options.dir), freexianELTSTrackerAPI.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch freexian elts tracker api")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdGentoo() *cobra.Command {
	options := &base{
		dir: filepath.Join(util.CacheDir(), "fetch", "gentoo"),
	}

	cmd := &cobra.Command{
		Use:   "gentoo",
		Short: "Fetch Gentoo Linux data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch gentoo
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := gentoo.Fetch(gentoo.WithDir(options.dir), gentoo.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch gentoo")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")

	return cmd
}

func newCmdGHActionsOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "ghactions", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "ghactions-osv",
		Short: "Fetch GitHub Actions OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch ghactions-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := ghactionsOSV.Fetch(ghactionsOSV.WithDir(options.dir), ghactionsOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch ghactions osv")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdGitOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "git", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "git-osv",
		Short: "Fetch Git OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch git-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := gitOSV.Fetch(gitOSV.WithDir(options.dir), gitOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch git osv")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdGolangDB() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "golang", "db"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "golang-db",
		Short: "Fetch Golang DB data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch golang-db
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			// 	if err := golangDB.Fetch(golangDB.WithDir(options.dir), golangDB.WithRetry(options.retry)); err != nil {
			// 		return errors.Wrap(err, "failed to fetch golang db")
			// 	}
			return errors.New("not yet implemented")
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdGolangGHSA() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "golang", "ghsa"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "golang-ghsa",
		Short: "Fetch Golang GitHub Security Advisory data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch golang-ghsa
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := golangGHSA.Fetch(golangGHSA.WithDir(options.dir), golangGHSA.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch golang ghsa")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdGolangGLSA() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "golang", "glsa"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "golang-glsa",
		Short: "Fetch Golang GitLab Security Advisory data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch golang-glsa
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := golangGLSA.Fetch(golangGLSA.WithDir(options.dir), golangGLSA.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch golang glsa")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdGolangOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "golang", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "golang-osv",
		Short: "Fetch Golang OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch golang-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := golangOSV.Fetch(golangOSV.WithDir(options.dir), golangOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch golang osv")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdGolangVulnDB() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "golang", "vulndb"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "golang-vulndb",
		Short: "Fetch Golang VulnDB data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch golang-vulndb
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			// 	if err := golangVulnDB.Fetch(golangVulnDB.WithDir(options.dir), golangVulnDB.WithRetry(options.retry)); err != nil {
			// 		return errors.Wrap(err, "failed to fetch golang vulndb")
			// 	}
			return errors.New("not yet implemented")
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdHaskellGHCOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "haskell", "ghc", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "haskell-ghc-osv",
		Short: "Fetch Haskell GHC OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch haskell-ghc-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := haskellGHCOSV.Fetch(haskellGHCOSV.WithDir(options.dir), haskellGHCOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch haskell ghc osv")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdHaskellHackageOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "haskell", "hackage", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "haskell-hackage-osv",
		Short: "Fetch Haskell Hackage OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch haskell-hackage-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := haskellHackageOSV.Fetch(haskellHackageOSV.WithDir(options.dir), haskellHackageOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch haskell hackage osv")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdJuliaOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "julia", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "julia-osv",
		Short: "Fetch Julia OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch julia-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := juliaOSV.Fetch(juliaOSV.WithDir(options.dir), juliaOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch julia osv")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdJVNFeedDetailJa() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "jvn", "feed", "detail", "ja"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "jvn-feed-detail-ja",
		Short: "Fetch jvn feed detail (Japanese) data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch jvn-feed-detail-ja
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := jvnFeedDetail.Fetch(jvnFeedDetail.WithLang("ja"), jvnFeedDetail.WithDir(options.dir), jvnFeedDetail.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch jvn feed detail (ja)")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdJVNFeedDetailEn() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "jvn", "feed", "detail", "en"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "jvn-feed-detail-en",
		Short: "Fetch jvn feed detail (English) data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch jvn-feed-detail-en
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := jvnFeedDetail.Fetch(jvnFeedDetail.WithLang("en"), jvnFeedDetail.WithDir(options.dir), jvnFeedDetail.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch jvn feed detail (en)")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdJVNFeedProductJa() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "jvn", "feed", "product", "ja"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "jvn-feed-product-ja",
		Short: "Fetch jvn feed product (Japanese) data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch jvn-feed-product-ja
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := jvnFeedProduct.Fetch(jvnFeedProduct.WithLang("ja"), jvnFeedProduct.WithDir(options.dir), jvnFeedProduct.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch jvn feed product (ja)")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdJVNFeedProductEn() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "jvn", "feed", "product", "en"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "jvn-feed-product-en",
		Short: "Fetch jvn feed product (English) data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch jvn-feed-product-en
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := jvnFeedProduct.Fetch(jvnFeedProduct.WithLang("en"), jvnFeedProduct.WithDir(options.dir), jvnFeedProduct.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch jvn feed product (en)")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdJVNFeedRSSJa() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "jvn", "feed", "rss", "ja"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "jvn-feed-rss-ja",
		Short: "Fetch jvn feed rss (Japanese) data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch jvn-feed-rss-ja
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := jvnFeedRSS.Fetch(jvnFeedRSS.WithLang("ja"), jvnFeedRSS.WithDir(options.dir), jvnFeedRSS.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch jvn feed rss (ja)")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdJVNFeedRSSEn() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "jvn", "feed", "rss", "en"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "jvn-feed-rss-en",
		Short: "Fetch jvn feed rss (English) data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch jvn-feed-rss-en
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := jvnFeedRSS.Fetch(jvnFeedRSS.WithLang("en"), jvnFeedRSS.WithDir(options.dir), jvnFeedRSS.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch jvn feed rss (en)")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdK8sJSON() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "k8s", "json"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "k8s-json",
		Short: "Fetch Kubernetes JSON data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch k8s-json
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := k8sJSON.Fetch(k8sJSON.WithDir(options.dir), k8sJSON.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch k8s json")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdK8sOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "k8s", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "k8s-osv",
		Short: "Fetch Kubernetes OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch k8s-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := k8sOSV.Fetch(k8sOSV.WithDir(options.dir), k8sOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch k8s osv")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdLinuxKbuild() *cobra.Command {
	options := &struct {
		base
		concurrency int
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "linux", "kbuild"),
		retry:       3,
		concurrency: 4,
	}

	cmd := &cobra.Command{
		Use:   "linux-kbuild",
		Short: "Fetch Linux Kernel Kbuild data source",
		Long: heredoc.Doc(`
			Fetch the Kbuild files of the latest release of every kernel branch from 2.6.0 on,
			found in the listings of cdn.kernel.org and in releases.json.
		`),
		Example: heredoc.Doc(`
			$ vuls-data-update fetch linux-kbuild
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := linuxKbuild.Fetch(linuxKbuild.WithDir(options.dir), linuxKbuild.WithRetry(options.retry), linuxKbuild.WithConcurrency(options.concurrency)); err != nil {
				return errors.Wrap(err, "failed to fetch linux kbuild")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of tarballs fetched at once")

	return cmd
}

func newCmdLinuxOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "linux", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "linux-osv",
		Short: "Fetch Linux OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch linux-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := linuxOSV.Fetch(linuxOSV.WithDir(options.dir), linuxOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch linux osv")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdLinuxVulns() *cobra.Command {
	options := &base{
		dir: filepath.Join(util.CacheDir(), "fetch", "linux", "vulns"),
	}

	cmd := &cobra.Command{
		Use:   "linux-vulns",
		Short: "Fetch Linux Kernel CNA vulns repository data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch linux-vulns
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := linuxVulns.Fetch(linuxVulns.WithDir(options.dir)); err != nil {
				return errors.Wrap(err, "failed to fetch linux vulns")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")

	return cmd
}

func newCmdMageiaOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "mageia", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "mageia-osv",
		Short: "Fetch Mageia Open Source Vulnerabilities Database data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch mageia-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := mageiaOSV.Fetch(mageiaOSV.WithDir(options.dir), mageiaOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch mageia osv")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdMavenGHSA() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "maven", "ghsa"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "maven-ghsa",
		Short: "Fetch Maven GitHub Security Advisory data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch maven-ghsa
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := mavenGHSA.Fetch(mavenGHSA.WithDir(options.dir), mavenGHSA.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch maven ghsa")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdMavenGLSA() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "maven", "glsa"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "maven-glsa",
		Short: "Fetch GitLab Security Advisory data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch maven-glsa
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := mavenGLSA.Fetch(mavenGLSA.WithDir(options.dir), mavenGLSA.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch maven glsa")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdMavenOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "maven", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "maven-osv",
		Short: "Fetch Maven OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch maven-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := mavenOSV.Fetch(mavenOSV.WithDir(options.dir), mavenOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch maven osv")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdMicrosoftBulletin() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "microsoft", "bulletin"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "microsoft-bulletin",
		Short: "Fetch Microsoft Bulletin data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch microsoft-bulletin
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := microsoftBulletin.Fetch(microsoftBulletin.WithDir(options.dir), microsoftBulletin.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch microsoft bulletin")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdMicrosoftCVRF() *cobra.Command {
	options := &struct {
		base
		supplementMonths int
	}{
		dir:              filepath.Join(util.CacheDir(), "fetch", "microsoft", "cvrf"),
		retry:            3,
		supplementMonths: 3,
	}

	cmd := &cobra.Command{
		Use:   "microsoft-cvrf",
		Short: "Fetch Microsoft CVRF data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch microsoft-cvrf
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := microsoftCVRF.Fetch(microsoftCVRF.WithDir(options.dir), microsoftCVRF.WithRetry(options.retry), microsoftCVRF.WithSupplementMonths(options.supplementMonths)); err != nil {
				return errors.Wrap(err, "failed to fetch microsoft cvrf")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.supplementMonths, "supplement-months", "", options.supplementMonths, "recover this many recent months by fetching their CVRF document URL directly when they are missing from the index (0 to disable)")

	return cmd
}

func newCmdMicrosoftCSAF() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "microsoft", "csaf"),
		retry:       10,
		concurrency: 5,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "microsoft-csaf",
		Short: "Fetch Microsoft CSAF data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch microsoft-csaf
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := microsoftCSAF.Fetch(microsoftCSAF.WithDir(options.dir), microsoftCSAF.WithRetry(options.retry), microsoftCSAF.WithConcurrency(options.concurrency), microsoftCSAF.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch microsoft csaf")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdMicrosoftMSUC() *cobra.Command {
	options := &struct {
		base
		concurrency   int
		wait          time.Duration
		searchRetry   int
		searchWaitMin time.Duration
		searchWaitMax time.Duration
	}{
		dir:           filepath.Join(util.CacheDir(), "fetch", "microsoft", "msuc"),
		retry:         3,
		concurrency:   5,
		wait:          1 * time.Second,
		searchRetry:   6,
		searchWaitMin: 30 * time.Second,
		searchWaitMax: 16 * time.Minute,
	}

	cmd := &cobra.Command{
		Use:   "microsoft-msuc <KBID>...",
		Short: "Fetch Microsoft Software Update Catalog data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch microsoft-msuc "KB5019311", "KB5017389", "KB5018427", "KB5019509", "KB5018496", "KB5019980", "KB5020044", "KB5021255", "KB5022303", "KB5022360", "KB5022845"
		`),
		Args: cobra.MinimumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := microsoftMSUC.Fetch(args, microsoftMSUC.WithDir(options.dir), microsoftMSUC.WithRetry(options.retry), microsoftMSUC.WithConcurrency(options.concurrency), microsoftMSUC.WithWait(options.wait), microsoftMSUC.WithSearchRetry(options.searchRetry), microsoftMSUC.WithSearchWaitMin(options.searchWaitMin), microsoftMSUC.WithSearchWaitMax(options.searchWaitMax)); err != nil {
				return errors.Wrap(err, "failed to fetch microsoft msuc")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")
	cmd.Flags().IntVarP(&options.searchRetry, "search-retry", "", options.searchRetry, "number of pauses before an unanswered search is asked again, after which the fetch fails")
	cmd.Flags().DurationVarP(&options.searchWaitMin, "search-wait-min", "", options.searchWaitMin, "first pause before an unanswered search is asked again, doubled for each later pause")
	cmd.Flags().DurationVarP(&options.searchWaitMax, "search-wait-max", "", options.searchWaitMax, "longest pause before an unanswered search is asked again")

	return cmd
}

func newCmdMicrosoftReleaseInfo() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		base: base{
			dir:   filepath.Join(util.CacheDir(), "fetch", "microsoft", "releaseinfo"),
			retry: 3,
		},
		concurrency: 1,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "microsoft-releaseinfo",
		Short: "Fetch Microsoft Windows Release Information data source",
		Long: heredoc.Doc(`
			Fetch the Windows 10, Windows 11 and Windows Server release-information
			pages as HTML into <dir>/origin, and the tables they carry into <dir>/raw.

			Each page lists, per release, every monthly update it has shipped: the OS
			build, the availability date, the release-cadence letter and the KB. The
			Update Catalog drops an update outright once Microsoft expires it and
			wsusscn2.cab drops it too; these tables keep it.

			The tables are stored as served -- the label each sits under, its column
			names and its cells, with the link every cell carries -- and are not read
			apart here. Which column means what varies between a release history and a
			hotpatch calendar, and the set is not fixed, so reading them belongs in
			extract where a change is handled by rerunning against origin/.
		`),
		Example: heredoc.Doc(`
			$ vuls-data-update fetch microsoft-releaseinfo
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := microsoftReleaseInfo.Fetch(microsoftReleaseInfo.WithDir(options.dir), microsoftReleaseInfo.WithRetry(options.retry), microsoftReleaseInfo.WithConcurrency(options.concurrency), microsoftReleaseInfo.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch microsoft releaseinfo")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdMicrosoftServicing() *cobra.Command {
	options := &struct {
		base
		retryWaitMin time.Duration
		retryWaitMax time.Duration
		concurrency  int
		wait         time.Duration
		allowEmpty   bool
	}{
		dir:          filepath.Join(util.CacheDir(), "fetch", "microsoft", "servicing"),
		retry:        10,
		retryWaitMin: 1 * time.Second,
		retryWaitMax: 5 * time.Minute,
		concurrency:  2,
		wait:         1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "microsoft-servicing <KBID>...",
		Short: "Fetch Microsoft Servicing Article data source",
		Long: heredoc.Doc(`
			Fetch Microsoft servicing articles as HTML into <dir>/origin, and what each
			one states about itself into <dir>/raw.

			A servicing article outlives the update it describes. Once Microsoft expires
			an update the Update Catalog stops serving it and wsusscn2.cab drops it, but
			the article stays, and every article in a series carries a sidebar listing the
			whole series — expired updates included. That sidebar is the only remaining
			record of which updates a series had.

			Each KB is resolved through support.microsoft.com/help/<KB> to discover its
			series, those articles are retrieved and their sidebars read, and every
			article a sidebar names is then retrieved too: the sidebar can be pruned the
			way the Catalog's replaces list was, so each article is kept as its own
			record.

			Sidebars are read only on the articles asked for. One repeated on every
			article of a series has nothing further to add, and following it beyond that
			leaves the series -- a Windows Server 2008 sidebar links into Windows 8.1.

			Which articles form a series is the directory they sit in, so the sidebar
			itself is not stored.

			raw/ holds one file per stored article, at the path its origin/ counterpart
			has. The heading and the canonical link are read out of the page, and on a
			.NET Framework article the list of individual updates, which stops the run
			where it is not read whole; the rest of the prose stays in origin/ for a
			later pass.
		`),
		Example: heredoc.Doc(`
			$ vuls-data-update fetch microsoft-servicing KB5101004 KB5066835
		`),
		Args: cobra.MinimumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := microsoftServicing.Fetch(args, microsoftServicing.WithDir(options.dir), microsoftServicing.WithRetry(options.retry), microsoftServicing.WithRetryWaitMin(options.retryWaitMin), microsoftServicing.WithRetryWaitMax(options.retryWaitMax), microsoftServicing.WithConcurrency(options.concurrency), microsoftServicing.WithWait(options.wait), microsoftServicing.WithAllowEmpty(options.allowEmpty)); err != nil {
				return errors.Wrap(err, "failed to fetch microsoft servicing")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().DurationVarP(&options.retryWaitMin, "retry-wait-min", "", options.retryWaitMin, "number of minimum time to retry wait")
	cmd.Flags().DurationVarP(&options.retryWaitMax, "retry-wait-max", "", options.retryWaitMax, "number of maximum time to retry wait")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")
	cmd.Flags().BoolVarP(&options.allowEmpty, "allow-empty", "", options.allowEmpty, "succeed even when nothing is written, for a run over one shard of several KB lists whose results are merged")

	return cmd
}

func newCmdMicrosoftAdvisory() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "microsoft", "advisory"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "microsoft-advisory",
		Short: "Fetch Microsoft Advisory data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch microsoft-advisory
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := microsoftAdvisory.Fetch(microsoftAdvisory.WithDir(options.dir), microsoftAdvisory.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch microsoft advisory")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdMicrosoftVulnerability() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "microsoft", "vulnerability"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "microsoft-vulnerability",
		Short: "Fetch Microsoft Vulnerability data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch microsoft-vulnerability
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := microsoftVulnerability.Fetch(microsoftVulnerability.WithDir(options.dir), microsoftVulnerability.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch microsoft vulnerability")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdMicrosoftProduct() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "microsoft", "product"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "microsoft-product",
		Short: "Fetch Microsoft Product data source",
		Example: heredoc.Doc(`
				$ vuls-data-update fetch microsoft-product
			`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := microsoftProduct.Fetch(microsoftProduct.WithDir(options.dir), microsoftProduct.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch microsoft product")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdMicrosoftOfficeC2R() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "microsoft", "office-c2r"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "microsoft-office-c2r",
		Short: "Fetch Microsoft Office Click-to-Run (Microsoft 365 Apps) security updates release notes data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch microsoft-office-c2r
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := microsoftOfficeC2R.Fetch(microsoftOfficeC2R.WithDir(options.dir), microsoftOfficeC2R.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch microsoft office c2r")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdMicrosoftDeployment() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "microsoft", "deployment"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "microsoft-deployment",
		Short: "Fetch Microsoft Deployment data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch microsoft-deployment
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := microsoftDeployment.Fetch(microsoftDeployment.WithDir(options.dir), microsoftDeployment.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch microsoft deployment")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdMicrosoftVEX() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "microsoft", "vex"),
		retry:       10,
		concurrency: 5,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "microsoft-vex",
		Short: "Fetch Microsoft CSAF VEX data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch microsoft-vex
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := microsoftVEX.Fetch(microsoftVEX.WithDir(options.dir), microsoftVEX.WithRetry(options.retry), microsoftVEX.WithConcurrency(options.concurrency), microsoftVEX.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch microsoft vex")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdMicrosoftWSUSSCN2() *cobra.Command {
	options := &struct {
		base
		concurrency int
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "microsoft", "wsusscn2"),
		retry:       3,
		concurrency: 2,
	}

	cmd := &cobra.Command{
		Use:   "microsoft-wsusscn2",
		Short: "Fetch Microsoft WSUSSCN2 data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch microsoft-wsusscn2
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := microsoftWSUSSCN2.Fetch(microsoftWSUSSCN2.WithDir(options.dir), microsoftWSUSSCN2.WithRetry(options.retry), microsoftWSUSSCN2.WithConcurrency(options.concurrency)); err != nil {
				return errors.Wrap(err, "failed to fetch microsoft wsusscn2")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent cabextract processes")

	return cmd
}

func newCmdMicrosoftAzureOVAL() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "microsoft", "azure", "oval"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "microsoft-azure-oval",
		Short: "Fetch Microsoft Azure Linux OVAL data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch microsoft-azure-oval
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := microsoftAzureOVAL.Fetch(microsoftAzureOVAL.WithDir(options.dir), microsoftAzureOVAL.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch microsoft azure oval")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdMinimOSOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "minimos", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "minimos-osv",
		Short: "Fetch MinimOS OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch minimos-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := minimOSOSV.Fetch(minimOSOSV.WithDir(options.dir), minimOSOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch minimos osv")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdMinimOSSecDB() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "minimos", "secdb"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "minimos-secdb",
		Short: "Fetch MinimOS SecDB data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch minimos-secdb
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := minimOSSecDB.Fetch(minimOSSecDB.WithDir(options.dir), minimOSSecDB.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch minimos secdb")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdMitreATTACK() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "mitre", "attack"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "mitre-attack",
		Short: "Fetch MITRE ATT&CK data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch mitre-attack
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := mitreATTACK.Fetch(mitreATTACK.WithDir(options.dir), mitreATTACK.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch mitre attack")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdMitreCAPEC() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "mitre", "capec"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "mitre-capec",
		Short: "Fetch MITRE CAPEC data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch mitre-capec
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := mitreCAPEC.Fetch(mitreCAPEC.WithDir(options.dir), mitreCAPEC.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch mitre capec")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdMitreCVRF() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "mitre", "cve", "cvrf"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "mitre-cve-cvrf",
		Short: "Fetch MITRE CVE CVRF data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch mitre-cve-cvrf
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := mitreCVRF.Fetch(mitreCVRF.WithDir(options.dir), mitreCVRF.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch mitre cve cvrf")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdMitreCWE() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "mitre", "cwe"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "mitre-cwe",
		Short: "Fetch MITRE CWE data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch mitre-cwe
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := mitreCWE.Fetch(mitreCWE.WithDir(options.dir), mitreCWE.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch mitre cwe")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdMitreEMB3D() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "mitre", "emb3d"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "mitre-emb3d",
		Short: "Fetch MITRE EMB3D data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch mitre-emb3d
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := mitreEMB3D.Fetch(mitreEMB3D.WithDir(options.dir), mitreEMB3D.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch emb3d")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdMitreV4() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "mitre", "cve", "v4"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "mitre-cve-v4",
		Short: "Fetch MITRE CVE V4 data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch mitre-cve-v4
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := mitreV4.Fetch(mitreV4.WithDir(options.dir), mitreV4.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch mitre cve v4")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdMitreV5() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "mitre", "cve", "v5"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "mitre-cve-v5",
		Short: "Fetch MITRE CVE V5 data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch mitre-cve-v5
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := mitreV5.Fetch(mitreV5.WithDir(options.dir), mitreV5.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch mitre cve v5")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdMSF() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "msf"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "msf",
		Short: "Fetch Metasploit Framework data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch msf
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := msf.Fetch(msf.WithDir(options.dir), msf.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch msf")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdNCSCCSAF() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "ncsc", "csaf"),
		retry:       3,
		concurrency: 3,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "ncsc-csaf",
		Short: "Fetch Netherlands Cyber Security Center CSAF data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch ncsc-csaf
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := ncscCSAF.Fetch(ncscCSAF.WithDir(options.dir), ncscCSAF.WithRetry(options.retry), ncscCSAF.WithConcurrency(options.concurrency), ncscCSAF.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch ncsc csaf")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdNetBSD() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "netbsd"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "netbsd",
		Short: "Fetch NetBSD data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch netbsd
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := netbsd.Fetch(netbsd.WithDir(options.dir), netbsd.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch netbsd")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdNozomiNetworksCSAF() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "nozominetworks", "csaf"),
		retry:       3,
		concurrency: 3,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "nozominetworks-csaf",
		Short: "Fetch Nozomi Networks CSAF data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch nozominetworks-csaf
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := nozominetworksCSAF.Fetch(nozominetworksCSAF.WithDir(options.dir), nozominetworksCSAF.WithRetry(options.retry), nozominetworksCSAF.WithConcurrency(options.concurrency), nozominetworksCSAF.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch nozomi networks csaf")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdNpmDB() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "npm", "db"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "npm-db",
		Short: "Fetch NPM DB data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch npm-db
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			// 	if err := npmDB.Fetch(npmDB.WithDir(options.dir), npmDB.WithRetry(options.retry)); err != nil {
			// 		return errors.Wrap(err, "failed to fetch npm db")
			// 	}
			return errors.New("not yet implemented")
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdNpmGHSA() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "npm", "ghsa"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "npm-ghsa",
		Short: "Fetch NPM GitHub Security Advisory data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch npm-ghsa
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := npmGHSA.Fetch(npmGHSA.WithDir(options.dir), npmGHSA.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch npm ghsa")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdNpmGLSA() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "npm", "glsa"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "npm-glsa",
		Short: "Fetch NPM GitLab Security Advisory data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch npm-glsa
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := npmGLSA.Fetch(npmGLSA.WithDir(options.dir), npmGLSA.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch npm glsa")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdNpmOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "npm", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "npm-osv",
		Short: "Fetch NPM OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch npm-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := npmOSV.Fetch(npmOSV.WithDir(options.dir), npmOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch npm osv")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdNucleiAPI() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "nuclei", "api"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "nuclei-api <api-key>",
		Short: "Fetch Nuclei Templates API data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch nuclei-api key12345
		`),
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := nucleiAPI.Fetch(args[0], nucleiAPI.WithDir(options.dir), nucleiAPI.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch nuclei api")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdNucleiRepository() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "nuclei", "repository"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "nuclei-repository",
		Short: "Fetch Nuclei Templates GitHub Repository data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch nuclei-repository
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := nucleiRepository.Fetch(nucleiRepository.WithDir(options.dir), nucleiRepository.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch nuclei repository")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdNugetGHSA() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "nuget", "ghsa"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "nuget-ghsa",
		Short: "Fetch Nuget GitHub Security Advisory data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch nuget-ghsa
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := nugetGHSA.Fetch(nugetGHSA.WithDir(options.dir), nugetGHSA.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch nuget ghsa")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdNugetGLSA() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "nuget", "glsa"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "nuget-glsa",
		Short: "Fetch Nuget GitLab Security Advisory data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch nuget-glsa
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := nugetGLSA.Fetch(nugetGLSA.WithDir(options.dir), nugetGLSA.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch nuget glsa")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdNugetOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "nuget", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "nuget-osv",
		Short: "Fetch Nuget OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch nuget-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := nugetOSV.Fetch(nugetOSV.WithDir(options.dir), nugetOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch nuget osv")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdNVDAPICVE() *cobra.Command {
	options := &struct {
		base
		retryWaitMin     time.Duration
		retryWaitMax     time.Duration
		concurrency      int
		wait             time.Duration
		lastModStartDate time.Time
		lastModEndDate   time.Time
		apiKey           string
	}{
		dir:              filepath.Join(util.CacheDir(), "fetch", "nvd", "api", "cve"),
		retry:            20,
		retryWaitMin:     6 * time.Second,
		retryWaitMax:     30 * time.Second,
		concurrency:      1,
		wait:             6 * time.Second,
		lastModStartDate: time.Date(1, time.January, 1, 0, 0, 0, 0, time.UTC),
		lastModEndDate:   time.Date(1, time.January, 1, 0, 0, 0, 0, time.UTC),
	}

	cmd := &cobra.Command{
		Use:   "nvd-api-cve",
		Short: "Fetch NVD API CVE data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch nvd-api-cve
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := nvdAPICVE.Fetch(
				nvdAPICVE.WithDir(options.dir),
				nvdAPICVE.WithRetry(options.retry), nvdAPICVE.WithRetryWaitMin(options.retryWaitMin), nvdAPICVE.WithRetryWaitMax(options.retryWaitMax),
				nvdAPICVE.WithConcurrency(options.concurrency), nvdAPICVE.WithWait(options.wait),
				nvdAPICVE.WithLastModStartDate(func() *time.Time {
					if options.lastModStartDate.IsZero() {
						return nil
					}
					return &options.lastModStartDate
				}()),
				nvdAPICVE.WithLastModEndDate(func() *time.Time {
					if options.lastModEndDate.IsZero() {
						return nil
					}
					return &options.lastModEndDate
				}()),
				nvdAPICVE.WithAPIKey(options.apiKey),
			); err != nil {
				return errors.Wrap(err, "failed to fetch nvd api cve")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().DurationVarP(&options.retryWaitMin, "retry-wait-min", "", options.retryWaitMin, "number of minimum time to retry wait")
	cmd.Flags().DurationVarP(&options.retryWaitMax, "retry-wait-max", "", options.retryWaitMax, "number of maximum time to retry wait")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent API requests")
	// Rate limit without API key: 5 requests in a rolling 30 second window, and
	// with API key: 50 requests in a rolling 30 second window.
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "sleep duration between consecutive requests")
	cmd.Flags().TimeVarP(&options.lastModStartDate, "last-mod-start-date", "", options.lastModStartDate, []string{time.DateOnly, time.DateTime, time.RFC3339, "2006-01-02T15:04:05.000-07:00"}, "return only the CVEs that were last modified during the specified period")
	cmd.Flags().TimeVarP(&options.lastModEndDate, "last-mod-end-date", "", options.lastModEndDate, []string{time.DateOnly, time.DateTime, time.RFC3339, "2006-01-02T15:04:05.000-07:00"}, "return only the CVEs that were last modified during the specified period")
	cmd.Flags().StringVarP(&options.apiKey, "api-key", "", options.apiKey, "API Key to increase rate limit")

	return cmd
}

func newCmdNVDAPICVEHistory() *cobra.Command {
	options := &struct {
		base
		retryWaitMin    time.Duration
		retryWaitMax    time.Duration
		concurrency     int
		wait            time.Duration
		changeStartDate time.Time
		changeEndDate   time.Time
		apiKey          string
	}{
		dir:             filepath.Join(util.CacheDir(), "fetch", "nvd", "api", "cvehistory"),
		retry:           20,
		retryWaitMin:    6 * time.Second,
		retryWaitMax:    30 * time.Second,
		concurrency:     1,
		wait:            6 * time.Second,
		changeStartDate: time.Date(1, time.January, 1, 0, 0, 0, 0, time.UTC),
		changeEndDate:   time.Date(1, time.January, 1, 0, 0, 0, 0, time.UTC),
	}

	cmd := &cobra.Command{
		Use:   "nvd-api-cvehistory",
		Short: "Fetch NVD API CVE Change History data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch nvd-api-cvehistory
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := nvdAPICVEHistory.Fetch(
				nvdAPICVEHistory.WithDir(options.dir),
				nvdAPICVEHistory.WithRetry(options.retry), nvdAPICVEHistory.WithRetryWaitMin(options.retryWaitMin), nvdAPICVEHistory.WithRetryWaitMax(options.retryWaitMax),
				nvdAPICVEHistory.WithConcurrency(options.concurrency), nvdAPICVEHistory.WithWait(options.wait),
				nvdAPICVEHistory.WithChangeStartDate(func() *time.Time {
					if options.changeStartDate.IsZero() {
						return nil
					}
					return &options.changeStartDate
				}()),
				nvdAPICVEHistory.WithChangeEndDate(func() *time.Time {
					if options.changeEndDate.IsZero() {
						return nil
					}
					return &options.changeEndDate
				}()),
				nvdAPICVEHistory.WithAPIKey(options.apiKey),
			); err != nil {
				return errors.Wrap(err, "failed to fetch nvd api cvehistory")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().DurationVarP(&options.retryWaitMin, "retry-wait-min", "", options.retryWaitMin, "number of minimum time to retry wait")
	cmd.Flags().DurationVarP(&options.retryWaitMax, "retry-wait-max", "", options.retryWaitMax, "number of maximum time to retry wait")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent API requests")
	// Rate limit without API key: 5 requests in a rolling 30 second window, and
	// with API key: 50 requests in a rolling 30 second window.
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "sleep duration between consecutive requests")
	cmd.Flags().TimeVarP(&options.changeStartDate, "change-start-date", "", options.changeStartDate, []string{time.DateOnly, time.DateTime, time.RFC3339, "2006-01-02T15:04:05.000-07:00"}, "return only the CVE change events that occurred during the specified period")
	cmd.Flags().TimeVarP(&options.changeEndDate, "change-end-date", "", options.changeEndDate, []string{time.DateOnly, time.DateTime, time.RFC3339, "2006-01-02T15:04:05.000-07:00"}, "return only the CVE change events that occurred during the specified period")
	cmd.Flags().StringVarP(&options.apiKey, "api-key", "", options.apiKey, "API Key to increase rate limit")

	return cmd
}

func newCmdNVDAPICPE() *cobra.Command {
	options := &struct {
		base
		retryWaitMin     time.Duration
		retryWaitMax     time.Duration
		concurrency      int
		wait             time.Duration
		lastModStartDate time.Time
		lastModEndDate   time.Time
		apiKey           string
	}{
		dir:              filepath.Join(util.CacheDir(), "fetch", "nvd", "api", "cpe"),
		retry:            20,
		retryWaitMin:     6 * time.Second,
		retryWaitMax:     30 * time.Second,
		concurrency:      1,
		wait:             6 * time.Second,
		lastModStartDate: time.Date(1, time.January, 1, 0, 0, 0, 0, time.UTC),
		lastModEndDate:   time.Date(1, time.January, 1, 0, 0, 0, 0, time.UTC),
	}

	cmd := &cobra.Command{
		Use:   "nvd-api-cpe",
		Short: "Fetch NVD API CPE data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch nvd-api-cpe
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := nvdAPICPE.Fetch(
				nvdAPICPE.WithDir(options.dir),
				nvdAPICPE.WithRetry(options.retry), nvdAPICPE.WithRetryWaitMin(options.retryWaitMin), nvdAPICPE.WithRetryWaitMax(options.retryWaitMax),
				nvdAPICPE.WithConcurrency(options.concurrency), nvdAPICPE.WithWait(options.wait),
				nvdAPICPE.WithLastModStartDate(func() *time.Time {
					if options.lastModStartDate.IsZero() {
						return nil
					}
					return &options.lastModStartDate
				}()),
				nvdAPICPE.WithLastModEndDate(func() *time.Time {
					if options.lastModEndDate.IsZero() {
						return nil
					}
					return &options.lastModEndDate
				}()),
				nvdAPICPE.WithAPIKey(options.apiKey),
			); err != nil {
				return errors.Wrap(err, "failed to fetch nvd api cpe")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().DurationVarP(&options.retryWaitMin, "retry-wait-min", "", options.retryWaitMin, "number of minimum time to retry wait")
	cmd.Flags().DurationVarP(&options.retryWaitMax, "retry-wait-max", "", options.retryWaitMax, "number of maximum time to retry wait")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent API requests")
	// Rate limit without API key: 5 requests in a rolling 30 second window, and
	// with API key: 50 requests in a rolling 30 second window.
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "sleep duration between consecutive requests")
	cmd.Flags().TimeVarP(&options.lastModStartDate, "last-mod-start-date", "", options.lastModStartDate, []string{time.DateOnly, time.DateTime, time.RFC3339, "2006-01-02T15:04:05.000-07:00"}, "return only the CVEs that were last modified during the specified period")
	cmd.Flags().TimeVarP(&options.lastModEndDate, "last-mod-end-date", "", options.lastModEndDate, []string{time.DateOnly, time.DateTime, time.RFC3339, "2006-01-02T15:04:05.000-07:00"}, "return only the CVEs that were last modified during the specified period")
	cmd.Flags().StringVarP(&options.apiKey, "api-key", "", options.apiKey, "API Key to increase rate limit")

	return cmd
}

func newCmdNVDAPICPEMatch() *cobra.Command {
	options := &struct {
		base
		retryWaitMin     time.Duration
		retryWaitMax     time.Duration
		concurrency      int
		wait             time.Duration
		lastModStartDate time.Time
		lastModEndDate   time.Time
		apiKey           string
	}{
		dir:              filepath.Join(util.CacheDir(), "fetch", "nvd", "api", "cpematch"),
		retry:            20,
		retryWaitMin:     6 * time.Second,
		retryWaitMax:     30 * time.Second,
		concurrency:      1,
		wait:             6 * time.Second,
		lastModStartDate: time.Date(1, time.January, 1, 0, 0, 0, 0, time.UTC),
		lastModEndDate:   time.Date(1, time.January, 1, 0, 0, 0, 0, time.UTC),
	}

	cmd := &cobra.Command{
		Use:   "nvd-api-cpematch",
		Short: "Fetch NVD API CPE Match data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch nvd-api-cpematch
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := nvdAPICPEMatch.Fetch(
				nvdAPICPEMatch.WithDir(options.dir),
				nvdAPICPEMatch.WithRetry(options.retry), nvdAPICPEMatch.WithRetryWaitMin(options.retryWaitMin), nvdAPICPEMatch.WithRetryWaitMax(options.retryWaitMax),
				nvdAPICPEMatch.WithConcurrency(options.concurrency), nvdAPICPEMatch.WithWait(options.wait),
				nvdAPICPEMatch.WithLastModStartDate(func() *time.Time {
					if options.lastModStartDate.IsZero() {
						return nil
					}
					return &options.lastModStartDate
				}()),
				nvdAPICPEMatch.WithLastModEndDate(func() *time.Time {
					if options.lastModEndDate.IsZero() {
						return nil
					}
					return &options.lastModEndDate
				}()),
				nvdAPICPEMatch.WithAPIKey(options.apiKey),
			); err != nil {
				return errors.Wrap(err, "failed to fetch nvd api cpematch")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().DurationVarP(&options.retryWaitMin, "retry-wait-min", "", options.retryWaitMin, "number of minimum time to retry wait")
	cmd.Flags().DurationVarP(&options.retryWaitMax, "retry-wait-max", "", options.retryWaitMax, "number of maximum time to retry wait")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent API requests")
	// Rate limit without API key: 5 requests in a rolling 30 second window, and
	// with API key: 50 requests in a rolling 30 second window.
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "sleep duration between consecutive requests")
	cmd.Flags().TimeVarP(&options.lastModStartDate, "last-mod-start-date", "", options.lastModStartDate, []string{time.DateOnly, time.DateTime, time.RFC3339, "2006-01-02T15:04:05.000-07:00"}, "return only the CVEs that were last modified during the specified period")
	cmd.Flags().TimeVarP(&options.lastModEndDate, "last-mod-end-date", "", options.lastModEndDate, []string{time.DateOnly, time.DateTime, time.RFC3339, "2006-01-02T15:04:05.000-07:00"}, "return only the CVEs that were last modified during the specified period")
	cmd.Flags().StringVarP(&options.apiKey, "api-key", "", options.apiKey, "API Key to increase rate limit")

	return cmd
}

func newCmdNVDFeedCVEv1() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "nvd", "feed", "cve", "v1"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "nvd-feed-cve-v1",
		Short: "Fetch NVD CVE Feed v1 data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch nvd-feed-cve-v1
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := nvdFeedCVEv1.Fetch(nvdFeedCVEv1.WithDir(options.dir), nvdFeedCVEv1.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch nvd cve feed v1")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdNVDFeedCPEv1() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "nvd", "feed", "cpe", "v1"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "nvd-feed-cpe-v1",
		Short: "Fetch NVD CPE Dictionary Feed v1 data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch nvd-feed-cpe-v1
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := nvdFeedCPEv1.Fetch(nvdFeedCPEv1.WithDir(options.dir), nvdFeedCPEv1.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch nvd cpe feed v1")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdNVDFeedCPEMATCHv1() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "nvd", "feed", "cpematch", "v1"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "nvd-feed-cpematch-v1",
		Short: "Fetch NVD CPE Match Feed v1 data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch nvd-feed-cpematch-v1
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := nvdFeedCPEMATCHv1.Fetch(nvdFeedCPEMATCHv1.WithDir(options.dir), nvdFeedCPEMATCHv1.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch nvd cpematch feed v1")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdNVDFeedCVEv2() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "nvd", "feed", "cve", "v2"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "nvd-feed-cve-v2",
		Short: "Fetch NVD CVE Feed v2 data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch nvd-feed-cve-v2
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := nvdFeedCVEv2.Fetch(nvdFeedCVEv2.WithDir(options.dir), nvdFeedCVEv2.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch nvd cve feed v2")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdNVDFeedCPEv2() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "nvd", "feed", "cpe", "v2"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "nvd-feed-cpe-v2",
		Short: "Fetch NVD CPE Dictionary Feed v2 data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch nvd-feed-cpe-v2
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := nvdFeedCPEv2.Fetch(nvdFeedCPEv2.WithDir(options.dir), nvdFeedCPEv2.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch nvd cpe feed v2")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdNVDFeedCPEMATCHv2() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "nvd", "feed", "cpematch", "v2"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "nvd-feed-cpematch-v2",
		Short: "Fetch NVD CPE Match Feed v2 data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch nvd-feed-cpematch-v2
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := nvdFeedCPEMATCHv2.Fetch(nvdFeedCPEMATCHv2.WithDir(options.dir), nvdFeedCPEMATCHv2.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch nvd cpematch feed v2")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdOcamlOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "ocaml", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "ocaml-osv",
		Short: "Fetch OCaml OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch ocaml-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := ocamlOSV.Fetch(ocamlOSV.WithDir(options.dir), ocamlOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch ocaml osv")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdOpenEulerCVRF() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "openeuler", "cvrf"),
		retry:       5,
		concurrency: 20,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "openeuler-cvrf",
		Short: "Fetch openEuler CVRF data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch openeuler-cvrf
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := openeulerCVRF.Fetch(openeulerCVRF.WithDir(options.dir), openeulerCVRF.WithRetry(options.retry), openeulerCVRF.WithConcurrency(options.concurrency), openeulerCVRF.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch openeuler cvrf")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdOpenEulerCSAF() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "openeuler", "csaf"),
		retry:       5,
		concurrency: 20,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "openeuler-csaf",
		Short: "Fetch openEuler CSAF data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch openeuler-csaf
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := openeulerCSAF.Fetch(openeulerCSAF.WithDir(options.dir), openeulerCSAF.WithRetry(options.retry), openeulerCSAF.WithConcurrency(options.concurrency), openeulerCSAF.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch openeuler csaf")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdOpenEulerOSV() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "openeuler", "osv"),
		retry:       5,
		concurrency: 20,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "openeuler-osv",
		Short: "Fetch openEuler OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch openeuler-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := openeulerOSV.Fetch(openeulerOSV.WithDir(options.dir), openeulerOSV.WithRetry(options.retry), openeulerOSV.WithConcurrency(options.concurrency), openeulerOSV.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch openeuler osv")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdOpenSSHSecurity() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "openssh", "security"),
		retry:       3,
		concurrency: 5,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "openssh-security",
		Short: "Fetch OpenSSH Security Advisory data source",
		Long: heredoc.Doc(`
			Fetch OpenSSH Security Advisory data source.

			The advisory page is prose, so this command stores it, and the documents
			it cites, under origin/. It also writes the instructions for converting
			them into raw/ (as .claude/skills/openssh-security-raw/SKILL.md).

			Producing raw/ is a separate, model-driven step run against the stored
			copies, so raw/ is the one thing this command leaves alone: everything
			else under the output directory is replaced.

			--concurrency and --wait pace the requests for the CVE records. The NVD
			queries that find which CVEs are OpenSSH's are always spaced six seconds
			apart, as NVD asks of a caller without an API key.
		`),
		Example: heredoc.Doc(`
			$ vuls-data-update fetch openssh-security
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := opensshSecurity.Fetch(opensshSecurity.WithDir(options.dir), opensshSecurity.WithRetry(options.retry), opensshSecurity.WithConcurrency(options.concurrency), opensshSecurity.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch openssh security")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdOpenSSLSecJSON() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "openssl", "secjson"),
		retry:       3,
		concurrency: 5,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "openssl-secjson",
		Short: "Fetch OpenSSL Security Advisory (JSON) data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch openssl-secjson
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := opensslSecJSON.Fetch(opensslSecJSON.WithDir(options.dir), opensslSecJSON.WithRetry(options.retry), opensslSecJSON.WithConcurrency(options.concurrency), opensslSecJSON.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch openssl secjson")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdOracleLinux() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "oracle", "linux"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "oracle-linux",
		Short: "Fetch Oracle Linux data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch oracle-linux
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := oracleLinux.Fetch(oracleLinux.WithDir(options.dir), oracleLinux.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch oracle linux")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdOracleOLAM() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "oracle", "olam"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "oracle-olam",
		Short: "Fetch Oracle Linux Automation Manager data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch oracle-olam
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := oracleOLAM.Fetch(oracleOLAM.WithDir(options.dir), oracleOLAM.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch oracle olam")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdOracleOpenStack() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "oracle", "openstack"),
		retry:       3,
		concurrency: 3,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "oracle-openstack",
		Short: "Fetch Oracle Linux OpenStack data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch oracle-openstack
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := oracleOpenStack.Fetch(oracleOpenStack.WithDir(options.dir), oracleOpenStack.WithRetry(options.retry), oracleOpenStack.WithConcurrency(options.concurrency), oracleOpenStack.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch oracle openstack")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdOracleVM() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "oracle", "vm"),
		retry:       3,
		concurrency: 3,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "oracle-vm",
		Short: "Fetch Oracle VM data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch oracle-vm
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := oracleVM.Fetch(oracleVM.WithDir(options.dir), oracleVM.WithRetry(options.retry), oracleVM.WithConcurrency(options.concurrency), oracleVM.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch oracle vm")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdOSSFuzzOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "oss-fuzz", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "oss-fuzz-osv",
		Short: "Fetch OSS-Fuzz OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch oss-fuzz-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := ossFuzzOSV.Fetch(ossFuzzOSV.WithDir(options.dir), ossFuzzOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch oss-fuzz osv")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdOXCSAF() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "ox", "csaf"),
		retry:       3,
		concurrency: 3,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "ox-csaf",
		Short: "Fetch Open-Xchange(OX) CSAF data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch ox-csaf
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := oxCSAF.Fetch(oxCSAF.WithDir(options.dir), oxCSAF.WithRetry(options.retry), oxCSAF.WithConcurrency(options.concurrency), oxCSAF.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch ox csaf")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdPaloAltoList() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "paloalto", "list"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "paloalto-list",
		Short: "Fetch Palo Alto List data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch paloalto-list
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := paloaltoList.Fetch(paloaltoList.WithDir(options.dir), paloaltoList.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch paloalto list")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdPaloAltoJSON() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "paloalto", "json"),
		retry:       3,
		concurrency: 5,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "paloalto-json <Palo Alto Networks Security Advisory ID>...",
		Short: "Fetch Palo Alto JSON data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch paloalto-json CVE-2025-0114 PAN-SA-2025-0007
		`),
		Args: cobra.MinimumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := paloaltoJSON.Fetch(args, paloaltoJSON.WithDir(options.dir), paloaltoJSON.WithRetry(options.retry), paloaltoJSON.WithConcurrency(options.concurrency), paloaltoJSON.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch paloalto json")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdPaloAltoCSAF() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "paloalto", "csaf"),
		retry:       3,
		concurrency: 5,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "paloalto-csaf <Palo Alto Networks Security Advisory ID>...",
		Short: "Fetch Palo Alto CSAF data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch paloalto-csaf CVE-2025-0114 PAN-SA-2025-0007
		`),
		Args: cobra.MinimumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := paloaltoCSAF.Fetch(args, paloaltoCSAF.WithDir(options.dir), paloaltoCSAF.WithRetry(options.retry), paloaltoCSAF.WithConcurrency(options.concurrency), paloaltoCSAF.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch paloalto csaf")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdPerlDB() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "perl", "db"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "perl-db",
		Short: "Fetch Perl DB data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch perl-db
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			// if err := perlDB.Fetch(perlDB.WithDir(options.dir), perlDB.WithRetry(options.retry)); err != nil {
			// 	return errors.Wrap(err, "failed to fetch perl db")
			// }
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdPhotonCVE() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "photon", "cve"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "photon-cve",
		Short: "Fetch Photon CVE data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch photon-cve
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := photonCVE.Fetch(photonCVE.WithDir(options.dir), photonCVE.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch photon cve")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdPhotonOVAL() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "photon", "oval"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "photon-oval",
		Short: "Fetch Photon OVAL data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch photon-oval
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := photonOVAL.Fetch(photonOVAL.WithDir(options.dir), photonOVAL.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch photon oval")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdPipDB() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "pip", "db"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "pip-db",
		Short: "Fetch Pip DB data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch pip-db
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			// 	if err := pipDB.Fetch(pipDB.WithDir(options.dir), pipDB.WithRetry(options.retry)); err != nil {
			// 		return errors.Wrap(err, "failed to fetch pip db")
			// 	}
			return errors.New("not yet implemented")
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdPipGHSA() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "pip", "ghsa"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "pip-ghsa",
		Short: "Fetch Pip GitHub Security Advisory data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch pip-ghsa
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := pipGHSA.Fetch(pipGHSA.WithDir(options.dir), pipGHSA.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch pip ghsa")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdPipGLSA() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "pip", "glsa"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "pip-glsa",
		Short: "Fetch Pip GitLab Security Advisory data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch pip-glsa
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := pipGLSA.Fetch(pipGLSA.WithDir(options.dir), pipGLSA.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch pip glsa")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdPipOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "pip", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "pip-osv",
		Short: "Fetch Pip OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch pip-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := pipOSV.Fetch(pipOSV.WithDir(options.dir), pipOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch pip osv")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdPubGHSA() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "pub", "ghsa"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "pub-ghsa",
		Short: "Fetch Pub GitHub Security Advisory data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch pub-ghsa
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := pubGHSA.Fetch(pubGHSA.WithDir(options.dir), pubGHSA.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch pub ghsa")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdPubOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "pub", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "pub-osv",
		Short: "Fetch Pub Open Source Vulnerabilities Database data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch pub-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := pubOSV.Fetch(pubOSV.WithDir(options.dir), pubOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch pub osv")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdROSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "r", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "r-osv",
		Short: "Fetch R OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch r-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := rOSV.Fetch(rOSV.WithDir(options.dir), rOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch r osv")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdRedHatCVE() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "redhat", "cve"),
		retry:       20,
		concurrency: 15,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "redhat-cve",
		Short: "Fetch RedHat Enterprise Linux CVE data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch redhat-cve
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := redhatCVE.Fetch(redhatCVE.WithDir(options.dir), redhatCVE.WithRetry(options.retry), redhatCVE.WithConcurrency(options.concurrency), redhatCVE.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch redhat cve")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdRedHatCSAF() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "redhat", "csaf"),
		retry:       3,
		concurrency: 10,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "redhat-csaf",
		Short: "Fetch RedHat Enterprise Linux CSAF data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch redhat-csaf
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := redhatCSAF.Fetch(redhatCSAF.WithDir(options.dir), redhatCSAF.WithRetry(options.retry), redhatCSAF.WithConcurrency(options.concurrency), redhatCSAF.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch redhat csaf")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdRedHatCVRF() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "redhat", "cvrf"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "redhat-cvrf",
		Short: "Fetch RedHat Enterprise Linux CVRF data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch redhat-cvrf
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := redhatCVRF.Fetch(redhatCVRF.WithDir(options.dir), redhatCVRF.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch redhat cvrf")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdRedHatOVALRepositoryToCPE() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "redhat", "repository-to-cpe"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "redhat-repository-to-cpe",
		Short: "Fetch RedHat Enterprise Linux Repository-to-CPE data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch redhat-repository-to-cpe
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := redhatRepositoryToCPE.Fetch(redhatRepositoryToCPE.WithDir(options.dir), redhatRepositoryToCPE.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch redhat oval repository-to-cpe")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdRedHatOVALV1() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "redhat", "oval", "v1"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "redhat-oval-v1",
		Short: "Fetch RedHat Enterprise Linux OVAL v1 data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch redhat-oval-v1
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := redhatOVALv1.Fetch(redhatOVALv1.WithDir(options.dir), redhatOVALv1.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch redhat oval v1")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdRedHatOVALV2() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "redhat", "oval", "v2"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "redhat-oval-v2",
		Short: "Fetch RedHat Enterprise Linux OVAL v2 data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch redhat-oval-v2
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := redhatOVALv2.Fetch(redhatOVALv2.WithDir(options.dir), redhatOVALv2.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch redhat oval v2")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdRedHatVEXV1() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "redhat", "vex", "v1"),
		retry:       3,
		concurrency: 10,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "redhat-vex-v1",
		Short: "Fetch RedHat Enterprise Linux CSAF VEX v1 data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch redhat-vex-v1
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := redhatVEXv1.Fetch(redhatVEXv1.WithDir(options.dir), redhatVEXv1.WithRetry(options.retry), redhatVEXv1.WithConcurrency(options.concurrency), redhatVEXv1.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch redhat vex v1")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdRedHatVEXV2() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "redhat", "vex", "v2"),
		retry:       3,
		concurrency: 10,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "redhat-vex-v2",
		Short: "Fetch RedHat Enterprise Linux CSAF VEX v2 data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch redhat-vex-v2
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := redhatVEXv2.Fetch(redhatVEXv2.WithDir(options.dir), redhatVEXv2.WithRetry(options.retry), redhatVEXv2.WithConcurrency(options.concurrency), redhatVEXv2.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch redhat vex v2")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdRedHatOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "redhat", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "redhat-osv",
		Short: "Fetch RedHat Enterprise Linux OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch redhat-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := redhatOSV.Fetch(redhatOSV.WithDir(options.dir), redhatOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch redhat osv")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdRedHatAppstreamLifecycle() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "redhat", "appstream-lifecycle"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "redhat-appstream-lifecycle",
		Short: "Fetch RedHat Enterprise Linux Application Streams Lifecycle tables",
		Example: heredoc.Doc(`
            $ vuls-data-update fetch redhat-appstream-lifecycle
        `),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := redhatAppstreamLifecycle.Fetch(redhatAppstreamLifecycle.WithDir(options.dir), redhatAppstreamLifecycle.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch redhat packagemanifest")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdRedHatPackageManifest() *cobra.Command {
	options := &struct {
		dir string
	}{
		dir: filepath.Join(util.CacheDir(), "fetch", "redhat", "package-manifest"),
	}

	cmd := &cobra.Command{
		Use:   "redhat-package-manifest",
		Short: "Fetch RedHat Enterprise Linux Package Manifest tables",
		Long: heredoc.Doc(`
			Fetch the tables of the RHEL package manifests from the pages in
			<dir>/origin.

			docs.redhat.com answers 403 to a client it does not take for a browser,
			and its robots.txt disallows the single-page manifests, so the pages are
			not fetched. Save each page from a browser by hand, in a private window
			so that nothing of your account is saved with it ("Save Page As", HTML
			only), and put it in <dir>/origin as saved, at the path of its URL under
			https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/
			with ".html" added, e.g.

			  .../red_hat_enterprise_linux/9/html-single/package_manifest/index
			    -> <dir>/origin/9/html-single/package_manifest/index.html
			  .../red_hat_enterprise_linux/10/plan-baseos
			    -> <dir>/origin/10/plan-baseos.html

			RHEL 8 and 9 publish the manifest as one page, and RHEL 10 as a page
			for each repository, which .../red_hat_enterprise_linux/10/plan-repositories
			lists. The README the fetch writes in <dir> lists the pages in origin/.

			To update the tables, save the pages again, put each over the one at
			its path, and run the fetch again. It never writes origin/, and
			rebuilds the rest of <dir> from it. It fails, writing nothing, when
			origin/ has no page, on anything in origin/ but pages, on a page put at
			another path than its URL's, naming the path, and on a page with no
			table, such as the one that lists RHEL 10's repository pages.

			In a repository that keeps the pages, such as the raw repository that
			vuls-data-db reads them from, commit origin/ with the tables, and push
			the repository: a run elsewhere reads only the pages pushed. The last
			two examples pull that repository and read its pages.
		`),
		Example: heredoc.Doc(`
			$ vuls-data-update fetch redhat-package-manifest
			$ vuls-data-update dotgit pull --restore --dir . --checkout main ghcr.io/vulsio/vuls-data-db:vuls-data-raw-redhat-package-manifest
			$ vuls-data-update fetch redhat-package-manifest --dir ghcr.io/vulsio/vuls-data-db/vuls-data-raw-redhat-package-manifest
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := redhatPackageManifest.Fetch(redhatPackageManifest.WithDir(options.dir)); err != nil {
				return errors.Wrap(err, "failed to fetch redhat package manifest")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")

	return cmd
}

func newCmdRockyErrata() *cobra.Command {
	options := &struct {
		base
		wait time.Duration
	}{
		dir:   filepath.Join(util.CacheDir(), "fetch", "rocky", "errata"),
		retry: 3,
		wait:  1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "rocky-errata",
		Short: "Fetch Rocky Linux data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch rocky-errata
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := rockyErrata.Fetch(rockyErrata.WithDir(options.dir), rockyErrata.WithRetry(options.retry), rockyErrata.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch rocky errata")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdRockyOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "rocky", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "rocky-osv",
		Short: "Fetch Rocky Linux OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch rocky-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := rockyOSV.Fetch(rockyOSV.WithDir(options.dir), rockyOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch rocky")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdRockyUpdateinfo() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "rocky", "updateinfo"),
		retry:       3,
		concurrency: 5,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "rocky-updateinfo",
		Short: "Fetch Rocky Linux Updateinfo data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch rocky-updateinfo
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := rockyUpdateinfo.Fetch(rockyUpdateinfo.WithDir(options.dir), rockyUpdateinfo.WithRetry(options.retry), rockyUpdateinfo.WithConcurrency(options.concurrency), rockyUpdateinfo.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch rocky linux updateinfo")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent processes")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdRootio() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "rootio"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "rootio",
		Short: "Fetch Root.io data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch rootio
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := rootio.Fetch(rootio.WithDir(options.dir), rootio.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch rootio")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdRubygemsDB() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "rubygems", "db"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "rubygems-db",
		Short: "Fetch Rubygems DB data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch rubygems-db
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			// 	if err := rubygemsDB.Fetch(rubygemsDB.WithDir(options.dir), rubygemsDB.WithRetry(options.retry)); err != nil {
			// 		return errors.Wrap(err, "failed to fetch rubygems db")
			// 	}
			return errors.New("not yet implemented")
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdRubygemsGHSA() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "rubygems", "ghsa"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "rubygems-ghsa",
		Short: "Fetch Rubygems GitHub Security Advisory data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch rubygems-ghsa
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := rubygemsGHSA.Fetch(rubygemsGHSA.WithDir(options.dir), rubygemsGHSA.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch rubygems ghsa")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdRubygemsGLSA() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "rubygems", "glsa"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "rubygems-glsa",
		Short: "Fetch Rubygems GitLab Security Advisory data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch rubygems-glsa
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := rubygemsGLSA.Fetch(rubygemsGLSA.WithDir(options.dir), rubygemsGLSA.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch rubygems glsa")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdRubygemsOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "rubygems", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "rubygems-osv",
		Short: "Fetch Rubygems OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch rubygems-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := rubygemsOSV.Fetch(rubygemsOSV.WithDir(options.dir), rubygemsOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch rubygems osv")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdSealOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "seal", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "seal-osv",
		Short: "Fetch Seal OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch seal-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := sealOSV.Fetch(sealOSV.WithDir(options.dir), sealOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch seal osv")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdSICKCSAF() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "sick", "csaf"),
		retry:       3,
		concurrency: 2,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "sick-csaf",
		Short: "Fetch SICK CSAF data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch sick-csaf
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := sickCSAF.Fetch(sickCSAF.WithDir(options.dir), sickCSAF.WithRetry(options.retry), sickCSAF.WithConcurrency(options.concurrency), sickCSAF.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch sick csaf")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdSiemensCSAF() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "siemens", "csaf"),
		retry:       3,
		concurrency: 1,
		wait:        3 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "siemens-csaf",
		Short: "Fetch Siemens CSAF data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch siemens-csaf
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := siemensCSAF.Fetch(siemensCSAF.WithDir(options.dir), siemensCSAF.WithRetry(options.retry), siemensCSAF.WithConcurrency(options.concurrency), siemensCSAF.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch siemens csaf")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdSnort() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "snort"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "snort",
		Short: "Fetch Snort Community Rule data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch snort
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := snort.Fetch(snort.WithDir(options.dir), snort.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch snort")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdSUSEOVAL() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "suse", "oval"),
		retry:       3,
		concurrency: 3,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "suse-oval",
		Short: "Fetch SUSE OVAL data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch suse-oval
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := suseOVAL.Fetch(suseOVAL.WithDir(options.dir), suseOVAL.WithRetry(options.retry), suseOVAL.WithConcurrency(options.concurrency), suseOVAL.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch suse oval")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdSUSECVRF() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "suse", "cvrf"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "suse-cvrf",
		Short: "Fetch SUSE CVRF data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch suse-cvrf
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := suseCVRF.Fetch(suseCVRF.WithDir(options.dir), suseCVRF.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch suse cvrf")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdSUSECVRFCVE() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "suse", "cvrf-cve"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "suse-cvrf-cve",
		Short: "Fetch SUSE CVRF CVE data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch suse-cvrf-cve
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := suseCVRFCVE.Fetch(suseCVRFCVE.WithDir(options.dir), suseCVRFCVE.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch suse cvrf cve")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdSUSECSAF() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "suse", "csaf"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "suse-csaf",
		Short: "Fetch SUSE CSAF data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch suse-csaf
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := suseCSAF.Fetch(suseCSAF.WithDir(options.dir), suseCSAF.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch suse csaf")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdSUSECSAFVEX() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "suse", "csaf-vex"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "suse-csaf-vex",
		Short: "Fetch SUSE CSAF VEX data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch suse-csaf-vex
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := suseCSAFVEX.Fetch(suseCSAFVEX.WithDir(options.dir), suseCSAFVEX.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch suse csaf vex")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdSUSEOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "suse", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "suse-osv",
		Short: "Fetch SUSE OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch suse-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := suseOSV.Fetch(suseOSV.WithDir(options.dir), suseOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch suse osv")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdSwiftGHSA() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "swift", "ghsa"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "swift-ghsa",
		Short: "Fetch Swift GitHub Security Advisory data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch swift-ghsa
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := swiftGHSA.Fetch(swiftGHSA.WithDir(options.dir), swiftGHSA.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch swift ghsa")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdSwiftOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "swift", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "swift-osv",
		Short: "Fetch Swift OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch swift-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := swiftOSV.Fetch(swiftOSV.WithDir(options.dir), swiftOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch swift osv")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdUbuntuOVAL() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "ubuntu", "oval"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "ubuntu-oval",
		Short: "Fetch Ubuntu OVAL data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch ubuntu-oval
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := ubuntuOVAL.Fetch(ubuntuOVAL.WithDir(options.dir), ubuntuOVAL.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch ubuntu oval")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdUbuntuCVETracker() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "ubuntu", "ubuntu-cve-tracker"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "ubuntu-cve-tracker",
		Short: "Fetch Ubuntu CVE Tracker data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch ubuntu-cve-tracker
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := ubuntuCVETracker.Fetch(ubuntuCVETracker.WithDir(options.dir), ubuntuCVETracker.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch ubuntu cve tracker")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdUbuntuUSNDB() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "ubuntu", "usndb"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "ubuntu-usndb",
		Short: "Fetch Ubuntu USN DB data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch ubuntu-usndb
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := ubuntuUSNDB.Fetch(ubuntuUSNDB.WithDir(options.dir), ubuntuUSNDB.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch ubuntu usndb")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdUbuntuOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "ubuntu", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "ubuntu-osv",
		Short: "Fetch Ubuntu OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch ubuntu-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := ubuntuOSV.Fetch(ubuntuOSV.WithDir(options.dir), ubuntuOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch ubuntu osv")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdUbuntuVEX() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "ubuntu", "vex"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "ubuntu-vex",
		Short: "Fetch Ubuntu OpenVEX data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch ubuntu-vex
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := ubuntuVEX.Fetch(ubuntuVEX.WithDir(options.dir), ubuntuVEX.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch ubuntu vex")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdUbuntuCVE() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "ubuntu", "cve"),
		retry:       10,
		concurrency: 10,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "ubuntu-cve",
		Short: "Fetch Ubuntu CVE data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch ubuntu-cve
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := ubuntuCVE.Fetch(ubuntuCVE.WithDir(options.dir), ubuntuCVE.WithRetry(options.retry), ubuntuCVE.WithConcurrency(options.concurrency), ubuntuCVE.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch ubuntu cve")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdUbuntuNotice() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "ubuntu", "notice"),
		retry:       10,
		concurrency: 10,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "ubuntu-notice",
		Short: "Fetch Ubuntu Notice data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch ubuntu-notice
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := ubuntuNotice.Fetch(ubuntuNotice.WithDir(options.dir), ubuntuNotice.WithRetry(options.retry), ubuntuNotice.WithConcurrency(options.concurrency), ubuntuNotice.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch ubuntu notice")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdVARIoTExploits() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "variot", "exploits"),
		retry:       3,
		concurrency: 5,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "variot-exploits <API Token>",
		Short: "Fetch VARIoT Exploits data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch variot-exploits token
		`),
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := variotExploits.Fetch(args[0], variotExploits.WithDir(options.dir), variotExploits.WithRetry(options.retry), variotExploits.WithConcurrency(options.concurrency), variotExploits.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch variot exploits")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdVARIoTVulns() *cobra.Command {
	options := &struct {
		base
		concurrency int
		wait        time.Duration
	}{
		dir:         filepath.Join(util.CacheDir(), "fetch", "variot", "vulns"),
		retry:       3,
		concurrency: 5,
		wait:        1 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "variot-vulns <API Token>",
		Short: "Fetch VARIoT Vulns data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch variot-vulns token
		`),
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := variotVulns.Fetch(args[0], variotVulns.WithDir(options.dir), variotVulns.WithRetry(options.retry), variotVulns.WithConcurrency(options.concurrency), variotVulns.WithWait(options.wait)); err != nil {
				return errors.Wrap(err, "failed to fetch variot vulns")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")
	cmd.Flags().IntVarP(&options.concurrency, "concurrency", "", options.concurrency, "number of concurrent http requests")
	cmd.Flags().DurationVarP(&options.wait, "wait", "", options.wait, "wait duration")

	return cmd
}

func newCmdVSCodeOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "vscode", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "vscode-osv",
		Short: "Fetch VSCode OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch vscode-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := vscodeOSV.Fetch(vscodeOSV.WithDir(options.dir), vscodeOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch vscode osv")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdVulnCheckKEV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "vulncheck", "kev"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "vulncheck-kev <VulnCheck token>",
		Short: "Fetch VulnCheck KEV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch vulncheck-kev vulncheck_token
		`),
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := vulncheckKEV.Fetch(args[0], vulncheckKEV.WithDir(options.dir), vulncheckKEV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch vulncheck kev")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdVulnCheckNISTNVD() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "vulncheck", "nist-nvd"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "vulncheck-nist-nvd <VulnCheck token>",
		Short: "Fetch VulnCheck NVD++ (nist-nvd) data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch vulncheck-nist-nvd vulncheck_token
		`),
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := vulncheckNISTNVD.Fetch(args[0], vulncheckNISTNVD.WithDir(options.dir), vulncheckNISTNVD.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch vulncheck nist-nvd")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdVulnCheckNISTNVD2() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "vulncheck", "nist-nvd2"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "vulncheck-nist-nvd2 <VulnCheck token>",
		Short: "Fetch VulnCheck NVD++ (nist-nvd2) data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch vulncheck-nist-nvd2 vulncheck_token
		`),
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := vulncheckNISTNVD2.Fetch(args[0], vulncheckNISTNVD2.WithDir(options.dir), vulncheckNISTNVD2.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch vulncheck nist-nvd2")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdWolfiSecDB() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "wolfi", "secdb"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "wolfi-secdb",
		Short: "Fetch Wolfi SecDB data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch wolfi-secdb
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := wolfiSecDB.Fetch(wolfiSecDB.WithDir(options.dir), wolfiSecDB.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch wolfi secdb")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdWolfiOSV() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "wolfi", "osv"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "wolfi-osv",
		Short: "Fetch Wolfi OSV data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch wolfi-osv
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := wolfiOSV.Fetch(wolfiOSV.WithDir(options.dir), wolfiOSV.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch wolfi osv")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}

func newCmdWRLinux() *cobra.Command {
	options := &base{
		dir:   filepath.Join(util.CacheDir(), "fetch", "wrlinux"),
		retry: 3,
	}

	cmd := &cobra.Command{
		Use:   "wrlinux",
		Short: "Fetch Wind River Linux data source",
		Example: heredoc.Doc(`
			$ vuls-data-update fetch wrlinux
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := wrlinux.Fetch(wrlinux.WithDir(options.dir), wrlinux.WithRetry(options.retry)); err != nil {
				return errors.Wrap(err, "failed to fetch wrlinux")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.dir, "dir", "d", options.dir, "output fetch results to specified directory")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retry http request")

	return cmd
}
