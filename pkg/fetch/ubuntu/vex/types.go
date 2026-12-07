package vex

import openvexTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/openvex"

// VEX and the types it is made of are those of the OpenVEX specification,
// which the fetchers of OpenVEX documents share.
type (
	VEX           = openvexTypes.VEX
	Document      = openvexTypes.Document
	Statement     = openvexTypes.Statement
	Vulnerability = openvexTypes.Vulnerability
	Product       = openvexTypes.Product
	Subcomponent  = openvexTypes.Subcomponent
	Identifiers   = openvexTypes.Identifiers
	Hashes        = openvexTypes.Hashes
)
