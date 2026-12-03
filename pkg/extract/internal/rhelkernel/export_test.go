package rhelkernel

import (
	ecosystemTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment/ecosystem"
)

var MinorOf = minorOf

// CheckHoles runs checkHoles on holes given as [from, to) pairs.
func CheckHoles(family ecosystemTypes.Ecosystem, fixed string, holes [][2]string) error {
	hs := make([]hole, 0, len(holes))
	for _, h := range holes {
		hs = append(hs, hole{from: h[0], to: h[1]})
	}
	return checkHoles(family, fixed, hs)
}
