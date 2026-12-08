package rhelminor

import (
	ecosystemTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment/ecosystem"
)

var (
	MinorOf = minorOf
	Lineage = lineage
)

// CheckHoles runs checkHoles on holes given as [from, to) pairs.
func CheckHoles(family ecosystemTypes.Ecosystem, fixed string, holes [][2]string) error {
	hs := make([]hole, 0, len(holes))
	for _, h := range holes {
		hs = append(hs, hole{from: h[0], to: h[1]})
	}
	return checkHoles(family, fixed, hs)
}

// MergeHoles runs mergeHoles on holes given as [from, to) pairs.
func MergeHoles(family ecosystemTypes.Ecosystem, holes [][2]string) ([][2]string, error) {
	hs := make([]hole, 0, len(holes))
	for _, h := range holes {
		hs = append(hs, hole{from: h[0], to: h[1]})
	}
	merged, err := mergeHoles(family, hs)
	if err != nil {
		return nil, err
	}
	out := make([][2]string, 0, len(merged))
	for _, h := range merged {
		out = append(out, [2]string{h.from, h.to})
	}
	return out, nil
}
