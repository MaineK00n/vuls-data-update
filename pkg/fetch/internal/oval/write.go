package oval

import (
	"fmt"
	"reflect"
	"strings"

	"github.com/pkg/errors"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
)

// Write writes a document into dir, a tree of its own: each definition as
// definitions/<id>.json, each test, object, state and variable as
// <section>/<kind>/<id>.json, named for the elements that hold it
// (tests/rpminfo_test/<id>.json), and the generator as generator.json.
//
// Every kind the types hold is written. The kinds of a section are read off
// its fields, so a kind added to the types is written by every fetcher, and a
// kind a source starts to write is not read and then left out.
//
// A document that holds nothing but its generator writes nothing. Every
// document has a generator, so writing it alone would let EnsureWritten pass
// a fetch that decoded no more than that.
func Write[G, M any](dir string, doc OvalDefinitions[G, M]) error {
	p, err := utilfilepath.Join(dir, "generator.json")
	if err != nil {
		return errors.Wrap(err, "join")
	}
	return write(dir, p, doc)
}

// WriteShared writes a document into dir, a tree it shares with other
// documents, as Write does, but for the generator. Each document has one, so it
// is written as generator/<name>.json, where name tells the document from the
// others.
func WriteShared[G, M any](dir, name string, doc OvalDefinitions[G, M]) error {
	p, err := utilfilepath.Join(dir, "generator", fmt.Sprintf("%s.json", name))
	if err != nil {
		return errors.Wrap(err, "join")
	}
	return write(dir, p, doc)
}

func write[G, M any](dir, generator string, doc OvalDefinitions[G, M]) error {
	n := 0
	for _, def := range doc.Definitions.Definition {
		p, err := utilfilepath.Join(dir, "definitions", fmt.Sprintf("%s.json", def.ID))
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := util.Write(p, def); err != nil {
			return errors.Wrapf(err, "write %s", p)
		}
		n++
	}

	for _, section := range []struct {
		name  string
		value reflect.Value
	}{
		{name: "tests", value: reflect.ValueOf(doc.Tests)},
		{name: "objects", value: reflect.ValueOf(doc.Objects)},
		{name: "states", value: reflect.ValueOf(doc.States)},
		{name: "variables", value: reflect.ValueOf(doc.Variables)},
	} {
		// Each field of a section holds the elements of one kind, and its xml
		// name is the kind's.
		for f, es := range section.value.Fields() {
			kind, _, _ := strings.Cut(f.Tag.Get("xml"), ",")
			for _, e := range es.Seq2() {
				p, err := utilfilepath.Join(dir, section.name, kind, fmt.Sprintf("%s.json", e.FieldByName("ID").String()))
				if err != nil {
					return errors.Wrap(err, "join")
				}

				if err := util.Write(p, e.Interface()); err != nil {
					return errors.Wrapf(err, "write %s", p)
				}
				n++
			}
		}
	}

	if n == 0 {
		return nil
	}

	if err := util.Write(generator, doc.Generator); err != nil {
		return errors.Wrapf(err, "write %s", generator)
	}

	return nil
}
