package main

import (
	"bytes"
	"testing"
)

func TestDeterministic(t *testing.T) {
	a, err := generate()
	if err != nil {
		t.Fatal(err)
	}
	b, err := generate()
	if err != nil {
		t.Fatal(err)
	}
	ea, _ := encode(a)
	eb, _ := encode(b)
	if !bytes.Equal(ea, eb) {
		t.Fatal("two runs differ")
	}
}

func TestMutantsRefused(t *testing.T) {
	f, err := generate()
	if err != nil {
		t.Fatal(err)
	}
	for i, v := range f.Vectors {
		if err := checkMutants(v); err != nil {
			t.Errorf("vector %d: %v", i, err)
		}
	}
}
