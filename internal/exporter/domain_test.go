package exporter

import (
	"fmt"
	"testing"
)

func TestSNIBudget(t *testing.T) {
	m := New(nil)
	for i := 0; i < maxDomains; i++ {
		n := fmt.Sprintf("%d.example", i)
		if m.boundedName(n, nil, "complete") != n {
			t.Fatal(i)
		}
	}
	if m.boundedName("extra.example", nil, "complete") != "overflow" {
		t.Fatal("domain limit")
	}
	for i := maxDomains; i < maxDomainSeries; i++ {
		if m.boundedName("0.example", []string{fmt.Sprint(i)}, "complete") != "0.example" {
			t.Fatal(i)
		}
	}
	if m.boundedName("0.example", nil, "partial") != "overflow" || m.boundedName("0.example", nil, "complete") != "0.example" || m.boundedName("absent", nil, "complete") != "absent" {
		t.Fatal("series limit")
	}
}
