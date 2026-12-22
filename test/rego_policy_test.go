package test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/open-policy-agent/opa/v1/loader"
	"github.com/open-policy-agent/opa/v1/tester"
)

func TestRegoPolicies(t *testing.T) {
	ctx := context.Background()
	policyDir, err := filepath.Abs("../policies")
	if err != nil {
		t.Fatalf("resolve policy dir: %v", err)
	}

	res, err := loader.NewFileLoader().All([]string{policyDir})
	if err != nil {
		t.Fatalf("load policies: %v", err)
	}
	modules := res.ParsedModules()
	store, err := res.Store()
	if err != nil {
		t.Fatalf("load rego store: %v", err)
	}

	ch, err := tester.NewRunner().
		SetStore(store).
		Run(ctx, modules)
	if err != nil {
		t.Fatalf("run rego tests: %v", err)
	}

	total := 0
	for r := range ch {
		total++
		if r.Error != nil {
			t.Errorf("rego test %s.%s error: %v", r.Package, r.Name, r.Error)
		} else if r.Fail {
			t.Errorf("rego test %s.%s failed", r.Package, r.Name)
		} else {
			t.Logf("PASS %s.%s (%s)", r.Package, r.Name, r.Duration)
		}
	}
	if total == 0 {
		t.Fatal("expected at least 1 rego test to execute")
	}
	t.Logf("executed %d Rego v1 policy tests", total)
}
