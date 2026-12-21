package api

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/dpnac/libreds/internal/auth"
)

type specOperation struct {
	Security   *[]map[string][]string `yaml:"security"`
	Permission string                 `yaml:"x-permission"`
	Stages     []string               `yaml:"x-stages"`
	UserStages []string               `yaml:"x-user-stages"`
}

// TestOpenAPICoversRoutes enforces the project rule "every API route is in
// the OpenAPI document": same paths and methods, and the documented
// access requirements match the router's.
func TestOpenAPICoversRoutes(t *testing.T) {
	var spec struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(OpenAPISpec, &spec); err != nil {
		t.Fatalf("parse openapi.yaml: %v", err)
	}
	documented := map[string]specOperation{}
	for path, ops := range spec.Paths {
		for method, node := range ops {
			if method == "parameters" {
				continue
			}
			var op specOperation
			if err := node.Decode(&op); err != nil {
				t.Fatalf("%s %s: %v", method, path, err)
			}
			documented[strings.ToUpper(method)+" "+path] = op
		}
	}

	s := &Server{}
	for _, rt := range s.routes() {
		key := rt.method + " " + rt.path
		op, ok := documented[key]
		if !ok {
			t.Errorf("route %s is not documented in openapi.yaml", key)
			continue
		}
		delete(documented, key)

		isPublic := op.Security != nil && len(*op.Security) == 0
		if isPublic != (rt.access == public) {
			t.Errorf("%s: public in spec = %v, in router = %v", key, isPublic, rt.access == public)
		}
		isCompanion := op.Security != nil && len(*op.Security) == 1 && (*op.Security)[0]["companion"] != nil
		if isCompanion != (rt.access == controller) {
			t.Errorf("%s: companion security in spec = %v, in router = %v", key, isCompanion, rt.access == controller)
		}
		isAuthClient := op.Security != nil && len(*op.Security) == 1 && (*op.Security)[0]["authClient"] != nil
		if isAuthClient != (rt.access == authClient) {
			t.Errorf("%s: authClient security in spec = %v, in router = %v", key, isAuthClient, rt.access == authClient)
		}
		isDevice := op.Security != nil && len(*op.Security) == 1 && (*op.Security)[0]["device"] != nil
		if isDevice != (rt.access == device) {
			t.Errorf("%s: device security in spec = %v, in router = %v", key, isDevice, rt.access == device)
		}
		isUser := op.Security != nil && len(*op.Security) == 1 && (*op.Security)[0]["userSession"] != nil
		if isUser != (rt.access == user) {
			t.Errorf("%s: userSession security in spec = %v, in router = %v", key, isUser, rt.access == user)
		}
		if !slices.Equal(op.UserStages, rt.userStages) {
			t.Errorf("%s: x-user-stages %v, router allows %v", key, op.UserStages, rt.userStages)
		}
		if op.Permission != string(rt.perm) {
			t.Errorf("%s: x-permission %q, router requires %q", key, op.Permission, rt.perm)
		}
		var stages []string
		if rt.access == partial {
			for _, st := range rt.stages {
				stages = append(stages, string(st))
			}
		}
		if !slices.Equal(op.Stages, stages) {
			t.Errorf("%s: x-stages %v, router allows %v", key, op.Stages, stages)
		}
		if rt.access == full && rt.perm == "" && !strings.HasPrefix(rt.path, "/me/") {
			t.Errorf("%s: signed-in route without a permission check", key)
		}
	}
	for key := range documented {
		t.Errorf("openapi.yaml documents %s, which the router does not serve", key)
	}
}

func TestAllStagesListed(t *testing.T) {
	want := []auth.Stage{auth.StageMFA, auth.StageEnroll, auth.StagePassword, auth.StageFull}
	if !slices.Equal(allStages, want) {
		t.Errorf("allStages = %v", allStages)
	}
}

// TestOpenAPIJSON: the description converts to JSON for the console's
// explorer (a key defined twice, legal for some YAML readers, fails here).
func TestOpenAPIJSON(t *testing.T) {
	b, err := specJSON("1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte(`"version":"1.2.3"`)) {
		t.Fatal("version not set")
	}
}
