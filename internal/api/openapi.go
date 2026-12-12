package api

import (
	_ "embed"
	"net/http"
)

// OpenAPISpec is the API description. Every route must appear in it;
// TestOpenAPICoversRoutes enforces this.
//
//go:embed openapi.yaml
var OpenAPISpec []byte

func serveOpenAPI(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/yaml")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(OpenAPISpec)
}
