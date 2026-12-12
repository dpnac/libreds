package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"regexp"
	"strings"
	"time"
)

// startTime is the Last-Modified of embedded assets (they change only
// with the binary).
var startTime = time.Now()

// console serves the single-page web console. Unknown paths fall back to
// index.html so that client-side routes can be reloaded.
type console struct {
	files fs.FS
	index []byte
	csp   string
}

// inlineScript matches inline <script> elements (SvelteKit's bootstrap).
var inlineScript = regexp.MustCompile(`(?s)<script>(.*?)</script>`)

const placeholder = `<!doctype html><html lang="fr"><head><meta charset="utf-8"><title>LibreDS</title></head>
<body style="font-family:system-ui,sans-serif;max-width:640px;margin:60px auto;padding:0 16px">
<h1>LibreDS</h1><p>La console web n'a pas été compilée dans ce binaire (construire <code>web/</code> avec <code>make web</code>).</p>
<p>API : <a href="/api/openapi.yaml">/api/openapi.yaml</a></p></body></html>`

func newConsole(files fs.FS) (*console, error) {
	c := &console{files: files}
	if files != nil {
		b, err := fs.ReadFile(files, "index.html")
		switch {
		case err == nil:
			c.index = b
		case errors.Is(err, fs.ErrNotExist):
			c.files = nil
		default:
			return nil, fmt.Errorf("read console index: %w", err)
		}
	}
	if c.index == nil {
		c.index = []byte(placeholder)
	}
	// Allow exactly the inline scripts shipped in index.html, by hash.
	scripts := []string{"'self'"}
	for _, m := range inlineScript.FindAllSubmatch(c.index, -1) {
		sum := sha256.Sum256(m[1])
		scripts = append(scripts, "'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'")
	}
	c.csp = strings.Join([]string{
		"default-src 'self'",
		"script-src " + strings.Join(scripts, " "),
		"style-src 'self' 'unsafe-inline'",
		"img-src 'self' data:",
		"font-src 'self'",
		"connect-src 'self'",
		"object-src 'none'",
		"base-uri 'none'",
		"form-action 'self'",
		"frame-ancestors 'none'",
	}, "; ")
	return c, nil
}

func (c *console) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Security-Policy", c.csp)
	name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if c.files != nil && name != "" && name != "index.html" {
		if b, err := fs.ReadFile(c.files, name); err == nil {
			if ct := mime.TypeByExtension(path.Ext(name)); ct != "" {
				w.Header().Set("Content-Type", ct)
			}
			// Vite fingerprints everything under _app/immutable.
			if strings.HasPrefix(name, "_app/immutable/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			} else {
				w.Header().Set("Cache-Control", "no-cache")
			}
			http.ServeContent(w, r, name, startTime, bytes.NewReader(b))
			return
		}
		// A missing asset is a 404, not the SPA page.
		if path.Ext(name) != "" {
			http.NotFound(w, r)
			return
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(c.index)
}
