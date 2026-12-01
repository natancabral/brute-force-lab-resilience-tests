package web

import (
	_ "embed"
	"net/http"
)

// openapiJSON is the hand-written OpenAPI 3.0 spec for this API, kept in lockstep with
// docs-and-reports/CONTRACT.md and with the equivalent spec springdoc-openapi generates for java-api.
// Go has no reflection-based OpenAPI generator comparable to springdoc, so the spec is
// authored directly rather than derived from the handlers.
//
//go:embed openapi.json
var openapiJSON []byte

const swaggerUIHTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>golang-api — Swagger UI</title>
  <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5.17.14/swagger-ui.css" />
</head>
<body style="margin:0">
  <div id="swagger-ui"></div>
  <script src="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5.17.14/swagger-ui-bundle.js" crossorigin></script>
  <script>
    window.onload = function () {
      window.ui = SwaggerUIBundle({
        url: '/v3/api-docs',
        dom_id: '#swagger-ui',
        presets: [SwaggerUIBundle.presets.apis],
        layout: 'BaseLayout',
      });
    };
  </script>
</body>
</html>`

// SwaggerSpecHandler serves the static OpenAPI document at /v3/api-docs (same path java-api
// uses, for a consistent comparison between the two services).
func SwaggerSpecHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(openapiJSON)
}

// SwaggerUIHandler serves a minimal HTML page that loads Swagger UI from a CDN and points it
// at /v3/api-docs. Public, never rate-limited (registered the same way as /health).
func SwaggerUIHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(swaggerUIHTML))
}
