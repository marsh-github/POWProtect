package frontend

import (
	"bytes"
	"embed"
	"html/template"
	"net/http"
)

//go:embed all:assets
var assets embed.FS

var pageTemplates = template.Must(template.ParseFS(assets, "assets/pages/*.html"))

func IsAssetPath(path string) bool {
	switch path {
	case "/favicon.ico", "/wasm_exec.js", "/pow-solver.js", "/pow-solver-worker.js", "/pow.js", "/pow-solver.wasm", "/pow.wasm", "/style.css",
		"/assets/images/favicon.ico", "/assets/scripts/wasm_exec.js", "/assets/scripts/solver.js", "/assets/scripts/solver-worker.js",
		"/assets/wasm/pow-solver.wasm", "/assets/styles/style.css":
		return true
	default:
		return false
	}
}

func NewHandler() http.Handler {
	return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/favicon.ico", "/assets/images/favicon.ico":
			serveAsset(responseWriter, request, "images/favicon.ico", "image/x-icon")
			return
		case "/wasm_exec.js", "/assets/scripts/wasm_exec.js":
			serveAsset(responseWriter, request, "scripts/wasm_exec.js", "text/javascript; charset=utf-8")
			return
		case "/pow-solver.js", "/pow.js", "/assets/scripts/solver.js":
			serveAsset(responseWriter, request, "scripts/solver.js", "text/javascript; charset=utf-8")
			return
		case "/pow-solver-worker.js", "/assets/scripts/solver-worker.js":
			serveAsset(responseWriter, request, "scripts/solver-worker.js", "text/javascript; charset=utf-8")
			return
		case "/pow-solver.wasm", "/pow.wasm", "/assets/wasm/pow-solver.wasm":
			serveAsset(responseWriter, request, "wasm/pow-solver.wasm", "application/wasm")
			return
		case "/style.css", "/assets/styles/style.css":
			serveAsset(responseWriter, request, "styles/style.css", "text/css; charset=utf-8")
			return
		}

		if request.Method != http.MethodGet && request.Method != http.MethodHead {
			responseWriter.Header().Set("Allow", "GET, HEAD")
			http.Error(responseWriter, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		responseWriter.Header().Set("Cache-Control", "no-store")
		responseWriter.Header().Set("Content-Security-Policy", "default-src 'none'; img-src 'self'; style-src 'self'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; worker-src 'self' blob:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		servePage(responseWriter, request, "index.html", http.StatusOK)
	})
}

func ServeUpstreamErrorPage(responseWriter http.ResponseWriter, request *http.Request, statusCode int) {
	responseWriter.Header().Set("Cache-Control", "no-store")
	responseWriter.Header().Set("Content-Security-Policy", "default-src 'none'; img-src 'self'; style-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	responseWriter.Header().Set("Content-Type", "text/html; charset=utf-8")
	responseWriter.Header().Set("X-Content-Type-Options", "nosniff")
	servePage(responseWriter, request, "upstream-error.html", statusCode)
}

func serveAsset(responseWriter http.ResponseWriter, request *http.Request, name string, contentType string) {
	if request.Method != http.MethodGet && request.Method != http.MethodHead {
		responseWriter.Header().Set("Allow", "GET, HEAD")
		http.Error(responseWriter, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	content, readError := assets.ReadFile("assets/" + name)
	if readError != nil {
		http.Error(responseWriter, "asset unavailable", http.StatusInternalServerError)
		return
	}
	responseWriter.Header().Set("Cache-Control", "no-store")
	responseWriter.Header().Set("Content-Type", contentType)
	responseWriter.Header().Set("X-Content-Type-Options", "nosniff")
	responseWriter.WriteHeader(http.StatusOK)
	if request.Method == http.MethodGet {
		_, _ = responseWriter.Write(content)
	}
}

func servePage(responseWriter http.ResponseWriter, request *http.Request, name string, statusCode int) {
	page := pageTemplates.Lookup(name)
	if page == nil {
		http.Error(responseWriter, "page unavailable", http.StatusInternalServerError)
		return
	}

	var content bytes.Buffer
	pageData := struct {
		RequestID  string
		StatusCode int
		StatusText string
	}{
		RequestID:  responseWriter.Header().Get("X-Request-ID"),
		StatusCode: statusCode,
		StatusText: http.StatusText(statusCode),
	}
	if executeError := page.Execute(&content, pageData); executeError != nil {
		http.Error(responseWriter, "page unavailable", http.StatusInternalServerError)
		return
	}

	responseWriter.Header().Set("Content-Type", "text/html; charset=utf-8")
	responseWriter.Header().Set("X-Content-Type-Options", "nosniff")
	responseWriter.WriteHeader(statusCode)
	if request.Method != http.MethodHead {
		_, _ = responseWriter.Write(content.Bytes())
	}
}
