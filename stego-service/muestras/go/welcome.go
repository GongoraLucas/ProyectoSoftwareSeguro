package samples

import (
    "fmt"
    "net/http"
)

func Welcome(w http.ResponseWriter, r *http.Request) {
    name := r.URL.Query().Get("name")
    w.Header().Set("Content-Type", "text/html; charset=utf-8")
    fmt.Fprintf(w, "<h1>Welcome %s</h1>", name)
}
