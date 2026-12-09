// Command healthd is a minimal web service for end-to-end tests: it answers
// GET /healthz with a JSON health check and 404 for everything else.
//
//	healthd -listen 127.0.0.1:5000 -name web
package main

import (
	"encoding/json"
	"flag"
	"log"
	"net/http"
)

func handler(service string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "ok", "service": service})
	})
	return mux
}

func main() {
	listen := flag.String("listen", "127.0.0.1:5000", "listen address")
	name := flag.String("name", "web", "service name reported by /healthz")
	flag.Parse()
	log.Fatal(http.ListenAndServe(*listen, handler(*name)))
}
