// Command acmed is a stand-in for a company's own server program, used by the
// lab to check that custom software does not raise false alarms. It serves a
// page, and now and then runs a command, as such programs do.
package main

import (
	"flag"
	"net/http"
	"os/exec"
	"time"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:7000", "address to listen on")
	flag.Parse()
	go func() {
		for range time.Tick(10 * time.Second) {
			_ = exec.Command("sh", "-c", "df -h / >/dev/null").Run()
		}
	}()
	http.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	_ = http.ListenAndServe(*addr, nil)
}
