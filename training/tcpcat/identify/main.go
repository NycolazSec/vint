// Command identify answers banner questions for the brain's runtime: one JSON
// request per line on stdin ({"banner": "...", "port": 22}), one JSON
// identification per line on stdout, using tcpcat's own analyzer.
package main

import (
	"bufio"
	"encoding/json"
	"os"

	"github.com/NycolazSec/tcpcat/internal/ai"
	"github.com/NycolazSec/tcpcat/internal/scan"
)

type request struct {
	Banner string `json:"banner"`
	Port   int    `json:"port"`
}

func main() {
	a, err := ai.New()
	if err != nil {
		panic(err)
	}
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<20), 1<<20)
	out := json.NewEncoder(os.Stdout)
	for in.Scan() {
		var r request
		if json.Unmarshal(in.Bytes(), &r) != nil {
			_ = out.Encode(map[string]string{"error": "bad request"})
			continue
		}
		id := a.Identify(scan.TargetResult{Port: r.Port, Banner: r.Banner, State: "OPEN"}, "fr")
		_ = out.Encode(id)
	}
}
