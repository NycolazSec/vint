// Command export writes tcpcat's service dictionary, fully resolved, as JSON:
// the brain's corpus and fine-tuning data are generated from it.
package main

import (
	"encoding/json"
	"os"

	"github.com/NycolazSec/tcpcat/internal/ai/kb"
)

type entry struct {
	ID, Name, NameFR, Category, Protocol, Exposure, Risk string
	Ports, UDP                                           []int
	Aliases, Products, Banners                           []string
	Insecure, HTTP                                       bool
	What, Why, Hint                                      kb.Text
}

func main() {
	var out []entry
	for _, s := range kb.Default().All() {
		out = append(out, entry{
			ID: s.ID, Name: s.DisplayName("en"), NameFR: s.DisplayName("fr"), Category: s.Category,
			Protocol: s.Protocol(), Exposure: s.Exposure, Risk: s.Risk, Ports: s.Ports, UDP: s.UDP,
			Aliases: s.Aliases, Products: s.Products, Banners: s.Banners,
			Insecure: s.IsInsecure(), HTTP: s.SpeaksHTTP(), What: s.What, Why: s.Why, Hint: s.Hint,
		})
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", " ")
	if err := enc.Encode(out); err != nil {
		panic(err)
	}
}
