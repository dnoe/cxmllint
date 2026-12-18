package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/dnoe/cxmllint/conformance"
)

var (
	version = "0.1.10"
	commit  = "dev"
)

func main() {
	filter := flag.String("filter", "", "substring filter on fixture names")
	jsonOut := flag.Bool("json", false, "emit JSON conformance report")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Fprintf(os.Stdout, "cxmlconform %s (%s)\n", version, commit)
		return
	}

	rep, err := conformance.RunOffline(conformance.Config{Filter: *filter})
	if err != nil {
		fmt.Fprintf(os.Stderr, "cxmlconform: %v\n", err)
		os.Exit(2)
	}
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		fmt.Fprintf(os.Stdout, "cxmlconform %s (%s) — passed=%d failed=%d\n", version, commit, rep.Passed, rep.Failed)
		for _, r := range rep.Results {
			if r.Status != "pass" {
				fmt.Fprintf(os.Stdout, "  [FAIL] %s: %s\n", r.Name, r.Message)
			} else {
				fmt.Fprintf(os.Stdout, "  [PASS] %s\n", r.Name)
			}
		}
	}
	if len(rep.Results) == 0 {
		fmt.Fprintf(os.Stderr, "cxmlconform: no conformance fixtures matched filter %q\n", *filter)
		os.Exit(1)
	}
	if rep.Failed > 0 {
		os.Exit(1)
	}
}
