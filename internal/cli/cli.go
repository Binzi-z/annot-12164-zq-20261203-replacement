// Package cli wires the audit library to the command line. It is separate
// from package main so the command surface can be exercised by tests.
package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"example.com/feedback/task-12164/internal/audit"
)

// Run executes one auditor invocation. args are the arguments after the
// program name (the first element is the subcommand). It returns the process
// exit code; all human output goes to stdout/stderr.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	cmd := args[0]
	rest := args[1:]
	var err error
	switch cmd {
	case "audit":
		err = cmdAudit(rest, stdout)
	case "diff":
		err = cmdDiff(rest, stdout)
	case "scenario":
		err = cmdScenario(rest, stdout)
	case "acceptance":
		err = cmdAcceptance(rest, stdout)
	case "scale":
		err = cmdScale(rest, stdout)
	case "help", "-h", "--help":
		usage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n\n", cmd)
		usage(stderr)
		return 2
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage(stdout)
			return 0
		}
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func usage(w io.Writer) {
	fmt.Fprint(w, `auditor — offline fictional-component fix-gap auditor

Usage:
  auditor audit -inventory <file.json> [-out <report.json>] [-json] [-fail-on-missing]
  auditor diff -old <old.json> -new <new.json> [-out <diff.json>]
  auditor scenario [-inventory task/sample.json] [-out <result.json>]
  auditor acceptance [-out <result.json>]
  auditor scale [-n 100000] [-out <result.json>]

The built-in acceptance graph is embedded and can also be used as
internal/audit/testdata/acceptance.json with 'audit' and 'diff'.
`)
}

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func cmdAudit(args []string, out io.Writer) error {
	fs := newFlagSet("audit", io.Discard)
	inPath := fs.String("inventory", "", "inventory JSON path (required)")
	outPath := fs.String("out", "", "write JSON report to this path")
	asJSON := fs.Bool("json", false, "print the JSON report to stdout instead of text")
	failMissing := fs.Bool("fail-on-missing", false, "exit 1 when missing/unprovable items exist")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *inPath == "" {
		return fmt.Errorf("-inventory is required")
	}
	inv, err := audit.LoadInventoryFile(*inPath)
	if err != nil {
		return err
	}
	rep := audit.FullAudit(audit.NewSnapshot(inv))

	if *outPath != "" {
		if err := writeJSON(*outPath, rep); err != nil {
			return err
		}
		fmt.Fprintf(out, "JSON report written to %s\n", *outPath)
	}
	if *asJSON {
		b, _ := json.MarshalIndent(rep, "", "  ")
		out.Write(b)
		fmt.Fprintln(out)
	} else {
		fmt.Fprint(out, audit.RenderAuditText(rep))
	}
	if *failMissing && (rep.Summary.MissingCount > 0 || rep.Summary.UnprovableCount > 0) {
		return fmt.Errorf("found %d missing and %d unprovable items",
			rep.Summary.MissingCount, rep.Summary.UnprovableCount)
	}
	return nil
}

func cmdDiff(args []string, out io.Writer) error {
	fs := newFlagSet("diff", io.Discard)
	oldP := fs.String("old", "", "old inventory JSON path (required)")
	newP := fs.String("new", "", "new inventory JSON path (required)")
	outPath := fs.String("out", "", "write JSON diff to this path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *oldP == "" || *newP == "" {
		return fmt.Errorf("-old and -new are required")
	}
	oldInv, err := audit.LoadInventoryFile(*oldP)
	if err != nil {
		return err
	}
	newInv, err := audit.LoadInventoryFile(*newP)
	if err != nil {
		return err
	}
	d := audit.DiffInventories(oldInv, newInv)
	fmt.Fprint(out, audit.RenderDiffText(d))
	if *outPath != "" {
		if err := writeJSON(*outPath, d); err != nil {
			return err
		}
		fmt.Fprintf(out, "JSON diff written to %s\n", *outPath)
	}
	return nil
}

func cmdScenario(args []string, out io.Writer) error {
	fs := newFlagSet("scenario", io.Discard)
	inPath := fs.String("inventory", "task/sample.json", "sample inventory JSON with a revision block")
	outPath := fs.String("out", "", "write JSON result to this path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	res, err := audit.RunSampleScenario(*inPath, out)
	if err != nil {
		return err
	}
	if *outPath != "" {
		if err := writeJSON(*outPath, res); err != nil {
			return err
		}
		fmt.Fprintf(out, "JSON result written to %s\n", *outPath)
	}
	if res.Update == nil || !res.Update.ParityWithFull {
		return fmt.Errorf("scenario parity check failed")
	}
	return nil
}

func cmdAcceptance(args []string, out io.Writer) error {
	fs := newFlagSet("acceptance", io.Discard)
	outPath := fs.String("out", "", "write structured JSON result to this path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	res, err := audit.RunAcceptance(out)
	if err != nil {
		return err
	}
	if *outPath != "" {
		if err := writeJSON(*outPath, res); err != nil {
			return err
		}
		fmt.Fprintf(out, "JSON result written to %s\n", *outPath)
	}
	if !res.AllPassed {
		return fmt.Errorf("acceptance checks failed")
	}
	return nil
}

func cmdScale(args []string, out io.Writer) error {
	fs := newFlagSet("scale", io.Discard)
	n := fs.Int("n", 100000, "total instance count")
	outPath := fs.String("out", "", "write JSON result to this path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	res, err := audit.RunScale(*n, out)
	if err != nil {
		return err
	}
	if *outPath != "" {
		if err := writeJSON(*outPath, res); err != nil {
			return err
		}
		fmt.Fprintf(out, "JSON result written to %s\n", *outPath)
	}
	if !res.InvariantOK {
		return fmt.Errorf("scale invariants failed")
	}
	return nil
}

func writeJSON(path string, v any) error {
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create output dir: %w", err)
		}
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return os.WriteFile(path, b, 0o644)
}
