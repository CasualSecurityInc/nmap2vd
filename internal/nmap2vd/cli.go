package nmap2vd

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func Main(args []string, version string) {
	if err := RunCLI(args, version); err != nil {
		fmt.Fprintln(os.Stderr, "nmap2vd:", err)
		os.Exit(1)
	}
}

func RunCLI(args []string, version string) error {
	if len(args) == 0 {
		usage(os.Stderr)
		return errors.New("missing command or XML input")
	}

	switch args[0] {
	case "-h", "--help", "help":
		usage(os.Stdout)
		return nil
	case "version":
		fmt.Fprintln(os.Stdout, version)
		return nil
	case "convert":
		return runConvert(args[1:], version)
	case "diff":
		return runDiff(args[1:], version)
	case "open":
		return runOpen(args[1:])
	default:
		return runDefaultConvert(args, version)
	}
}

func runDefaultConvert(args []string, version string) error {
	positionals, outdir, force, err := ParseOutputFlags(args)
	if err != nil {
		return err
	}
	if len(positionals) != 1 {
		return fmt.Errorf("expected one XML input, got %d", len(positionals))
	}
	input := positionals[0]
	if outdir == "" {
		outdir = DefaultOutputDir(input)
	}
	if err := ConvertFile(input, outdir, version, ConvertOptions{Force: force}); err != nil {
		return err
	}
	fmt.Fprintf(os.Stdout, "wrote %s\n", outdir)
	return nil
}

func runConvert(args []string, version string) error {
	positionals, outdir, force, err := ParseOutputFlags(args)
	if err != nil {
		return err
	}
	if len(positionals) != 1 {
		return fmt.Errorf("convert expects one XML input, got %d", len(positionals))
	}
	input := positionals[0]
	if outdir == "" {
		outdir = DefaultOutputDir(input)
	}
	if err := ConvertFile(input, outdir, version, ConvertOptions{Force: force}); err != nil {
		return err
	}
	fmt.Fprintf(os.Stdout, "wrote %s\n", outdir)
	return nil
}

func runDiff(args []string, version string) error {
	positionals, outdir, force, err := ParseOutputFlags(args)
	if err != nil {
		return err
	}
	if len(positionals) != 2 {
		return fmt.Errorf("diff expects old and new XML inputs, got %d", len(positionals))
	}
	if outdir == "" {
		outdir = "nmap2vd-diff"
	}
	if err := DiffFiles(positionals[0], positionals[1], outdir, version, ConvertOptions{Force: force}); err != nil {
		return err
	}
	fmt.Fprintf(os.Stdout, "wrote %s\n", outdir)
	return nil
}

func runOpen(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("open expects one workbook directory, got %d", len(args))
	}
	outdir := args[0]
	sheets, err := filepath.Glob(filepath.Join(outdir, "sheets", "*.tsv"))
	if err != nil {
		return fmt.Errorf("find sheets: %w", err)
	}
	if len(sheets) == 0 {
		return fmt.Errorf("no TSV sheets found under %s", filepath.Join(outdir, "sheets"))
	}
	cmdArgs := []string{}
	overview := filepath.Join(outdir, "views", "overview.vdj")
	if _, err := os.Stat(overview); err == nil {
		cmdArgs = append(cmdArgs, "--play", overview)
	}
	cmdArgs = append(cmdArgs, sheets...)
	cmd := exec.Command("vd", cmdArgs...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("run vd: %w", err)
	}
	return nil
}

func usage(out *os.File) {
	fmt.Fprintln(out, `Usage:
  nmap2vd scan.xml [-o outdir] [--force]
  nmap2vd convert scan.xml -o outdir [--force]
  nmap2vd diff old.xml new.xml -o outdir [--force]
  nmap2vd open outdir
  nmap2vd version`)
}

func ParseOutputFlags(args []string) ([]string, string, bool, error) {
	var positionals []string
	var outdir string
	var force bool
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--force":
			force = true
		case arg == "-o" || arg == "--output":
			i++
			if i >= len(args) {
				return nil, "", false, fmt.Errorf("%s requires a value", arg)
			}
			outdir = args[i]
		case strings.HasPrefix(arg, "-o="):
			outdir = strings.TrimPrefix(arg, "-o=")
		case strings.HasPrefix(arg, "--output="):
			outdir = strings.TrimPrefix(arg, "--output=")
		case strings.HasPrefix(arg, "-"):
			return nil, "", false, fmt.Errorf("unknown flag %s", arg)
		default:
			positionals = append(positionals, arg)
		}
	}
	return positionals, outdir, force, nil
}
