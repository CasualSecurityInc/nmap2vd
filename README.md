# nmap2vd

`nmap2vd` converts saved nmap XML (`nmap -oX` or `-oA`) into a [VisiData](https://www.visidata.org/)-ready (an interactive terminal spreadsheet for sorting, filtering, joining, and exploring tabular data) workbook directory of TSV sheets.

## How To

```sh
nmap -oX scan.xml <target>
nmap2vd scan.xml
cd nmap2vd-scan
./vd-open.sh
```

## Usage

```sh
nmap2vd scan.xml
nmap2vd convert scan.xml -o outdir
nmap2vd diff old.xml new.xml -o outdir
nmap2vd open outdir
nmap2vd version
```

The default output directory is `nmap2vd-<input-basename>/`. Existing output directories fail unless `--force` is passed.

Open a generated workbook with:

```sh
cd nmap2vd-scan
./vd-open.sh
```

Or open the stable TSV sheets directly:

```sh
vd sheets/*.tsv
```

The generated `views/*.vdj` files are best-effort VisiData presets. The TSV sheets are the stable interface and do not require a Python plugin.

## Install

From source:

```sh
go install github.com/CasualSecurityInc/nmap2vd@latest
```

Release archives include a standalone binary and checksums.

## Workbook Layout

```text
outdir/
  manifest.json
  README.md
  vd-open.sh
  vd-open.ps1
  sheets/
    hosts.tsv
    addresses.tsv
    hostnames.tsv
    ports.tsv
    scripts.tsv
    script_kv.tsv
    services.tsv
    os.tsv
    findings.tsv
    scan_meta.tsv
    deltas.tsv        # diff output only
  views/
    overview.vdj
    web.vdj
    remote-admin.vdj
    scripts.vdj
    findings.vdj
```

## Scope

Version 1 is XML-only and does not launch nmap scans. It does not require global Python packages, VisiData plugins, or a Go toolchain on machines using release binaries.
