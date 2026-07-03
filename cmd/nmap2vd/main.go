package main

import (
	"os"

	"github.com/CasualSecurityInc/nmap2vd/internal/nmap2vd"
)

var version = "dev"

func main() {
	nmap2vd.Main(os.Args[1:], version)
}
