// pgwu-wal-rollback converts an offline PGW-U journal for Release A.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
)

func main() {
	from := flag.String("from", "", "absolute path to the offline PGW-U WAL")
	to := flag.String("to", "", "new absolute path for the Release A WAL")
	limit := flag.Int64("max-bytes", rules.DefaultWALMaxBytes, "maximum journal size")
	flag.Parse()
	if *from == "" || *to == "" || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	count, err := rules.WriteReleaseAWAL(*from, *to, *limit)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("Release A journal validated with %d live sessions.\n", count)
}
