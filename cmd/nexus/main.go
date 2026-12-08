package main

import (
	"fmt"
	"os"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		fmt.Println("nexus — personal distributed workspace network")
		fmt.Println("usage: nexus <join|devices|doctor|ui> ...")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version":
		fmt.Println("nexus", version)
	case "join", "doctor", "devices", "ui":
		fmt.Printf("nexus %s: not implemented yet (iteration I1)\n", os.Args[1])
		os.Exit(1)
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", os.Args[1])
		os.Exit(2)
	}
}
