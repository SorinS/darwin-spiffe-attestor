//go:build darwin

package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Println("Usage: darwin-spiffe-attestor <ip> <port>")
		fmt.Println("Example: darwin-spiffe-attestor 127.0.0.1 52341")
		fmt.Println("\nThis tool finds the process owning a TCP connection using macOS libproc")
		os.Exit(1)
	}

	ip := os.Args[1]
	port := 0
	fmt.Sscanf(os.Args[2], "%d", &port)

	fmt.Printf("Looking up process for connection %s:%d...\n", ip, port)

	info, err := FindProcessByConnection(ip, port)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Found process:\n")
	fmt.Printf("  PID:          %d\n", info.PID)
	fmt.Printf("  UID:          %d\n", info.UID)
	fmt.Printf("  Process Name: %s\n", info.ProcessName)
}