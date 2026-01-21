//go:build darwin

package main

import (
	"fmt"
	"os"
	"strconv"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	// Check for debug mode: darwin-pid -debug <pid>
	if os.Args[1] == "-debug" || os.Args[1] == "--debug" {
		if len(os.Args) < 3 {
			fmt.Println("Usage: darwin-pid -debug <pid>")
			fmt.Println("Example: darwin-pid -debug 1234")
			os.Exit(1)
		}
		pid, err := strconv.Atoi(os.Args[2])
		if err != nil {
			fmt.Printf("Invalid PID: %s\n", os.Args[2])
			os.Exit(1)
		}
		fmt.Printf("Debugging sockets for PID %d...\n", pid)
		DebugProcessSockets(pid)
		return
	}

	if len(os.Args) < 3 {
		printUsage()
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

func printUsage() {
	fmt.Println("Usage: darwin-pid <ip> <port>")
	fmt.Println("       darwin-pid -debug <pid>")
	fmt.Println("")
	fmt.Println("Examples:")
	fmt.Println("  darwin-pid 127.0.0.1 52341    # Find process by connection")
	fmt.Println("  darwin-pid -debug 1234        # Debug: show all TCP sockets for a PID")
	fmt.Println("")
	fmt.Println("This tool finds the process owning a TCP connection using macOS libproc")
}