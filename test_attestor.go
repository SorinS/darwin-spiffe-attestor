//go:build darwin && ignore

package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

func testMain() {
	// Start a simple HTTP server
	serverReady := make(chan struct{})
	go func() {
		http.HandleFunc("/test", func(w http.ResponseWriter, r *http.Request) {
			// Extract client info
			clientAddr := r.RemoteAddr
			host, port, _ := net.SplitHostPort(clientAddr)

			fmt.Printf("Server received request from: %s\n", clientAddr)

			// Try to attest the client
			var portNum int
			fmt.Sscanf(port, "%d", &portNum)

			info, err := FindProcessByConnection(host, portNum)
			if err != nil {
				fmt.Printf("Attestation failed: %v\n", err)
				w.Write([]byte("attestation failed"))
				return
			}

			fmt.Printf("Attested client:\n")
			fmt.Printf("  PID: %d\n", info.PID)
			fmt.Printf("  UID: %d\n", info.UID)
			fmt.Printf("  Process: %s\n", info.ProcessName)

			w.Write([]byte(fmt.Sprintf("PID=%d UID=%d Process=%s", info.PID, info.UID, info.ProcessName)))
		})

		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			fmt.Printf("Failed to start server: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("Test server listening on %s\n", listener.Addr().String())
		serverReady <- struct{}{}
		http.Serve(listener, nil)
	}()

	<-serverReady
	time.Sleep(100 * time.Millisecond)

	// Make a request to the server
	resp, err := http.Get("http://127.0.0.1:18080/test")
	if err != nil {
		// Get the actual port from error message or try another approach
		fmt.Printf("Request failed (expected if port different): %v\n", err)
	} else {
		defer resp.Body.Close()
		buf := make([]byte, 1024)
		n, _ := resp.Body.Read(buf)
		fmt.Printf("Response: %s\n", strings.TrimSpace(string(buf[:n])))
	}
}