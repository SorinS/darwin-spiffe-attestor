//go:build darwin

package main

/*
#include <libproc.h>
#include <sys/proc_info.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>

// Helper to get all PIDs
int get_all_pids(pid_t **pids) {
    int num_pids = proc_listpids(PROC_ALL_PIDS, 0, NULL, 0);
    if (num_pids <= 0) return 0;

    *pids = (pid_t *)malloc(num_pids * sizeof(pid_t));
    if (*pids == NULL) return 0;

    num_pids = proc_listpids(PROC_ALL_PIDS, 0, *pids, num_pids * sizeof(pid_t));
    return num_pids / sizeof(pid_t);
}

// Helper to get process name
int get_proc_name(pid_t pid, char *name, int name_size) {
    return proc_name(pid, name, name_size);
}

// Helper to get number of FDs for a process
int get_fd_count(pid_t pid) {
    return proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0) / sizeof(struct proc_fdinfo);
}

// Helper to get FD info
int get_fd_info(pid_t pid, struct proc_fdinfo *fds, int count) {
    return proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, count * sizeof(struct proc_fdinfo));
}

// Get UID for a process
uid_t get_proc_uid(pid_t pid) {
    struct proc_bsdinfo info;
    int size = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, sizeof(info));
    if (size == sizeof(info)) {
        return info.pbi_uid;
    }
    return (uid_t)-1;
}

// Structure to hold extracted TCP socket info
typedef struct {
    int is_tcp;
    uint32_t local_addr;    // IPv4 address in network byte order
    uint16_t local_port;    // Port in network byte order
    uint32_t remote_addr;   // IPv4 address in network byte order
    uint16_t remote_port;   // Port in network byte order
} tcp_socket_info_t;

// Extract TCP socket info from a file descriptor
int get_tcp_socket_info(pid_t pid, int fd, tcp_socket_info_t *info) {
    struct socket_fdinfo si;
    int size = proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, &si, sizeof(si));
    if (size != sizeof(si)) {
        return 0;
    }

    // Check if it's a TCP socket
    if (si.psi.soi_kind != SOCKINFO_TCP) {
        info->is_tcp = 0;
        return 1;
    }

    info->is_tcp = 1;

    // Access the TCP info through the union
    struct tcp_sockinfo *tcp = (struct tcp_sockinfo *)&si.psi.soi_proto;

    // Get local address (IPv4)
    info->local_addr = tcp->tcpsi_ini.insi_laddr.ina_46.i46a_addr4.s_addr;
    info->local_port = tcp->tcpsi_ini.insi_lport;

    // Get remote address (IPv4)
    info->remote_addr = tcp->tcpsi_ini.insi_faddr.ina_46.i46a_addr4.s_addr;
    info->remote_port = tcp->tcpsi_ini.insi_fport;

    return 1;
}
*/
import "C"

import (
	"encoding/binary"
	"fmt"
	"net"
	"unsafe"
)

// ConnectionInfo holds information about a TCP connection's owning process
type ConnectionInfo struct {
	PID         int
	UID         uint32
	ProcessName string
}

// FindProcessByConnection finds the process owning a TCP connection
// clientIP and clientPort are the client's local address (server sees this as RemoteAddr)
func FindProcessByConnection(clientIP string, clientPort int) (*ConnectionInfo, error) {
	targetIP := net.ParseIP(clientIP)
	if targetIP == nil {
		return nil, fmt.Errorf("invalid IP: %s", clientIP)
	}

	// Convert to IPv4 if it's IPv4-mapped IPv6
	if v4 := targetIP.To4(); v4 != nil {
		targetIP = v4
	}

	// Convert target IP to uint32 for comparison (network byte order)
	targetIPUint := binary.BigEndian.Uint32(targetIP.To4())

	// Get all PIDs
	var pids *C.pid_t
	numPids := C.get_all_pids(&pids)
	if numPids <= 0 {
		return nil, fmt.Errorf("failed to get process list")
	}
	defer C.free(unsafe.Pointer(pids))

	pidSlice := unsafe.Slice(pids, numPids)

	// Iterate through all processes
	for i := 0; i < int(numPids); i++ {
		pid := pidSlice[i]
		if pid == 0 {
			continue
		}

		// Get FD count for this process
		fdCount := C.get_fd_count(pid)
		if fdCount <= 0 {
			continue
		}

		// Get FD info
		fds := make([]C.struct_proc_fdinfo, fdCount)
		actualCount := C.get_fd_info(pid, &fds[0], fdCount)
		if actualCount <= 0 {
			continue
		}

		numFds := actualCount / C.int(C.sizeof_struct_proc_fdinfo)

		// Check each file descriptor
		for j := C.int(0); j < numFds; j++ {
			fd := fds[j]

			// Only interested in sockets
			if fd.proc_fdtype != C.PROX_FDTYPE_SOCKET {
				continue
			}

			// Get TCP socket info
			var tcpInfo C.tcp_socket_info_t
			if C.get_tcp_socket_info(pid, C.int(fd.proc_fd), &tcpInfo) == 0 {
				continue
			}

			if tcpInfo.is_tcp == 0 {
				continue
			}

			// Compare local address and port
			// Port is in network byte order, need to convert
			sockPort := ntohs(uint16(tcpInfo.local_port))
			sockIPUint := uint32(tcpInfo.local_addr)

			if sockIPUint == targetIPUint && int(sockPort) == clientPort {
				// Found it!
				return getProcessInfo(int(pid)), nil
			}
		}
	}

	return nil, fmt.Errorf("no process found for %s:%d", clientIP, clientPort)
}

func getProcessInfo(pid int) *ConnectionInfo {
	info := &ConnectionInfo{PID: pid}

	// Get process name
	name := make([]C.char, 256)
	if C.get_proc_name(C.pid_t(pid), &name[0], 256) > 0 {
		info.ProcessName = C.GoString(&name[0])
	}

	// Get UID
	uid := C.get_proc_uid(C.pid_t(pid))
	if uid != C.uid_t(^C.uid_t(0)) {
		info.UID = uint32(uid)
	}

	return info
}

// ntohs converts network byte order to host byte order (16-bit)
func ntohs(n uint16) uint16 {
	return (n>>8)&0xff | (n&0xff)<<8
}