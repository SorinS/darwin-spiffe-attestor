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

    // Check address family - support both IPv4 and IPv6
    int family = si.psi.soi_family;

    if (family == AF_INET) {
        // IPv4 socket
        info->local_addr = tcp->tcpsi_ini.insi_laddr.ina_46.i46a_addr4.s_addr;
        info->local_port = tcp->tcpsi_ini.insi_lport;
        info->remote_addr = tcp->tcpsi_ini.insi_faddr.ina_46.i46a_addr4.s_addr;
        info->remote_port = tcp->tcpsi_ini.insi_fport;
    } else if (family == AF_INET6) {
        // IPv6 socket - check if it's IPv4-mapped
        struct in6_addr *laddr6 = &tcp->tcpsi_ini.insi_laddr.ina_6;
        struct in6_addr *faddr6 = &tcp->tcpsi_ini.insi_faddr.ina_6;

        // Check for IPv4-mapped IPv6 address (::ffff:x.x.x.x)
        if (IN6_IS_ADDR_V4MAPPED(laddr6)) {
            // Extract IPv4 part from the last 4 bytes
            info->local_addr = *(uint32_t*)&laddr6->s6_addr[12];
        } else {
            // Pure IPv6 - store as 0 for now (won't match IPv4 queries)
            info->local_addr = 0;
        }

        if (IN6_IS_ADDR_V4MAPPED(faddr6)) {
            info->remote_addr = *(uint32_t*)&faddr6->s6_addr[12];
        } else {
            info->remote_addr = 0;
        }

        info->local_port = tcp->tcpsi_ini.insi_lport;
        info->remote_port = tcp->tcpsi_ini.insi_fport;
    } else {
        // Unknown family
        info->is_tcp = 0;
        return 1;
    }

    return 1;
}
*/
import "C"

import (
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

	// Convert target IP to uint32 for comparison
	// Note: macOS kernel stores socket addresses in host byte order (little-endian on ARM/x86)
	// So we convert our target IP to little-endian uint32 for comparison
	ipBytes := targetIP.To4()
	targetIPUint := uint32(ipBytes[0]) | uint32(ipBytes[1])<<8 | uint32(ipBytes[2])<<16 | uint32(ipBytes[3])<<24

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

// DebugProcessSockets prints all TCP sockets for a given PID (for debugging)
func DebugProcessSockets(pid int) {
	fdCount := C.get_fd_count(C.pid_t(pid))
	if fdCount <= 0 {
		fmt.Printf("PID %d: no file descriptors or access denied\n", pid)
		return
	}

	fds := make([]C.struct_proc_fdinfo, fdCount)
	actualCount := C.get_fd_info(C.pid_t(pid), &fds[0], fdCount)
	if actualCount <= 0 {
		fmt.Printf("PID %d: failed to get FD info\n", pid)
		return
	}

	numFds := actualCount / C.int(C.sizeof_struct_proc_fdinfo)
	fmt.Printf("PID %d: %d file descriptors\n", pid, numFds)

	for j := C.int(0); j < numFds; j++ {
		fd := fds[j]

		if fd.proc_fdtype != C.PROX_FDTYPE_SOCKET {
			continue
		}

		var tcpInfo C.tcp_socket_info_t
		if C.get_tcp_socket_info(C.pid_t(pid), C.int(fd.proc_fd), &tcpInfo) == 0 {
			fmt.Printf("  FD %d: socket (failed to get info)\n", fd.proc_fd)
			continue
		}

		if tcpInfo.is_tcp == 0 {
			fmt.Printf("  FD %d: non-TCP socket\n", fd.proc_fd)
			continue
		}

		localPort := ntohs(uint16(tcpInfo.local_port))
		remotePort := ntohs(uint16(tcpInfo.remote_port))

		// Convert uint32 to IP
		localIP := uint32ToIP(uint32(tcpInfo.local_addr))
		remoteIP := uint32ToIP(uint32(tcpInfo.remote_addr))

		fmt.Printf("  FD %d: TCP %s:%d -> %s:%d\n",
			fd.proc_fd, localIP, localPort, remoteIP, remotePort)
	}
}

// uint32ToIP converts a network byte order uint32 to IP string
func uint32ToIP(ip uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d",
		byte(ip), byte(ip>>8), byte(ip>>16), byte(ip>>24))
}