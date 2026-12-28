//
//  LockdowndDirect.swift
//  Minimuxer
//
//  Clean-room lockdownd direct dial: dual-stack socket, IPv4-mapped IPv6
//  destination bound to lo0, source bound to a non-loopback interface
//  address (en0 / hotspot bridge). Principle only; no third-party code.
//

import Foundation
internal import MinimuxerCommon

enum LockdowndDirect {
    static func classify(_ err: Int32) -> String {
        switch err {
        case 0: return "ok"
        case ECONNREFUSED: return "ECONNREFUSED (lockdownd not listening on this route)"
        case ETIMEDOUT: return "ETIMEDOUT (peer check / AP isolation / filtered)"
        case EHOSTUNREACH, ENETUNREACH: return "EHOSTUNREACH/ENETUNREACH (no route)"
        case EACCES, EPERM: return "EACCES/EPERM (sandbox blocked)"
        case ECONNRESET: return "ECONNRESET (peer reset)"
        default: return "errno=\(err) \(String(cString: strerror(err)))"
        }
    }

    private static func mappedAddr(_ v4: String, port: UInt16) -> sockaddr_in6? {
        var addr = sockaddr_in6()
        addr.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        addr.sin6_family = sa_family_t(AF_INET6)
        addr.sin6_port = port.bigEndian
        var v4addr = in_addr()
        guard inet_pton(AF_INET, v4, &v4addr) == 1 else { return nil }
        withUnsafeMutableBytes(of: &addr.sin6_addr) { raw in
            raw[10] = 0xff
            raw[11] = 0xff
            withUnsafeBytes(of: v4addr) { src in
                raw[12] = src[0]; raw[13] = src[1]; raw[14] = src[2]; raw[15] = src[3]
            }
        }
        return addr
    }

    /// Dial lockdownd on the device's own interface address via lo0.
    /// Returns connected fd, or -1 with errno in `error`.
    static func dial(sourceV4: String, port: UInt16, timeoutMs: Int) -> (fd: Int32, error: Int32) {
        let fd = socket(AF_INET6, SOCK_STREAM, 0)
        guard fd >= 0 else { return (-1, errno) }
        var v6only: Int32 = 0
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, socklen_t(MemoryLayout<Int32>.size))
        let lo0 = if_nametoindex("lo0")
        if lo0 != 0 {
            var idx = lo0
            setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size))
        }
        guard var src = mappedAddr(sourceV4, port: 0), var dst = mappedAddr(sourceV4, port: port) else {
            close(fd); return (-1, EINVAL)
        }
        let bound = withUnsafePointer(to: &src) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
            }
        }
        guard bound == 0 else { let e = errno; close(fd); return (-1, e) }

        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        let rc = withUnsafePointer(to: &dst) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
            }
        }
        if rc == 0 {
            _ = fcntl(fd, F_SETFL, flags)
            return (fd, 0)
        }
        guard errno == EINPROGRESS else { let e = errno; close(fd); return (-1, e) }
        var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        let pr = poll(&pfd, 1, Int32(timeoutMs))
        if pr == 0 { close(fd); return (-1, ETIMEDOUT) }
        guard pr > 0 else { let e = errno; close(fd); return (-1, e) }
        var sockErr: Int32 = 0
        var len = socklen_t(MemoryLayout<Int32>.size)
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &sockErr, &len)
        guard sockErr == 0 else { close(fd); return (-1, sockErr) }
        _ = fcntl(fd, F_SETFL, flags)
        return (fd, 0)
    }

    static func probe(sourceV4: String, port: UInt16, timeoutMs: Int) -> Int32 {
        let (fd, err) = dial(sourceV4: sourceV4, port: port, timeoutMs: timeoutMs)
        if fd >= 0 { close(fd) }
        debugLog("[minimuxer] lockdownd-direct probe src=\(sourceV4) port=\(port) -> \(classify(err))")
        return err
    }
}

/// Local 127.0.0.1 forwarder: the FFI creates its own sockets to the
/// gateway endpoint, so point it here and splice each connection to
/// lockdownd via the direct dial above.
final class LockdowndForwarder: @unchecked Sendable {
    let sourceV4: String
    private(set) var port: UInt16 = 0
    private var listenFd: Int32 = -1
    private let lock = NSLock()

    init(sourceV4: String) { self.sourceV4 = sourceV4 }

    @discardableResult
    func start() -> Bool {
        lock.lock(); defer { lock.unlock() }
        if listenFd >= 0 { return true }
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let ok = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0
            }
        }
        guard ok, listen(fd, 16) == 0 else { close(fd); return false }
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) }
        }
        port = UInt16(bigEndian: addr.sin_port)
        listenFd = fd
        debugLog("[minimuxer] lockdownd-direct forwarder listening 127.0.0.1:\(port) src=\(sourceV4)")
        DispatchQueue.global(qos: .utility).async { [weak self] in self?.acceptLoop(fd) }
        return true
    }

    func stop() {
        lock.lock(); defer { lock.unlock() }
        if listenFd >= 0 { close(listenFd); listenFd = -1 }
    }

    private func acceptLoop(_ fd: Int32) {
        while true {
            let client = accept(fd, nil, nil)
            if client < 0 { return }
            DispatchQueue.global(qos: .utility).async { [weak self] in
                guard let self else { close(client); return }
                let (upstream, err) = LockdowndDirect.dial(
                    sourceV4: self.sourceV4,
                    port: MinimuxerConstants.lockdowndPort,
                    timeoutMs: MinimuxerConstants.defaultTCPProbeTimeoutMs * 4)
                guard upstream >= 0 else {
                    debugLog("[minimuxer] lockdownd-direct forwarder dial failed: \(LockdowndDirect.classify(err))")
                    close(client); return
                }
                Self.splice(client, upstream)
            }
        }
    }

    private static func splice(_ a: Int32, _ b: Int32) {
        let group = DispatchGroup()
        for (from, to) in [(a, b), (b, a)] {
            group.enter()
            DispatchQueue.global(qos: .utility).async {
                var buf = [UInt8](repeating: 0, count: 65536)
                while true {
                    let n = recv(from, &buf, buf.count, 0)
                    if n <= 0 { break }
                    var sent = 0
                    while sent < n {
                        let s = send(to, Array(buf[sent..<n]), n - sent, 0)
                        if s <= 0 { break }
                        sent += s
                    }
                    if sent < n { break }
                }
                shutdown(to, SHUT_WR)
                group.leave()
            }
        }
        group.notify(queue: .global(qos: .utility)) {
            close(a); close(b)
        }
    }
}
