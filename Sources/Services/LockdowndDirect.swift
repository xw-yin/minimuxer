//
//  LockdowndDirect.swift
//  Minimuxer
//
//  Clean-room lockdownd direct dial: dual-stack socket, IPv4-mapped IPv6
//  destination bound to lo0, source bound to a non-loopback interface
//  address (en0 / hotspot bridge). Plain connect to the device's own LAN
//  address times out (peer check / AP hairpin); binding the socket to lo0
//  makes the kernel deliver locally while the non-loopback source passes
//  the iOS peer check. Principle only; no third-party code.
//
//  The idevice FFI TcpProvider stores only an IP and dials IP:port plain
//  for lockdownd (62078) and every StartService dynamic port, so socket
//  options cannot be injected there. Instead we run a local fake usbmuxd
//  on 127.0.0.1: the FFI usbmuxd provider asks it to Connect to a device
//  port (dynamic ports included, carried in the request), and we dial
//  that port with the bound-if socket and splice.
//

import Darwin
import Foundation
internal import MinimuxerCommon

enum LockdowndDirect {
    enum DialMode: String, Equatable, Sendable {
        case mappedDirect
        case mappedWildcard
    }

    private static let expectedLockdownToken = Data("com.apple.mobile.lockdown".utf8)
    private static let queryTypePayload: Data = {
        let xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
            + "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
            + "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">"
            + "<plist version=\"1.0\"><dict><key>Request</key><string>QueryType</string></dict></plist>"
        let body = Data(xml.utf8)
        var length = UInt32(body.count).bigEndian
        var frame = Data(bytes: &length, count: 4)
        frame.append(body)
        return frame
    }()

    static func classify(_ err: Int32) -> String {
        switch err {
        case 0: return "ok"
        case ECONNREFUSED: return "ECONNREFUSED (lockdownd not listening on this route)"
        case ETIMEDOUT: return "ETIMEDOUT (peer check / AP isolation / filtered)"
        case EHOSTUNREACH, ENETUNREACH: return "EHOSTUNREACH/ENETUNREACH (no route)"
        case EACCES, EPERM: return "EACCES/EPERM (sandbox blocked)"
        case ECONNRESET: return "ECONNRESET (peer reset)"
        case ENXIO: return "ENXIO (lo0 interface unavailable)"
        case EPROTO: return "EPROTO (invalid lockdownd QueryType response)"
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

    /// Bound-if dial matching zhosix/ldprobe:
    /// - `.mappedDirect`: no `bind()`, connect `::ffff:<sourceV4>:<port>` with `IPV6_BOUND_IF = lo0`.
    /// - `.mappedWildcard`: `bind(::ffff:<sourceV4>:0)`, connect `::ffff:0.0.0.0:<port>` with `IPV6_BOUND_IF = lo0`.
    /// Returns connected blocking fd, or -1 with errno in `error`.
    static func dial(sourceV4: String, port: UInt16, mode: DialMode, timeoutMs: Int) -> (fd: Int32, error: Int32) {
        let fd = socket(AF_INET6, SOCK_STREAM, 0)
        guard fd >= 0 else { return (-1, errno) }
        var noSigPipe: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
        var noDelay: Int32 = 1
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &noDelay, socklen_t(MemoryLayout<Int32>.size))

        var v6only: Int32 = 0
        guard setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
            let e = errno
            debugLog("[minimuxer] lockdownd-direct: IPV6_V6ONLY=0 failed errno=\(e)")
            close(fd)
            return (-1, e)
        }
        let lo0 = if_nametoindex("lo0")
        guard lo0 != 0 else {
            debugLog("[minimuxer] lockdownd-direct: if_nametoindex(lo0) returned 0")
            close(fd)
            return (-1, ENXIO)
        }
        var idx = lo0
        guard setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size)) == 0 else {
            let e = errno
            debugLog("[minimuxer] lockdownd-direct: IPV6_BOUND_IF=lo0 failed errno=\(e)")
            close(fd)
            return (-1, e)
        }

        let dstV4 = mode == .mappedWildcard ? "0.0.0.0" : sourceV4
        guard var dst = mappedAddr(dstV4, port: port) else {
            close(fd); return (-1, EINVAL)
        }

        if mode == .mappedWildcard {
            guard var src = mappedAddr(sourceV4, port: 0) else {
                close(fd); return (-1, EINVAL)
            }
            let bound = withUnsafePointer(to: &src) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
                }
            }
            guard bound == 0 else { let e = errno; close(fd); return (-1, e) }
        }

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
        let connectErr = errno
        guard connectErr == EINPROGRESS || connectErr == EWOULDBLOCK else {
            close(fd); return (-1, connectErr)
        }

        let deadline = CFAbsoluteTimeGetCurrent() + Double(max(timeoutMs, 1)) / 1000.0
        while true {
            let now = CFAbsoluteTimeGetCurrent()
            if now >= deadline {
                close(fd); return (-1, ETIMEDOUT)
            }
            let remainingMs = Int32(max(1, min(Double(Int32.max), (deadline - now) * 1000.0)))
            var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            let pr = poll(&pfd, 1, remainingMs)
            if pr == 0 { close(fd); return (-1, ETIMEDOUT) }
            if pr < 0 {
                if errno == EINTR { continue }
                let e = errno; close(fd); return (-1, e)
            }
            var sockErr: Int32 = 0
            var len = socklen_t(MemoryLayout<Int32>.size)
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &sockErr, &len)
            guard sockErr == 0 else { close(fd); return (-1, sockErr) }
            _ = fcntl(fd, F_SETFL, flags)
            return (fd, 0)
        }
    }

    /// Backwards-compatible wrapper selecting `.mappedWildcard` when `destV4 == "0.0.0.0"`.
    static func dial(sourceV4: String, destV4: String, port: UInt16, timeoutMs: Int) -> (fd: Int32, error: Int32) {
        let mode: DialMode = destV4 == "0.0.0.0" ? .mappedWildcard : .mappedDirect
        return dial(sourceV4: sourceV4, port: port, mode: mode, timeoutMs: timeoutMs)
    }

    private static func sendAll(_ fd: Int32, _ data: Data, deadline: CFAbsoluteTime) -> Int32 {
        return data.withUnsafeBytes { raw -> Int32 in
            guard let base = raw.baseAddress else { return 0 }
            var offset = 0
            while offset < data.count {
                let written = Darwin.send(fd, base.advanced(by: offset), data.count - offset, 0)
                if written > 0 {
                    offset += written
                    continue
                }
                if written == 0 { return ECONNRESET }
                let err = errno
                if err == EINTR { continue }
                if err == EAGAIN || err == EWOULDBLOCK {
                    let now = CFAbsoluteTimeGetCurrent()
                    if now >= deadline { return ETIMEDOUT }
                    let remainingMs = Int32(max(1, min(Double(Int32.max), (deadline - now) * 1000.0)))
                    var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                    let pr = poll(&pfd, 1, remainingMs)
                    if pr == 0 { return ETIMEDOUT }
                    if pr < 0 {
                        if errno == EINTR { continue }
                        return errno
                    }
                    continue
                }
                return err
            }
            return 0
        }
    }

    private static func recvLockdownFrame(_ fd: Int32, deadline: CFAbsoluteTime) -> (body: Data?, error: Int32) {
        let maxBodyBytes = 16_384
        var collected = Data()
        var chunk = [UInt8](repeating: 0, count: 2048)
        while true {
            let now = CFAbsoluteTimeGetCurrent()
            if now >= deadline { return (nil, ETIMEDOUT) }
            let remainingMs = Int32(max(1, min(Double(Int32.max), (deadline - now) * 1000.0)))
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let pr = poll(&pfd, 1, remainingMs)
            if pr == 0 { return (nil, ETIMEDOUT) }
            if pr < 0 {
                if errno == EINTR { continue }
                return (nil, errno)
            }
            let count = recv(fd, &chunk, chunk.count, 0)
            if count > 0 {
                collected.append(contentsOf: chunk[0..<count])
                if collected.count >= 4 {
                    let bodyLen = collected.withUnsafeBytes { raw in
                        Int(UInt32(bigEndian: raw.loadUnaligned(as: UInt32.self)))
                    }
                    guard bodyLen > 0, bodyLen <= maxBodyBytes else {
                        return (nil, EPROTO)
                    }
                    if collected.count >= 4 + bodyLen {
                        return (collected.subdata(in: 4..<(4 + bodyLen)), 0)
                    }
                }
            } else if count == 0 {
                return (nil, ECONNRESET)
            } else {
                let err = errno
                if err == EINTR || err == EAGAIN || err == EWOULDBLOCK { continue }
                return (nil, err)
            }
        }
    }

    /// Probes lockdownd with a real framed `QueryType` plist handshake, trying
    /// `.mappedDirect` first and `.mappedWildcard` second. TCP connect alone
    /// produces false positives when lockdownd resets on the first request.
    static func probeWithMode(sourceV4: String, timeoutMs: Int) -> (mode: DialMode?, error: Int32) {
        let perModeTimeoutMs = max(timeoutMs, 1000)
        var lastErr: Int32 = ETIMEDOUT
        for mode in [DialMode.mappedDirect, .mappedWildcard] {
            let start = CFAbsoluteTimeGetCurrent()
            let (fd, dialErr) = dial(sourceV4: sourceV4, port: MinimuxerConstants.lockdowndPort,
                                     mode: mode, timeoutMs: perModeTimeoutMs)
            guard fd >= 0 else {
                let ms = Int((CFAbsoluteTimeGetCurrent() - start) * 1000)
                debugLog("[minimuxer] lockdownd-direct: probe \(sourceV4):62078 mode=\(mode.rawValue) dial -> \(classify(dialErr)) (took \(ms)ms, timeout \(perModeTimeoutMs)ms)")
                lastErr = dialErr
                continue
            }
            defer { close(fd) }
            let flags = fcntl(fd, F_GETFL, 0)
            if flags >= 0 { _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK) }
            let deadline = CFAbsoluteTimeGetCurrent() + Double(perModeTimeoutMs) / 1000.0
            let sendErr = sendAll(fd, queryTypePayload, deadline: deadline)
            guard sendErr == 0 else {
                let ms = Int((CFAbsoluteTimeGetCurrent() - start) * 1000)
                debugLog("[minimuxer] lockdownd-direct: probe \(sourceV4):62078 mode=\(mode.rawValue) QueryType send -> \(classify(sendErr)) (took \(ms)ms)")
                lastErr = sendErr
                continue
            }
            let (body, recvErr) = recvLockdownFrame(fd, deadline: deadline)
            let ms = Int((CFAbsoluteTimeGetCurrent() - start) * 1000)
            if recvErr == 0, let body, body.range(of: expectedLockdownToken) != nil {
                debugLog("[minimuxer] lockdownd-direct: probe \(sourceV4):62078 mode=\(mode.rawValue) QueryType -> ok (com.apple.mobile.lockdown, took \(ms)ms)")
                return (mode, 0)
            }
            let err = recvErr != 0 ? recvErr : EPROTO
            debugLog("[minimuxer] lockdownd-direct: probe \(sourceV4):62078 mode=\(mode.rawValue) QueryType recv -> \(classify(err)) (took \(ms)ms)")
            lastErr = err
        }
        return (nil, lastErr)
    }

    static func probe(sourceV4: String, timeoutMs: Int) -> Int32 {
        probeWithMode(sourceV4: sourceV4, timeoutMs: timeoutMs).error
    }
}

/// Local fake usbmuxd: speaks just enough of the usbmuxd plist protocol
/// (ListDevices / ReadPairRecord / ReadBUID / Connect) for the idevice
/// FFI usbmuxd provider. Connect carries the requested device port, so
/// StartService dynamic ports reach the bound-if dialer too.
final class LockdowndFakeUsbmuxd: @unchecked Sendable {
    private let sourceV4: String
    private let dialMode: LockdowndDirect.DialMode
    private let pairingDataProvider: @Sendable () -> Data?
    private var listenFd: Int32 = -1
    private(set) var port: UInt16 = 0
    private let lock = NSLock()
    private var stopped = false
    private var activeFds = Set<Int32>()
    private let acceptExited = DispatchSemaphore(value: 0)

    init(
        sourceV4: String,
        dialMode: LockdowndDirect.DialMode = .mappedDirect,
        pairingDataProvider: @escaping @Sendable () -> Data?
    ) {
        self.sourceV4 = sourceV4
        self.dialMode = dialMode
        self.pairingDataProvider = pairingDataProvider
    }

    func start() -> Bool {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0, listen(fd, 16) == 0 else { close(fd); return false }
        var actual = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &actual) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) }
        }
        listenFd = fd
        port = UInt16(bigEndian: actual.sin_port)
        debugLog("[minimuxer] lockdownd-direct: fake usbmuxd listening 127.0.0.1:\(port) src=\(sourceV4) mode=\(dialMode.rawValue)")
        Thread.detachNewThread { [weak self] in self?.acceptLoop(fd) }
        return port != 0
    }

    func stop() {
        let (shouldStop, fdToClose, fdsToShutdown) = lock.withLock { () -> (Bool, Int32, [Int32]) in
            if stopped { return (false, -1, []) }
            stopped = true
            let fd = listenFd
            listenFd = -1
            return (fd >= 0, fd, Array(activeFds))
        }
        for activeFd in fdsToShutdown {
            shutdown(activeFd, SHUT_RDWR)
        }
        guard shouldStop else { return }
        // Wait for the accept thread to leave before closing: on Darwin
        // close() does not wake a thread blocked in accept(), and the
        // freed fd number can be reused by a rebuilt listener, letting
        // the stale thread steal its connections and dial with the old
        // source address. acceptLoop polls with a timeout and checks
        // `stopped`, so this returns within one poll interval.
        _ = acceptExited.wait(timeout: .now() + 2)
        shutdown(fdToClose, SHUT_RDWR)
        close(fdToClose)
    }

    private var isStopped: Bool { lock.withLock { stopped } }

    private func registerFd(_ fd: Int32) -> Bool {
        lock.withLock {
            if stopped { return false }
            activeFds.insert(fd)
            return true
        }
    }

    private func unregisterAndClose(_ fd: Int32) {
        lock.withLock { _ = activeFds.remove(fd) }
        close(fd)
    }

    private func acceptLoop(_ fd: Int32) {
        defer { acceptExited.signal() }
        while !isStopped {
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let pr = poll(&pfd, 1, 250)
            if pr == 0 { continue }
            if pr < 0 {
                if errno == EINTR { continue }
                return
            }
            if isStopped { return }
            let client = accept(fd, nil, nil)
            if client < 0 {
                if isStopped { return }
                continue
            }
            var noSigPipe: Int32 = 1
            setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
            var noDelay: Int32 = 1
            setsockopt(client, IPPROTO_TCP, TCP_NODELAY, &noDelay, socklen_t(MemoryLayout<Int32>.size))
            guard registerFd(client) else {
                close(client)
                return
            }
            Thread.detachNewThread { [weak self] in
                guard let self else { close(client); return }
                self.handle(client)
            }
        }
    }

    private func readExact(_ fd: Int32, _ count: Int) -> Data? {
        var data = Data()
        var buf = [UInt8](repeating: 0, count: 8192)
        while data.count < count {
            let n = read(fd, &buf, min(buf.count, count - data.count))
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { return nil }
            data.append(buf, count: n)
        }
        return data
    }

    private func writeAll(_ fd: Int32, _ data: Data) -> Bool {
        data.withUnsafeBytes { raw in
            var sent = 0
            while sent < data.count {
                let n = write(fd, raw.baseAddress!.advanced(by: sent), data.count - sent)
                if n < 0 && errno == EINTR { continue }
                if n <= 0 { return false }
                sent += n
            }
            return true
        }
    }

    private func sendPlist(_ fd: Int32, _ dict: [String: Any], tag: UInt32) -> Bool {
        guard let body = try? PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0) else { return false }
        var packet = Data()
        for value in [UInt32(body.count + 16), 1, 8, tag] {
            var le = value.littleEndian
            packet.append(Data(bytes: &le, count: 4))
        }
        packet.append(body)
        return writeAll(fd, packet)
    }

    /// String value from the lockdown pairing record plist (UDID,
    /// SystemBUID), parsed fresh so a reloaded record is picked up.
    private func pairingValue(_ key: String) -> String? {
        guard let data = pairingDataProvider(),
              let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
              let dict = plist as? [String: Any],
              let value = dict[key] as? String, !value.isEmpty else { return nil }
        return value
    }

    private func handle(_ client: Int32) {
        defer { unregisterAndClose(client) }
        while let header = readExact(client, 16) {
            let size = header.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }.littleEndian
            let tag = header.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: 12, as: UInt32.self) }.littleEndian
            guard size > 16, size < 1_048_576, let body = readExact(client, Int(size) - 16),
                  let plist = try? PropertyListSerialization.propertyList(from: body, options: [], format: nil),
                  let dict = plist as? [String: Any],
                  let messageType = dict["MessageType"] as? String else { return }
            switch messageType {
            case "ListDevices":
                // Real UDID from the pairing record, same source as
                // UsbmuxdProxyServer; lockdownd may validate it (and the
                // SystemBUID below) at StartSession.
                guard let udid = pairingValue("UDID") else {
                    debugLog("[minimuxer] lockdownd-direct: pairing record missing UDID, ListDevices empty")
                    guard sendPlist(client, ["DeviceList": [[String: Any]]()], tag: tag) else { return }
                    continue
                }
                debugLog("[minimuxer] lockdownd-direct: ListDevices using pairing-record UDID (…\(udid.suffix(4)))")
                let device: [String: Any] = [
                    "DeviceID": 1,
                    "Properties": ["ConnectionType": "USB", "SerialNumber": udid],
                ]
                guard sendPlist(client, ["DeviceList": [device]], tag: tag) else { return }
            case "ReadPairRecord":
                guard let data = pairingDataProvider() else {
                    _ = sendPlist(client, ["Number": 2], tag: tag)
                    return
                }
                guard sendPlist(client, ["PairRecordData": data], tag: tag) else { return }
            case "ReadBUID":
                let buid = pairingValue("SystemBUID") ?? "00000000-0000-0000-0000-000000000000"
                debugLog("[minimuxer] lockdownd-direct: ReadBUID using pairing-record SystemBUID (…\(buid.suffix(4)))")
                guard sendPlist(client, ["BUID": buid], tag: tag) else { return }
            case "Connect":
                // PortNumber arrives byte-swapped (client sends port.to_be()).
                let raw = (dict["PortNumber"] as? NSNumber)?.uint32Value ?? 0
                let devicePort = UInt16(truncatingIfNeeded: raw).byteSwapped
                let altMode: LockdowndDirect.DialMode = dialMode == .mappedDirect ? .mappedWildcard : .mappedDirect
                let start = CFAbsoluteTimeGetCurrent()
                var usedMode = dialMode
                var (fd, err) = LockdowndDirect.dial(sourceV4: sourceV4, port: devicePort,
                                                     mode: dialMode, timeoutMs: 5000)
                if fd < 0 {
                    let retry = LockdowndDirect.dial(sourceV4: sourceV4, port: devicePort,
                                                     mode: altMode, timeoutMs: 5000)
                    if retry.fd >= 0 {
                        fd = retry.fd
                        err = retry.error
                        usedMode = altMode
                    } else {
                        err = retry.error
                    }
                }
                let ms = Int((CFAbsoluteTimeGetCurrent() - start) * 1000)
                debugLog("[minimuxer] lockdownd-direct: bound-if dial \(sourceV4):\(devicePort) mode=\(usedMode.rawValue) via fake usbmuxd -> \(LockdowndDirect.classify(err)) (took \(ms)ms)")
                guard fd >= 0 else {
                    _ = sendPlist(client, ["Number": 3], tag: tag)
                    return
                }
                guard registerFd(fd) else {
                    close(fd)
                    return
                }
                defer { unregisterAndClose(fd) }
                guard sendPlist(client, ["Number": 0], tag: tag) else { return }
                splice(client, fd)
                return
            default:
                guard sendPlist(client, ["Number": 1], tag: tag) else { return }
            }
        }
    }

    private func splice(_ a: Int32, _ b: Int32) {
        var buf = [UInt8](repeating: 0, count: 65536)
        var aOpen = true
        var bOpen = true
        while aOpen || bOpen {
            var pfds: [pollfd] = []
            var sides: [(src: Int32, dst: Int32, isA: Bool)] = []
            if aOpen {
                pfds.append(pollfd(fd: a, events: Int16(POLLIN), revents: 0))
                sides.append((a, b, true))
            }
            if bOpen {
                pfds.append(pollfd(fd: b, events: Int16(POLLIN), revents: 0))
                sides.append((b, a, false))
            }
            let rc = poll(&pfds, nfds_t(pfds.count), -1)
            if rc < 0 {
                if errno == EINTR { continue }
                return
            }
            if rc == 0 { continue }
            for i in 0..<pfds.count where pfds[i].revents & Int16(POLLIN | POLLHUP | POLLERR | POLLNVAL) != 0 {
                let side = sides[i]
                let n = read(side.src, &buf, buf.count)
                if n < 0 && errno == EINTR { continue }
                if n <= 0 {
                    if side.isA { aOpen = false } else { bOpen = false }
                    shutdown(side.dst, SHUT_WR)
                    continue
                }
                let wroteAll = buf.withUnsafeBytes { raw -> Bool in
                    guard let base = raw.baseAddress else { return true }
                    var sent = 0
                    while sent < n {
                        let w = write(side.dst, base.advanced(by: sent), n - sent)
                        if w < 0 && errno == EINTR { continue }
                        if w <= 0 { return false }
                        sent += w
                    }
                    return true
                }
                if !wroteAll { return }
            }
        }
    }
}
