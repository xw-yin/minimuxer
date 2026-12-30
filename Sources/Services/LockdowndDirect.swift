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

    /// Bound-if dial to `destV4:port` with source `sourceV4` (same address
    /// for lockdownd direct: the device's own interface address).
    /// Returns connected fd, or -1 with errno in `error`.
    static func dial(sourceV4: String, destV4: String, port: UInt16, timeoutMs: Int) -> (fd: Int32, error: Int32) {
        let fd = socket(AF_INET6, SOCK_STREAM, 0)
        guard fd >= 0 else { return (-1, errno) }
        var v6only: Int32 = 0
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, socklen_t(MemoryLayout<Int32>.size))
        var noSigPipe: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
        let lo0 = if_nametoindex("lo0")
        if lo0 != 0 {
            var idx = lo0
            let rc = setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size))
            if rc != 0 {
                let e = errno
                debugLog("[minimuxer] lockdownd-direct: IPV6_BOUND_IF=lo0 failed errno=\(e)")
            }
        }
        guard var src = mappedAddr(sourceV4, port: 0), var dst = mappedAddr(destV4, port: port) else {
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

    static func probe(sourceV4: String, timeoutMs: Int) -> Int32 {
        let start = CFAbsoluteTimeGetCurrent()
        let (fd, err) = dial(sourceV4: sourceV4, destV4: sourceV4,
                             port: MinimuxerConstants.lockdowndPort, timeoutMs: timeoutMs)
        if fd >= 0 { close(fd) }
        let ms = Int((CFAbsoluteTimeGetCurrent() - start) * 1000)
        debugLog("[minimuxer] lockdownd-direct: bound-if dial \(sourceV4):62078 (src=\(sourceV4) bound=lo0) -> \(classify(err)) (took \(ms)ms, timeout \(timeoutMs)ms)")
        return err
    }
}

/// Local fake usbmuxd: speaks just enough of the usbmuxd plist protocol
/// (ListDevices / ReadPairRecord / ReadBUID / Connect) for the idevice
/// FFI usbmuxd provider. Connect carries the requested device port, so
/// StartService dynamic ports reach the bound-if dialer too.
final class LockdowndFakeUsbmuxd: @unchecked Sendable {
    private let sourceV4: String
    private let pairingDataProvider: @Sendable () -> Data?
    private var listenFd: Int32 = -1
    private(set) var port: UInt16 = 0
    private let lock = NSLock()
    private var stopped = false
    private let acceptExited = DispatchSemaphore(value: 0)

    init(sourceV4: String, pairingDataProvider: @escaping @Sendable () -> Data?) {
        self.sourceV4 = sourceV4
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
        debugLog("[minimuxer] lockdownd-direct: fake usbmuxd listening 127.0.0.1:\(port) src=\(sourceV4)")
        Thread.detachNewThread { [weak self] in self?.acceptLoop(fd) }
        return port != 0
    }

    func stop() {
        let alreadyStopped = lock.withLock { let was = stopped; stopped = true; return was }
        guard listenFd >= 0, !alreadyStopped else { return }
        // Wait for the accept thread to leave before closing: on Darwin
        // close() does not wake a thread blocked in accept(), and the
        // freed fd number can be reused by a rebuilt listener, letting
        // the stale thread steal its connections and dial with the old
        // source address. acceptLoop polls with a timeout and checks
        // `stopped`, so this returns within one poll interval.
        _ = acceptExited.wait(timeout: .now() + 2)
        shutdown(listenFd, SHUT_RDWR); close(listenFd); listenFd = -1
    }

    private var isStopped: Bool { lock.withLock { stopped } }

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
            Thread.detachNewThread { [weak self] in self?.handle(client) }
        }
    }

    private func readExact(_ fd: Int32, _ count: Int) -> Data? {
        var data = Data()
        var buf = [UInt8](repeating: 0, count: 8192)
        while data.count < count {
            let n = read(fd, &buf, min(buf.count, count - data.count))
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
        defer { close(client) }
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
                let start = CFAbsoluteTimeGetCurrent()
                let (fd, err) = LockdowndDirect.dial(sourceV4: sourceV4, destV4: sourceV4,
                                                     port: devicePort, timeoutMs: 5000)
                let ms = Int((CFAbsoluteTimeGetCurrent() - start) * 1000)
                debugLog("[minimuxer] lockdownd-direct: bound-if dial \(sourceV4):\(devicePort) via fake usbmuxd -> \(LockdowndDirect.classify(err)) (took \(ms)ms)")
                guard fd >= 0 else {
                    _ = sendPlist(client, ["Number": 3], tag: tag)
                    return
                }
                guard sendPlist(client, ["Number": 0], tag: tag) else { close(fd); return }
                splice(client, fd)
                close(fd)
                return
            default:
                guard sendPlist(client, ["Number": 1], tag: tag) else { return }
            }
        }
    }

    private func splice(_ a: Int32, _ b: Int32) {
        var buf = [UInt8](repeating: 0, count: 65536)
        while true {
            var pfds = [pollfd(fd: a, events: Int16(POLLIN), revents: 0),
                        pollfd(fd: b, events: Int16(POLLIN), revents: 0)]
            let rc = poll(&pfds, 2, -1)
            if rc <= 0 { return }
            for i in 0..<2 where pfds[i].revents & Int16(POLLIN | POLLHUP | POLLERR) != 0 {
                let src = i == 0 ? a : b
                let dst = i == 0 ? b : a
                let n = read(src, &buf, buf.count)
                if n <= 0 { shutdown(dst, SHUT_WR); return }
                var sent = 0
                while sent < n {
                    let w = write(dst, &buf[sent], n - sent)
                    if w <= 0 { return }
                    sent += w
                }
            }
        }
    }
}
