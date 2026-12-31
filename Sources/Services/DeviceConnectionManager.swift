//
//  DeviceConnectionManager.swift
//  Minimuxer
//
//  Created by Magesh K on 16/08/26.
//  Copyright © 2026 SideStore. All rights reserved.
//

import Foundation
internal import MinimuxerCommon
internal import DeviceGatewayAPI

actor DeviceConnectionManager {
    let deviceProvider: DeviceProvider
    var gateway: any DeviceGatewayAPI {
        deviceProvider.gateway
    }

    private var interfacesCache: Set<NetInfo> = []
    private var connectionConfigCache: ConnectionConfigBinding?
    private var lastConnectionMode: DeviceConnectionMode? = nil
    
    // local vpn params
    var vpnIface: TunnelNetInfo?
    var reportedPeerIp: String?
    var derivedPeerIp: String?
    var derivedPeerSubnetMask: String?
    var isDerivedPeerIpReachable = false
    var overridePeerIp: String?
    var isOverridePeerIpReachable = false

    // remote server params
    var remoteServerIp: String?
    var isRemoteServerIpReachable = false

    // EXPERIMENT wifi-direct params: effective peer is either the device's own
    // Wi-Fi LAN address (direct, no loopback VPN) or, when that probe fails,
    // the loopback tunnel peer resolved exactly like .localVPN mode.
    private var lastDirectDisplay: DirectDisplay?
    var wifiDirectIp: String?
    private(set) var directCandidateCount = 0
    var isWifiDirectReachable = false
    var effectivePeerIp: String?
    var isEffectivePeerReachable = false
    var effectivePeerIsWifiDirect = false

    private var failedDirectPeers: [String: Date] = [:]
    private var lockdowndFakeUsbmuxd: LockdowndFakeUsbmuxd?
    private var lockdowndDirectSource: String?
    private(set) var directChannel: String?

    func rejectDirectPeer(_ ip: String) -> Bool {
        guard getPreferredConnectionMode() == .wifiDirect,
              effectivePeerIsWifiDirect, effectivePeerIp == ip else { return false }
        failedDirectPeers[ip] = Date().addingTimeInterval(60)
        debugLog("[minimuxer] wifi-direct: handshake failed after probe success (pairing=.\(gateway.pairingFileType)), reselecting endpoint")
        return true
    }

    private func eligibleDirectPeers(_ candidates: [String]) -> [String] {
        let now = Date()
        failedDirectPeers = failedDirectPeers.filter {
            candidates.contains($0.key) && ($0.value > now || gateway.hasActiveTransportBatch)
        }
        // Bound the number of handshakes before trying the tunnel.
        guard failedDirectPeers.count < 3 else { return [] }
        return candidates.filter { failedDirectPeers[$0] == nil }
    }

    private let lock = NSLock()
    private var lockdowndDirectMode: LockdowndDirect.DialMode?
    private var lastDirectPairingProtocol: PairingProtocol?
    private nonisolated(unsafe) var cachedDeviceProbeTimeout: Int

    nonisolated var deviceProbeTimeout: Int {
        get { lock.withLock { cachedDeviceProbeTimeout } }
        set { lock.withLock { cachedDeviceProbeTimeout = newValue } }
    }

    private nonisolated(unsafe) var cachedLockdowndDirectSource: String?

    // Synchronous readiness/health probes cannot await this actor. This
    // snapshot lets them recognize the active bound-if peer and probe it
    // with the same dial instead of a plain connect to the own LAN address.
    nonisolated var lockdowndDirectSourceSnapshot: String? {
        lock.withLock { cachedLockdowndDirectSource }
    }

    private func setCachedLockdowndDirectSource(_ source: String?) {
        lock.withLock { cachedLockdowndDirectSource = source }
    }

    init(deviceProvider: DeviceProvider, deviceProbeTimeout: Int = MinimuxerConstants.defaultTCPProbeTimeoutMs) {
        self.deviceProvider = deviceProvider
        self.cachedDeviceProbeTimeout = deviceProbeTimeout
    }

    func bindConnectionConfig(_ binding: ConnectionConfigBinding) {
        connectionConfigCache = binding
        // ensure started if not started already
        let connectionMode = binding.getConnectionMode()
        verboseLog("""
        [minimuxer] [iface] preferred connection mode set in binding
          • mode: .\(connectionMode) 
          • overrideTunnelPeerIp: \(binding.getOverrideTunnelPeerIp()) 
          • remoteServerIp: \(binding.getRemoteServerIp()) 
        
        """)
    }
    
    func getPreferredConnectionMode() -> DeviceConnectionMode {
        connectionConfigCache?.getConnectionMode() ?? .notConfigured
    }

    private func tcpProbe(_ ip: String?) async -> Bool {
        guard let ip, !ip.isEmpty else {
            debugLog("[minimuxer] [iface] tcpProbe skipped — IP is nil or empty")
            return false
        }
        return await firstReachable([ip]) != nil
    }

    // Resolve the daemon port once per set of local addresses, not once per IP.
    private func firstReachable(_ candidates: [String]) async -> String? {
        guard !candidates.isEmpty else { return nil }
        let currentProtocol = gateway.pairingFileType
        let currentPort = gateway.servicePort
        func probe(_ port: UInt16) -> String? {
            for ip in candidates {
                let ok = NetworkUtils.testTCP(ip: ip, port: port, timeoutMs: self.deviceProbeTimeout)
                debugLog("[minimuxer] [iface] tcpProbe \(ip):\(port) (protocol: .\(currentProtocol)) -> \(ok ? "reachable" : "unreachable")")
                if ok { return ip }
            }
            return nil
        }
        if let ip = probe(currentPort) { return ip }
        guard let resolver = connectionConfigCache?.resolveServicePort else { return nil }
        let resolved = await resolver(ServicePort(protocolType: currentProtocol, port: currentPort))
        guard resolved.port != currentPort, gateway.pairingFileType == currentProtocol,
              let ip = probe(resolved.port) else { return nil }
        gateway.setPort(resolved.port, for: currentProtocol)
        return ip
    }

    @discardableResult
    func refresh(quietScan: Bool = false) async -> Bool {
        let connectionMode = getPreferredConnectionMode()
        if connectionMode != .wifiDirect { failedDirectPeers.removeAll() }
        defer { lastConnectionMode = connectionMode }

        switch connectionMode {
            case .notConfigured:
                stopLockdowndDirect()
                debugLog("[minimuxer] [iface] connection mode not configured. skipping refresh...")
                directChannel = nil
                connectionConfigCache?.setDirectChannel?(nil)
                return false
            
            case .localVPN:
                stopLockdowndDirect()
                // cache last state in locals
                let lastInterfacesCache = interfacesCache
                let lastVpnIface = vpnIface
                let lastReportedPeer = reportedPeerIp
                let lastDerivedPeer = derivedPeerIp
                let lastDerivedPeerMask = derivedPeerSubnetMask
                let lastOverrideIp = overridePeerIp
                let lastIsDerivedPeerIpReachable = isDerivedPeerIpReachable
                let lastIsOverridePeerIpReachable = isOverridePeerIpReachable
                // set new states
                interfacesCache = NetworkIfaceScanner.scan(quiet: quietScan)
                
                let (resolvedTunnel, candidatePeer, isDerivedReachable) = await resolveLocalVPNTunnel(from: interfacesCache)
                vpnIface = resolvedTunnel
                reportedPeerIp = resolvedTunnel?.linkLayerDestinationIP?.v4?.host
                derivedPeerIp = candidatePeer?.ip
                derivedPeerSubnetMask = candidatePeer?.mask
                isDerivedPeerIpReachable = isDerivedReachable

                let rawOverrideIp = connectionConfigCache?.getOverrideTunnelPeerIp()
                overridePeerIp = (rawOverrideIp?.isEmpty ?? true) ? nil : rawOverrideIp
                isOverridePeerIpReachable = await tcpProbe(overridePeerIp)
            
                directChannel = (isDerivedPeerIpReachable || isOverridePeerIpReachable) ? "回环隧道（utun）" : nil
                connectionConfigCache?.setDirectChannel?(directChannel)
                let isOverrideIpUnchanged = lastOverrideIp == overridePeerIp
                let isDerivedIpUnchanged = lastDerivedPeer == derivedPeerIp && lastDerivedPeerMask == derivedPeerSubnetMask
                let isReportedIpUnchanged = lastReportedPeer == reportedPeerIp
                if lastConnectionMode == connectionMode &&
                    lastInterfacesCache == interfacesCache &&
                    isOverrideIpUnchanged && isDerivedIpUnchanged && isReportedIpUnchanged &&
                    lastIsDerivedPeerIpReachable == isDerivedPeerIpReachable &&
                    lastIsOverridePeerIpReachable == isOverridePeerIpReachable
                {
                    debugLog("[minimuxer] [iface] no interface state changes detected, skipping refresh")
                    return false
                }
                
                // continue updating
                debugLog("[minimuxer] [iface] using the first uTun vpn interface info")
                // set states for this mode
                // NOTE: we do not alter user configured remote override peer IP
                connectionConfigCache?.setTunnelIfaceIp(vpnIface?.interfaceAddresses.v4.first?.host)
                connectionConfigCache?.setTunnelIfaceSubnetMask(vpnIface?.interfaceAddresses.v4.first?.mask)
                connectionConfigCache?.setTunnelPeerIp(derivedPeerIp)
                connectionConfigCache?.setTunnelPeerSubnetMask(derivedPeerSubnetMask)
                connectionConfigCache?.setTunnelPeerReachable(isDerivedPeerIpReachable)
                connectionConfigCache?.setOverrideTunnelPeerReachable(isOverridePeerIpReachable)
                // clear auto discovered reachability state
                connectionConfigCache?.setRemoteReachable(false)
            
                debugLog("""
                [minimuxer] [iface] refresh - rescan routes
                  • mode: .\(connectionMode)
                  • local iface count: \(interfacesCache.count)
                  • probable-vpn host: \(vpnIface?.interfaceAddresses.v4.first?.host ?? "nil")
                  • probable-vpn mask: \(vpnIface?.interfaceAddresses.v4.first?.mask ?? "nil")
                  • probable-vpn destination gateway IP: \(reportedPeerIp ?? "nil")
                  • probable-vpn derived peer IP: \(derivedPeerIp ?? "nil")
                  • probable-vpn derived peer mask: \(derivedPeerSubnetMask ?? "nil")
                  • override peer IP: \(overridePeerIp ?? "nil")
                  • override peer reachable: \(isOverridePeerIpReachable)
                
                """)
                return true

            case .wifiDirect:
                // EXPERIMENT: try the device's own Wi-Fi LAN address first so
                // no loopback VPN is needed on Wi-Fi; fall back to the exact
                // .localVPN tunnel-peer resolution when direct is unreachable
                // (cellular, AP isolation, daemon not listening on en0, ...).
                // needs proper testing on device
                interfacesCache = NetworkIfaceScanner.scan(quiet: quietScan)

                let directCandidates = Self.wifiDirectCandidateInterfaces(from: interfacesCache)
                let candidates = directCandidates.map { $0.ip }
                directCandidateCount = candidates.count
                debugLog("[minimuxer] wifi-direct: local candidates=\(candidates.count) servicePort=\(gateway.servicePort) pairing=\(gateway.pairingFileType)")
                if gateway.pairingFileType == .unknown {
                    stopLockdowndDirect()
                    wifiDirectIp = nil
                    isWifiDirectReachable = false
                    effectivePeerIp = nil
                    isEffectivePeerReachable = false
                    effectivePeerIsWifiDirect = false
                    vpnIface = nil
                    derivedPeerIp = nil
                    derivedPeerSubnetMask = nil
                    isDerivedPeerIpReachable = false
                    isOverridePeerIpReachable = false
                    directChannel = nil
                    connectionConfigCache?.setDirectChannel?(nil)
                    lastDirectPairingProtocol = .unknown
                    return false
                }
                if gateway.pairingFileType == .lockdown {
                    wifiDirectIp = resolveLockdowndDirect(candidates: directCandidates)
                } else {
                    stopLockdowndDirect()
                    // RemotePairing (port 49152) cannot self-connect to the device's own
                    // LAN IP on-device: remoted accepts TCP then resets/rejects PairVerify
                    // (falsely classified as invalidPairing). Go straight to loopback utun.
                    wifiDirectIp = nil
                }
                isWifiDirectReachable = wifiDirectIp != nil

                if isWifiDirectReachable, let directIp = wifiDirectIp {
                    effectivePeerIp = directIp
                    isEffectivePeerReachable = true
                    effectivePeerIsWifiDirect = true
                    vpnIface = nil
                    derivedPeerIp = nil
                    derivedPeerSubnetMask = nil
                    isDerivedPeerIpReachable = false
                } else {
                    let (resolvedTunnel, candidatePeer, isDerivedReachable) = await resolveLocalVPNTunnel(from: interfacesCache)
                    vpnIface = resolvedTunnel
                    reportedPeerIp = resolvedTunnel?.linkLayerDestinationIP?.v4?.host
                    derivedPeerIp = candidatePeer?.ip
                    derivedPeerSubnetMask = candidatePeer?.mask
                    isDerivedPeerIpReachable = isDerivedReachable
                    effectivePeerIp = isDerivedReachable ? candidatePeer?.ip : nil
                    isEffectivePeerReachable = isDerivedReachable
                    effectivePeerIsWifiDirect = false
                }

                let rawOverrideIp = connectionConfigCache?.getOverrideTunnelPeerIp()
                overridePeerIp = (rawOverrideIp?.isEmpty ?? true) ? nil : rawOverrideIp
                // A fallback probe can change the gateway port. Keep the verified direct route intact.
                isOverridePeerIpReachable = isWifiDirectReachable ? false : await tcpProbe(overridePeerIp)
                if isOverridePeerIpReachable, let overrideIp = overridePeerIp {
                    effectivePeerIp = overrideIp
                    isEffectivePeerReachable = true
                    effectivePeerIsWifiDirect = false
                }

                let display = DirectDisplay(
                    candidates: candidates, peer: effectivePeerIp, viaDirect: effectivePeerIsWifiDirect,
                    tunnel: vpnIface?.interfaceAddresses.v4.first, peerMask: derivedPeerSubnetMask,
                    overrideReachable: isOverridePeerIpReachable
                )
                if effectivePeerIsWifiDirect, let peer = effectivePeerIp {
                    let iface = directCandidates.first { $0.ip == peer }?.iface.lowercased() ?? ""
                    let viaHotspot = iface.hasPrefix("bridge")
                    directChannel = gateway.pairingFileType == .lockdown
                        ? (viaHotspot ? "lockdownd 热点直连（\(peer)）" : "lockdownd 直连（\(peer)）")
                        : "Wi-Fi 直连（\(peer)）"
                } else {
                    directChannel = isEffectivePeerReachable ? "回环隧道（utun）" : nil
                }
                connectionConfigCache?.setDirectChannel?(directChannel)
                if lastConnectionMode == connectionMode && lastDirectPairingProtocol == gateway.pairingFileType && lastDirectDisplay == display {
                    debugLog("[minimuxer] [iface] wifi-direct: unchanged addresses and route")
                    return false
                }
                lastDirectDisplay = display
                lastDirectPairingProtocol = gateway.pairingFileType

                connectionConfigCache?.setTunnelIfaceIp(display.host)
                connectionConfigCache?.setTunnelIfaceSubnetMask(display.mask)
                connectionConfigCache?.setTunnelPeerIp(effectivePeerIp)
                connectionConfigCache?.setTunnelPeerSubnetMask(display.peerMask)
                connectionConfigCache?.setTunnelPeerReachable(isEffectivePeerReachable)
                connectionConfigCache?.setOverrideTunnelPeerReachable(isOverridePeerIpReachable)
                connectionConfigCache?.setRemoteReachable(false)

                debugLog("""
                [minimuxer] [iface] refresh - wifi-direct experiment
                  • wifi direct ip: \(wifiDirectIp ?? "nil") reachable: \(isWifiDirectReachable)
                  • effective peer: \(effectivePeerIp ?? "nil") reachable: \(isEffectivePeerReachable) via: \(effectivePeerIsWifiDirect ? "wifi-direct" : "loopback-fallback")

                """)
                return true

            case .remoteServer:
                stopLockdowndDirect()
                let rawServerIp = connectionConfigCache?.getRemoteServerIp()
                let serverIp = (rawServerIp?.isEmpty ?? true) ? nil : rawServerIp
                let reachable = await tcpProbe(serverIp)
                directChannel = reachable ? "远程服务器" : nil
                connectionConfigCache?.setDirectChannel?(directChannel)
                if self.lastConnectionMode == connectionMode && serverIp == remoteServerIp && reachable == isRemoteServerIpReachable {
                    debugLog("[minimuxer] [iface] no remote server state changes detected, skipping refresh")
                    return false
                }
                remoteServerIp = serverIp
                isRemoteServerIpReachable = reachable
                // set states for this mode
                // NOTE: we do not alter user configured remote server IP
                connectionConfigCache?.setRemoteReachable(reachable)
                // clear auto discovered states but not explicit override!
                connectionConfigCache?.setTunnelIfaceIp(nil)
                connectionConfigCache?.setTunnelIfaceSubnetMask(nil)
                connectionConfigCache?.setTunnelPeerIp(nil)
                connectionConfigCache?.setTunnelPeerSubnetMask(nil)
                connectionConfigCache?.setTunnelPeerReachable(false)
                connectionConfigCache?.setOverrideTunnelPeerReachable(false)
                reportedPeerIp = nil
            
                debugLog("""
                [minimuxer] [iface] refresh
                  • mode: .\(connectionMode)
                  • remote server IP: \(remoteServerIp ?? "nil")
                  • remote server reachable: \(isRemoteServerIpReachable)
                
                """)
                return true
        }
    }

    /// Lockdownd direct via bound-if dial + local fake usbmuxd (see
    /// LockdowndDirect.swift). Returns effective endpoint IP, or nil to
    /// fall back to the utun tunnel.
    struct DirectCandidate: Equatable, Sendable {
        let ip: String
        let iface: String
    }

    func stopLockdowndDirect() {
        setCachedLockdowndDirectSource(nil)
        lockdowndDirectSource = nil
        lockdowndDirectMode = nil
        if lockdowndFakeUsbmuxd != nil {
            lockdowndFakeUsbmuxd?.stop()
            lockdowndFakeUsbmuxd = nil
            gateway.setDirectUsbmuxdPort(nil)
        }
    }

    private func resolveLockdowndDirect(candidates: [DirectCandidate]) -> String? {
        // en0 (Wi-Fi) first, then the personal-hotspot bridge (bridge100).
        // Plain connect to the own LAN address fails sandbox/peer checks; the
        // bound-if dial (dual-stack, mapped dest bound to lo0) verified with
        // QueryType is the actual transport, and the fake usbmuxd carries it
        // into the FFI for lockdownd and StartService dynamic ports alike.
        let eligible = Set(eligibleDirectPeers(candidates.map { $0.ip }))
        let v4 = candidates.filter {
            !$0.ip.contains(":")
            && !$0.ip.hasPrefix("127.")
            && !$0.ip.hasPrefix("169.254.")
            && eligible.contains($0.ip)
        }
        gateway.setPort(MinimuxerConstants.lockdowndPort, for: .lockdown)
        if v4.isEmpty {
            debugLog("[minimuxer] lockdownd-direct: no eligible en0/bridge candidate address; on cellular turn on Personal Hotspot, falling back to loopback tunnel")
            stopLockdowndDirect()
            return nil
        }
        let timeoutMs = max(deviceProbeTimeout, 2000)
        for candidate in v4 {
            let (mode, err) = LockdowndDirect.probeWithMode(sourceV4: candidate.ip, timeoutMs: timeoutMs)
            if err == 0, let mode {
                if lockdowndDirectSource != candidate.ip || lockdowndDirectMode != mode || lockdowndFakeUsbmuxd == nil {
                    stopLockdowndDirect()
                    let gatewayRef = gateway
                    let server = LockdowndFakeUsbmuxd(sourceV4: candidate.ip, dialMode: mode) { gatewayRef.pairingFileData }
                    guard server.start() else {
                        debugLog("[minimuxer] lockdownd-direct: fake usbmuxd failed to start, falling back to loopback tunnel")
                        return nil
                    }
                    lockdowndFakeUsbmuxd = server
                    lockdowndDirectSource = candidate.ip
                    lockdowndDirectMode = mode
                    gateway.setDirectUsbmuxdPort(server.port)
                }
                setCachedLockdowndDirectSource(candidate.ip)
                debugLog("[minimuxer] lockdownd-direct: bound-if reachable via \(candidate.iface) \(candidate.ip) mode=\(mode.rawValue), fake usbmuxd port \(lockdowndFakeUsbmuxd?.port ?? 0)")
                return candidate.ip
            }
            debugLog("[minimuxer] lockdownd-direct: bound-if dial via \(candidate.iface) unreachable (\(LockdowndDirect.classify(err)))")
        }
        debugLog("[minimuxer] lockdownd-direct: bound-if direct unreachable, falling back to loopback tunnel (cellular: turn on Personal Hotspot for bridge100 direct)")
        stopLockdowndDirect()
        return nil
    }

    struct CandidatePeer: Equatable, Sendable {
        let tunnel: TunnelNetInfo
        let ip: String
        let mask: String?
    }

    static func resolveCandidateTunnels(from interfaces: Set<NetInfo>) -> [TunnelNetInfo] {
        interfaces
            .compactMap { $0 as? TunnelNetInfo }
            // A dual-stack tunnel still carries IPv4 routes.
            .filter { $0.tunnelType == .utun && $0.isUp && !$0.interfaceAddresses.v4.isEmpty }
            .sorted { $0.name < $1.name }
    }

    static func resolveCandidatePeers(from interfaces: Set<NetInfo>) -> [CandidatePeer] {
        resolveCandidateTunnels(from: interfaces).flatMap { resolveCandidatePeers(for: $0) }
    }

    // EXPERIMENT: the device's own LAN address. en0 (Wi-Fi) first, then the
    // personal-hotspot bridge, then other wired en* interfaces. Tunnel,
    // point-to-point, cellular, loopback, AP and AWDL interfaces are never direct candidates.
    static func wifiDirectCandidates(from interfaces: Set<NetInfo>) -> [String] {
        wifiDirectCandidateInterfaces(from: interfaces).map { $0.ip }
    }

    static func wifiDirectCandidateInterfaces(from interfaces: Set<NetInfo>) -> [DirectCandidate] {
        func priority(_ name: String) -> Int? {
            let lower = name.lowercased()
            if lower == "en0" { return 0 }
            if lower.hasPrefix("bridge") { return 1 }
            if lower.hasPrefix("en") { return 2 }
            return nil
        }
        let ordered = interfaces.filter { !($0 is TunnelNetInfo) && $0.isUp && !$0.isPointToPoint && priority($0.name) != nil }
            .sorted { (priority($0.name) ?? 3, $0.name) < (priority($1.name) ?? 3, $1.name) }
        var seen = Set<String>()
        var result = [DirectCandidate]()
        for info in ordered {
            let addresses = info.interfaceAddresses
            let v4 = addresses.v4.map { $0.host }.filter { $0 != "0.0.0.0" }
            let v6 = addresses.v6.filter { $0 != "::" && $0 != "::1" }.map { ip in
                ip.lowercased().hasPrefix("fe80:") ? ip + "%" + info.name : ip
            }
            for ip in v4 + v6 where seen.insert(ip).inserted { result.append(DirectCandidate(ip: ip, iface: info.name)) }
        }
        return result
    }

    // A failed probe must not erase the current interface or promote it to a live endpoint.
    private struct DirectDisplay: Equatable {
        let host, mask, peer, peerMask: String?
        let viaDirect, overrideReachable: Bool

        init(candidates: [String], peer: String?, viaDirect: Bool, tunnel: IPv4Info?,
             peerMask: String?, overrideReachable: Bool) {
            self.peer = peer
            self.viaDirect = viaDirect
            self.overrideReachable = overrideReachable
            let usingTunnel = peer != nil && !viaDirect
            host = usingTunnel ? tunnel?.host : (peer ?? candidates.first)
            mask = usingTunnel ? tunnel?.mask : nil
            self.peerMask = usingTunnel && !overrideReachable ? peerMask : nil
        }
    }

    private func resolveLocalVPNTunnel(from interfaces: Set<NetInfo>) async -> (tunnel: TunnelNetInfo?, candidatePeer: CandidatePeer?, isReachable: Bool) {
        // pick all candidate peer ips
        let candidates = Self.resolveCandidatePeers(from: interfaces)
        guard !candidates.isEmpty else { return (nil, nil, false) }

        // parallelized tcp service port probing on all candidate ips
        let resolved = await withTaskGroup(of: CandidatePeer?.self, returning: CandidatePeer?.self) { group in
            for candidate in candidates {
                group.addTask { await self.tcpProbe(candidate.ip) ? candidate : nil }
            }
            for await case let candidate? in group {
                group.cancelAll()
                return candidate
            }
            return nil
        }

        if let resolved {
            return (resolved.tunnel, resolved, true)
        }

        return (nil, nil, false)
    }

    private static func isValidCandidatePeer(_ ip: String, for tunnel: TunnelNetInfo) -> Bool {
        guard !ip.isEmpty,
               ip != "0.0.0.0",             // reject catch all  addr (not unicast connectable)
               ip != "default",             // reject default    addr (not unicast connectable)
               ip != "255.255.255.255",     // reject broadcast  addr (not unicast connectable)
              !ip.hasPrefix("127."),        // reject localhost  addr (not preferred coz ourself)
              !ip.hasPrefix("224."),        // reject multicast  addr (not unicast connectable)
              !ip.hasPrefix("239.") else    // private multicast addr (not unicast connectable)
        {
            return false
        }
        // Reject self-addresses
        let isSelf = tunnel.interfaceAddresses.v4.contains { $0.host == ip }
        return !isSelf
    }

    private static func resolveCandidatePeers(for tunnel: TunnelNetInfo) -> [CandidatePeer] {
        var candidates: [CandidatePeer] = []
        var seen = Set<String>()

        func addCandidate(_ ip: String?, mask: String?) {
            guard let ip = ip, isValidCandidatePeer(ip, for: tunnel), !seen.contains(ip) else { return }
            seen.insert(ip)
            let candidate = CandidatePeer(tunnel: tunnel, ip: ip, mask: mask)
            candidates.append(candidate)
        }

        // Priority 1: Destination Gateway from route table
        for route in tunnel.destinationRoutes {
            addCandidate(route.gatewayIPv4, mask: "255.255.255.255")
        }
        // Priority 2: Target Destination IP from route table (preserves route destination subnet mask)
        for route in tunnel.destinationRoutes {
            addCandidate(route.destinationIPv4, mask: route.destinationIPv4Mask)
        }
        // Priority 3: Point-to-point link layer destination
        addCandidate(tunnel.linkLayerDestinationIP?.v4?.host, mask: "255.255.255.255")

        return candidates
    }
}
