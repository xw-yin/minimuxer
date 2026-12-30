//
//  self.swift
//  Minimuxer
//
//  Created by Magesh K on 4/7/26.
//  Copyright © 2026 SideStore. All rights reserved.
//

import Foundation
import Combine
import ZIPFoundation
internal import DeviceGatewayAPI
internal import MinimuxerCommon

private enum MinimuxerStatus{
    case started, inprogress, stopped
}

final internal class MinimuxerImpl: MinimuxerAPI {
    public let statusSubject = PassthroughSubject<Result<Bool, MinimuxerError>, Never>()
    public var statusPublisher: AnyPublisher<Result<Bool, MinimuxerError>, Never> {
        statusSubject.eraseToAnyPublisher()
    }

    let deviceProvider: DeviceProvider
    var gateway: any DeviceGatewayAPI {
        deviceProvider.gateway
    }
    let network: NetworkObserverService
    let emproxy: any EMProxyAPI
    let wirelessPair: any WirelessPairAPI
    let mounter: Mounter
    let proxyServer: UsbmuxdProxyServer
    let endpoint: DeviceEndpoint
    let connectionManager: DeviceConnectionManager
    let heartbeat: HeartbeatService
    
    var activeProtocol: PairingProtocol {
        gateway.pairingFileType
    }

    init(
        deviceProvider: DeviceProvider,
        network: NetworkObserverService,
        emproxy: any EMProxyAPI,
        wirelessPair: any WirelessPairAPI,
        mounter: Mounter,
        proxyServer: UsbmuxdProxyServer,
        endpoint: DeviceEndpoint,
        connectionManager: DeviceConnectionManager,
        heartbeat: HeartbeatService
    ) {
        self.deviceProvider = deviceProvider
        self.network = network
        self.emproxy = emproxy
        self.wirelessPair = wirelessPair
        self.mounter = mounter
        self.proxyServer = proxyServer
        self.endpoint = endpoint
        self.connectionManager = connectionManager
        self.heartbeat = heartbeat

        self.network.onNetworkChanged = { [weak self] in
            guard let self = self else { return }
            if self.gateway.hasActiveTransportBatch {
                verboseLog("[minimuxer] [net] skipping status check during active transport batch")
                return
            }
            let readyResult = await self.isReady()
            debugLog("[minimuxer] [net] publishing status update to subscribers")
            self.statusSubject.send(readyResult)
        }
    }

    private actor State {
        var status: MinimuxerStatus = .stopped
        var mountTask: Task<Bool, Error>? = nil
        var mountGeneration: UInt = 0
        var lastDocsPath: String? = nil
        var preferredProtocol: PairingProtocol? = nil
        
        func with<T>(_ body: (isolated State) throws -> T) rethrows -> T {
            try body(self)
        }
    }
    private let state = State()
    
    var pairingFileType: PairingProtocol { self.gateway.pairingFileType }
    
    var isLoggingEnabled: Bool { MinimuxerLogging.isLoggingEnabled }
    
    var isPairingFileLoaded: Bool {
        return pairingFileType != .unknown
    }


    func describeError(_ error: MinimuxerError) -> String {
        return error.description
    }
    
    func getConnectionMode() async -> DeviceConnectionMode {
        await self.connectionManager.getPreferredConnectionMode()
    }

    func bindConnectionConfig(_ binding: ConnectionConfigBinding) async {
        await self.connectionManager.bindConnectionConfig(binding)
        if isPairingFileLoaded {
            await self.network.refreshEndpoint()
        }
    }
    
    @discardableResult
    private func configureRefreshTransport() async -> RefreshTransportDecision {
        let modernOS: Bool
        if #available(iOS 17.0, *) { modernOS = true } else { modernOS = false }
        let mode = await getConnectionMode()
        let utun = network.isUTunAvailable
        let ipsec = network.isIKEv2IPSecAvailable
        let decision = RefreshTransportPolicy.select(
            modernOS: modernOS, mode: mode, pairing: gateway.pairingFileType,
            utun: utun, ipsec: ipsec, coreDeviceSupported: gateway.supportsCoreDeviceTransport)
        let shouldEnableCoreDevice = (decision.transport == .coreDevice) || (gateway.hasActiveTransportBatch && gateway.coreDeviceTransportEnabled)
        gateway.configureCoreDeviceTransport(shouldEnableCoreDevice)
        // Interface presence cannot establish the identity of the App Store VPN.
        debugLog("[SIDESTORE_COREDEVICE] TRANSPORT_SELECTION os_version=\(ProcessInfo.processInfo.operatingSystemVersionString) pairing_mode=\(gateway.pairingFileType) localdevvpn_detected=unverified utun_detected=\(utun) ipsec_interface_detected=\(ipsec) selected_transport=\(decision.transport.rawValue) reason=\(decision.reason)")
        return decision
    }

    func beginTransportBatch() async {
        await gateway.beginTransportBatch()
        await configureRefreshTransport()
    }

    func endTransportBatch() async { await gateway.endTransportBatch() }

    func isReady(withNetworkCheck: Bool, withDDIMountCheck: Bool) async -> Result<Bool, MinimuxerError> {
        if !isPairingFileLoaded {
            debugLog("[minimuxer] minimuxer not ready: pairing file not loaded")
            return .failure(.pairingNotLoaded("No valid pairing file has been loaded"))
        }

        let currentStatus = await state.with { $0.status }
        if currentStatus != .started {
            debugLog("[minimuxer] minimuxer not ready: minimuxer has not been started")
            return .failure(.notStarted("Minimuxer has not been started"))
        }

        // EXPERIMENT wifiDirect: reachability is decided by the endpoint
        // probe below (direct LAN address or loopback fallback), so neither
        // the Wi-Fi-satisfied check nor a utun interface is required upfront;
        // this is what lets cellular fall back to the loopback tunnel.
        let earlyConnectionMode = await getConnectionMode()
        if earlyConnectionMode == .wifiDirect {
            await self.network.refreshEndpoint()
        }

        // check connection status first
        if withNetworkCheck && earlyConnectionMode != .wifiDirect && !(
            self.network.isWifiSatisfied   /* ||
            self.network.isWiredSatisfied     ||
            self.network.isUsbSatisfied       ||
            self.network.isBridgeSatisfied */
        ){
            debugLog("[minimuxer] minimuxer not ready: no network connection")
            return .failure(.noConnection("No wifi interface satisfied"))
        }

        // CoreDevice transport selection: consult RefreshTransportPolicy before
        // the legacy connection-mode checks below.
        let transportDecision = await configureRefreshTransport()
        if transportDecision.transport == .unavailable {
            if earlyConnectionMode == .wifiDirect {
                return .failure(.invalidPairing(protocol: gateway.pairingFileType, reason: transportDecision.reason))
            }
            return .failure(.invalidVPN(transportDecision.reason))
        }
        if transportDecision.transport == .coreDevice {
            verboseLog("[SIDESTORE_COREDEVICE] LOCALVPN_UTUN_ACCEPTED transport=lockdown-coredevice")
            // Network-change UI checks must not start CoreDevice/signing work.
            if earlyConnectionMode != .wifiDirect && !gateway.hasActiveTransportBatch { return .success(false) }
        }

        // check connection mode
        let connectionMode = await getConnectionMode()
        let net = self.network

        switch connectionMode {
            case .notConfigured:
                return .failure(connectionNotConfiguredError())
            
            case .localVPN:
                let uTunPresent = net.isUTunAvailable
                if !uTunPresent {
                    debugLog("[minimuxer] minimuxer not ready: no utun interface found")
                    return .failure(.noVPN("No utun interface detected — LocalDevVPN is not connected"))
                }

                // The CoreDevice Lockdown path uses the LocalDevVPN utun directly.
                // An additional IKEv2/IPsec interface is not required by this build.
                if self.gateway.pairingFileType != .rppairing {
                    verboseLog("[SIDESTORE_COREDEVICE] LOCALVPN_UTUN_ACCEPTED transport=lockdown-coredevice")
                }

            case .wifiDirect:
                // No utun requirement: direct LAN route preferred, loopback
                // tunnel peer is only a fallback (see DeviceConnectionManager).
                break

            case .remoteServer:
                break
        }

        // check if pairing file is loaded
        let pairingType = pairingFileType
        if pairingType == .unknown {
            debugLog("[minimuxer] minimuxer not ready: no valid pairing file loaded")
            return .failure(.pairingNotLoaded("No valid pairing file has been loaded in Minimuxer"))
        }

        // then check if device is ready
        let deviceIp: String
        do {
            deviceIp = try await self.endpoint.ip()
        } catch {
            switch connectionMode {
                case .localVPN:
                    debugLog("[minimuxer] minimuxer not ready: tunnel peer IP not available despite tunnel iface being present")
                    return .failure(.noDevice("VPN tunnel iface is up but tunnel peer IP is not yet reachable — VPN may not be routing device traffic correctly. Cause: \(error.localizedDescription)"))
                case .wifiDirect:
                    debugLog("[minimuxer] minimuxer not ready: wifi-direct and loopback fallback both unreachable")
                    let count = await connectionManager.directCandidateCount
                    if count == 0 {
                        return .failure(.noDevice("未找到可用的本机网络地址，请检查 Wi-Fi 是否已连接并分配地址。"))
                    }
                    return .failure(.noDevice("直连未建立，已检查 \(count) 个本机地址，当前设备服务端口为 \(gateway.servicePort)。请检查本地网络权限和配对端口。"))
                case .remoteServer:
                    debugLog("[minimuxer] minimuxer not ready: remote endpoint IP is not configured or reachable")
                    return .failure(.noDevice("Remote endpoint IP is not configured or reachable. Cause: \(error.localizedDescription)"))
                case .notConfigured:
                    return .failure(connectionNotConfiguredError())
            }
        }
        
        let peerReachable = testDeviceConnection(ifaddr: deviceIp)
        if !peerReachable {
            switch connectionMode {
                case .localVPN:
                    debugLog("[minimuxer] minimuxer not ready: failed to connect to tunnel peer IP")
                    return .failure(.invalidVPN("VPN tunnel iface is up and tunnel peer IP \(deviceIp) is known, but TCP port poll failed — device may be unreachable on this interface"))
                case .wifiDirect:
                    debugLog("[minimuxer] minimuxer not ready: failed to connect to wifi-direct effective peer IP")
                    return .failure(.notReachable("Wi-Fi direct effective peer \(deviceIp) is known, but TCP port poll failed — device service may not listen on the LAN interface"))
                case .remoteServer:
                    debugLog("[minimuxer] minimuxer not ready: failed to connect to remote endpoint IP \(deviceIp)")
                    return .failure(.notReachable("Remote endpoint \(deviceIp) is configured, but TCP port poll failed — target device is unreachable"))
                case .notConfigured:
                    return .failure(connectionNotConfiguredError())
            }
        }

        let deviceUDID: String
        do {
            deviceUDID = try await fetchUDID()
        } catch {
            return .failure(error)
        }

        verboseLog(
            "minimuxer status (.\(activeProtocol)): " +
            "deviceUDID=\(deviceUDID) " +
            "started=\(self.proxyServer.isListening) "
        )

        if self.gateway.requiresUsbmuxd && !self.proxyServer.isListening {
            return .failure(.muxerNotListening("Usbmuxd fake server is not listening"))
        }

        if withDDIMountCheck {
            do {
                let isMounted = try await isDDIMounted()
                verboseLog("minimuxer status (.\(activeProtocol)): dmg=\(isMounted) started=\(self.proxyServer.isListening)")
                return .success(isMounted)
            } catch {
                return .failure(error)
            }
        }

        return .success(true)
    } 

    private func runWithChecks<T: Sendable>(_ context: String, catchAll: @escaping (String) -> MinimuxerError, action: @escaping @Sendable () async throws -> T) async throws(MinimuxerError) -> T {
        do {
            return try await matchingPriority {
                try await action()
            }
        } catch let err as DeviceGatewayError {
            throw err.asMinimuxerError(protocol: activeProtocol, mode: await getConnectionMode(), catchAll: catchAll)
        } catch {
            throw (error as? MinimuxerError) ?? catchAll("\(error)")
        }
    }

    func setLogging(_ enabled: Bool) {
        MinimuxerLogging.setLogging(enabled)
        self.gateway.setLogging(enabled)
    }

    public var deviceProbeTimeout: Int {
        self.connectionManager.deviceProbeTimeout
    }

    func setDeviceProbeTimeout(_ timeoutMs: Int) {
        self.connectionManager.deviceProbeTimeout = timeoutMs
    }
    
    private func retargetUsbmuxdAddr() {
        verboseLog("[minimuxer] unsetenv(USBMUXD_SOCKET_ADDRESS)")
        unsetenv(MinimuxerConstants.usbmuxdEnvKey)
        verboseLog("[minimuxer] setenv(USBMUXD_SOCKET_ADDRESS, \(MinimuxerConstants.usbmuxdSocket))")
        setenv(MinimuxerConstants.usbmuxdEnvKey, MinimuxerConstants.usbmuxdSocket, 1)
        let value = String(cString: getenv(MinimuxerConstants.usbmuxdEnvKey))
        verboseLog("[minimuxer] getenv(USBMUXD_SOCKET_ADDRESS) = \(value)")
    }
    
    private func connectionNotConfiguredError() -> MinimuxerError{
        let modes: [DeviceConnectionMode] = [.localVPN, .wifiDirect, .remoteServer]
        debugLog("[minimuxer] minimuxer not ready: connection mode not configured. Supported modes: \(modes)")
        return MinimuxerError.connectionModeNotConfigured("Connection mode not configured. Supported modes: \(modes)")
    }
    
    
    private func restartMuxerServer() async throws(MinimuxerError) {
        guard self.gateway.requiresUsbmuxd else { return }
        guard let pairingDict = self.gateway.pairingDataDict else {
            debugLog("[minimuxer] ERROR: Pairing DICT missing...ignoring restart MuxerServer")
            throw MinimuxerError.pairingNotLoaded("Pairing dictionary is missing in gateway")
        }
        verboseLog("[minimuxer] loaded pairing file keys: \(pairingDict.keys)")

        guard let deviceUDID = pairingDict["UDID"] as? String else {
            debugLog("[minimuxer] ERROR: Pairing file missing UDID")
            throw MinimuxerError.invalidPairing(protocol: activeProtocol, reason: "Pairing file is missing UDID value")
        }

        // restart muxer
        await self.proxyServer.stop()
        do {
            try await self.proxyServer.start(udid: deviceUDID)
        } catch {
            throw (error as? MinimuxerError) ?? MinimuxerError.connect("\(error)")
        }
    }
    
    
    
    func start(pairingFile: String, mountPath: String, preferred: PairingProtocol?) async throws(MinimuxerError) {
        let connectionMode = await getConnectionMode()
        if DeviceConnectionMode.notConfigured == connectionMode {
            throw connectionNotConfiguredError()
        }

        // wifiDirect prefers the classic lockdown record for lockdownd
        // direct; every other mode prefers rppairing when the record
        // carries it. Infer from mode + content so toggling wifiDirect
        // and reinitializing pairing data switches protocol without an
        // app restart (a stored preferred from the previous mode, or the
        // parser's iOS 17+ rppairing default, must not pin the old one).
        var effectivePreferred = preferred
        if connectionMode == .wifiDirect {
            if (try? PairingFileParser.parse(content: pairingFile, preferred: .lockdown)) != nil {
                effectivePreferred = .lockdown
            } else if effectivePreferred == .lockdown {
                effectivePreferred = nil
            }
        } else if #available(iOS 17.0, tvOS 17.0, macOS 14.0, *),
                  (try? PairingFileParser.parse(content: pairingFile, preferred: .rppairing)) != nil {
            effectivePreferred = .rppairing
        }
        debugLog("[minimuxer] start: mode=\(connectionMode) preferredPairing=\(String(describing: effectivePreferred))")

        // actor serialization scope
        await state.with{
            $0.status = .inprogress     // mark inprogress
            $0.lastDocsPath = mountPath // record the mountPath
            $0.preferredProtocol = effectivePreferred
        }
        // let idevice initialize its state
        try await runWithChecks("while starting gateway", catchAll: { .invalidPairing(protocol: self.activeProtocol, reason: $0) }) {
            try await self.gateway.start(pairingFileContent: pairingFile, preferred: effectivePreferred)
        }
        // Start observing and resolve the endpoint strictly after the gateway
        // knows pairingFileType so lockdownd-direct launches its fake usbmuxd
        // instead of probing the wrong protocol port (49152).
        await self.network.start()
        await self.network.refreshEndpoint()
        await configureRefreshTransport()
        if self.gateway.requiresUsbmuxd {
            // retarget usbmuxd to our fake usbmuxd server (over network)
            retargetUsbmuxdAddr()
            // start our fake usbmuxd server for clients if required
            try await restartMuxerServer()
        }
        
        // mark ready!
        await state.with{
            $0.status = .started
        }
    }

    func stop() async throws(MinimuxerError) {
        // actor serialization scope
        let oldTask = await state.with { state -> Task<Bool, Error>? in
            state.status = .inprogress  // mark inprogress
            let task = state.mountTask
            task?.cancel()              // cancel the task
            state.mountTask = nil
            return task
        }
        _ = await oldTask?.result       // await cancelled mount task completion
        if self.gateway.requiresUsbmuxd {
            await self.proxyServer.stop()
        }
        await self.connectionManager.stopLockdowndDirect()
        await self.endpoint.clear()
        try await runWithChecks("while stopping gateway", catchAll: MinimuxerError.close) {
            try await self.gateway.stop()
        }
        // mark ready!
        await state.with {
            $0.status = .stopped
        }
    }
    
    private func restartWith(pairingFile: String, op: String) async throws(MinimuxerError) {
        let mountPath = await state.with { $0.lastDocsPath }
        guard let mountPath else {
            let activeProtocol = self.gateway.pairingFileType
            throw MinimuxerError.mount(protocol: activeProtocol, reason: "start() should be invoked before requesting \(op). cause: lastDocsPath is nil")
        }
        try await stop()
        try await start(pairingFile: pairingFile, mountPath: mountPath, preferred: nil)
    }

    func restart() async throws(MinimuxerError) {
        verboseLog("[minimuxer] Restarting services...")
        let activeProtocol = self.gateway.pairingFileType
        guard let pairingData = self.gateway.pairingFileData,
              let pairingFile = String(data: pairingData, encoding: .utf8) else
        {
            debugLog("[minimuxer] restart: no existing pairing file — cannot restart")
            throw MinimuxerError.invalidPairing(protocol: activeProtocol, reason: "No existing pairing file found in gateway during restart")
        }
        try await restartWith(pairingFile: pairingFile, op: "restart")
        await self.network.refreshEndpoint()
    }

    func reinitializePairingData(pairingFile: String) async throws(MinimuxerError) {
        verboseLog("[minimuxer] Reinitializing with new pairing file...")
        try await restartWith(pairingFile: pairingFile, op: "reinitializePairingData")
    }
  
    func testDeviceConnection(ifaddr: String, timeout: Int) -> Bool {
        // The active lockdownd-direct peer is the device's own en0/bridge
        // address: a plain connect to it times out even when bound-if dial
        // just succeeded during endpoint refresh. Probe it with that same
        // bound-if dial so isReady and health check do not reject a working
        // direct route. needs proper testing on device
        if gateway.pairingFileType == .lockdown,
           gateway.servicePort == MinimuxerConstants.lockdowndPort,
           connectionManager.lockdowndDirectSourceSnapshot == ifaddr {
            return LockdowndDirect.probe(sourceV4: ifaddr, timeoutMs: max(timeout, 2000)) == 0
        }
        return NetworkUtils.testTCP(ip: ifaddr, port: self.gateway.servicePort, timeoutMs: timeout)
    }

    private func ensureDDIMounted() async throws(MinimuxerError) {
        let isMounted = (try? await self.gateway.isDDIMounted()) ?? false
        if isMounted {
            return
        }
        guard let mountPath = await state.lastDocsPath else
        {
            let activeProtocol = self.gateway.pairingFileType
            throw MinimuxerError.mount(protocol: activeProtocol, reason: "DDI mount path not set")
        }
        verboseLog("[minimuxer] DDI not mounted, mounting now before launching debug session...")
        let (generation, task) = await makeDDIMountTask(
            docsPath: mountPath,
            priority: .userInitiated
        )
        do {
            _ = try await task.value
            await clearDDIMountTask(generation: generation)
        } catch {
            await clearDDIMountTask(generation: generation)
            throw MinimuxerError.mount(protocol: self.activeProtocol, reason: "DDI mount failed: \(error)")
        }
    }

    
    @discardableResult
    func mountDDI(docsPath: String) async throws(MinimuxerError) -> Bool {
        try await runWithChecks("while mounting DDI", catchAll: { .mount(protocol: self.activeProtocol, reason: $0) }) {
            let (generation, task) = await self.makeDDIMountTask(
                docsPath: docsPath,
                priority: .medium,
                replacingExisting: true
            )
            do {
                let result = try await task.value
                await self.clearDDIMountTask(generation: generation)
                return result
            } catch {
                await self.clearDDIMountTask(generation: generation)
                throw error
            }
        }
    }

    private func makeDDIMountTask(
        docsPath: String,
        priority: TaskPriority,
        replacingExisting: Bool = false
    ) async -> (UInt, Task<Bool, Error>) {
        let mounter = self.mounter
        return await state.with {
            $0.lastDocsPath = docsPath
            if !replacingExisting, let task = $0.mountTask {
                return ($0.mountGeneration, task)
            }

            $0.mountTask?.cancel()
            $0.mountGeneration &+= 1
            let generation = $0.mountGeneration
            let task = Task.detached(priority: priority) {
                try await mounter.mount(docsPath: docsPath)
            }
            $0.mountTask = task
            return (generation, task)
        }
    }

    private func clearDDIMountTask(generation: UInt) async {
        await state.with {
            guard $0.mountGeneration == generation else { return }
            $0.mountTask = nil
        }
    }

    func isDDIMounted() async throws(MinimuxerError) -> Bool {
        try await runWithChecks("while checking DDI mount status", catchAll: { .mount(protocol: self.activeProtocol, reason: $0) }) {
            try await self.gateway.isDDIMounted()
        }
    }

    func fetchUDID() async throws(MinimuxerError) -> String {
        // Only retry this read-only preflight. Never replay an install on a new route.
        var attempted = Set<String>()
        while true {
            let peer = try? await endpoint.ip()
            do {
                return try await fetchUDIDOnce()
            } catch {
                guard case .notReachable = error, !Task.isCancelled, let peer,
                      attempted.count < 3, attempted.insert(peer).inserted,
                      await connectionManager.rejectDirectPeer(peer) else { throw error }
                await network.refreshEndpoint()
                guard let next = try? await endpoint.ip(), !attempted.contains(next) else { throw error }
            }
        }
    }

    private func fetchUDIDOnce() async throws(MinimuxerError) -> String {
        try await runWithChecks("while fetching device UDID", catchAll: MinimuxerError.fetchUDID) {
            try await self.gateway.fetchUDID()
        }
    }

    func sendIpaAfc(bundleId: String, ipaBytes: Data) async throws(MinimuxerError) {
        try await runWithChecks("while sending IPA via AFC", catchAll: MinimuxerError.rwAfc) {
            try await self.gateway.sendIpaAfc(bundleId: bundleId, ipaBytes: ipaBytes)
        }
    }

    func sendAppBundleAfc(bundleId: String, appURL: URL) async throws(MinimuxerError) {
        try await runWithChecks("while sending App Bundle via AFC", catchAll: MinimuxerError.rwAfc) {
            try await self.gateway.sendAppBundleAfc(bundleId: bundleId, appURL: appURL)
        }
    }

    func installIpa(bundleId: String) async throws(MinimuxerError) {
        try await runWithChecks("while installing IPA", catchAll: MinimuxerError.installApp) {
            try await self.gateway.installIpa(bundleId: bundleId)
        }
    }

    func installAppBundle(bundleId: String, appName: String) async throws(MinimuxerError) {
        try await runWithChecks("while installing App Bundle", catchAll: MinimuxerError.installApp) {
            try await self.gateway.installAppBundle(bundleId: bundleId, appName: appName)
        }
    }

    func removeApp(bundleId: String) async throws(MinimuxerError) {
        try await runWithChecks("while removing App", catchAll: MinimuxerError.uninstallApp) {
            try await self.gateway.removeApp(bundleId: bundleId)
        }
    }

    func wipeContainer(identifier: String) async throws(MinimuxerError) {
        try await runWithChecks("while wiping container", catchAll: MinimuxerError.uninstallApp) {
            try await self.gateway.wipeContainer(identifier: identifier)
        }
    }

    func debugApp(appId: String) async throws(MinimuxerError) {
        try await runWithChecks("while debugging App", catchAll: MinimuxerError.createDebug) {
            try await self.ensureDDIMounted()
            try await self.gateway.debugApp(appId: appId)
        }
    }

    func attachDebugger(pid: UInt32) async throws(MinimuxerError) {
        try await runWithChecks("while debugging process", catchAll: MinimuxerError.createDebug) {
            try await self.ensureDDIMounted()
            try await self.gateway.debugProcess(pid: pid)
        }
    }

    func installProvisioningProfile(profile: Data) async throws(MinimuxerError) {
        try await runWithChecks("while installing profile", catchAll: MinimuxerError.profileInstall) {
            try await self.gateway.installProvisioningProfile(profile: profile)
        }
    }

    func installProvisioningProfiles(profiles: [Data]) async throws(MinimuxerError) {
        try await runWithChecks("while installing profiles", catchAll: MinimuxerError.profileInstall) {
            try await self.gateway.installProvisioningProfiles(profiles: profiles)
        }
    }

    func removeProvisioningProfile(id: String) async throws(MinimuxerError) {
        try await runWithChecks("while removing profile", catchAll: MinimuxerError.profileRemove) {
            try await self.gateway.removeProvisioningProfile(id: id)
        }
    }

    func dumpProfiles(docsPath: String, mode: ProfileDumpMode = .zip) async throws(MinimuxerError) -> String {
        try await runWithChecks("while dumping profiles", catchAll: MinimuxerError.createMisagent) {
            switch mode {
                case .raw:
                    verboseLog("[minimuxer] dumpProfiles(mode: .raw) dumping to: \(docsPath)")
                    return try await self.gateway.dumpProfiles(docsPath: docsPath)
                case .zip:
                    verboseLog("[minimuxer] dumpProfiles(mode: .zip) staging to temporary directory")
                    let tempDir = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent(UUID().uuidString)
                    defer {
                        verboseLog("[minimuxer] dumpProfiles(mode: .zip) cleaning up temporary directory: \(tempDir.path)")
                        try? FileManager.default.removeItem(at: tempDir)
                    }

                    let dumpedPath = try await self.gateway.dumpProfiles(docsPath: tempDir.path)
                    let zipURL = URL(fileURLWithPath: docsPath).appendingPathComponent("Profiles-\(ISO8601DateFormatter().string(from: Date())).zip")
                    verboseLog("[minimuxer] dumpProfiles(mode: .zip) compressing \(dumpedPath) -> \(zipURL.path)")
                    try FileManager.default.zipItem(at: URL(fileURLWithPath: dumpedPath), to: zipURL, shouldKeepParent: false)
                    verboseLog("[minimuxer] dumpProfiles(mode: .zip) successfully created archive: \(zipURL.path)")
                    return zipURL.path
            }
        }
    }

    func afcListDirectory(bundleId: String, path: String) async throws(MinimuxerError) -> [String] {
        try await runWithChecks("while listing AFC directory", catchAll: MinimuxerError.createAfc) {
            try await self.gateway.afcListDirectory(bundleId: bundleId, path: path)
        }
    }

    func afcReadFile(bundleId: String, path: String) async throws(MinimuxerError) -> Data {
        try await runWithChecks("while reading AFC file", catchAll: MinimuxerError.rwAfc) {
            try await self.gateway.afcReadFile(bundleId: bundleId, path: path)
        }
    }

    func afcGetFileInfo(bundleId: String, path: String) async throws(MinimuxerError) -> (isDirectory: Bool, fileSize: Int64) {
        try await runWithChecks("while getting AFC file info", catchAll: MinimuxerError.createAfc) {
            try await self.gateway.afcGetFileInfo(bundleId: bundleId, path: path)
        }
    }
}
