import Foundation
public import MinimuxerCommon

public enum RefreshTransport: String, Sendable {
    case coreDevice = "COREDEVICE_LOCALDEVVPN"
    case lockdownIPSec = "LOCKDOWN_IPSEC"
    case lockdownLegacy = "LOCKDOWN_LEGACY"
    case remotePairing = "REMOTE_PAIRING"
    case proxy = "UPSTREAM_PROXY"
    case unavailable = "FAILED_NO_VALID_TRANSPORT"
}

public struct RefreshTransportDecision: Sendable {
    public let transport: RefreshTransport
    public let reason: String
}

public enum RefreshTransportPolicy {
    public static func select(modernOS: Bool, mode: DeviceConnectionMode,
                              pairing: PairingProtocol, utun: Bool, ipsec: Bool,
                              coreDeviceSupported: Bool) -> RefreshTransportDecision {
        if pairing == .unknown {
            return .init(transport: .unavailable, reason: "No valid pairing record")
        }
        if mode == .remoteServer {
            return .init(transport: .proxy, reason: "Explicit upstream remote-server configuration")
        }
        // EXPERIMENT wifiDirect: same transports as localVPN, but the route is
        // the device's own Wi-Fi LAN address, so no utun is required (the
        // endpoint probe in DeviceConnectionManager decides reachability and
        // falls back to the loopback tunnel peer when direct fails).
        guard mode == .wifiDirect || (mode == .localVPN && utun) else {
            return .init(transport: .unavailable, reason: "Local VPN requires a reachable utun route; IPSec alone is not an upstream local-VPN route")
        }
        if modernOS {
            // wifiDirect + classic lockdown record: lockdownd direct dial
            // (refresh/install only; JIT still needs RSD over loopback).
            if mode == .wifiDirect && pairing == .lockdown {
                if coreDeviceSupported {
                    return .init(transport: .coreDevice, reason: "Lockdownd direct via CoreDeviceProxy/RSD over en0/hotspot bridge (no loopback)")
                }
                return .init(transport: .lockdownLegacy, reason: "Lockdownd direct over en0/hotspot bridge (no loopback)")
            }
            guard pairing == .rppairing else {
                return .init(transport: .unavailable, reason: "iOS 17.0+ loopback requires Remote Pairing (rppairing); classic Lockdown record is used only by wifiDirect lockdownd direct")
            }
            return .init(transport: .remotePairing, reason: mode == .wifiDirect ? "RemotePairing over Wi-Fi direct (experiment)" : "RemotePairing over local VPN")
        } else {
            guard pairing == .lockdown else {
                return .init(transport: .unavailable, reason: "iOS < 17 requires Lockdown pairing; Remote Pairing is only supported on iOS 17+")
            }
            return .init(transport: .lockdownLegacy, reason: mode == .wifiDirect ? "Standard Lockdown over Wi-Fi direct (experiment)" : "Standard Lockdown over local VPN")
        }
    }
}
