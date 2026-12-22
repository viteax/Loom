#if os(Windows) && LOOM_PLATFORM_SERVICES
import CLoomHost
import Foundation
import PlatformServices
import PlatformWindows

final class NativeHello: WindowsHelloHost {
    private static let failed: Int32 = -1
    private static let lock = NSLock()
    private static var lastID: UInt32 = 0
    private static var states: [UInt32: (WindowsHelloState) -> Void] = [:]
    private static var results: [UInt32: (Int32) -> Void] = [:]

    func readState(reply: @escaping (WindowsHelloState) -> Void) {
        let id = Self.lock.withLock { () -> UInt32 in
            Self.lastID &+= 1
            Self.states[Self.lastID] = reply
            return Self.lastID
        }
        let isStarted = loom_hello_state(id) { id, availability, present, enrolled in
            NativeHello.finish(id, WindowsHelloState(availability: availability, present: WindowsBiometricFactors(rawValue: present), enrolled: WindowsBiometricFactors(rawValue: enrolled)))
        }
        if !isStarted { Self.finish(id, WindowsHelloState(availability: Self.failed, present: [], enrolled: [])) }
    }

    func requestVerification(message: String, reply: @escaping (Int32) -> Void) -> PlatformObservation {
        let id = Self.lock.withLock { () -> UInt32 in
            Self.lastID &+= 1
            Self.results[Self.lastID] = reply
            return Self.lastID
        }
        if !loom_hello_verify(id, message, { NativeHello.finish($0, $1) }) { Self.finish(id, Self.failed) }
        return PlatformBlockObservation { loom_hello_cancel(id) }
    }

    private static func finish(_ id: UInt32, _ state: WindowsHelloState) {
        lock.withLock { states.removeValue(forKey: id) }?(state)
    }

    private static func finish(_ id: UInt32, _ result: Int32) {
        lock.withLock { results.removeValue(forKey: id) }?(result)
    }
}
#endif
