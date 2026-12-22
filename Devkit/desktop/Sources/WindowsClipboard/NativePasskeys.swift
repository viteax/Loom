#if os(Windows) && LOOM_PLATFORM_SERVICES
import CLoomHost
import Foundation
import PlatformServices
import PlatformWindows

final class NativePasskeys: WindowsPasskeyHost {
    private static let lock = NSLock()
    private static var lastID: UInt32 = 0
    private static var replies: [UInt32: (WindowsAssertion?) -> Void] = [:]

    var isSupported: Bool { loom_passkey_version() > 0 }

    func getAssertion(_ query: WindowsAssertionQuery, for window: PlatformWindow, reply: @escaping (WindowsAssertion?) -> Void) -> PlatformObservation {
        let id = Self.lock.withLock { () -> UInt32 in
            Self.lastID &+= 1
            Self.replies[Self.lastID] = reply
            return Self.lastID
        }
        let handle = UInt64(bitPattern: Int64(window.windowNumber))
        let isStarted = loom_passkey_assert(id, handle, query.relyingParty, String(decoding: query.clientDataJSON, as: UTF8.self), query.userVerification, query.timeoutMilliseconds) { id, status, fields in
            NativePasskeys.finish(id, status == 0 ? NativePasskeys.assertion(String(cString: fields)) : nil)
        }
        if !isStarted { Self.finish(id, nil) }
        return PlatformBlockObservation { loom_passkey_cancel(id) }
    }

    static func assertion(_ text: String) -> WindowsAssertion? {
        let fields = text.split(separator: "\n", omittingEmptySubsequences: false).map(bytes)
        guard fields.count == 4, let credentialID = fields[0], let authenticatorData = fields[1], let signature = fields[2], let userID = fields[3] else { return nil }
        return WindowsAssertion(credentialID: credentialID, authenticatorData: authenticatorData, signature: signature, userID: userID)
    }

    private static func bytes(_ hex: Substring) -> Data? {
        let digits = hex.utf8.compactMap { Character(UnicodeScalar($0)).hexDigitValue }
        guard digits.count == hex.utf8.count, digits.count.isMultiple(of: 2) else { return nil }
        return Data(stride(from: 0, to: digits.count, by: 2).map { UInt8(digits[$0] << 4 | digits[$0 + 1]) })
    }

    private static func finish(_ id: UInt32, _ assertion: WindowsAssertion?) {
        lock.withLock { replies.removeValue(forKey: id) }?(assertion)
    }
}
#endif
