#if os(Windows) && LOOM_PLATFORM_SERVICES
import Foundation
import PlatformServices
import PlatformWindows
import XCTest
@testable import WindowsClipboard

final class PasskeyTests: XCTestCase {
    private final class MissingWindow: PlatformWindow {
        let isKeyWindow = true
        let canBecomeKey = true
        let windowNumber = 0
        let backingScaleFactor: CGFloat = 1
        let visibleScreenFrame: CGRect? = nil
        let contentHost: PlatformHost? = nil
        let pointerLocation: CGPoint = .zero
        let isExposed = true
        func hasFocus(in host: PlatformHost) -> Bool { false }
        func orderFrontRegardless() {}
        func setCaptureExclusion(_ rect: CGRect?) -> Bool { true }
        func convertToScreen(_ rect: CGRect) -> CGRect { rect }
        func convertFromScreen(_ rect: CGRect) -> CGRect { rect }
        func host(at point: CGPoint) -> PlatformHost? { nil }
    }

    func testFieldsAreReadFromHex() {
        XCTAssertEqual(NativePasskeys.assertion("00ff\n10\n\n323a"), WindowsAssertion(credentialID: Data([0, 255]), authenticatorData: Data([16]), signature: Data(), userID: Data("2:".utf8)))
        for text in ["", "00\n00\n00", "00\n00\n00\n00\n00", "0\n00\n00\n00", "0g\n00\n00\n00", "é\n00\n00\n00"] { XCTAssertNil(NativePasskeys.assertion(text), text) }
    }

    func testAMissingWindowIsRefusedByTheNativeCall() {
        XCTAssertTrue(NativePasskeys().isSupported)
        let window = MissingWindow()
        let answered = expectation(description: "answered")
        WindowsPlatform(FakeOwner()).passkeys.assert(relyingParty: "telegram.org", challenge: Data([1, 2, 3]), anchor: window) {
            XCTAssertNil($0)
            XCTAssertTrue(Thread.isMainThread)
            answered.fulfill()
        }
        wait(for: [answered], timeout: 10)
    }
}
#endif
