#if os(Windows) && LOOM_PLATFORM_SERVICES
import Foundation
import PlatformServices
import PlatformWindows
import XCTest
@testable import WindowsClipboard

final class HelloTests: XCTestCase {
    func testTheStateComesFromWindows() {
        let answered = expectation(description: "answered")
        NativeHello().readState { state in
            XCTAssertNotNil(WindowsHelloAvailability(rawValue: state.availability))
            XCTAssertTrue(state.present.isSubset(of: .all))
            answered.fulfill()
        }
        wait(for: [answered], timeout: 10)
    }

    func testAProgramWithoutAWindowIsNotVerified() {
        let answered = expectation(description: "answered")
        let request = WindowsPlatform(FakeOwner()).userVerification.verify(.deviceOwner, reason: "Test") { result in
            if case .success = result { XCTFail("verified without a prompt") }
            XCTAssertTrue(Thread.isMainThread)
            answered.fulfill()
        }
        wait(for: [answered], timeout: 10)
        request.cancel()
    }
}
#endif
