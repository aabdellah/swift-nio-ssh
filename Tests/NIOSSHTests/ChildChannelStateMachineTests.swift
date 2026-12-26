//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2026 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import XCTest

@testable import NIOSSH

final class ChildChannelStateMachineTests: XCTestCase {
    private static let localID: UInt32 = 1
    private static let peerID: UInt32 = 2

    private var ourEOF: SSHMessage.ChannelEOFMessage { .init(recipientChannel: Self.peerID) }
    private var peersEOF: SSHMessage.ChannelEOFMessage { .init(recipientChannel: Self.localID) }

    /// A channel this side asked for and the peer confirmed.
    private func activeChannel() throws -> ChildChannelStateMachine {
        var channel = ChildChannelStateMachine(localChannelID: Self.localID)
        channel.sendChannelOpen(
            .init(type: .session, senderChannel: Self.localID, initialWindowSize: 1024, maximumPacketSize: 1024)
        )
        try channel.receiveChannelOpenConfirmation(
            .init(
                recipientChannel: Self.localID,
                senderChannel: Self.peerID,
                initialWindowSize: 1024,
                maximumPacketSize: 1024
            )
        )
        return channel
    }

    /// RFC 4254 section 5.3: an EOF leaves the channel open and the other direction usable, so each side
    /// sends its own, in whichever order they come.
    func testOurEOFAfterThePeersIsSentAndLeavesTheChannelOpen() throws {
        var channel = try self.activeChannel()
        XCTAssertNoThrow(try channel.receiveChannelEOF(self.peersEOF))

        XCTAssertNoThrow(try channel.sendChannelEOF(self.ourEOF))
        XCTAssertTrue(channel.sentEOF)
        XCTAssertTrue(channel.isActiveOnChannel)
        XCTAssertFalse(channel.sentClose)

        XCTAssertNoThrow(try channel.receiveChannelClose(.init(recipientChannel: Self.localID)))
        XCTAssertNoThrow(try channel.sendChannelClose(.init(recipientChannel: Self.peerID)))
        XCTAssertTrue(channel.isClosed)
    }

    func testASecondEOFOfOursIsRefusedAndIsNotThePeers() throws {
        var channel = try self.activeChannel()
        XCTAssertNoThrow(try channel.sendChannelEOF(self.ourEOF))

        XCTAssertThrowsError(try channel.sendChannelEOF(self.ourEOF)) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }

        XCTAssertNoThrow(try channel.receiveChannelEOF(self.peersEOF))
        XCTAssertThrowsError(try channel.sendChannelEOF(self.ourEOF)) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }
    }
}
