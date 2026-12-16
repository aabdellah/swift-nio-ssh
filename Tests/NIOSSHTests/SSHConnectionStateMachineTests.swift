//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2020 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import Crypto
import NIOConcurrencyHelpers
import NIOCore
import NIOEmbedded
import XCTest

@testable import NIOSSH

final class ExplodingAuthDelegate: NIOSSHClientUserAuthenticationDelegate {
    enum Error: Swift.Error {
        case kaboom
    }

    func nextAuthenticationType(
        availableMethods: NIOSSHAvailableUserAuthenticationMethods,
        nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
    ) {
        XCTFail("Next Authentication Type must not be called")
        nextChallengePromise.fail(Error.kaboom)
    }
}

final class AcceptAllHostKeysDelegate: NIOSSHClientServerAuthenticationDelegate {
    func validateHostKey(hostKey: NIOSSHPublicKey, validationCompletePromise: EventLoopPromise<Void>) {
        validationCompletePromise.succeed(())
    }
}

final class SSHConnectionStateMachineTests: XCTestCase {
    private func assertSuccessfulConnection(
        client: inout SSHConnectionStateMachine,
        server: inout SSHConnectionStateMachine,
        allocator: ByteBufferAllocator,
        loop: EmbeddedEventLoop
    ) throws {
        let clientMessage: SSHMultiMessage? = client.start()
        let serverMessage: SSHMultiMessage? = server.start()

        try self.run(
            clientMessage: clientMessage,
            client: &client,
            serverMessage: serverMessage,
            server: &server,
            allocator: allocator,
            loop: loop
        )
    }

    private func run(
        clientMessage: SSHMultiMessage?,
        client: inout SSHConnectionStateMachine,
        serverMessage: SSHMultiMessage?,
        server: inout SSHConnectionStateMachine,
        allocator: ByteBufferAllocator,
        loop: EmbeddedEventLoop,
        dripFeed: Bool = false
    ) throws {
        let clientMessage = NIOLoopBoundBox(clientMessage, eventLoop: loop)
        let serverMessage = NIOLoopBoundBox(serverMessage, eventLoop: loop)
        var clientBuffer = allocator.buffer(capacity: 1024)
        var serverBuffer = allocator.buffer(capacity: 1024)
        let waitingForClientMessage = NIOLoopBoundBox(false, eventLoop: loop)
        let waitingForServerMessage = NIOLoopBoundBox(false, eventLoop: loop)

        while clientMessage.value != nil || serverMessage.value != nil {
            if let clientMessage = clientMessage.value {
                for message in clientMessage {
                    XCTAssertNoThrow(
                        try client.processOutboundMessage(
                            message,
                            buffer: &clientBuffer,
                            allocator: allocator,
                            loop: loop
                        )
                    )
                }
            }

            if let serverMessage = serverMessage.value {
                for message in serverMessage {
                    XCTAssertNoThrow(
                        try server.processOutboundMessage(
                            message,
                            buffer: &serverBuffer,
                            allocator: allocator,
                            loop: loop
                        )
                    )
                }
            }

            if clientBuffer.readableBytes > 0 {
                if dripFeed {
                    while var next = clientBuffer.readSlice(length: 1) {
                        server.bufferInboundData(&next)
                        if clientBuffer.readableBytes > 0 {
                            switch try assertNoThrowWithValue(
                                server.processInboundMessage(allocator: allocator, loop: loop)
                            ) {
                            case .some(.emitMessage(let message)):
                                serverMessage.value.append(message)
                            case .none:
                                ()
                            case .some(.noMessage):
                                ()
                            case .some(.possibleFutureMessage(let futureMessage)):
                                waitingForServerMessage.value = true

                                futureMessage.whenComplete { result in
                                    waitingForServerMessage.value = false

                                    switch result {
                                    case .failure(let err):
                                        XCTFail("Unexpected error in delayed message production: \(err)")
                                    case .success(let message):
                                        if let message = message {
                                            serverMessage.value.append(message)
                                        }
                                    }
                                }
                            case .some(.forwardToMultiplexer), .some(.globalRequest), .some(.globalRequestResponse),
                                .some(.disconnect):
                                fatalError("Currently unsupported")
                            case .some(.event):
                                ()
                            }
                        }
                    }
                } else {
                    server.bufferInboundData(&clientBuffer)
                }
                clientBuffer.clear()
            }

            if serverBuffer.readableBytes > 0 {
                if dripFeed {
                    while var next = serverBuffer.readSlice(length: 1) {
                        client.bufferInboundData(&next)
                        if serverBuffer.readableBytes > 0 {
                            switch try assertNoThrowWithValue(
                                client.processInboundMessage(allocator: allocator, loop: loop)
                            ) {
                            case .some(.emitMessage(let message)):
                                clientMessage.value.append(message)
                            case .none:
                                ()
                            case .some(.noMessage):
                                ()
                            case .some(.possibleFutureMessage(let futureMessage)):
                                waitingForClientMessage.value = true

                                futureMessage.whenComplete { result in
                                    waitingForClientMessage.value = false

                                    switch result {
                                    case .failure(let err):
                                        XCTFail("Unexpected error in delayed message production: \(err)")
                                    case .success(let message):
                                        if let message = message {
                                            clientMessage.value.append(message)
                                        }
                                    }
                                }
                            case .some(.forwardToMultiplexer), .some(.globalRequest), .some(.globalRequestResponse),
                                .some(.disconnect), .some(.event):
                                fatalError("Currently unsupported")
                            }
                        }
                    }
                } else {
                    client.bufferInboundData(&serverBuffer)
                }
                serverBuffer.clear()
            }

            clientMessage.value = nil
            serverMessage.value = nil

            clientLoop: while true {
                switch try assertNoThrowWithValue(client.processInboundMessage(allocator: allocator, loop: loop)) {
                case .some(.emitMessage(let message)):
                    clientMessage.value.append(message)
                case .none:
                    break clientLoop
                case .some(.noMessage):
                    ()
                case .some(.possibleFutureMessage(let futureMessage)):
                    waitingForClientMessage.value = true

                    futureMessage.whenComplete { result in
                        waitingForClientMessage.value = false

                        switch result {
                        case .failure(let err):
                            XCTFail("Unexpected error in delayed message production: \(err)")
                        case .success(let message):
                            if let message = message {
                                clientMessage.value.append(message)
                            }
                        }
                    }
                case .some(.forwardToMultiplexer), .some(.globalRequest), .some(.globalRequestResponse),
                    .some(.disconnect):
                    fatalError("Currently unsupported")
                case .some(.event):
                    ()
                }
            }

            serverLoop: while true {
                switch try assertNoThrowWithValue(server.processInboundMessage(allocator: allocator, loop: loop)) {
                case .some(.emitMessage(let message)):
                    serverMessage.value.append(message)
                case .none:
                    break serverLoop
                case .some(.noMessage):
                    ()
                case .some(.possibleFutureMessage(let futureMessage)):
                    precondition(
                        !waitingForServerMessage.value,
                        "Unexpected emit message while another message is being processed"
                    )
                    waitingForServerMessage.value = true

                    futureMessage.whenComplete { result in
                        waitingForServerMessage.value = false

                        switch result {
                        case .failure(let err):
                            XCTFail("Unexpected error in delayed message production: \(err)")
                        case .success(let message):
                            if let message = message {
                                serverMessage.value.append(message)
                            }
                        }
                    }
                case .some(.forwardToMultiplexer), .some(.globalRequest), .some(.globalRequestResponse),
                    .some(.disconnect), .some(.event):
                    fatalError("Currently unsupported")
                }
            }

            // Bottom of the loop, run the event loop to fire any futures we might need.
            loop.run()
        }

        XCTAssertFalse(waitingForClientMessage.value, "Loop exited while waiting for a client message")
        XCTAssertFalse(waitingForServerMessage.value, "Loop exited while waiting for a server message")
    }

    private func assertForwardsToMultiplexer(
        _ message: SSHMessage,
        sender: inout SSHConnectionStateMachine,
        receiver: inout SSHConnectionStateMachine,
        allocator: ByteBufferAllocator,
        loop: EmbeddedEventLoop
    ) throws {
        var tempBuffer = allocator.buffer(capacity: 1024)
        XCTAssertNoThrow(
            try sender.processOutboundMessage(message, buffer: &tempBuffer, allocator: allocator, loop: loop)
        )
        XCTAssert(tempBuffer.readableBytes > 0)

        receiver.bufferInboundData(&tempBuffer)
        let result = try assertNoThrowWithValue(receiver.processInboundMessage(allocator: allocator, loop: loop))

        switch result {
        case .some(.forwardToMultiplexer(let forwardedMessage)):
            XCTAssertEqual(forwardedMessage, message)
        case .some(.emitMessage), .some(.possibleFutureMessage), .some(.noMessage), .some(.globalRequest),
            .some(.globalRequestResponse), .some(.disconnect), .some(.event), .none:
            XCTFail("Unexpected result: \(String(describing: result))")
        }
    }

    private func assertSendingIsProtocolError(
        _ message: SSHMessage,
        sender: inout SSHConnectionStateMachine,
        allocator: ByteBufferAllocator,
        loop: EmbeddedEventLoop
    ) throws {
        var tempBuffer = allocator.buffer(capacity: 1024)
        XCTAssertThrowsError(
            try sender.processOutboundMessage(message, buffer: &tempBuffer, allocator: allocator, loop: loop)
        ) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }
        XCTAssertEqual(tempBuffer.readableBytes, 0)
    }

    private func assertDisconnects(
        _ message: SSHMessage,
        sender: inout SSHConnectionStateMachine,
        receiver: inout SSHConnectionStateMachine,
        allocator: ByteBufferAllocator,
        loop: EmbeddedEventLoop
    ) throws {
        var tempBuffer = allocator.buffer(capacity: 1024)
        XCTAssertNoThrow(
            try sender.processOutboundMessage(message, buffer: &tempBuffer, allocator: allocator, loop: loop)
        )
        XCTAssert(tempBuffer.readableBytes > 0)

        receiver.bufferInboundData(&tempBuffer)
        let result = try assertNoThrowWithValue(receiver.processInboundMessage(allocator: allocator, loop: loop))

        switch result {
        case .some(.disconnect):
            // Good
            break
        case .some(.forwardToMultiplexer), .some(.emitMessage), .some(.possibleFutureMessage), .some(.noMessage),
            .some(.globalRequest), .some(.globalRequestResponse), .some(.event), .none:
            XCTFail("Unexpected result: \(String(describing: result))")
        }
    }

    private func assertTriggersGlobalRequest(
        _ message: SSHMessage,
        sender: inout SSHConnectionStateMachine,
        receiver: inout SSHConnectionStateMachine,
        allocator: ByteBufferAllocator,
        loop: EmbeddedEventLoop
    ) throws {
        var tempBuffer = allocator.buffer(capacity: 1024)
        XCTAssertNoThrow(
            try sender.processOutboundMessage(message, buffer: &tempBuffer, allocator: allocator, loop: loop)
        )
        XCTAssert(tempBuffer.readableBytes > 0)

        receiver.bufferInboundData(&tempBuffer)
        let result = try assertNoThrowWithValue(receiver.processInboundMessage(allocator: allocator, loop: loop))

        switch result {
        case .some(.globalRequest(let receivedMessage)):
            // Good
            XCTAssertEqual(.globalRequest(receivedMessage), message)
        case .some(.forwardToMultiplexer), .some(.emitMessage), .some(.possibleFutureMessage), .some(.noMessage),
            .some(.globalRequestResponse), .some(.disconnect), .some(.event), .none:
            XCTFail("Unexpected result: \(String(describing: result))")
        }
    }

    private func assertTriggersGlobalRequestResponse(
        _ message: SSHMessage,
        sender: inout SSHConnectionStateMachine,
        receiver: inout SSHConnectionStateMachine,
        allocator: ByteBufferAllocator,
        loop: EmbeddedEventLoop
    ) throws -> SSHConnectionStateMachine.StateMachineInboundProcessResult.GlobalRequestResponse? {
        var tempBuffer = allocator.buffer(capacity: 1024)
        XCTAssertNoThrow(
            try sender.processOutboundMessage(message, buffer: &tempBuffer, allocator: allocator, loop: loop)
        )
        XCTAssert(tempBuffer.readableBytes > 0)

        receiver.bufferInboundData(&tempBuffer)
        let result = try assertNoThrowWithValue(receiver.processInboundMessage(allocator: allocator, loop: loop))

        switch result {
        case .some(.globalRequestResponse(let response)):
            // Good
            return response
        case .some(.forwardToMultiplexer), .some(.emitMessage), .some(.possibleFutureMessage), .some(.noMessage),
            .some(.globalRequest), .some(.disconnect), .some(.event), .none:
            XCTFail("Unexpected result: \(String(describing: result))")
            return nil
        }
    }

    func assertTriggersNothing(
        _ message: SSHMessage,
        sender: inout SSHConnectionStateMachine,
        receiver: inout SSHConnectionStateMachine,
        allocator: ByteBufferAllocator,
        loop: EmbeddedEventLoop
    ) throws {
        var tempBuffer = allocator.buffer(capacity: 1024)
        XCTAssertNoThrow(
            try sender.processOutboundMessage(message, buffer: &tempBuffer, allocator: allocator, loop: loop)
        )
        XCTAssert(tempBuffer.readableBytes > 0)

        receiver.bufferInboundData(&tempBuffer)
        let result = try assertNoThrowWithValue(receiver.processInboundMessage(allocator: allocator, loop: loop))

        switch result {
        case .some(.noMessage):
            // Good
            break
        case .some(.forwardToMultiplexer), .some(.emitMessage), .some(.possibleFutureMessage), .some(.globalRequest),
            .some(.globalRequestResponse), .some(.disconnect), .some(.event), .none:
            XCTFail("Unexpected result: \(String(describing: result))")
        }
    }

    private func assertUnimplementedCausesError(
        sequenceNumber: UInt32,
        sender: inout SSHConnectionStateMachine,
        receiver: inout SSHConnectionStateMachine,
        allocator: ByteBufferAllocator,
        loop: EmbeddedEventLoop
    ) throws {
        var tempBuffer = allocator.buffer(capacity: 1024)
        XCTAssertNoThrow(
            try sender.processOutboundMessage(
                .unimplemented(.init(sequenceNumber: sequenceNumber)),
                buffer: &tempBuffer,
                allocator: allocator,
                loop: loop
            )
        )
        XCTAssert(tempBuffer.readableBytes > 0)

        receiver.bufferInboundData(&tempBuffer)
        XCTAssertThrowsError(try receiver.processInboundMessage(allocator: allocator, loop: loop)) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .remotePeerDoesNotSupportMessage)
        }
    }

    func testBasicConnectionDance() throws {
        let allocator = ByteBufferAllocator()
        let loop = EmbeddedEventLoop()
        var client = SSHConnectionStateMachine(
            role: .client(
                .init(userAuthDelegate: InfinitePasswordDelegate(), serverAuthDelegate: AcceptAllHostKeysDelegate())
            )
        )
        var server = SSHConnectionStateMachine(
            role: .server(
                .init(
                    hostKeys: [NIOSSHPrivateKey(ed25519Key: .init())],
                    userAuthDelegate: DenyThenAcceptDelegate(messagesToDeny: 1)
                )
            )
        )

        try assertSuccessfulConnection(client: &client, server: &server, allocator: allocator, loop: loop)

        XCTAssertTrue(client.isActive)
        XCTAssertTrue(server.isActive)
    }

    func testCanRekeyOnlyWhenActive() throws {
        let allocator = ByteBufferAllocator()
        let loop = EmbeddedEventLoop()
        var client = SSHConnectionStateMachine(
            role: .client(
                .init(userAuthDelegate: InfinitePasswordDelegate(), serverAuthDelegate: AcceptAllHostKeysDelegate())
            )
        )
        var server = SSHConnectionStateMachine(
            role: .server(
                .init(
                    hostKeys: [NIOSSHPrivateKey(ed25519Key: .init())],
                    userAuthDelegate: DenyThenAcceptDelegate(messagesToDeny: 1)
                )
            )
        )

        // A fresh/idle state machine is not rekeyable.
        XCTAssertFalse(client.canRekey)

        try assertSuccessfulConnection(client: &client, server: &server, allocator: allocator, loop: loop)

        // Once active, a client-initiated rekey may begin.
        XCTAssertTrue(client.canRekey)
    }

    // Messages that are usable once child channels are allowed.
    let channelMessages: [SSHMessage] = [
        .channelOpen(.init(type: .session, senderChannel: 0, initialWindowSize: 0, maximumPacketSize: 12)),
        .channelOpenConfirmation(
            .init(recipientChannel: 0, senderChannel: 0, initialWindowSize: 0, maximumPacketSize: 12)
        ),
        .channelOpenFailure(.init(recipientChannel: 0, reasonCode: 0, description: "foo", language: "bar")),
        .channelEOF(.init(recipientChannel: 0)),
        .channelClose(.init(recipientChannel: 0)),
        .channelWindowAdjust(.init(recipientChannel: 0, bytesToAdd: 1)),
        .channelData(.init(recipientChannel: 0, data: ByteBufferAllocator().buffer(capacity: 0))),
        .channelExtendedData(
            .init(recipientChannel: 0, dataTypeCode: .stderr, data: ByteBufferAllocator().buffer(capacity: 0))
        ),
        .channelRequest(.init(recipientChannel: 0, type: .exec("uname"), wantReply: false)),
        .channelSuccess(.init(recipientChannel: 0)),
        .channelFailure(.init(recipientChannel: 0)),
    ]

    func testReceivingChannelMessagesGetForwardedOnceConnectionMade() throws {
        let allocator = ByteBufferAllocator()
        let loop = EmbeddedEventLoop()
        var client = SSHConnectionStateMachine(
            role: .client(
                .init(userAuthDelegate: InfinitePasswordDelegate(), serverAuthDelegate: AcceptAllHostKeysDelegate())
            )
        )
        var server = SSHConnectionStateMachine(
            role: .server(
                .init(
                    hostKeys: [NIOSSHPrivateKey(ed25519Key: .init())],
                    userAuthDelegate: DenyThenAcceptDelegate(messagesToDeny: 1)
                )
            )
        )
        try assertSuccessfulConnection(client: &client, server: &server, allocator: allocator, loop: loop)

        for message in self.channelMessages {
            XCTAssertNoThrow(
                try self.assertForwardsToMultiplexer(
                    message,
                    sender: &client,
                    receiver: &server,
                    allocator: allocator,
                    loop: loop
                )
            )
        }
    }

    func testDisconnectMessageCausesImmediateConnectionClose() throws {
        let allocator = ByteBufferAllocator()
        let loop = EmbeddedEventLoop()
        var client = SSHConnectionStateMachine(
            role: .client(
                .init(userAuthDelegate: InfinitePasswordDelegate(), serverAuthDelegate: AcceptAllHostKeysDelegate())
            )
        )
        var server = SSHConnectionStateMachine(
            role: .server(
                .init(
                    hostKeys: [NIOSSHPrivateKey(ed25519Key: .init())],
                    userAuthDelegate: DenyThenAcceptDelegate(messagesToDeny: 1)
                )
            )
        )

        try assertSuccessfulConnection(client: &client, server: &server, allocator: allocator, loop: loop)

        XCTAssertFalse(client.disconnected)
        XCTAssertFalse(server.disconnected)

        // Have the client send and the server receive a disconnection message.
        try self.assertDisconnects(
            .disconnect(.init(reason: 0, description: "", tag: "")),
            sender: &client,
            receiver: &server,
            allocator: allocator,
            loop: loop
        )

        XCTAssertTrue(client.disconnected)
        XCTAssertTrue(server.disconnected)

        // Further messages are not sent.
        for message in self.channelMessages {
            XCTAssertNoThrow(
                try self.assertSendingIsProtocolError(message, sender: &client, allocator: allocator, loop: loop)
            )
        }
    }

    func testDisconnectedReturnsNil() throws {
        let allocator = ByteBufferAllocator()
        let loop = EmbeddedEventLoop()
        var client = SSHConnectionStateMachine(
            role: .client(
                .init(userAuthDelegate: InfinitePasswordDelegate(), serverAuthDelegate: AcceptAllHostKeysDelegate())
            )
        )
        var server = SSHConnectionStateMachine(
            role: .server(
                .init(
                    hostKeys: [NIOSSHPrivateKey(ed25519Key: .init())],
                    userAuthDelegate: DenyThenAcceptDelegate(messagesToDeny: 1)
                )
            )
        )

        try assertSuccessfulConnection(client: &client, server: &server, allocator: allocator, loop: loop)
        try self.assertDisconnects(
            .disconnect(.init(reason: 0, description: "", tag: "")),
            sender: &client,
            receiver: &server,
            allocator: allocator,
            loop: loop
        )

        // Ok, in disconnected state. At this time, any attempt to process the connection should return nil.
        var junkBuffer = allocator.buffer(capacity: 1024)
        junkBuffer.writeBytes(0...255)
        server.bufferInboundData(&junkBuffer)

        XCTAssertNoThrow(try XCTAssertNil(server.processInboundMessage(allocator: allocator, loop: loop)))
    }

    func testGlobalRequestCanBeSent() throws {
        let allocator = ByteBufferAllocator()
        let loop = EmbeddedEventLoop()
        var client = SSHConnectionStateMachine(
            role: .client(
                .init(userAuthDelegate: InfinitePasswordDelegate(), serverAuthDelegate: AcceptAllHostKeysDelegate())
            )
        )
        var server = SSHConnectionStateMachine(
            role: .server(
                .init(
                    hostKeys: [NIOSSHPrivateKey(ed25519Key: .init())],
                    userAuthDelegate: DenyThenAcceptDelegate(messagesToDeny: 1)
                )
            )
        )

        try assertSuccessfulConnection(client: &client, server: &server, allocator: allocator, loop: loop)

        var message = SSHMessage.GlobalRequestMessage(wantReply: true, type: .tcpipForward("foo", 66))
        try self.assertTriggersGlobalRequest(
            .globalRequest(message),
            sender: &client,
            receiver: &server,
            allocator: allocator,
            loop: loop
        )

        message = SSHMessage.GlobalRequestMessage(wantReply: false, type: .cancelTcpipForward("foo", 66))
        try self.assertTriggersGlobalRequest(
            .globalRequest(message),
            sender: &client,
            receiver: &server,
            allocator: allocator,
            loop: loop
        )
    }

    func testGlobalRequestResponsesTriggerResponse() throws {
        let allocator = ByteBufferAllocator()
        let loop = EmbeddedEventLoop()
        var client = SSHConnectionStateMachine(
            role: .client(
                .init(userAuthDelegate: InfinitePasswordDelegate(), serverAuthDelegate: AcceptAllHostKeysDelegate())
            )
        )
        var server = SSHConnectionStateMachine(
            role: .server(
                .init(
                    hostKeys: [NIOSSHPrivateKey(ed25519Key: .init())],
                    userAuthDelegate: DenyThenAcceptDelegate(messagesToDeny: 1)
                )
            )
        )

        try assertSuccessfulConnection(client: &client, server: &server, allocator: allocator, loop: loop)

        // Deliver a request success message.
        var response = try self.assertTriggersGlobalRequestResponse(
            .requestSuccess(.init(.tcpForwarding(.init(boundPort: 6)), allocator: allocator)),
            sender: &server,
            receiver: &client,
            allocator: allocator,
            loop: loop
        )
        guard case .some(.success(let firstResponse)) = response,
            GlobalRequest.TCPForwardingResponse(firstResponse).boundPort == 6
        else {
            XCTFail("Unexpected response: \(String(describing: response))")
            return
        }

        // Now without a port.
        response = try self.assertTriggersGlobalRequestResponse(
            .requestSuccess(.init(.tcpForwarding(.init(boundPort: nil)), allocator: allocator)),
            sender: &server,
            receiver: &client,
            allocator: allocator,
            loop: loop
        )
        guard case .some(.success(let secondResponse)) = response,
            GlobalRequest.TCPForwardingResponse(secondResponse).boundPort == nil
        else {
            XCTFail("Unexpected response: \(String(describing: response))")
            return
        }

        // Now a failure.
        response = try self.assertTriggersGlobalRequestResponse(
            .requestFailure,
            sender: &server,
            receiver: &client,
            allocator: allocator,
            loop: loop
        )
        guard case .some(.failure) = response else {
            XCTFail("Unexpected response: \(String(describing: response))")
            return
        }
    }

    func testIgnoreDebugAndIgnoreMessages() throws {
        let allocator = ByteBufferAllocator()
        let loop = EmbeddedEventLoop()
        var client = SSHConnectionStateMachine(
            role: .client(
                .init(userAuthDelegate: InfinitePasswordDelegate(), serverAuthDelegate: AcceptAllHostKeysDelegate())
            )
        )
        var server = SSHConnectionStateMachine(
            role: .server(
                .init(
                    hostKeys: [NIOSSHPrivateKey(ed25519Key: .init())],
                    userAuthDelegate: DenyThenAcceptDelegate(messagesToDeny: 1)
                )
            )
        )

        try assertSuccessfulConnection(client: &client, server: &server, allocator: allocator, loop: loop)

        try self.assertTriggersNothing(
            .ignore(.init(data: allocator.buffer(capacity: 1024))),
            sender: &client,
            receiver: &server,
            allocator: allocator,
            loop: loop
        )
        try self.assertTriggersNothing(
            .debug(.init(alwaysDisplay: true, message: "foo", language: "bar")),
            sender: &client,
            receiver: &server,
            allocator: allocator,
            loop: loop
        )
    }

    func testUnimplementedGivesARichError() throws {
        let allocator = ByteBufferAllocator()
        let loop = EmbeddedEventLoop()
        var client = SSHConnectionStateMachine(
            role: .client(
                .init(userAuthDelegate: InfinitePasswordDelegate(), serverAuthDelegate: AcceptAllHostKeysDelegate())
            )
        )
        var server = SSHConnectionStateMachine(
            role: .server(
                .init(
                    hostKeys: [NIOSSHPrivateKey(ed25519Key: .init())],
                    userAuthDelegate: DenyThenAcceptDelegate(messagesToDeny: 1)
                )
            )
        )

        try assertSuccessfulConnection(client: &client, server: &server, allocator: allocator, loop: loop)
        try self.assertUnimplementedCausesError(
            sequenceNumber: 0,
            sender: &client,
            receiver: &server,
            allocator: allocator,
            loop: loop
        )
    }

    func testWeTolerateMessagesAfterSendingKexInit() throws {
        let allocator = ByteBufferAllocator()
        let loop = EmbeddedEventLoop()
        var client = SSHConnectionStateMachine(
            role: .client(
                .init(userAuthDelegate: InfinitePasswordDelegate(), serverAuthDelegate: AcceptAllHostKeysDelegate())
            )
        )
        var server = SSHConnectionStateMachine(
            role: .server(
                .init(
                    hostKeys: [NIOSSHPrivateKey(ed25519Key: .init())],
                    userAuthDelegate: DenyThenAcceptDelegate(messagesToDeny: 1)
                )
            )
        )

        try assertSuccessfulConnection(client: &client, server: &server, allocator: allocator, loop: loop)

        // Ok, the server is going to try to rekey.
        var buffer = allocator.buffer(capacity: 1024)
        XCTAssertNoThrow(try server.beginRekeying(buffer: &buffer, allocator: allocator, loop: loop))

        // We're not passing this to the client though. Now we'll send all the channel messages through: the server should tolerate them
        // all.
        for message in self.channelMessages {
            XCTAssertNoThrow(
                try self.assertForwardsToMultiplexer(
                    message,
                    sender: &client,
                    receiver: &server,
                    allocator: allocator,
                    loop: loop
                )
            )
        }
    }

    func testWeTolerateMultipleStarts() throws {
        let allocator = ByteBufferAllocator()
        let loop = EmbeddedEventLoop()
        var client = SSHConnectionStateMachine(
            role: .client(
                .init(userAuthDelegate: InfinitePasswordDelegate(), serverAuthDelegate: AcceptAllHostKeysDelegate())
            )
        )

        let message = client.start()
        guard case message = Optional.some(SSHMultiMessage(SSHMessage.version(Constants.version))) else {
            XCTFail("Unexpected message")
            return
        }

        var buffer = allocator.buffer(capacity: 42)
        XCTAssertNoThrow(
            try client.processOutboundMessage(
                SSHMessage.version(Constants.version),
                buffer: &buffer,
                allocator: allocator,
                loop: loop
            )
        )

        XCTAssertNil(client.start())
    }

    func testClientToleratesLinesBeforeVersion() throws {
        let allocator = ByteBufferAllocator()
        let loop = EmbeddedEventLoop()
        var client = SSHConnectionStateMachine(
            role: .client(
                .init(userAuthDelegate: InfinitePasswordDelegate(), serverAuthDelegate: AcceptAllHostKeysDelegate())
            )
        )

        let message = client.start()
        guard case message = Optional.some(SSHMultiMessage(SSHMessage.version(Constants.version))) else {
            XCTFail("Unexpected message")
            return
        }

        var buffer = allocator.buffer(capacity: 42)
        XCTAssertNoThrow(
            try client.processOutboundMessage(
                SSHMessage.version(Constants.version),
                buffer: &buffer,
                allocator: allocator,
                loop: loop
            )
        )

        var version = ByteBuffer(string: "xxxx\nyyy\nSSH-2.0-OpenSSH_8.1\r\n")
        client.bufferInboundData(&version)

        XCTAssertNoThrow(try client.processInboundMessage(allocator: allocator, loop: loop))
    }

    func testServerRejectsLinesBeforeVersion() throws {
        let allocator = ByteBufferAllocator()
        let loop = EmbeddedEventLoop()
        var server = SSHConnectionStateMachine(
            role: .server(
                .init(
                    hostKeys: [NIOSSHPrivateKey(ed25519Key: .init())],
                    userAuthDelegate: DenyThenAcceptDelegate(messagesToDeny: 1)
                )
            )
        )

        let message = server.start()
        guard case message = Optional.some(SSHMultiMessage(SSHMessage.version(Constants.version))) else {
            XCTFail("Unexpected message")
            return
        }

        var buffer = allocator.buffer(capacity: 42)
        XCTAssertNoThrow(
            try server.processOutboundMessage(
                SSHMessage.version(Constants.version),
                buffer: &buffer,
                allocator: allocator,
                loop: loop
            )
        )

        var version = ByteBuffer(string: "xxxx\nyyy\nSSH-2.0-OpenSSH_8.1\r\n")
        server.bufferInboundData(&version)

        XCTAssertThrowsError(try server.processInboundMessage(allocator: allocator, loop: loop)) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }
    }

    func testClintVersionNotFound() throws {
        let allocator = ByteBufferAllocator()
        let loop = EmbeddedEventLoop()
        var client = SSHConnectionStateMachine(
            role: .client(
                .init(userAuthDelegate: InfinitePasswordDelegate(), serverAuthDelegate: AcceptAllHostKeysDelegate())
            )
        )

        let message = client.start()
        guard case message = Optional.some(SSHMultiMessage(SSHMessage.version(Constants.version))) else {
            XCTFail("Unexpected message")
            return
        }

        var buffer = allocator.buffer(capacity: 42)
        XCTAssertNoThrow(
            try client.processOutboundMessage(
                SSHMessage.version(Constants.version),
                buffer: &buffer,
                allocator: allocator,
                loop: loop
            )
        )

        var version = ByteBuffer(string: "SSH-\r\n")
        client.bufferInboundData(&version)

        XCTAssertThrowsError(try client.processInboundMessage(allocator: allocator, loop: loop)) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }
    }

    func testVersionNotSupported() throws {
        let allocator = ByteBufferAllocator()
        let loop = EmbeddedEventLoop()
        var client = SSHConnectionStateMachine(
            role: .client(
                .init(userAuthDelegate: InfinitePasswordDelegate(), serverAuthDelegate: AcceptAllHostKeysDelegate())
            )
        )

        let message = client.start()
        guard case message = Optional.some(SSHMultiMessage(SSHMessage.version(Constants.version))) else {
            XCTFail("Unexpected message")
            return
        }

        var buffer = allocator.buffer(capacity: 42)
        XCTAssertNoThrow(
            try client.processOutboundMessage(
                SSHMessage.version(Constants.version),
                buffer: &buffer,
                allocator: allocator,
                loop: loop
            )
        )

        var version = ByteBuffer(string: "SSH-1.0-OpenSSH_8.1\r\n")
        client.bufferInboundData(&version)

        XCTAssertThrowsError(try client.processInboundMessage(allocator: allocator, loop: loop)) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .unsupportedVersion)
        }
    }

    @available(iOS 13.2, macOS 10.15, watchOS 6.1, tvOS 13.2, *)
    func testFirstBlockDecodedOnce() throws {
        let allocator = ByteBufferAllocator()
        let loop = EmbeddedEventLoop()
        let schemes: [NIOSSHTransportProtection.Type] = [TestTransportProtection.self]
        var client = SSHConnectionStateMachine(
            role: .client(
                .init(userAuthDelegate: InfinitePasswordDelegate(), serverAuthDelegate: AcceptAllHostKeysDelegate())
            ),
            protectionSchemes: schemes
        )
        var server = SSHConnectionStateMachine(
            role: .server(
                .init(
                    hostKeys: [NIOSSHPrivateKey(ed25519Key: .init())],
                    userAuthDelegate: DenyThenAcceptDelegate(messagesToDeny: 0)
                )
            ),
            protectionSchemes: schemes
        )
        try assertSuccessfulConnection(client: &client, server: &server, allocator: allocator, loop: loop)

        let message = SSHMessage.channelData(.init(recipientChannel: 1, data: ByteBuffer(repeating: 17, count: 5)))

        var tempBuffer = allocator.buffer(capacity: 1024)
        XCTAssertNoThrow(
            try client.processOutboundMessage(message, buffer: &tempBuffer, allocator: allocator, loop: loop)
        )
        XCTAssert(tempBuffer.readableBytes > 0)

        while var next = tempBuffer.readSlice(length: 1) {
            server.bufferInboundData(&next)
            if tempBuffer.readableBytes > 0 {
                XCTAssertNil(try server.processInboundMessage(allocator: allocator, loop: loop))
            }
        }

        var result = try server.processInboundMessage(allocator: allocator, loop: loop)
        switch result {
        case .some(.forwardToMultiplexer(let forwardedMessage)):
            XCTAssertEqual(forwardedMessage, message)
        case .some(.emitMessage), .some(.possibleFutureMessage), .some(.noMessage), .some(.globalRequest),
            .some(.globalRequestResponse), .some(.disconnect), .some(.event), .none:
            XCTFail("Unexpected result: \(String(describing: result))")
        }

        tempBuffer.clear()
        XCTAssertNoThrow(try client.beginRekeying(buffer: &tempBuffer, allocator: allocator, loop: loop))

        while var next = tempBuffer.readSlice(length: 1) {
            server.bufferInboundData(&next)
            if tempBuffer.readableBytes > 0 {
                XCTAssertNil(try server.processInboundMessage(allocator: allocator, loop: loop))
            }
        }

        result = try server.processInboundMessage(allocator: allocator, loop: loop)
        switch result {
        case .some(.emitMessage(let message)):
            XCTAssertNoThrow(
                try self.run(
                    clientMessage: nil,
                    client: &client,
                    serverMessage: message,
                    server: &server,
                    allocator: allocator,
                    loop: loop,
                    dripFeed: true
                )
            )
        case .some(.forwardToMultiplexer), .some(.possibleFutureMessage), .some(.noMessage), .some(.globalRequest),
            .some(.globalRequestResponse), .some(.disconnect), .some(.event), .none:
            XCTFail("Unexpected result: \(String(describing: result))")
        }
    }

    /// strict KEX (draft-miller-sshm-strict-kex) requires the packet sequence numbers be
    /// reset to zero after EVERY SSH_MSG_NEWKEYS — including re-keys, not just the initial
    /// key exchange. Before the fix the fork only reset on the initial KEX (a rekey's fresh
    /// key-exchange state machine never learned strict KEX was in effect), so after a rekey
    /// the fork's sequence numbers diverged from a strict real peer (OpenSSH) that did reset
    /// them — desyncing the AEAD nonce and silently stalling all post-rekey traffic.
    ///
    /// A NIO-to-NIO functional rekey test cannot catch this: both ends shared the same
    /// non-reset behaviour and so stayed mutually consistent. We assert directly that the
    /// sequence numbers were reset once the re-key completes.
    func testStrictKexResetsSequenceNumbersOnRekey() throws {
        let allocator = ByteBufferAllocator()
        let loop = EmbeddedEventLoop()
        var client = SSHConnectionStateMachine(
            role: .client(
                .init(userAuthDelegate: InfinitePasswordDelegate(), serverAuthDelegate: AcceptAllHostKeysDelegate())
            )
        )
        var server = SSHConnectionStateMachine(
            role: .server(
                .init(
                    hostKeys: [NIOSSHPrivateKey(ed25519Key: .init())],
                    userAuthDelegate: DenyThenAcceptDelegate(messagesToDeny: 1)
                )
            )
        )

        try assertSuccessfulConnection(client: &client, server: &server, allocator: allocator, loop: loop)
        XCTAssertTrue(client.isActive)
        XCTAssertTrue(server.isActive)

        // Kick off a client-initiated rekey and drive it to completion through the harness.
        var buffer = allocator.buffer(capacity: 1024)
        XCTAssertNoThrow(try client.beginRekeying(buffer: &buffer, allocator: allocator, loop: loop))
        server.bufferInboundData(&buffer)
        let serverResponse = try assertNoThrowWithValue(
            server.processInboundMessage(allocator: allocator, loop: loop)
        )
        guard case .some(.emitMessage(let serverKexInit)) = serverResponse else {
            XCTFail("Server should emit its KEXINIT in response to the rekey, got \(String(describing: serverResponse))")
            return
        }
        try self.run(
            clientMessage: nil,
            client: &client,
            serverMessage: serverKexInit,
            server: &server,
            allocator: allocator,
            loop: loop
        )

        XCTAssertTrue(client.isActive, "client returns to active after the rekey")
        XCTAssertTrue(server.isActive, "server returns to active after the rekey")

        XCTAssertEqual(client._testOnlyOutboundSequenceNumber, 0, "client outbound seqno reset after rekey NEWKEYS")
        XCTAssertEqual(client._testOnlyInboundSequenceNumber, 0, "client inbound seqno reset after rekey NEWKEYS")
        XCTAssertEqual(server._testOnlyOutboundSequenceNumber, 0, "server outbound seqno reset after rekey NEWKEYS")
        XCTAssertEqual(server._testOnlyInboundSequenceNumber, 0, "server inbound seqno reset after rekey NEWKEYS")
    }

    /// Which state allows a DISCONNECT, checked in every state a connection, a rekey and a DISCONNECT pass
    /// through on either side: only once this side has sent its first NEWKEYS, and never after a DISCONNECT.
    func testCanSendDisconnectInEveryState() throws {
        let allocator = ByteBufferAllocator()
        let loop = EmbeddedEventLoop()
        var client = SSHConnectionStateMachine(
            role: .client(
                .init(userAuthDelegate: InfinitePasswordDelegate(), serverAuthDelegate: AcceptAllHostKeysDelegate())
            )
        )
        var server = SSHConnectionStateMachine(
            role: .server(
                .init(
                    hostKeys: [NIOSSHPrivateKey(ed25519Key: .init())],
                    userAuthDelegate: DenyThenAcceptDelegate(messagesToDeny: 1)
                )
            )
        )
        var seen: [String: Bool] = [:]
        func note(_ machine: SSHConnectionStateMachine) {
            let name = machine._testOnlyStateName
            if let earlier = seen[name] {
                XCTAssertEqual(earlier, machine.canSendDisconnect, name)
            }
            seen[name] = machine.canSendDisconnect
        }

        note(client)
        note(server)
        var toServer = client.start().map(Array.init) ?? []
        var toClient = server.start().map(Array.init) ?? []
        try self.exchangeUntilQuiet(&toServer, &client, &toClient, &server, allocator, loop, note)
        XCTAssertTrue(client.isActive)
        XCTAssertTrue(server.isActive)

        var rekey = allocator.buffer(capacity: 1024)
        XCTAssertNoThrow(try client.beginRekeying(buffer: &rekey, allocator: allocator, loop: loop))
        note(client)
        toClient = try self.receive(&rekey, into: &server, allocator, loop, note)
        try self.exchangeUntilQuiet(&toServer, &client, &toClient, &server, allocator, loop, note)
        XCTAssertTrue(client.isActive)
        XCTAssertTrue(server.isActive)

        toServer = [.disconnect(.init(reason: 11, description: "done", tag: ""))]
        try self.exchangeUntilQuiet(&toServer, &client, &toClient, &server, allocator, loop, note)

        XCTAssertEqual(
            seen,
            [
                "idle": false, "sentVersion": false, "keyExchange": false, "receivedNewKeys": false,
                "sentNewKeys": true, "userAuthentication": true, "active": true,
                "receivedKexInitWhenActive": true, "sentKexInitWhenActive": true, "rekeying": true,
                "rekeyingReceivedNewKeysState": true, "rekeyingSentNewKeysState": true,
                "receivedDisconnect": false, "sentDisconnect": false,
            ]
        )
    }

    /// Writes each side's queued messages and hands them to the other side, one message at a time, until
    /// neither side has anything to send, calling `note` after every step either side takes.
    private func exchangeUntilQuiet(
        _ toServer: inout [SSHMessage],
        _ client: inout SSHConnectionStateMachine,
        _ toClient: inout [SSHMessage],
        _ server: inout SSHConnectionStateMachine,
        _ allocator: ByteBufferAllocator,
        _ loop: EmbeddedEventLoop,
        _ note: (SSHConnectionStateMachine) -> Void
    ) throws {
        while !toServer.isEmpty || !toClient.isEmpty {
            var fromClient = allocator.buffer(capacity: 1024)
            for message in toServer {
                try client.processOutboundMessage(message, buffer: &fromClient, allocator: allocator, loop: loop)
                note(client)
            }
            var fromServer = allocator.buffer(capacity: 1024)
            for message in toClient {
                try server.processOutboundMessage(message, buffer: &fromServer, allocator: allocator, loop: loop)
                note(server)
            }
            toClient = try self.receive(&fromClient, into: &server, allocator, loop, note)
            toServer = try self.receive(&fromServer, into: &client, allocator, loop, note)
        }
    }

    /// Feeds `bytes` to `receiver` and processes them one message at a time; returns the messages it answers.
    private func receive(
        _ bytes: inout ByteBuffer,
        into receiver: inout SSHConnectionStateMachine,
        _ allocator: ByteBufferAllocator,
        _ loop: EmbeddedEventLoop,
        _ note: (SSHConnectionStateMachine) -> Void
    ) throws -> [SSHMessage] {
        receiver.bufferInboundData(&bytes)
        var answers: [SSHMessage] = []
        while let result = try receiver.processInboundMessage(allocator: allocator, loop: loop) {
            note(receiver)
            switch result {
            case .emitMessage(let messages):
                answers.append(contentsOf: messages)
            case .possibleFutureMessage(let future):
                let produced = NIOLoopBoundBox<SSHMultiMessage?>(nil, eventLoop: loop)
                future.whenComplete { result in
                    switch result {
                    case .success(let messages): produced.value = messages
                    case .failure(let error): XCTFail("Unexpected error in delayed message production: \(error)")
                    }
                }
                loop.run()
                answers.append(contentsOf: produced.value.map(Array.init) ?? [])
            case .forwardToMultiplexer, .globalRequestResponse, .globalRequest, .disconnect, .noMessage, .event:
                ()
            }
        }
        return answers
    }

    /// Build a client/server pair that both advertise compression. Default negotiation
    /// (`["zlib@openssh.com", "zlib", "none"]` on both sides) selects `.zlibDelayed`.
    private func compressionEnabledPair() -> (SSHConnectionStateMachine, SSHConnectionStateMachine) {
        var clientConfig = SSHClientConfiguration(
            userAuthDelegate: InfinitePasswordDelegate(),
            serverAuthDelegate: AcceptAllHostKeysDelegate()
        )
        clientConfig.enableCompression = true

        var serverConfig = SSHServerConfiguration(
            hostKeys: [NIOSSHPrivateKey(ed25519Key: .init())],
            userAuthDelegate: DenyThenAcceptDelegate(messagesToDeny: 1)
        )
        serverConfig.enableCompression = true

        let client = SSHConnectionStateMachine(role: .client(clientConfig))
        let server = SSHConnectionStateMachine(role: .server(serverConfig))
        return (client, server)
    }

    func testDelayedCompressionActiveAfterAuth() throws {
        let allocator = ByteBufferAllocator()
        let loop = EmbeddedEventLoop()
        var (client, server) = self.compressionEnabledPair()

        // Before auth completes there is no active state, so nothing is installed.
        XCTAssertFalse(client._testOnlyOutboundCompressionActive)
        XCTAssertFalse(client._testOnlyInboundCompressionActive)

        try assertSuccessfulConnection(client: &client, server: &server, allocator: allocator, loop: loop)
        XCTAssertTrue(client.isActive)
        XCTAssertTrue(server.isActive)

        // `.zlibDelayed` (the default negotiation) installs BOTH directions at
        // USERAUTH_SUCCESS — for both peers, by the time we reach `.active`.
        XCTAssertTrue(client._testOnlyOutboundCompressionActive, "client outbound compressor installed after auth")
        XCTAssertTrue(client._testOnlyInboundCompressionActive, "client inbound decompressor installed after auth")
        XCTAssertTrue(server._testOnlyOutboundCompressionActive, "server outbound compressor installed after auth")
        XCTAssertTrue(server._testOnlyInboundCompressionActive, "server inbound decompressor installed after auth")
    }

    func testSymmetricCompressedChannelDataRoundTrips() throws {
        let allocator = ByteBufferAllocator()
        let loop = EmbeddedEventLoop()
        var (client, server) = self.compressionEnabledPair()

        try assertSuccessfulConnection(client: &client, server: &server, allocator: allocator, loop: loop)
        XCTAssertTrue(client.isActive)
        XCTAssertTrue(server.isActive)

        // Use a compressible payload so the deflate stream actually does work; the
        // message must survive serialize→compress→encrypt→decrypt→decompress→parse
        // intact in both directions.
        var payload = allocator.buffer(capacity: 256)
        payload.writeString(String(repeating: "compressible-channel-data-", count: 8))
        let message = SSHMessage.channelData(.init(recipientChannel: 0, data: payload))

        // client → server through the now-compressed pipeline.
        try self.assertForwardsToMultiplexer(
            message,
            sender: &client,
            receiver: &server,
            allocator: allocator,
            loop: loop
        )

        // server → client through the now-compressed pipeline.
        try self.assertForwardsToMultiplexer(
            message,
            sender: &server,
            receiver: &client,
            allocator: allocator,
            loop: loop
        )
    }

    /// Verify that zlib@openssh.com compression remains ACTIVE and functional across a
    /// client-initiated re-key. OpenSSH re-initializes its compression stream at every
    /// re-key's NEWKEYS (a fresh zlib stream, header `0x78 0x9c`), so the engine resets
    /// the compressor when it sends a re-key NEWKEYS and the decompressor when it receives
    /// one — mirroring the cipher and strict-KEX sequence-number resets. Both ends reset
    /// symmetrically, so channel data must still round-trip after the re-key.
    ///
    /// (This NIO-to-NIO test cannot distinguish "reset" from "continuous" — both ends would
    /// agree either way; the authoritative check is the real-OpenSSH compression+rekey
    /// interop test, which fails if the engine does NOT reset.)
    func testCompressionStreamSurvivesRekey() throws {
        let allocator = ByteBufferAllocator()
        let loop = EmbeddedEventLoop()
        var (client, server) = self.compressionEnabledPair()

        try assertSuccessfulConnection(client: &client, server: &server, allocator: allocator, loop: loop)

        // Compression negotiated (zlib@openssh.com) and activated at USERAUTH_SUCCESS.
        XCTAssertTrue(client._testOnlyOutboundCompressionActive, "client outbound compressor active pre-rekey")
        XCTAssertTrue(client._testOnlyInboundCompressionActive, "client inbound decompressor active pre-rekey")
        XCTAssertTrue(server._testOnlyOutboundCompressionActive, "server outbound compressor active pre-rekey")
        XCTAssertTrue(server._testOnlyInboundCompressionActive, "server inbound decompressor active pre-rekey")

        // Drive a full client-initiated re-key to completion (same pattern as
        // testStrictKexResetsSequenceNumbersOnRekey).
        var buffer = allocator.buffer(capacity: 1024)
        XCTAssertNoThrow(try client.beginRekeying(buffer: &buffer, allocator: allocator, loop: loop))
        server.bufferInboundData(&buffer)
        let serverResponse = try assertNoThrowWithValue(
            server.processInboundMessage(allocator: allocator, loop: loop)
        )
        guard case .some(.emitMessage(let serverKexInit)) = serverResponse else {
            XCTFail(
                "Server should emit its KEXINIT in response to the rekey, got \(String(describing: serverResponse))"
            )
            return
        }
        try self.run(
            clientMessage: nil,
            client: &client,
            serverMessage: serverKexInit,
            server: &server,
            allocator: allocator,
            loop: loop
        )

        XCTAssertTrue(client.isActive, "client returns to active after the rekey")
        XCTAssertTrue(server.isActive, "server returns to active after the rekey")

        // The compression codec must STILL be installed (re-initialized) after the re-key.
        XCTAssertTrue(
            client._testOnlyOutboundCompressionActive,
            "compression survives a re-key (client outbound)"
        )
        XCTAssertTrue(
            client._testOnlyInboundCompressionActive,
            "compression survives a re-key (client inbound)"
        )
        XCTAssertTrue(
            server._testOnlyOutboundCompressionActive,
            "compression survives a re-key (server outbound)"
        )
        XCTAssertTrue(
            server._testOnlyInboundCompressionActive,
            "compression survives a re-key (server inbound)"
        )

        // Channel data must still round-trip through the post-rekey compressed pipeline.
        // Use a highly compressible payload so the deflate stream does real work.
        let msg = SSHMessage.channelData(
            .init(
                recipientChannel: 0,
                data: ByteBuffer(string: String(repeating: "compress-after-rekey ", count: 32))
            )
        )
        XCTAssertNoThrow(
            try self.assertForwardsToMultiplexer(
                msg,
                sender: &client,
                receiver: &server,
                allocator: allocator,
                loop: loop
            )
        )
        XCTAssertNoThrow(
            try self.assertForwardsToMultiplexer(
                msg,
                sender: &server,
                receiver: &client,
                allocator: allocator,
                loop: loop
            )
        )
    }
}

extension Optional where Wrapped == SSHMultiMessage {
    mutating func append(_ message: SSHMultiMessage) {
        if let original = self {
            precondition(original.count == 1)
            precondition(message.count == 1)
            self = .some(SSHMultiMessage(original.first!, message.first!))
        } else {
            self = .some(message)
        }
    }
}
