//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2019 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import Crypto
import NIOCore
import NIOEmbedded
import XCTest

@testable import NIOSSH

enum EndToEndTestError: Error {
    case unableToCreateChildChannel
}

class BackToBackEmbeddedChannel {
    private(set) var client: EmbeddedChannel
    private(set) var server: EmbeddedChannel
    private var loop: EmbeddedEventLoop

    private(set) var activeServerChannels: [Channel]

    var clientSSHHandler: NIOSSHHandler? {
        try? self.client.pipeline.syncOperations.handler(type: NIOSSHHandler.self)
    }

    var serverSSHHandler: NIOSSHHandler? {
        try? self.server.pipeline.syncOperations.handler(type: NIOSSHHandler.self)
    }

    init() {
        self.loop = EmbeddedEventLoop()
        self.client = EmbeddedChannel(loop: self.loop)
        self.server = EmbeddedChannel(loop: self.loop)
        self.activeServerChannels = []
    }

    func run() {
        self.loop.run()
    }

    func interactInMemory() throws {
        var workToDo = true

        while workToDo {
            workToDo = false

            self.loop.run()
            let clientDatum = try self.client.readOutbound(as: IOData.self)
            let serverDatum = try self.server.readOutbound(as: IOData.self)

            if let clientMsg = clientDatum {
                try self.server.writeInbound(clientMsg)
                workToDo = true
            }

            if let serverMsg = serverDatum {
                try self.client.writeInbound(serverMsg)
                workToDo = true
            }
        }
    }

    /// Hands everything the client wrote so far to the server, once, without the server's answers.
    func deliverClientOutbound() throws {
        self.loop.run()
        while let frame = try self.client.readOutbound(as: IOData.self) {
            try self.server.writeInbound(frame)
        }
    }

    /// Hands everything the server wrote so far to the client, once, without the client's answers.
    func deliverServerOutbound() throws {
        self.loop.run()
        while let frame = try self.server.readOutbound(as: IOData.self) {
            try self.client.writeInbound(frame)
        }
    }

    func advanceTime(by increment: TimeAmount) {
        self.loop.advanceTime(by: increment)
    }

    func activate() throws {
        // A weird wrinkle of embedded channel is that it only properly activates on connect.
        try self.client.connect(to: .init(unixDomainSocketPath: "/fake")).wait()
        try self.server.connect(to: .init(unixDomainSocketPath: "/fake")).wait()
    }

    func configureWithHarness(_ harness: TestHarness) throws {
        var clientConfig = SSHClientConfiguration(
            userAuthDelegate: harness.clientAuthDelegate,
            serverAuthDelegate: harness.clientServerAuthDelegate,
            globalRequestDelegate: harness.clientGlobalRequestDelegate
        )
        clientConfig.rekeyLimit = harness.clientRekeyLimit
        clientConfig.preferredHostKeyAlgorithms = harness.clientPreferredHostKeyAlgorithms
        var serverConfig = SSHServerConfiguration(
            hostKeys: harness.serverHostKeys,
            userAuthDelegate: harness.serverAuthDelegate,
            globalRequestDelegate: harness.serverGlobalRequestDelegate,
            banner: harness.serverAuthBanner
        )
        serverConfig.hostCertificates = harness.serverHostCertificates
        serverConfig.maxAuthAttempts = harness.serverMaxAuthAttempts
        let clientHandler = NIOSSHHandler(
            role: .client(clientConfig),
            allocator: self.client.allocator,
            inboundChildChannelInitializer: nil
        )
        let serverHandler = NIOSSHHandler(
            role: .server(serverConfig),
            allocator: self.server.allocator
        ) { channel, _ in
            self.activeServerChannels.append(channel)
            let boxedSelf = NIOLoopBound(self, eventLoop: channel.eventLoop)
            channel.closeFuture.whenComplete { _ in
                boxedSelf.value.activeServerChannels.removeAll(where: { $0 === channel })
            }
            return channel.eventLoop.makeSucceededFuture(())
        }

        try self.client.pipeline.syncOperations.addHandler(clientHandler)
        try self.server.pipeline.syncOperations.addHandler(serverHandler)
    }

    func finish() throws {
        XCTAssertNoThrow(XCTAssertTrue(try self.client.finish(acceptAlreadyClosed: true).isClean))
        XCTAssertNoThrow(XCTAssertTrue(try self.server.finish(acceptAlreadyClosed: true).isClean))
        XCTAssertNoThrow(try self.loop.syncShutdownGracefully())
    }

    func createNewChannel() throws -> Channel {
        var clientChannel = Optional<Channel>.none
        self.clientSSHHandler?.createChannel { channel, _ in
            clientChannel = channel
            return channel.eventLoop.makeSucceededFuture(())
        }

        guard let channel = clientChannel else {
            XCTFail("Unable to create child channel")
            throw EndToEndTestError.unableToCreateChildChannel
        }

        return channel
    }
}

/// A straightforward test harness.
struct TestHarness {
    var clientAuthDelegate: NIOSSHClientUserAuthenticationDelegate = InfinitePasswordDelegate()

    var clientServerAuthDelegate: NIOSSHClientServerAuthenticationDelegate = AcceptAllHostKeysDelegate()

    var clientGlobalRequestDelegate: GlobalRequestDelegate?

    var serverAuthDelegate: NIOSSHServerUserAuthenticationDelegate = DenyThenAcceptDelegate(messagesToDeny: 0)

    var serverGlobalRequestDelegate: GlobalRequestDelegate?

    var serverHostKeys: [NIOSSHPrivateKey] = [.init(ed25519Key: .init())]

    var serverHostCertificates: [NIOSSHCertifiedPublicKey] = []

    var clientPreferredHostKeyAlgorithms: [Substring]?

    var serverAuthBanner: SSHServerConfiguration.UserAuthBanner?

    var clientRekeyLimit: SSHClientConfiguration.RekeyLimit?

    var serverMaxAuthAttempts: Int?
}

/// Records, in order, the remote disconnect events, errors and the end of the connection it sees.
final class ConnectionEndRecorder: ChannelInboundHandler {
    typealias InboundIn = Any

    private(set) var log: [String] = []

    /// Called when the peer's DISCONNECT arrives, after it is recorded, with this handler's context.
    var onRemoteDisconnect: ((ChannelHandlerContext) -> Void)?

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if event is NIOSSHRemoteDisconnect {
            self.log.append("disconnect")
            self.onRemoteDisconnect?(context)
        }
        context.fireUserInboundEventTriggered(event)
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        self.log.append("error")
        context.fireErrorCaught(error)
    }

    func channelInactive(context: ChannelHandlerContext) {
        self.log.append("inactive")
        context.fireChannelInactive()
    }
}

final class UserEventExpecter: ChannelInboundHandler {
    typealias InboundIn = Any

    var userEvents: [Any] = []

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        self.userEvents.append(event)
        context.fireUserInboundEventTriggered(event)
    }
}

/// Records, in order, each write, flush and close that passes it toward the transport.
final class OutboundEventRecorder: ChannelOutboundHandler {
    typealias OutboundIn = Any

    private(set) var log: [String] = []

    /// When set, every write is recorded and held instead of passed on, and fails at the next flush, as a
    /// socket whose peer is gone fails it.
    var failWrites = false
    private var heldWrites: [EventLoopPromise<Void>?] = []

    func write(context: ChannelHandlerContext, data: NIOAny, promise: EventLoopPromise<Void>?) {
        self.log.append("write")
        if self.failWrites {
            self.heldWrites.append(promise)
            return
        }
        context.write(data, promise: promise)
    }

    func flush(context: ChannelHandlerContext) {
        self.log.append("flush")
        let failing = self.heldWrites
        self.heldWrites = []
        for promise in failing { promise?.fail(ChannelError.ioOnClosedChannel) }
        context.flush()
    }

    func close(context: ChannelHandlerContext, mode: CloseMode, promise: EventLoopPromise<Void>?) {
        self.log.append("close")
        context.close(mode: mode, promise: promise)
    }
}

/// Never answers a user authentication request, so the server stays in user authentication.
final class HoldingServerAuthDelegate: NIOSSHServerUserAuthenticationDelegate {
    private(set) var held: [EventLoopPromise<NIOSSHUserAuthenticationOutcome>] = []

    let supportedAuthenticationMethods: NIOSSHAvailableUserAuthenticationMethods = .all

    func requestReceived(
        request: NIOSSHUserAuthenticationRequest,
        responsePromise: EventLoopPromise<NIOSSHUserAuthenticationOutcome>
    ) {
        self.held.append(responsePromise)
    }
}

/// Answers each request for an offer from `offers`, in order, then holds every later one, and holds every
/// keyboard-interactive challenge.
final class HoldingClientAuthDelegate: NIOSSHClientUserAuthenticationDelegate {
    var offers: [NIOSSHUserAuthenticationOffer]
    private(set) var heldOffers: [EventLoopPromise<NIOSSHUserAuthenticationOffer?>] = []
    private(set) var heldChallenges: [EventLoopPromise<[String]>] = []

    init(offers: [NIOSSHUserAuthenticationOffer] = []) {
        self.offers = offers
    }

    func nextAuthenticationType(
        availableMethods: NIOSSHAvailableUserAuthenticationMethods,
        nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
    ) {
        if self.offers.isEmpty {
            self.heldOffers.append(nextChallengePromise)
        } else {
            nextChallengePromise.succeed(self.offers.removeFirst())
        }
    }

    func respondToKeyboardInteractiveChallenge(
        name: String,
        instruction: String,
        prompts: [KeyboardInteractivePrompt],
        responsePromise: EventLoopPromise<[String]>
    ) {
        self.heldChallenges.append(responsePromise)
    }
}

/// Never answers a host key check, so the client's key exchange stays open.
final class HoldingHostKeyDelegate: NIOSSHClientServerAuthenticationDelegate {
    private(set) var held: [EventLoopPromise<Void>] = []

    func validateHostKey(hostKey: NIOSSHPublicKey, validationCompletePromise: EventLoopPromise<Void>) {
        self.held.append(validationCompletePromise)
    }
}

/// Plays the peer's end of the connection: closes from the transport side of the pipeline, so the handlers
/// above it see only `channelInactive`, as when the peer closes the socket. Add it at `.first`.
final class PeerCloseSimulator: ChannelInboundHandler {
    typealias InboundIn = Any

    private var context: ChannelHandlerContext?

    func handlerAdded(context: ChannelHandlerContext) {
        self.context = context
    }

    func peerClosed() {
        self.context?.close(promise: nil)
    }
}

/// Accumulates the plaintext payload of every `.channel`-type `SSHChannelData` read on
/// a child channel, in order. Used by the cross-rekey data-flow test to prove all bytes
/// arrive intact across a mid-stream rekey.
final class ChannelDataAccumulator: ChannelInboundHandler {
    typealias InboundIn = SSHChannelData
    typealias InboundOut = SSHChannelData

    private(set) var received = ByteBuffer()

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let channelData = self.unwrapInboundIn(data)
        if case .channel = channelData.type, case .byteBuffer(var buffer) = channelData.data {
            self.received.writeBuffer(&buffer)
        }
        context.fireChannelRead(data)
    }
}

final class PrivateKeyClientAuth: NIOSSHClientUserAuthenticationDelegate {
    private var key: NIOSSHPrivateKey?

    init(_ key: NIOSSHPrivateKey) {
        self.key = key
    }

    func nextAuthenticationType(
        availableMethods: NIOSSHAvailableUserAuthenticationMethods,
        nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
    ) {
        guard availableMethods.contains(.publicKey), let key = self.key else {
            nextChallengePromise.succeed(nil)
            return
        }

        self.key = nil
        nextChallengePromise.succeed(
            .init(username: "foo", serviceName: "ssh-connection", offer: .privateKey(.init(privateKey: key)))
        )
    }
}

final class ExpectPublicKeyAuth: NIOSSHServerUserAuthenticationDelegate {
    private var key: NIOSSHPublicKey

    init(_ key: NIOSSHPublicKey) {
        self.key = key
    }

    let supportedAuthenticationMethods: NIOSSHAvailableUserAuthenticationMethods = .publicKey

    func requestReceived(
        request: NIOSSHUserAuthenticationRequest,
        responsePromise: EventLoopPromise<NIOSSHUserAuthenticationOutcome>
    ) {
        guard case .publicKey(let actualKey) = request.request else {
            responsePromise.succeed(.failure)
            return
        }

        if actualKey.publicKey == self.key {
            responsePromise.succeed(.success)
        } else {
            responsePromise.succeed(.failure)
        }
    }
}

/// Closes its own channel from inside `requestReceived`, before it answers, as a server that gives up on a
/// client does. NIO runs that close on the spot, inside the handler's inbound processing.
final class CloseInsideRequestServerAuth: NIOSSHServerUserAuthenticationDelegate {
    var channel: Channel?
    /// Ends the connection in place of the close (a DISCONNECT through the handler), inside the same call.
    var endInstead: (() -> Void)?
    private(set) var requests = 0

    let supportedAuthenticationMethods: NIOSSHAvailableUserAuthenticationMethods = .all

    func requestReceived(
        request: NIOSSHUserAuthenticationRequest,
        responsePromise: EventLoopPromise<NIOSSHUserAuthenticationOutcome>
    ) {
        self.requests += 1
        if let endInstead { endInstead() } else { self.channel?.close(promise: nil) }
        responsePromise.succeed(.failure)
    }
}

/// Closes its own channel while it is asked for an offer, then offers a password anyway.
final class CloseInsideOfferClientAuth: NIOSSHClientUserAuthenticationDelegate {
    var channel: Channel?
    /// Ends the connection in place of the close (a DISCONNECT through the handler), inside the same call.
    var endInstead: (() -> Void)?
    private(set) var asked = 0

    func nextAuthenticationType(
        availableMethods: NIOSSHAvailableUserAuthenticationMethods,
        nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
    ) {
        self.asked += 1
        if let endInstead { endInstead() } else { self.channel?.close(promise: nil) }
        nextChallengePromise.succeed(
            NIOSSHUserAuthenticationOffer(username: "foo", serviceName: "", offer: .password(.init(password: "bar")))
        )
    }
}

/// Closes its own channel while it validates the host key, then trusts the key anyway.
final class CloseInsideHostKeyValidation: NIOSSHClientServerAuthenticationDelegate {
    var channel: Channel?
    /// Ends the connection in place of the close (a DISCONNECT through the handler), inside the same call.
    var endInstead: (() -> Void)?
    private(set) var validations = 0

    func validateHostKey(hostKey: NIOSSHPublicKey, validationCompletePromise: EventLoopPromise<Void>) {
        self.validations += 1
        if let endInstead { endInstead() } else { self.channel?.close(promise: nil) }
        validationCompletePromise.succeed(())
    }
}

/// Closes its own channel when a TCP forwarding request arrives, then refuses the request.
final class CloseOnTCPForwardingRequest: GlobalRequestDelegate {
    var channel: Channel?
    /// Runs after the close, while the request is still being processed.
    var afterClose: ((NIOSSHHandler) -> Void)?
    private(set) var requests = 0

    func tcpForwardingRequest(
        _ request: GlobalRequest.TCPForwardingRequest,
        handler: NIOSSHHandler,
        promise: EventLoopPromise<GlobalRequest.TCPForwardingResponse>
    ) {
        self.requests += 1
        self.channel?.close(promise: nil)
        self.afterClose?(handler)
        promise.succeed(.init(boundPort: nil))
    }
}

/// Records the order in which the end of the connection reaches the handlers behind the SSH handler.
final class ConnectionEndOrderRecorder: ChannelInboundHandler {
    typealias InboundIn = Any

    private(set) var events: [String] = []

    func channelInactive(context: ChannelHandlerContext) {
        self.events.append("inactive")
        context.fireChannelInactive()
    }

    func channelUnregistered(context: ChannelHandlerContext) {
        self.events.append("unregistered")
        context.fireChannelUnregistered()
    }
}

/// Opens a channel on the connection from `channelInactive`, as a handler that tries again would.
final class CreateChannelOnInactive: ChannelInboundHandler {
    typealias InboundIn = Any

    var handler: NIOSSHHandler?
    private(set) var created: EventLoopFuture<Channel>?

    func channelInactive(context: ChannelHandlerContext) {
        let promise = context.eventLoop.makePromise(of: Channel.self)
        self.created = promise.futureResult
        self.handler?.createChannel(promise, nil)
        context.fireChannelInactive()
    }
}

class EndToEndTests: XCTestCase {
    var channel: BackToBackEmbeddedChannel!

    override func setUp() {
        self.channel = BackToBackEmbeddedChannel()
    }

    override func tearDown() {
        try? self.channel.finish()
        self.channel = nil
    }

    /// This test validates that all the channel requests round-trip appropriately.
    func testChannelRequests() throws {
        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // Create a channel.
        let clientChannel = try self.channel.createNewChannel()
        XCTAssertNoThrow(try self.channel.interactInMemory())
        guard let serverChannel = self.channel.activeServerChannels.first else {
            XCTFail("Server channel not created")
            return
        }

        let userEventRecorder = UserEventExpecter()
        XCTAssertNoThrow(try serverChannel.pipeline.syncOperations.addHandler(userEventRecorder))

        func helper<Event: Equatable>(_ event: Event) {
            let clientSent = NIOLoopBoundBox(false, eventLoop: clientChannel.eventLoop)

            let promise = clientChannel.eventLoop.makePromise(of: Void.self)
            clientChannel.pipeline.syncOperations.triggerUserOutboundEvent(event, promise: promise)
            promise.futureResult.whenSuccess { clientSent.value = true }
            XCTAssertNoThrow(try self.channel.interactInMemory())

            XCTAssertTrue(clientSent.value)
            XCTAssertEqual(userEventRecorder.userEvents.last as? Event?, event)
        }

        helper(SSHChannelRequestEvent.ExecRequest(command: "uname -a", wantReply: true))
        helper(SSHChannelRequestEvent.EnvironmentRequest(wantReply: true, name: "foo", value: "bar"))
        helper(SSHChannelRequestEvent.ExitStatus(exitStatus: 5))
        helper(
            SSHChannelRequestEvent.PseudoTerminalRequest(
                wantReply: true,
                term: "vt100",
                terminalCharacterWidth: 80,
                terminalRowHeight: 24,
                terminalPixelWidth: 0,
                terminalPixelHeight: 0,
                terminalModes: .init([.ECHO: 5])
            )
        )
        helper(SSHChannelRequestEvent.ShellRequest(wantReply: true))
        helper(
            SSHChannelRequestEvent.ExitSignal(
                signalName: "ILL",
                errorMessage: "illegal instruction",
                language: "en",
                dumpedCore: true
            )
        )
        helper(SSHChannelRequestEvent.SubsystemRequest(subsystem: "file transfer", wantReply: false))
        helper(
            SSHChannelRequestEvent.WindowChangeRequest(
                terminalCharacterWidth: 0,
                terminalRowHeight: 0,
                terminalPixelWidth: 720,
                terminalPixelHeight: 480
            )
        )
        helper(SSHChannelRequestEvent.LocalFlowControlRequest(clientCanDo: true))
        helper(SSHChannelRequestEvent.SignalRequest(signal: "USR1"))
        helper(SSHChannelRequestEvent.BreakRequest(breakLength: 1000, wantReply: false))
        helper(
            SSHChannelRequestEvent.X11ForwardingRequest(
                wantReply: true,
                singleConnection: false,
                authProtocol: "MIT-MAGIC-COOKIE-1",
                authCookie: "deadbeef",
                screen: 0
            )
        )
        helper(ChannelSuccessEvent())
        helper(ChannelFailureEvent())
    }

    func testGlobalRequestWithDefaultDelegate() throws {
        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        func helper(_ request: GlobalRequest.TCPForwardingRequest) throws -> GlobalRequest.TCPForwardingResponse? {
            let promise = self.channel.client.eventLoop.makePromise(of: GlobalRequest.TCPForwardingResponse?.self)
            self.channel.clientSSHHandler?.sendTCPForwardingRequest(request, promise: promise)
            try self.channel.interactInMemory()
            return try promise.futureResult.wait()
        }

        // The default delegate rejects everything.
        XCTAssertThrowsError(try helper(.listen(host: "localhost", port: 8765))) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .globalRequestRefused)
        }
        XCTAssertThrowsError(try helper(.cancel(host: "localhost", port: 8765))) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .globalRequestRefused)
        }
    }

    func testGlobalRequestWithCustomDelegate() throws {
        class CustomGlobalRequestDelegate: GlobalRequestDelegate {
            var requests: [GlobalRequest.TCPForwardingRequest] = []

            var port: Int? = 0

            func tcpForwardingRequest(
                _ request: GlobalRequest.TCPForwardingRequest,
                handler: NIOSSHHandler,
                promise: EventLoopPromise<GlobalRequest.TCPForwardingResponse>
            ) {
                self.requests.append(request)
                let port = self.port
                self.port = nil
                promise.succeed(.init(boundPort: port))
            }
        }

        let customDelegate = CustomGlobalRequestDelegate()
        var harness = TestHarness()
        harness.serverGlobalRequestDelegate = customDelegate

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        func helper(_ request: GlobalRequest.TCPForwardingRequest) throws -> GlobalRequest.TCPForwardingResponse? {
            let promise = self.channel.client.eventLoop.makePromise(of: GlobalRequest.TCPForwardingResponse?.self)
            self.channel.clientSSHHandler?.sendTCPForwardingRequest(request, promise: promise)
            try self.channel.interactInMemory()
            return try promise.futureResult.wait()
        }

        // This delegate accepts things.
        let firstResponse = try helper(.listen(host: "localhost", port: 8765))
        let secondResponse = try helper(.cancel(host: "localhost", port: 8765))

        XCTAssertEqual(firstResponse, GlobalRequest.TCPForwardingResponse(boundPort: 0))
        XCTAssertEqual(secondResponse, GlobalRequest.TCPForwardingResponse(boundPort: nil))

        XCTAssertEqual(
            customDelegate.requests,
            [.listen(host: "localhost", port: 8765), .cancel(host: "localhost", port: 8765)]
        )
    }

    func testUnknownGlobalRequestCanTriggerResponse() throws {
        // This test verifies that, when the boolean `wantReply` is true, an error reply is sent back

        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // Force unwrap is used, because this is a test and the handler must exist
        let clientSSHHandler = self.channel.clientSSHHandler!

        // The arbitrary number of 12 has no meaning here
        // What _is_ important is that the amount of added bytes is greater than 0
        var randomPayload = self.channel.client.allocator.buffer(capacity: 12)
        randomPayload.writeBytes(Array(randomBytes: 12))

        let firstReply = self.channel.client.eventLoop.makePromise(of: ByteBuffer?.self)
        clientSSHHandler.sendGlobalRequestMessage(
            .init(wantReply: true, type: .unknown("test", randomPayload)),
            promise: firstReply
        )

        XCTAssertNoThrow(try self.channel.interactInMemory())
        XCTAssertThrowsError(try firstReply.futureResult.wait())

        let secondReply = self.channel.client.eventLoop.makePromise(of: ByteBuffer?.self)
        clientSSHHandler.sendGlobalRequestMessage(
            .init(wantReply: false, type: .unknown("test", randomPayload)),
            promise: secondReply
        )

        XCTAssertNoThrow(try self.channel.interactInMemory())
        XCTAssertNil(try secondReply.futureResult.wait())
    }

    func testInboundUnknownGlobalRequestReachesDelegate() throws {
        // An inbound unknown global request (e.g. `hostkeys-00@openssh.com`, which uses
        // wantReply == false) must be delivered to the client's global request delegate with its
        // name and payload intact, and must NOT produce a REQUEST_FAILURE on the wire.
        final class CapturingDelegate: GlobalRequestDelegate {
            var captured: [(name: String, data: [UInt8], wantReply: Bool)] = []

            func unknownGlobalRequest(
                _ name: String,
                data: ByteBuffer,
                handler: NIOSSHHandler,
                wantReply: Bool,
                promise: EventLoopPromise<ByteBuffer?>?
            ) {
                self.captured.append((name: name, data: Array(data.readableBytesView), wantReply: wantReply))
                // wantReply == false here: promise is nil. Nothing to fulfil.
                promise?.succeed(nil)
            }
        }

        let delegate = CapturingDelegate()
        var harness = TestHarness()
        harness.clientGlobalRequestDelegate = delegate

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // The server sends an unknown, no-reply global request to the client.
        let serverSSHHandler = self.channel.serverSSHHandler!
        var payload = self.channel.server.allocator.buffer(capacity: 4)
        payload.writeBytes([0xDE, 0xAD, 0xBE, 0xEF])

        serverSSHHandler.sendGlobalRequestMessage(
            .init(wantReply: false, type: .unknown("hostkeys-00@openssh.com", payload)),
            promise: nil
        )

        XCTAssertNoThrow(try self.channel.interactInMemory())

        // The delegate observed the request, name + payload intact, wantReply == false.
        XCTAssertEqual(delegate.captured.count, 1)
        XCTAssertEqual(delegate.captured.first?.name, "hostkeys-00@openssh.com")
        XCTAssertEqual(delegate.captured.first?.data, [0xDE, 0xAD, 0xBE, 0xEF])
        XCTAssertEqual(delegate.captured.first?.wantReply, false)

        // No REQUEST_FAILURE may have been sent back: if the client had spuriously replied, the
        // server would have no pending response promise and would error, tripping the clean-finish
        // assertion in tearDown. Confirm there is no further outbound traffic from the client.
        XCTAssertNil(try self.channel.client.readOutbound(as: IOData.self))
    }

    func testInboundUnknownGlobalRequestWithReplyRoundTrips() throws {
        // When wantReply == true, a delegate that succeeds the promise with a buffer must produce a
        // REQUEST_SUCCESS reply carrying that buffer back to the requester.
        final class ReplyingDelegate: GlobalRequestDelegate {
            var capturedName: String?

            func unknownGlobalRequest(
                _ name: String,
                data: ByteBuffer,
                handler: NIOSSHHandler,
                wantReply: Bool,
                promise: EventLoopPromise<ByteBuffer?>?
            ) {
                self.capturedName = name
                var reply = handler.channel?.allocator.buffer(capacity: 3) ?? ByteBufferAllocator().buffer(capacity: 3)
                reply.writeBytes([0x01, 0x02, 0x03])
                promise?.succeed(reply)
            }
        }

        let delegate = ReplyingDelegate()
        var harness = TestHarness()
        harness.serverGlobalRequestDelegate = delegate

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        let clientSSHHandler = self.channel.clientSSHHandler!
        var payload = self.channel.client.allocator.buffer(capacity: 2)
        payload.writeBytes([0xAA, 0xBB])

        let reply = self.channel.client.eventLoop.makePromise(of: ByteBuffer?.self)
        clientSSHHandler.sendGlobalRequestMessage(
            .init(wantReply: true, type: .unknown("hostkeys-prove-00@openssh.com", payload)),
            promise: reply
        )

        XCTAssertNoThrow(try self.channel.interactInMemory())

        XCTAssertEqual(delegate.capturedName, "hostkeys-prove-00@openssh.com")
        let replyBuffer = try reply.futureResult.wait()
        XCTAssertEqual(replyBuffer.map { Array($0.readableBytesView) }, [0x01, 0x02, 0x03])
    }

    func testPublicSendGlobalRequestRoundTripsReply() throws {
        // The public `sendGlobalRequest(name:data:wantReply:promise:)` wrapper must round-trip a
        // REQUEST_SUCCESS reply buffer from a server-side delegate.
        final class EchoingDelegate: GlobalRequestDelegate {
            func unknownGlobalRequest(
                _ name: String,
                data: ByteBuffer,
                handler: NIOSSHHandler,
                wantReply: Bool,
                promise: EventLoopPromise<ByteBuffer?>?
            ) {
                // Reply with a known sentinel buffer.
                var reply = ByteBufferAllocator().buffer(capacity: 4)
                reply.writeBytes([0xCA, 0xFE, 0xBA, 0xBE])
                promise?.succeed(reply)
            }
        }

        var harness = TestHarness()
        harness.serverGlobalRequestDelegate = EchoingDelegate()

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        let clientSSHHandler = self.channel.clientSSHHandler!
        var payload = self.channel.client.allocator.buffer(capacity: 2)
        payload.writeBytes([0x11, 0x22])

        let reply = self.channel.client.eventLoop.makePromise(of: ByteBuffer?.self)
        clientSSHHandler.sendGlobalRequest(
            name: "hostkeys-prove-00@openssh.com",
            data: payload,
            wantReply: true,
            promise: reply
        )

        XCTAssertNoThrow(try self.channel.interactInMemory())

        let replyBuffer = try reply.futureResult.wait()
        XCTAssertEqual(replyBuffer.map { Array($0.readableBytesView) }, [0xCA, 0xFE, 0xBA, 0xBE])

        // The session identifier is available post-handshake on both ends and matches the peer.
        let clientSessionID = clientSSHHandler.sessionIdentifier
        let serverSessionID = self.channel.serverSSHHandler!.sessionIdentifier
        XCTAssertNotNil(clientSessionID)
        XCTAssertNotNil(serverSessionID)
        XCTAssertEqual(clientSessionID, serverSessionID)
    }

    func testSessionIdentifierIsNilBeforeActive() throws {
        // Before the connection is active, `sessionIdentifier` is nil.
        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))
        XCTAssertNil(self.channel.clientSSHHandler?.sessionIdentifier)

        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // After the handshake completes it is non-nil.
        XCTAssertNotNil(self.channel.clientSSHHandler?.sessionIdentifier)
    }

    func testGlobalRequestTooEarlyIsDelayed() throws {
        let completed = NIOLoopBoundBox(false, eventLoop: self.channel.client.eventLoop)
        let promise = self.channel.client.eventLoop.makePromise(of: GlobalRequest.TCPForwardingResponse?.self)
        promise.futureResult.whenComplete { _ in completed.value = true }

        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))

        // Issue a forwarding request early. This should be queued.
        self.channel.clientSSHHandler?.sendTCPForwardingRequest(
            .listen(host: "localhost", port: 2222),
            promise: promise
        )
        XCTAssertFalse(completed.value)

        // Activate. This will complete the forwarding request.
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        XCTAssertTrue(completed.value)
    }

    func testGlobalRequestsAreCancelledIfRemoved() throws {
        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // Enqueue a global request.
        let err = NIOLoopBoundBox<Error?>(nil, eventLoop: self.channel.client.eventLoop)
        let promise = self.channel.client.eventLoop.makePromise(of: GlobalRequest.TCPForwardingResponse?.self)
        promise.futureResult.whenFailure { error in err.value = error }
        self.channel.clientSSHHandler?.sendTCPForwardingRequest(
            .listen(host: "localhost", port: 1234),
            promise: promise
        )
        XCTAssertNil(err.value)

        self.channel.client.close(promise: nil)
        XCTAssertNoThrow(try self.channel.interactInMemory())
        XCTAssertEqual(err.value as? ChannelError, .eof)
    }

    func testNeverStartedGlobalRequestsAreCancelledIfRemoved() throws {
        let err = NIOLoopBoundBox<Error?>(nil, eventLoop: self.channel.client.eventLoop)
        let promise = self.channel.client.eventLoop.makePromise(of: GlobalRequest.TCPForwardingResponse?.self)
        promise.futureResult.whenFailure { error in err.value = error }

        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))

        // Enqueue a forwarding request
        self.channel.clientSSHHandler?.sendTCPForwardingRequest(
            .listen(host: "localhost", port: 1234),
            promise: promise
        )
        XCTAssertNil(err.value)

        // Now close the channel.
        self.channel.client.close(promise: nil)
        XCTAssertNoThrow(try self.channel.interactInMemory())
        XCTAssertEqual(err.value as? ChannelError, .eof)
    }

    func testGlobalRequestAfterCloseFails() throws {
        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // Get an early ref to the handler.
        let handler = self.channel.clientSSHHandler

        // Close.
        self.channel.client.close(promise: nil)
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // Enqueue a global request.
        let err = NIOLoopBoundBox<Error?>(nil, eventLoop: self.channel.client.eventLoop)
        let promise = self.channel.client.eventLoop.makePromise(of: GlobalRequest.TCPForwardingResponse?.self)
        promise.futureResult.whenFailure { error in err.value = error }
        handler?.sendTCPForwardingRequest(.listen(host: "localhost", port: 1234), promise: promise)
        XCTAssertEqual(err.value as? ChannelError, .ioOnClosedChannel)
    }

    func testSecureEnclaveKeys() throws {
        // This is a quick end-to-end test that validates that we support secure enclave private keys
        // on appropriate platforms.
        #if canImport(Darwin)
        // If we can't create this key, we skip the test.
        let key: NIOSSHPrivateKey
        do {
            key = try .init(secureEnclaveP256Key: .init())
        } catch {
            return
        }

        // We use the Secure Enclave keys for everything, just because we can.
        var harness = TestHarness()
        harness.serverHostKeys = [key]
        harness.clientAuthDelegate = PrivateKeyClientAuth(key)
        harness.serverAuthDelegate = ExpectPublicKeyAuth(key.publicKey)

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // Create a channel, again, just because we can.
        _ = try self.channel.createNewChannel()
        XCTAssertNoThrow(try self.channel.interactInMemory())
        XCTAssertEqual(self.channel.activeServerChannels.count, 1)
        #endif
    }

    func testSupportClientInitiatedRekeying() throws {
        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // Initiate re-keying on the client.
        XCTAssertNoThrow(try self.channel.clientSSHHandler!._rekey())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // We should be able to send a message here.
        XCTAssertEqual(self.channel.activeServerChannels.count, 0)
        self.channel.clientSSHHandler?.createChannel(nil, nil)
        XCTAssertNoThrow(try self.channel.interactInMemory())
        XCTAssertEqual(self.channel.activeServerChannels.count, 1)
    }

    func testPublicRekeyInitiatesWhenActiveAndIsNoOpOtherwise() throws {
        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        let handler = self.channel.clientSSHHandler!
        let baseline = handler.rekeyInitiationCount

        // The public rekey() on a settled-active connection initiates a rekey.
        handler.rekey()
        XCTAssertEqual(handler.rekeyInitiationCount, baseline + 1)
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // A handler that was never attached to a pipeline (no context) is a
        // safe no-op: it must not crash, must not initiate a rekey, and must
        // fail any supplied promise with ioOnClosedChannel.
        let unattached = NIOSSHHandler(
            role: .client(
                SSHClientConfiguration(
                    userAuthDelegate: TestHarness().clientAuthDelegate,
                    serverAuthDelegate: AcceptAllHostKeysDelegate()
                )
            ),
            allocator: self.channel.client.allocator,
            inboundChildChannelInitializer: nil
        )
        let promise = self.channel.client.eventLoop.makePromise(of: Void.self)
        unattached.rekey(promise: promise)
        XCTAssertEqual(unattached.rekeyInitiationCount, 0)
        XCTAssertThrowsError(try promise.futureResult.wait()) { error in
            XCTAssertEqual(error as? ChannelError, .ioOnClosedChannel)
        }
    }

    func testPublicRekeyPromiseResolvesOnCompletionNotInitiation() throws {
        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        let handler = self.channel.clientSSHHandler!
        let completed = NIOLoopBoundBox(false, eventLoop: self.channel.client.eventLoop)
        let promise = self.channel.client.eventLoop.makePromise(of: Void.self)
        promise.futureResult.whenSuccess { completed.value = true }

        handler.rekey(promise: promise)
        // Initiation only: the client has sent KEXINIT but the peer has not
        // yet responded, so channel data is still forbidden and the promise
        // must NOT be fulfilled.
        XCTAssertFalse(completed.value, "rekey promise must not resolve on initiation")

        // Drive the key exchange to completion; the promise resolves once the
        // connection is rekeyable again (RFC 4253 §7.1 window closed).
        XCTAssertNoThrow(try self.channel.interactInMemory())
        XCTAssertTrue(completed.value, "rekey promise resolves on completion")
    }

    func testManualRekeyPromiseFailsWhenHostKeyValidationFailsOnRekey() throws {
        enum TestError: Error { case rejectedOnRekey }
        final class FailOnRekeyDelegate: NIOSSHClientServerAuthenticationDelegate {
            var count = 0
            func validateHostKey(hostKey: NIOSSHPublicKey, validationCompletePromise: EventLoopPromise<Void>) {
                self.count += 1
                if self.count == 1 {
                    validationCompletePromise.succeed(())  // initial handshake: trust
                } else {
                    validationCompletePromise.fail(TestError.rejectedOnRekey)  // rekey: reject
                }
            }
        }

        let delegate = FailOnRekeyDelegate()
        var harness = TestHarness()
        harness.clientServerAuthDelegate = delegate
        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())
        XCTAssertEqual(delegate.count, 1, "initial handshake validated the host key")

        let handler = self.channel.clientSSHHandler!
        let failed = NIOLoopBoundBox(false, eventLoop: self.channel.client.eventLoop)
        let promise = self.channel.client.eventLoop.makePromise(of: Void.self)
        promise.futureResult.whenFailure { _ in failed.value = true }

        // The rekey re-validates the host key, which now fails — the async KEX
        // future fails. The rekey promise must FAIL (not hang): the .failure
        // path unblocks pending rekey waiters rather than stranding them.
        handler.rekey(promise: promise)
        try? self.channel.interactInMemory()
        XCTAssertGreaterThan(delegate.count, 1, "rekey re-validated the host key")
        XCTAssertTrue(failed.value, "rekey promise must fail when host-key validation fails on rekey")
    }

    func testSupportServerInitiatedRekeying() throws {
        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // Initiate re-keying on the server.
        XCTAssertNoThrow(try self.channel.serverSSHHandler!._rekey())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // We should be able to send a message here.
        XCTAssertEqual(self.channel.activeServerChannels.count, 0)
        self.channel.clientSSHHandler?.createChannel(nil, nil)
        XCTAssertNoThrow(try self.channel.interactInMemory())
        XCTAssertEqual(self.channel.activeServerChannels.count, 1)
    }

    func testDataThresholdTriggersRekey() throws {
        var harness = TestHarness()
        harness.clientRekeyLimit = .init(dataBytes: 16384, interval: nil)
        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // Open a child channel.
        let clientChannel = try self.channel.createNewChannel()
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // Snapshot the rekey count after the handshake + channel-open settle, so the
        // assertion isolates the effect of the data push regardless of handshake volume.
        let baseline = self.channel.clientSSHHandler!.rekeyInitiationCount

        // Push more than dataBytes of channel data from the client.
        var payload = clientChannel.allocator.buffer(capacity: 65536)
        payload.writeBytes(Array(repeating: UInt8(0x61), count: 65536))
        clientChannel.writeAndFlush(SSHChannelData(type: .channel, data: .byteBuffer(payload)), promise: nil)
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // A rekey must have been initiated by the byte threshold.
        XCTAssertGreaterThan(self.channel.clientSSHHandler!.rekeyInitiationCount, baseline)

        // And the session still works: a second channel opens fine.
        XCTAssertEqual(self.channel.activeServerChannels.count, 1)
        self.channel.clientSSHHandler?.createChannel(nil, nil)
        XCTAssertNoThrow(try self.channel.interactInMemory())
        XCTAssertEqual(self.channel.activeServerChannels.count, 2)
    }

    func testTimeThresholdTriggersRekey() throws {
        var harness = TestHarness()
        harness.clientRekeyLimit = .init(dataBytes: nil, interval: .seconds(10))
        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // The handshake I/O installs the time-task. No rekey yet.
        let baseline = self.channel.clientSSHHandler!.rekeyInitiationCount

        // Fire the timer deterministically.
        self.channel.advanceTime(by: .seconds(10))
        XCTAssertNoThrow(try self.channel.interactInMemory())

        XCTAssertGreaterThan(self.channel.clientSSHHandler!.rekeyInitiationCount, baseline)

        // Session still works after the time-triggered rekey.
        self.channel.clientSSHHandler?.createChannel(nil, nil)
        XCTAssertNoThrow(try self.channel.interactInMemory())
        XCTAssertEqual(self.channel.activeServerChannels.count, 1)
    }

    func testNilRekeyLimitNeverRekeys() throws {
        // Default harness => rekeyLimit nil.
        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        let clientChannel = try self.channel.createNewChannel()
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // Push lots of data and advance the clock; nothing should rekey.
        var payload = clientChannel.allocator.buffer(capacity: 131072)
        payload.writeBytes(Array(repeating: UInt8(0x62), count: 131072))
        clientChannel.writeAndFlush(SSHChannelData(type: .channel, data: .byteBuffer(payload)), promise: nil)
        XCTAssertNoThrow(try self.channel.interactInMemory())
        self.channel.advanceTime(by: .hours(1))
        XCTAssertNoThrow(try self.channel.interactInMemory())

        XCTAssertEqual(self.channel.clientSSHHandler!.rekeyInitiationCount, 0)
    }

    func testRekeyTimerCancelledOnHandlerRemoved() throws {
        var harness = TestHarness()
        harness.clientRekeyLimit = .init(dataBytes: nil, interval: .seconds(10))
        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // Close the client channel: channelInactive + handlerRemoved must cancel the
        // scheduled time-task.
        let handler = self.channel.clientSSHHandler!
        let baseline = handler.rekeyInitiationCount
        XCTAssertNoThrow(try self.channel.client.close().wait())

        // Advancing time must NOT fire the cancelled task (no rekey, no crash).
        self.channel.advanceTime(by: .seconds(10))
        self.channel.run()
        XCTAssertEqual(handler.rekeyInitiationCount, baseline)
    }

    func testChannelDataSurvivesDataThresholdRekey() throws {
        var harness = TestHarness()
        // Low threshold so a rekey fires mid-stream.
        harness.clientRekeyLimit = .init(dataBytes: 4096, interval: nil)
        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // Open a child channel and wire a data accumulator onto the server side.
        let clientChannel = try self.channel.createNewChannel()
        XCTAssertNoThrow(try self.channel.interactInMemory())
        guard let serverChannel = self.channel.activeServerChannels.first else {
            XCTFail("Server channel not created")
            return
        }
        let accumulator = ChannelDataAccumulator()
        XCTAssertNoThrow(try serverChannel.pipeline.syncOperations.addHandler(accumulator))

        // Build a payload larger than dataBytes and stream it in chunks, interleaving
        // interactInMemory so a rekey is triggered MID-STREAM.
        let chunkSize = 1024
        let chunkCount = 64  // 64 KiB total, well past the 4 KiB threshold.
        var expected = ByteBuffer()
        let baseline = self.channel.clientSSHHandler!.rekeyInitiationCount

        for chunk in 0..<chunkCount {
            var buffer = clientChannel.allocator.buffer(capacity: chunkSize)
            // Distinct byte per chunk so ordering errors are visible.
            buffer.writeBytes(Array(repeating: UInt8(chunk & 0xFF), count: chunkSize))
            expected.writeBytes(buffer.readableBytesView)
            clientChannel.writeAndFlush(SSHChannelData(type: .channel, data: .byteBuffer(buffer)), promise: nil)
            XCTAssertNoThrow(try self.channel.interactInMemory())
        }

        // Drain anything still in flight.
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // (1) A rekey actually occurred mid-stream.
        XCTAssertGreaterThan(self.channel.clientSSHHandler!.rekeyInitiationCount, baseline)

        // (2) The connection did NOT disconnect: the child channel is still active.
        XCTAssertEqual(self.channel.activeServerChannels.count, 1)

        // (3) ALL written bytes were received intact and in order.
        XCTAssertEqual(accumulator.received.readableBytes, expected.readableBytes)
        XCTAssertEqual(accumulator.received, expected)
    }

    func testChannelDataWrittenDuringRekeyWindowIsBufferedNotRejected() throws {
        // Regression: a child-channel write issued *during* the KEXINIT…NEWKEYS
        // window of a rekey (RFC 4253 §7.1 forbids channel data there) must be
        // buffered and replayed when the window closes — not rejected. Pipelined
        // transfers write continuously, so they inevitably write mid-window once
        // they cross the peer's RekeyLimit (~1 GB for OpenSSH); failing the write
        // tears the transfer down. `testChannelDataSurvivesDataThresholdRekey`
        // cannot catch this: it fully drains each rekey between writes, so no
        // write ever lands inside the window.
        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        let clientChannel = try self.channel.createNewChannel()
        XCTAssertNoThrow(try self.channel.interactInMemory())
        guard let serverChannel = self.channel.activeServerChannels.first else {
            XCTFail("Server channel not created")
            return
        }
        let accumulator = ChannelDataAccumulator()
        XCTAssertNoThrow(try serverChannel.pipeline.syncOperations.addHandler(accumulator))

        // Open the rekey window: send our KEXINIT but do not yet exchange any
        // messages, so the connection is parked mid-rekey and cannot send data.
        let baseline = self.channel.clientSSHHandler!.rekeyInitiationCount
        XCTAssertNoThrow(try self.channel.clientSSHHandler!._rekey())
        XCTAssertGreaterThan(
            self.channel.clientSSHHandler!.rekeyInitiationCount,
            baseline,
            "the connection must be mid-rekey before we write"
        )

        // Write channel data *inside* the rekey window.
        var payload = clientChannel.allocator.buffer(capacity: 17)
        payload.writeString("rekey-window-data")
        let expected = ByteBuffer(buffer: payload)

        let succeeded = NIOLoopBoundBox(false, eventLoop: self.channel.client.eventLoop)
        let failed = NIOLoopBoundBox(false, eventLoop: self.channel.client.eventLoop)
        let promise = self.channel.client.eventLoop.makePromise(of: Void.self)
        promise.futureResult.whenSuccess { succeeded.value = true }
        promise.futureResult.whenFailure { _ in failed.value = true }
        clientChannel.writeAndFlush(
            SSHChannelData(type: .channel, data: .byteBuffer(payload)),
            promise: promise
        )

        // The write must be held pending — neither rejected (the bug) nor delivered yet.
        self.channel.run()
        XCTAssertFalse(failed.value, "a write during the rekey window must not be rejected")
        XCTAssertFalse(
            succeeded.value,
            "a write during the rekey window must not complete before the window closes"
        )

        // Completing the rekey replays the buffered write: it succeeds, the bytes
        // arrive intact, and the connection survives.
        XCTAssertNoThrow(try self.channel.interactInMemory())
        XCTAssertTrue(succeeded.value, "the buffered write must succeed once the rekey completes")
        XCTAssertFalse(failed.value, "the buffered write must not fail")
        XCTAssertEqual(self.channel.activeServerChannels.count, 1, "the connection must survive the rekey")
        XCTAssertEqual(
            accumulator.received,
            expected,
            "every byte written during the rekey window must arrive intact"
        )
    }

    func testDelayedHostKeyValidation() throws {
        class DelayedValidationDelegate: NIOSSHClientServerAuthenticationDelegate {
            var validationCount = 0

            func validateHostKey(hostKey: NIOSSHPublicKey, validationCompletePromise: EventLoopPromise<Void>) {
                // Short delay here, but we'll be forced to wait.
                let eventLoopSelf = NIOLoopBoundBox(
                    self,
                    eventLoop: validationCompletePromise.futureResult.eventLoop
                )
                validationCompletePromise.futureResult.eventLoop.scheduleTask(in: .milliseconds(100)) {
                    eventLoopSelf.value.validationCount += 1
                    validationCompletePromise.succeed(())
                }
            }
        }

        let delegate = DelayedValidationDelegate()
        var harness = TestHarness()
        harness.clientServerAuthDelegate = delegate

        // Set up the connection, validate all is well.
        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // This will not be active yet! Advance time and interact again.
        XCTAssertEqual(delegate.validationCount, 0)
        self.channel.advanceTime(by: .milliseconds(100))
        XCTAssertNoThrow(try self.channel.interactInMemory())
        XCTAssertEqual(delegate.validationCount, 1)

        // We should be able to send a message here.
        XCTAssertEqual(self.channel.activeServerChannels.count, 0)
        self.channel.clientSSHHandler?.createChannel(nil, nil)
        XCTAssertNoThrow(try self.channel.interactInMemory())
        XCTAssertEqual(self.channel.activeServerChannels.count, 1)
    }

    final class RecordingHostKeyDelegate: NIOSSHClientServerAuthenticationDelegate {
        var hostKeys: [NIOSSHPublicKey] = []

        func validateHostKey(hostKey: NIOSSHPublicKey, validationCompletePromise: EventLoopPromise<Void>) {
            self.hostKeys.append(hostKey)
            validationCompletePromise.succeed(())
        }
    }

    func testServerPresentsItsHostCertificateToAClientThatPrefersIt() throws {
        // A server holding both a plain key and a certificate for it, as in a CA-trusting OpenSSH setup:
        // a client listing the certificate name first gets the certificate, signed by the plain key.
        let hostKey = NIOSSHPrivateKey(ed25519Key: .init())
        let cert = try makeTestHostCertificate(
            hostKey: hostKey,
            ca: Curve25519.Signing.PrivateKey(),
            principals: ["host.example"]
        )
        let recorder = RecordingHostKeyDelegate()
        var harness = TestHarness()
        harness.serverHostKeys = [hostKey]
        harness.serverHostCertificates = [cert]
        harness.clientPreferredHostKeyAlgorithms = ["ssh-ed25519-cert-v01@openssh.com", "ssh-ed25519"]
        harness.clientServerAuthDelegate = recorder

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        XCTAssertEqual(recorder.hostKeys.count, 1)
        XCTAssertEqual(recorder.hostKeys.first.flatMap { NIOSSHCertifiedPublicKey($0) }, cert)
        self.channel.clientSSHHandler?.createChannel(nil, nil)
        XCTAssertNoThrow(try self.channel.interactInMemory())
        XCTAssertEqual(self.channel.activeServerChannels.count, 1)
    }

    func testServerWithAHostCertificatePresentsThePlainKeyToAPlainClient() throws {
        let hostKey = NIOSSHPrivateKey(ed25519Key: .init())
        let cert = try makeTestHostCertificate(
            hostKey: hostKey,
            ca: Curve25519.Signing.PrivateKey(),
            principals: ["host.example"]
        )
        let recorder = RecordingHostKeyDelegate()
        var harness = TestHarness()
        harness.serverHostKeys = [hostKey]
        harness.serverHostCertificates = [cert]
        harness.clientServerAuthDelegate = recorder

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        XCTAssertEqual(recorder.hostKeys, [hostKey.publicKey])
    }

    func testHostCertificateWhoseCASignatureFailsEndsTheKeyExchange() throws {
        // As OpenSSH: the certificate fails to parse, the key exchange ends, and the host-key delegate is
        // never asked, so nothing can fall back to the plain key inside.
        let hostKey = NIOSSHPrivateKey(ed25519Key: .init())
        let cert = try makeTestHostCertificate(
            hostKey: hostKey,
            ca: Curve25519.Signing.PrivateKey(),
            principals: ["host.example"],
            signedBy: Curve25519.Signing.PrivateKey()
        )
        let recorder = RecordingHostKeyDelegate()
        let errorCatcher = ErrorLoggingHandler()
        var harness = TestHarness()
        harness.serverHostKeys = [hostKey]
        harness.serverHostCertificates = [cert]
        harness.clientPreferredHostKeyAlgorithms = ["ssh-ed25519-cert-v01@openssh.com", "ssh-ed25519"]
        harness.clientServerAuthDelegate = recorder

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandler(errorCatcher))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertThrowsError(try self.channel.interactInMemory()) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .invalidCertificateSignature)
        }
        XCTAssertEqual(recorder.hostKeys.count, 0)
    }

    func testRekeyPresentsTheHostCertificateAgainAndChecksItTheSameWay() throws {
        // As OpenSSH, which runs the full host-key check on every exchange (sshconnect.c 1497-1566): a
        // re-exchange reads the certificate again, verifies its CA signature, and asks the delegate again.
        let hostKey = NIOSSHPrivateKey(ed25519Key: .init())
        let cert = try makeTestHostCertificate(
            hostKey: hostKey,
            ca: Curve25519.Signing.PrivateKey(),
            principals: ["host.example"]
        )
        let recorder = RecordingHostKeyDelegate()
        var harness = TestHarness()
        harness.serverHostKeys = [hostKey]
        harness.serverHostCertificates = [cert]
        harness.clientPreferredHostKeyAlgorithms = ["ssh-ed25519-cert-v01@openssh.com", "ssh-ed25519"]
        harness.clientServerAuthDelegate = recorder

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())
        XCTAssertNoThrow(try self.channel.clientSSHHandler!._rekey())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        XCTAssertEqual(recorder.hostKeys, [NIOSSHPublicKey(cert), NIOSSHPublicKey(cert)])
    }

    func testHostKeyRejection() throws {
        enum TestError: Error {
            case bang
        }

        struct RejectDelegate: NIOSSHClientServerAuthenticationDelegate {
            func validateHostKey(hostKey: NIOSSHPublicKey, validationCompletePromise: EventLoopPromise<Void>) {
                validationCompletePromise.fail(TestError.bang)
            }
        }

        let errorCatcher = ErrorLoggingHandler()
        var harness = TestHarness()
        harness.clientServerAuthDelegate = RejectDelegate()

        // Set up the connection, validate all is well.
        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandler(errorCatcher))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertThrowsError(try self.channel.interactInMemory()) { error in
            XCTAssertEqual(error as? TestError, .bang)
        }

        XCTAssertEqual(errorCatcher.errors.count, 1)
        XCTAssertEqual(errorCatcher.errors.first as? TestError, .bang)
    }

    func testCreateChannelBeforeIncompleteHandshakeFails() throws {
        enum TestError: Error {
            case bang
        }

        struct RejectDelegate: NIOSSHClientServerAuthenticationDelegate {
            func validateHostKey(hostKey: NIOSSHPublicKey, validationCompletePromise: EventLoopPromise<Void>) {
                validationCompletePromise.fail(TestError.bang)
            }
        }

        var harness = TestHarness()
        harness.clientServerAuthDelegate = RejectDelegate()

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandler(ErrorClosingHandler()))

        // Get an early ref to the handler and try to create a child channel.
        let handler = self.channel.clientSSHHandler

        let err = NIOLoopBoundBox<Error?>(nil, eventLoop: self.channel.client.eventLoop)
        let promise = self.channel.client.eventLoop.makePromise(of: Channel.self)
        promise.futureResult.whenFailure { error in err.value = error }
        handler!.createChannel(promise, channelType: .session) { channel, _ in
            channel.eventLoop.makeSucceededFuture(())
        }
        XCTAssertNil(err.value)

        // Activation errors.
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertThrowsError(try self.channel.interactInMemory()) { error in
            XCTAssertEqual(error as? TestError, .bang)
        }
        self.channel.run()
        XCTAssertEqual(err.value as? ChannelError?, .eof)
    }

    func testCreateChannelAfterDisconnectFailsWithEventLoopTick() throws {
        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // Initiate disconnection on the client.
        XCTAssertNoThrow(try self.channel.clientSSHHandler!._disconnect())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // Attempting to create a child channel should immediately fail.
        let err = NIOLoopBoundBox<Error?>(nil, eventLoop: self.channel.client.eventLoop)
        let promise = self.channel.client.eventLoop.makePromise(of: Channel.self)
        promise.futureResult.whenFailure { error in err.value = error }
        self.channel.clientSSHHandler!.createChannel(promise, channelType: .session) { channel, _ in
            channel.eventLoop.makeSucceededFuture(())
        }
        self.channel.run()

        XCTAssertNotNil(err.value)
        XCTAssertEqual((err.value as? NIOSSHError)?.type, .creatingChannelAfterClosure)
    }

    func testCreateChannelAfterDisconnectFailsWithoutEventLoopTick() throws {
        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // Initiate disconnection on the client.
        XCTAssertNoThrow(try self.channel.clientSSHHandler!._disconnect())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // Attempting to create a child channel should immediately fail.
        let err = NIOLoopBoundBox<Error?>(nil, eventLoop: self.channel.client.eventLoop)
        let promise = self.channel.client.eventLoop.makePromise(of: Channel.self)
        promise.futureResult.whenFailure { error in err.value = error }
        self.channel.clientSSHHandler!.createChannel(promise, channelType: .session) { channel, _ in
            channel.eventLoop.makeSucceededFuture(())
        }
        self.channel.run()

        XCTAssertNotNil(err.value)
        XCTAssertEqual((err.value as? NIOSSHError)?.type, .creatingChannelAfterClosure)
    }

    func testHandshakeSuccess() throws {
        class ClientHandshakeHandler: ChannelInboundHandler {
            typealias InboundIn = Any

            let promise: EventLoopPromise<Void>

            init(promise: EventLoopPromise<Void>) {
                self.promise = promise
            }

            func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
                if event is UserAuthSuccessEvent {
                    self.promise.succeed(())
                }
            }
        }

        let promise = self.channel.client.eventLoop.makePromise(of: Void.self)
        let handshaker = ClientHandshakeHandler(promise: promise)

        let harness = TestHarness()

        // Set up the connection, validate all is well.
        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandler(handshaker))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        XCTAssertNoThrow(try promise.futureResult.wait())
    }

    func testServerDoesNotSendBanner() throws {
        class ClientHandshakeHandler: ChannelInboundHandler {
            typealias InboundIn = Any

            var promise: EventLoopPromise<Void>?

            init(promise: EventLoopPromise<Void>) {
                self.promise = promise
            }

            func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
                guard let promise = self.promise else { return }
                self.promise = nil

                if event is NIOUserAuthBannerEvent {
                    promise.fail(HandshakeFailure.missingBanner)
                } else if event is UserAuthSuccessEvent {
                    promise.succeed(())
                }
            }

            enum HandshakeFailure: Error {
                case missingBanner
            }
        }

        let promise = self.channel.client.eventLoop.makePromise(of: Void.self)
        let handshaker = ClientHandshakeHandler(promise: promise)

        var harness = TestHarness()
        harness.serverAuthBanner = nil

        // Set up the connection, validate all is well.
        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandler(handshaker))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        XCTAssertNoThrow(try promise.futureResult.wait())
    }

    func testCorrectBannerReceived() throws {
        class ClientHandshakeHandler: ChannelInboundHandler {
            typealias InboundIn = Any

            static let expectedAuthBannerMessage = "This is a demo user auth banner."
            static let expectedAuthBannerLanguageTag = "en"

            var promise: EventLoopPromise<(String, String)>?

            init(promise: EventLoopPromise<(String, String)>) {
                self.promise = promise
            }

            func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
                guard let promise = self.promise else { return }
                self.promise = nil

                if let event = event as? NIOUserAuthBannerEvent {
                    promise.succeed((event.message, event.languageTag))
                } else if event is UserAuthSuccessEvent {
                    promise.fail(HandshakeFailure.missingBanner)
                }
            }

            enum HandshakeFailure: Error {
                case missingBanner
            }
        }

        let promise = self.channel.client.eventLoop.makePromise(of: (String, String).self)
        let handshaker = ClientHandshakeHandler(promise: promise)

        var harness = TestHarness()
        harness.serverAuthBanner = .init(
            message: ClientHandshakeHandler.expectedAuthBannerMessage,
            languageTag: ClientHandshakeHandler.expectedAuthBannerLanguageTag
        )

        // Set up the connection, validate all is well.
        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandler(handshaker))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        var banner = ("", "")
        XCTAssertNoThrow(banner = try promise.futureResult.wait())
        XCTAssertEqual(banner.0, ClientHandshakeHandler.expectedAuthBannerMessage)
        XCTAssertEqual(banner.1, ClientHandshakeHandler.expectedAuthBannerLanguageTag)
    }

    func testHandshakeFailure() throws {
        class ClientHandshakeHandler: ChannelInboundHandler {
            typealias InboundIn = Any

            let promise: EventLoopPromise<Void>

            init(promise: EventLoopPromise<Void>) {
                self.promise = promise
            }

            func errorCaught(context: ChannelHandlerContext, error: Error) {
                self.promise.fail(error)
            }
        }

        enum TestError: Error {
            case bang
        }

        struct BadPasswordDelegate: NIOSSHClientUserAuthenticationDelegate {
            func nextAuthenticationType(
                availableMethods: NIOSSHAvailableUserAuthenticationMethods,
                nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
            ) {
                nextChallengePromise.fail(TestError.bang)
            }
        }

        var harness = TestHarness()
        harness.clientAuthDelegate = BadPasswordDelegate()

        let promise = self.channel.client.eventLoop.makePromise(of: Void.self)
        let handshaker = ClientHandshakeHandler(promise: promise)

        // Set up the connection, validate all is well.
        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandler(handshaker))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        XCTAssertThrowsError(try promise.futureResult.wait()) { error in
            XCTAssertEqual(error as? TestError, TestError.bang)
        }
    }

    /// A server's auth delegate may close the connection inside `requestReceived`. The close runs while the
    /// handler is still processing that request, and the connection ends without touching the state machine
    /// a second time (an overlapping access traps).
    func testAServerDelegateClosingInsideAnAuthRequestEndsTheConnection() throws {
        let serverAuth = CloseInsideRequestServerAuth()
        var harness = TestHarness()
        harness.serverAuthDelegate = serverAuth

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        serverAuth.channel = self.channel.server
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        XCTAssertEqual(serverAuth.requests, 1)
        XCTAssertFalse(self.channel.server.isActive)
    }

    /// When a delegate closes the connection inside an inbound message's processing, the whole teardown
    /// waits until that processing returns: a handler that reaches the connection again from
    /// `channelInactive` (here by opening a channel) does so after it, and its attempt fails.
    func testAHandlerReachingTheConnectionFromChannelInactiveAfterACloseInsideProcessing() throws {
        let serverAuth = CloseInsideRequestServerAuth()
        var harness = TestHarness()
        harness.serverAuthDelegate = serverAuth
        let reopener = CreateChannelOnInactive()

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        serverAuth.channel = self.channel.server
        reopener.handler = self.channel.serverSSHHandler
        XCTAssertNoThrow(try self.channel.server.pipeline.syncOperations.addHandler(reopener))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        XCTAssertEqual(serverAuth.requests, 1)
        XCTAssertFalse(self.channel.server.isActive)
        XCTAssertNotNil(reopener.created)
        XCTAssertThrowsError(try reopener.created?.wait())
    }

    /// A close made while a message's result is handled (here by a global request delegate) ends the
    /// processing too: a request buffered behind it in the same read never reaches the delegate.
    func testAGlobalRequestDelegateClosingLeavesTheRequestsBehindItUnprocessed() throws {
        let delegate = CloseOnTCPForwardingRequest()
        var harness = TestHarness()
        harness.serverGlobalRequestDelegate = delegate

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        delegate.channel = self.channel.server
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // Two requests reach the server in one read.
        let first = self.channel.client.eventLoop.makePromise(of: GlobalRequest.TCPForwardingResponse?.self)
        let second = self.channel.client.eventLoop.makePromise(of: GlobalRequest.TCPForwardingResponse?.self)
        self.channel.clientSSHHandler?.sendTCPForwardingRequest(.listen(host: "localhost", port: 1), promise: first)
        self.channel.clientSSHHandler?.sendTCPForwardingRequest(.listen(host: "localhost", port: 2), promise: second)
        self.channel.run()
        var both = self.channel.client.allocator.buffer(capacity: 0)
        var packets = 0
        while case .byteBuffer(var part)? = try self.channel.client.readOutbound(as: IOData.self) {
            packets += 1
            both.writeBuffer(&part)
        }
        XCTAssertEqual(packets, 2, "each request is its own packet, and both go to the server in one read")
        _ = try? self.channel.server.writeInbound(both)

        XCTAssertEqual(delegate.requests, 1)
        XCTAssertFalse(self.channel.server.isActive)
        XCTAssertNil(
            try self.channel.server.readOutbound(as: IOData.self),
            "the server sends no reply after the close, not even to the request it refused"
        )
        XCTAssertNoThrow(try self.channel.client.close().wait())
        XCTAssertThrowsError(try first.futureResult.wait())
        XCTAssertThrowsError(try second.futureResult.wait())
    }

    /// A close inside processing holds back `channelInactive` until the processing returns, so
    /// `channelUnregistered` waits behind it: the handlers after the SSH handler see the two in order.
    func testTheHandlersBehindSeeInactiveBeforeUnregisteredWhenADelegateCloses() throws {
        let serverAuth = CloseInsideRequestServerAuth()
        var harness = TestHarness()
        harness.serverAuthDelegate = serverAuth
        let recorder = ConnectionEndOrderRecorder()

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        serverAuth.channel = self.channel.server
        XCTAssertNoThrow(try self.channel.server.pipeline.syncOperations.addHandler(recorder))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        XCTAssertEqual(serverAuth.requests, 1)
        XCTAssertFalse(self.channel.server.isActive)
        XCTAssertEqual(recorder.events, ["inactive", "unregistered"])
    }

    /// Drives a TCP forwarding request into a server delegate that closes the connection and then calls
    /// `afterClose` while the request is still being processed.
    private func closeInsideAGlobalRequest(then afterClose: @escaping (NIOSSHHandler) -> Void) throws {
        let delegate = CloseOnTCPForwardingRequest()
        delegate.afterClose = afterClose
        var harness = TestHarness()
        harness.serverGlobalRequestDelegate = delegate

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        delegate.channel = self.channel.server
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        let request = self.channel.client.eventLoop.makePromise(of: GlobalRequest.TCPForwardingResponse?.self)
        self.channel.clientSSHHandler?.sendTCPForwardingRequest(.listen(host: "localhost", port: 1), promise: request)
        XCTAssertNoThrow(try self.channel.interactInMemory())

        XCTAssertEqual(delegate.requests, 1)
        XCTAssertFalse(self.channel.server.isActive)
        XCTAssertNoThrow(try self.channel.client.close().wait())
        XCTAssertThrowsError(try request.futureResult.wait())
    }

    func testCreatingAChannelAfterACloseInsideProcessingFailsAtOnce() throws {
        let created = self.channel.server.eventLoop.makePromise(of: Channel.self)
        try self.closeInsideAGlobalRequest { handler in handler.createChannel(created, nil) }
        XCTAssertThrowsError(try created.futureResult.wait()) { error in
            XCTAssertEqual(error as? ChannelError, .ioOnClosedChannel)
        }
    }

    func testARekeyAfterACloseInsideProcessingFailsAtOnce() throws {
        let rekeyed = self.channel.server.eventLoop.makePromise(of: Void.self)
        try self.closeInsideAGlobalRequest { handler in handler.rekey(promise: rekeyed) }
        XCTAssertThrowsError(try rekeyed.futureResult.wait()) { error in
            XCTAssertEqual(error as? ChannelError, .ioOnClosedChannel)
        }
    }

    func testAGlobalRequestAfterACloseInsideProcessingFailsAtOnce() throws {
        let replied = self.channel.server.eventLoop.makePromise(of: ByteBuffer?.self)
        try self.closeInsideAGlobalRequest { handler in
            handler.sendGlobalRequest(
                name: "test@example.com",
                data: ByteBuffer(),
                wantReply: true,
                promise: replied
            )
        }
        XCTAssertThrowsError(try replied.futureResult.wait()) { error in
            XCTAssertEqual(error as? ChannelError, .ioOnClosedChannel)
        }
        XCTAssertNil(try self.channel.server.readOutbound(as: IOData.self), "the request never goes out")
    }

    /// A packet that throws without ending the connection must not strand what the packets before it in the
    /// same read completed: here a NEWKEYS that ends a rekey, so the rekey promise succeeds and the channel
    /// write buffered in the rekey window goes out.
    func testAThrowAfterTheNewKeysInOneReadStillCompletesTheRekey() throws {
        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        let clientChannel = try self.channel.createNewChannel()
        XCTAssertNoThrow(try self.channel.interactInMemory())
        guard let serverChannel = self.channel.activeServerChannels.first else {
            XCTFail("Server channel not created")
            return
        }
        let accumulator = ChannelDataAccumulator()
        XCTAssertNoThrow(try serverChannel.pipeline.syncOperations.addHandler(accumulator))

        let rekeyed = NIOLoopBoundBox(false, eventLoop: self.channel.client.eventLoop)
        let rekey = self.channel.client.eventLoop.makePromise(of: Void.self)
        rekey.futureResult.whenSuccess { rekeyed.value = true }
        self.channel.clientSSHHandler?.rekey(promise: rekey)

        var payload = clientChannel.allocator.buffer(capacity: 17)
        payload.writeString("rekey-window-data")
        let expected = ByteBuffer(buffer: payload)
        let written = NIOLoopBoundBox(false, eventLoop: self.channel.client.eventLoop)
        let write = self.channel.client.eventLoop.makePromise(of: Void.self)
        write.futureResult.whenSuccess { written.value = true }
        clientChannel.writeAndFlush(SSHChannelData(type: .channel, data: .byteBuffer(payload)), promise: write)

        // The key exchange, one hop at a time: client KEXINIT, server KEXINIT, client ECDH init.
        func pass(from: EmbeddedChannel, to: EmbeddedChannel) throws {
            self.channel.run()
            while let datum = try from.readOutbound(as: IOData.self) {
                try to.writeInbound(datum)
            }
        }
        try pass(from: self.channel.client, to: self.channel.server)
        try pass(from: self.channel.server, to: self.channel.client)
        try pass(from: self.channel.client, to: self.channel.server)
        XCTAssertFalse(rekeyed.value)
        XCTAssertFalse(written.value)

        // The server's ECDH reply and NEWKEYS, then a packet the new keys cannot open, all in one read.
        self.channel.run()
        var read = self.channel.server.allocator.buffer(capacity: 0)
        while case .byteBuffer(var part)? = try self.channel.server.readOutbound(as: IOData.self) {
            read.writeBuffer(&part)
        }
        read.writeBytes([0, 0, 0, 16])
        read.writeRepeatingByte(0, count: 32)
        XCTAssertThrowsError(try self.channel.client.writeInbound(read))
        self.channel.run()

        XCTAssertTrue(self.channel.client.isActive)
        XCTAssertTrue(rekeyed.value, "the NEWKEYS before the throw completed the rekey")
        XCTAssertTrue(written.value, "the write buffered in the rekey window goes out")
        try pass(from: self.channel.client, to: self.channel.server)
        XCTAssertEqual(accumulator.received, expected)
    }

    /// The client's auth delegate may close the connection while it is asked for an offer: the connection
    /// ends without a trap, and the offer it gives after the close never reaches the server.
    func testAClientAuthDelegateClosingWhileAskedForAnOfferSendsNothing() throws {
        let clientAuth = CloseInsideOfferClientAuth()
        let serverAuth = CloseInsideRequestServerAuth()
        var harness = TestHarness()
        harness.clientAuthDelegate = clientAuth
        harness.serverAuthDelegate = serverAuth

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        clientAuth.channel = self.channel.client
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        XCTAssertEqual(clientAuth.asked, 1)
        XCTAssertFalse(self.channel.client.isActive)
        XCTAssertEqual(serverAuth.requests, 0)
    }

    /// The client's host-key delegate may close the connection during the key exchange: the connection ends
    /// without a trap, and no authentication starts.
    func testAHostKeyDelegateClosingDuringTheKeyExchangeEndsTheConnection() throws {
        let hostKeys = CloseInsideHostKeyValidation()
        let serverAuth = CloseInsideRequestServerAuth()
        var harness = TestHarness()
        harness.clientServerAuthDelegate = hostKeys
        harness.serverAuthDelegate = serverAuth

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        hostKeys.channel = self.channel.client
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        XCTAssertEqual(hostKeys.validations, 1)
        XCTAssertFalse(self.channel.client.isActive)
        XCTAssertEqual(serverAuth.requests, 0)
    }

    /// Closing the connection while an external signer is still working cancels its task. A packet that
    /// arrived during the sign stays unprocessed: nothing reaches the pipeline before the connection's end.
    /// (That the late signature is dropped is proven at the state machine, where it can be observed.)
    func testClosingWhileASignIsPendingCancelsTheSignerAndProcessesNothingBuffered() throws {
        let key = NIOSSHPrivateKey(ed25519Key: .init())
        let finished = self.expectation(description: "signer finished")
        let signer = ScriptedSigner(.ignoreCancellationThenSign(key), sessionID: ByteBuffer()) { finished.fulfill() }
        var harness = TestHarness()
        harness.clientAuthDelegate = SignerThenPasswordDelegate(publicKey: key.publicKey, signer: signer)
        harness.serverAuthDelegate = ExpectPublicKeyAuth(key.publicKey)
        let recorder = ConnectionEndRecorder()

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandler(recorder))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // The server's DISCONNECT reaches the client while the sign is pending, so the client buffers it.
        XCTAssertNoThrow(try self.channel.serverSSHHandler!._disconnect())
        XCTAssertNoThrow(try self.channel.interactInMemory())
        XCTAssertEqual(recorder.log, [])

        XCTAssertNoThrow(try self.channel.client.close().wait())
        signer.release()
        self.wait(for: [finished], timeout: 30)
        self.channel.run()

        XCTAssertEqual(recorder.log, ["inactive"])
        XCTAssertEqual(signer.snapshot.calls, 1)
        XCTAssertTrue(signer.snapshot.sawCancellation)
    }

    // MARK: A DISCONNECT buffered behind a pending answer

    /// The client's end of a connection whose public key sign is held, with recorders on its pipeline.
    private struct HeldSignClient {
        var signer: ScriptedSigner
        var finished: XCTestExpectation
        var ends = ConnectionEndRecorder()
        var events = UserEventExpecter()
        var outbound = OutboundEventRecorder()
        var peer = PeerCloseSimulator()

        var remoteDisconnects: [NIOSSHRemoteDisconnect] {
            self.events.userEvents.compactMap { $0 as? NIOSSHRemoteDisconnect }
        }
    }

    /// Connects until the client's sign is held, so the client's inbound processing waits for it.
    private func connectWithAHeldSign() throws -> HeldSignClient {
        let key = NIOSSHPrivateKey(ed25519Key: .init())
        let finished = self.expectation(description: "signer finished")
        let signer = ScriptedSigner(.ignoreCancellationThenSign(key), sessionID: ByteBuffer()) { finished.fulfill() }
        var harness = TestHarness()
        harness.clientAuthDelegate = SignerThenPasswordDelegate(publicKey: key.publicKey, signer: signer)
        harness.serverAuthDelegate = ExpectPublicKeyAuth(key.publicKey)
        let client = HeldSignClient(signer: signer, finished: finished)

        try self.channel.configureWithHarness(harness)
        try self.channel.client.pipeline.syncOperations.addHandlers([client.ends, client.events])
        try self.channel.client.pipeline.syncOperations.addHandler(client.outbound, position: .first)
        try self.channel.client.pipeline.syncOperations.addHandler(client.peer, position: .first)
        try self.channel.activate()
        try self.channel.interactInMemory()
        return client
    }

    /// Lets the held sign finish and checks it saw its cancellation.
    private func releaseHeldSign(_ client: HeldSignClient) {
        client.signer.release()
        self.wait(for: [client.finished], timeout: 30)
        self.channel.run()
        XCTAssertEqual(client.signer.snapshot.calls, 1)
        XCTAssertTrue(client.signer.snapshot.sawCancellation)
    }

    /// The server's DISCONNECT arrives while the client's sign is held, and then the server closes: the reason
    /// and text reach the client before the end, the sign is cancelled, and the client writes nothing.
    func testPeerClosingAfterItsDisconnectWhileASignIsHeldDeliversTheReason() throws {
        let client = try self.connectWithAHeldSign()
        self.channel.serverSSHHandler!.disconnect(reason: 11, description: "going away")
        XCTAssertNoThrow(try self.channel.deliverServerOutbound())
        XCTAssertEqual(client.ends.log, [])

        let mark = client.outbound.log.count
        client.peer.peerClosed()
        XCTAssertEqual(client.ends.log, ["disconnect", "inactive"])
        XCTAssertEqual(client.remoteDisconnects, [NIOSSHRemoteDisconnect(reason: 11, description: "going away")])
        self.releaseHeldSign(client)
        XCTAssertEqual(client.outbound.log[mark...].filter { $0 == "write" }, [])
    }

    /// A USERAUTH_SUCCESS buffered before the DISCONNECT has no effect: the reason arrives, the success does not.
    func testPeerClosingAfterASuccessAndADisconnectDeliversOnlyTheReason() throws {
        let client = try self.connectWithAHeldSign()
        XCTAssertNoThrow(try self.channel.serverSSHHandler!._writeUnchecked(.userAuthSuccess))
        self.channel.serverSSHHandler!.disconnect(reason: 11, description: "going away")
        XCTAssertNoThrow(try self.channel.deliverServerOutbound())
        XCTAssertEqual(client.ends.log, [])

        let mark = client.outbound.log.count
        client.peer.peerClosed()
        XCTAssertEqual(client.ends.log, ["disconnect", "inactive"])
        XCTAssertEqual(client.remoteDisconnects, [NIOSSHRemoteDisconnect(reason: 11, description: "going away")])
        XCTAssertFalse(client.events.userEvents.contains { $0 is UserAuthSuccessEvent })
        self.releaseHeldSign(client)
        XCTAssertEqual(client.outbound.log[mark...].filter { $0 == "write" }, [])
    }

    /// A torn packet is all that is buffered when the peer closes: a plain close.
    func testPeerClosingAfterATornPacketWhileASignIsHeldIsAPlainClose() throws {
        let client = try self.connectWithAHeldSign()
        var torn = self.channel.client.allocator.buffer(capacity: 8)
        torn.writeBytes([0, 0, 0, 64, 1, 2, 3, 4])
        XCTAssertNoThrow(try self.channel.client.writeInbound(torn))
        XCTAssertEqual(client.ends.log, [])

        client.peer.peerClosed()
        XCTAssertEqual(client.ends.log, ["inactive"])
        self.releaseHeldSign(client)
    }

    /// A packet that does not decrypt stops the read: the DISCONNECT behind it has no effect, a plain close.
    func testPeerClosingAfterACorruptPacketAndADisconnectIsAPlainClose() throws {
        let client = try self.connectWithAHeldSign()
        var corrupt = self.channel.client.allocator.buffer(capacity: 36)
        corrupt.writeBytes([0, 0, 0, 16])
        corrupt.writeRepeatingByte(0, count: 32)
        XCTAssertNoThrow(try self.channel.client.writeInbound(corrupt))
        self.channel.serverSSHHandler!.disconnect(reason: 11, description: "going away")
        XCTAssertNoThrow(try self.channel.deliverServerOutbound())
        XCTAssertEqual(client.ends.log, [])

        client.peer.peerClosed()
        XCTAssertEqual(client.ends.log, ["inactive"])
        XCTAssertEqual(client.remoteDisconnects, [])
        self.releaseHeldSign(client)
    }

    /// The peer closes with nothing buffered while the sign is held: a plain close, and the sign is cancelled.
    func testPeerClosingWhileASignIsHeldIsAPlainClose() throws {
        let client = try self.connectWithAHeldSign()
        client.peer.peerClosed()
        XCTAssertEqual(client.ends.log, ["inactive"])
        self.releaseHeldSign(client)
    }

    /// The client's first offer is held (after SERVICE_ACCEPT) when the server's DISCONNECT and close arrive:
    /// the reason reaches the client.
    func testPeerClosingAfterItsDisconnectWhileTheFirstOfferIsHeldDeliversTheReason() throws {
        let clientAuth = HoldingClientAuthDelegate()
        try self.assertBufferedDisconnectReachesTheClient(clientAuth: clientAuth) {
            XCTAssertEqual(clientAuth.heldOffers.count, 1)
        }
        for promise in clientAuth.heldOffers { promise.succeed(nil) }
    }

    /// The client's next offer is held (after USERAUTH_FAILURE) when the server's DISCONNECT and close arrive:
    /// the reason reaches the client.
    func testPeerClosingAfterItsDisconnectWhileTheNextOfferIsHeldDeliversTheReason() throws {
        let clientAuth = HoldingClientAuthDelegate(offers: [
            NIOSSHUserAuthenticationOffer(username: "foo", serviceName: "", offer: .password(.init(password: "bar")))
        ])
        try self.assertBufferedDisconnectReachesTheClient(
            clientAuth: clientAuth,
            serverAuth: DenyAllServerAuthDelegate()
        ) {
            XCTAssertEqual(clientAuth.offers.count, 0)
            XCTAssertEqual(clientAuth.heldOffers.count, 1)
        }
        for promise in clientAuth.heldOffers { promise.succeed(nil) }
    }

    /// The client's keyboard-interactive answer is held when the server's DISCONNECT and close arrive: the
    /// reason reaches the client. The NIO server does not drive keyboard-interactive, so the test writes the
    /// INFO_REQUEST past its checks and keeps the client's request from it.
    func testPeerClosingAfterItsDisconnectWhileAChallengeIsHeldDeliversTheReason() throws {
        let clientAuth = HoldingClientAuthDelegate()
        var harness = TestHarness()
        harness.clientAuthDelegate = clientAuth
        harness.serverAuthDelegate = HoldingServerAuthDelegate()
        let ends = ConnectionEndRecorder()
        let events = UserEventExpecter()
        let outbound = OutboundEventRecorder()
        let peer = PeerCloseSimulator()

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandlers([ends, events]))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandler(outbound, position: .first))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandler(peer, position: .first))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())
        XCTAssertEqual(clientAuth.heldOffers.count, 1)

        // The client's keyboard-interactive request never reaches the server, which would refuse it.
        outbound.failWrites = true
        clientAuth.heldOffers[0].succeed(
            NIOSSHUserAuthenticationOffer(
                username: "foo",
                serviceName: "",
                offer: .keyboardInteractive(.init(submethods: ""))
            )
        )
        self.channel.run()
        let request = SSHMessage.UserAuthInfoRequestMessage(
            name: "",
            instruction: "",
            languageTag: "",
            prompts: [.init(prompt: "Code: ", echo: false)]
        )
        XCTAssertNoThrow(try self.channel.serverSSHHandler!._writeUnchecked(.userAuthInfoRequest(request)))
        XCTAssertNoThrow(try self.channel.deliverServerOutbound())
        XCTAssertEqual(clientAuth.heldChallenges.count, 1)

        self.channel.serverSSHHandler!.disconnect(reason: 11, description: "going away")
        XCTAssertNoThrow(try self.channel.deliverServerOutbound())
        XCTAssertEqual(ends.log, [])

        let mark = outbound.log.count
        peer.peerClosed()
        XCTAssertEqual(ends.log, ["disconnect", "inactive"])
        XCTAssertEqual(
            events.userEvents.compactMap { $0 as? NIOSSHRemoteDisconnect },
            [NIOSSHRemoteDisconnect(reason: 11, description: "going away")]
        )
        XCTAssertEqual(outbound.log[mark...].filter { $0 == "write" }, [])
        for promise in clientAuth.heldChallenges { promise.fail(NIOSSHKeyboardInteractiveUnsupportedError()) }
    }

    /// The server's answer to a login is held by its delegate when the client's DISCONNECT and close arrive:
    /// the reason reaches the server.
    func testPeerClosingAfterItsDisconnectWhileTheServerHoldsARequestDeliversTheReason() throws {
        let holding = HoldingServerAuthDelegate()
        var harness = TestHarness()
        harness.serverAuthDelegate = holding
        let ends = ConnectionEndRecorder()
        let events = UserEventExpecter()
        let outbound = OutboundEventRecorder()
        let peer = PeerCloseSimulator()

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.server.pipeline.syncOperations.addHandlers([ends, events]))
        XCTAssertNoThrow(try self.channel.server.pipeline.syncOperations.addHandler(outbound, position: .first))
        XCTAssertNoThrow(try self.channel.server.pipeline.syncOperations.addHandler(peer, position: .first))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())
        XCTAssertEqual(holding.held.count, 1)

        self.channel.clientSSHHandler!.disconnect(reason: 11, description: "going away")
        XCTAssertNoThrow(try self.channel.deliverClientOutbound())
        XCTAssertEqual(ends.log, [])

        let mark = outbound.log.count
        peer.peerClosed()
        XCTAssertEqual(ends.log, ["disconnect", "inactive"])
        XCTAssertEqual(
            events.userEvents.compactMap { $0 as? NIOSSHRemoteDisconnect },
            [NIOSSHRemoteDisconnect(reason: 11, description: "going away")]
        )
        XCTAssertEqual(outbound.log[mark...].filter { $0 == "write" }, [])
        for promise in holding.held { promise.succeed(.success) }
    }

    /// The client's host key check is held when the server's DISCONNECT and close arrive. The server sent its
    /// NEWKEYS with its key exchange reply, so the DISCONNECT is under keys the client has not taken: the read
    /// stops at NEWKEYS and the end is a plain close.
    func testPeerClosingWhileTheHostKeyCheckIsHeldStopsAtNewKeys() throws {
        let hostKeys = HoldingHostKeyDelegate()
        var harness = TestHarness()
        harness.clientServerAuthDelegate = hostKeys
        let ends = ConnectionEndRecorder()
        let serverOutbound = OutboundEventRecorder()
        let peer = PeerCloseSimulator()

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandler(ends))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandler(peer, position: .first))
        XCTAssertNoThrow(try self.channel.server.pipeline.syncOperations.addHandler(serverOutbound, position: .first))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())
        XCTAssertEqual(hostKeys.held.count, 1)

        let serverMark = serverOutbound.log.count
        self.channel.serverSSHHandler!.disconnect(reason: 11, description: "going away")
        XCTAssertEqual(Array(serverOutbound.log[serverMark...]), ["write", "flush", "close"])
        XCTAssertNoThrow(try self.channel.deliverServerOutbound())
        XCTAssertEqual(ends.log, [])

        peer.peerClosed()
        XCTAssertEqual(ends.log, ["inactive"])
        for promise in hostKeys.held { promise.fail(ChannelError.eof) }
    }

    /// The client's host key check is held, the server's NEWKEYS is held back, and the server's DISCONNECT
    /// comes before it, so it is still in the clear: the read takes it, and the reason reaches the client
    /// before the end, with no write.
    func testPeerClosingAfterItsDisconnectBeforeNewKeysWhileTheHostKeyCheckIsHeldDeliversTheReason() throws {
        let hostKeys = HoldingHostKeyDelegate()
        var harness = TestHarness()
        harness.clientServerAuthDelegate = hostKeys
        let ends = ConnectionEndRecorder()
        let events = UserEventExpecter()
        let outbound = OutboundEventRecorder()
        let peer = PeerCloseSimulator()

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandlers([ends, events]))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandler(outbound, position: .first))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandler(peer, position: .first))
        XCTAssertNoThrow(try self.channel.activate())
        var heldBack = 0
        XCTAssertNoThrow(try self.interactInMemoryHoldingBackTheServersNewKeys(&heldBack))
        XCTAssertEqual(heldBack, 1)
        XCTAssertEqual(hostKeys.held.count, 1)

        var serializer = SSHPacketSerializer()
        var version = self.channel.server.allocator.buffer(capacity: 32)
        XCTAssertNoThrow(try serializer.serialize(message: .version("SSH-2.0-OpenSSH_TEST"), to: &version))
        var disconnect = self.channel.server.allocator.buffer(capacity: 64)
        XCTAssertNoThrow(
            try serializer.serialize(
                message: .disconnect(.init(reason: 11, description: "going away", tag: "")),
                to: &disconnect
            )
        )
        XCTAssertNoThrow(try self.channel.client.writeInbound(disconnect))
        XCTAssertEqual(ends.log, [])

        let mark = outbound.log.count
        peer.peerClosed()
        XCTAssertEqual(ends.log, ["disconnect", "inactive"])
        XCTAssertEqual(
            events.userEvents.compactMap { $0 as? NIOSSHRemoteDisconnect },
            [NIOSSHRemoteDisconnect(reason: 11, description: "going away")]
        )
        XCTAssertEqual(outbound.log[mark...].filter { $0 == "write" }, [])
        for promise in hostKeys.held { promise.fail(ChannelError.eof) }
    }

    /// `interactInMemory`, except that every SSH_MSG_NEWKEYS packet the server writes is dropped and counted.
    /// Only the first key exchange runs, so every server packet is in the clear and the version line is a frame
    /// of its own.
    private func interactInMemoryHoldingBackTheServersNewKeys(_ heldBack: inout Int) throws {
        var workToDo = true
        while workToDo {
            workToDo = false
            self.channel.run()
            if let frame = try self.channel.client.readOutbound(as: IOData.self) {
                try self.channel.server.writeInbound(frame)
                workToDo = true
            }
            if let frame = try self.channel.server.readOutbound(as: IOData.self) {
                try self.channel.client.writeInbound(Self.droppingNewKeys(frame, count: &heldBack))
                workToDo = true
            }
        }
    }

    private static func droppingNewKeys(_ frame: IOData, count: inout Int) -> IOData {
        guard case .byteBuffer(var buffer) = frame, buffer.getInteger(at: buffer.readerIndex, as: UInt8.self) == 0
        else { return frame }
        var kept = ByteBuffer()
        while let length = buffer.getInteger(at: buffer.readerIndex, as: UInt32.self),
            var packet = buffer.readSlice(length: 4 + Int(length))
        {
            if packet.getInteger(at: packet.readerIndex + 5, as: UInt8.self) == SSHMessage.NewKeysMessage.id {
                count += 1
            } else {
                kept.writeBuffer(&packet)
            }
        }
        kept.writeBuffer(&buffer)
        return .byteBuffer(kept)
    }

    /// Connects with `clientAuth` until it holds an answer (`held` checks which), then the server sends its
    /// DISCONNECT and closes: the reason reaches the client before the end, and the client writes nothing.
    private func assertBufferedDisconnectReachesTheClient(
        clientAuth: HoldingClientAuthDelegate,
        serverAuth: NIOSSHServerUserAuthenticationDelegate? = nil,
        onRemoteDisconnect: ((ChannelHandlerContext) -> Void)? = nil,
        held: () -> Void
    ) throws {
        var harness = TestHarness()
        harness.clientAuthDelegate = clientAuth
        if let serverAuth { harness.serverAuthDelegate = serverAuth }
        let ends = ConnectionEndRecorder()
        ends.onRemoteDisconnect = onRemoteDisconnect
        let events = UserEventExpecter()
        let outbound = OutboundEventRecorder()
        let peer = PeerCloseSimulator()

        try self.channel.configureWithHarness(harness)
        try self.channel.client.pipeline.syncOperations.addHandlers([ends, events])
        try self.channel.client.pipeline.syncOperations.addHandler(outbound, position: .first)
        try self.channel.client.pipeline.syncOperations.addHandler(peer, position: .first)
        try self.channel.activate()
        try self.channel.interactInMemory()
        held()

        self.channel.serverSSHHandler!.disconnect(reason: 11, description: "going away")
        try self.channel.deliverServerOutbound()
        XCTAssertEqual(ends.log, [])

        let mark = outbound.log.count
        peer.peerClosed()
        XCTAssertEqual(ends.log, ["disconnect", "inactive"])
        XCTAssertEqual(
            events.userEvents.compactMap { $0 as? NIOSSHRemoteDisconnect },
            [NIOSSHRemoteDisconnect(reason: 11, description: "going away")]
        )
        XCTAssertEqual(outbound.log[mark...].filter { $0 == "write" }, [])
        XCTAssertFalse(self.channel.client.isActive)
    }

    /// A handler after the NIOSSHHandler closes the channel when it hears the buffered DISCONNECT, which fires
    /// from inside channelInactive: one event, one end, no write.
    func testClosingWhenTheBufferedDisconnectArrivesEndsOnce() throws {
        let clientAuth = HoldingClientAuthDelegate()
        try self.assertBufferedDisconnectReachesTheClient(
            clientAuth: clientAuth,
            onRemoteDisconnect: { context in context.close(promise: nil) },
            held: { XCTAssertEqual(clientAuth.heldOffers.count, 1) }
        )
        for promise in clientAuth.heldOffers { promise.succeed(nil) }
    }

    /// A handler after the NIOSSHHandler calls disconnect() when it hears the buffered DISCONNECT, which fires
    /// from inside channelInactive: one event, one end, no write.
    func testDisconnectingWhenTheBufferedDisconnectArrivesEndsOnce() throws {
        let clientAuth = HoldingClientAuthDelegate()
        try self.assertBufferedDisconnectReachesTheClient(
            clientAuth: clientAuth,
            onRemoteDisconnect: { _ in self.channel.clientSSHHandler!.disconnect(reason: 11, description: "too late") },
            held: { XCTAssertEqual(clientAuth.heldOffers.count, 1) }
        )
        for promise in clientAuth.heldOffers { promise.succeed(nil) }
    }

    /// A DISCONNECT from the server reaches the client's pipeline with its reason code and text before
    /// the connection closes.
    func testRemoteDisconnectEventCarriesReasonAndText() throws {
        var harness = TestHarness()
        harness.serverAuthDelegate = DenyAllServerAuthDelegate()
        harness.serverMaxAuthAttempts = 1
        let recorder = UserEventExpecter()

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandler(recorder))
        XCTAssertNoThrow(try self.channel.activate())
        _ = try? self.channel.interactInMemory()

        let disconnects = recorder.userEvents.compactMap { $0 as? NIOSSHRemoteDisconnect }
        XCTAssertEqual(
            disconnects,
            [NIOSSHRemoteDisconnect(reason: 11, description: "Too many authentication failures")]
        )
        XCTAssertFalse(self.channel.client.isActive)
    }

    // MARK: Sending DISCONNECT

    /// The server's DISCONNECT goes out while the client's login is unanswered: the client hears the reason
    /// and text, and the server closes after the write is flushed.
    func testDisconnectDuringUserAuthenticationReachesThePeer() throws {
        var harness = TestHarness()
        let holding = HoldingServerAuthDelegate()
        harness.serverAuthDelegate = holding
        let events = UserEventExpecter()
        let outbound = OutboundEventRecorder()

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandler(events))
        XCTAssertNoThrow(try self.channel.server.pipeline.syncOperations.addHandler(outbound, position: .first))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())
        XCTAssertEqual(holding.held.count, 1)

        let mark = outbound.log.count
        self.channel.serverSSHHandler!.disconnect(reason: 11, description: "going away")
        XCTAssertEqual(Array(outbound.log[mark...]), ["write", "flush", "close"])
        XCTAssertFalse(self.channel.server.isActive)
        _ = try? self.channel.interactInMemory()

        let disconnects = events.userEvents.compactMap { $0 as? NIOSSHRemoteDisconnect }
        XCTAssertEqual(disconnects, [NIOSSHRemoteDisconnect(reason: 11, description: "going away")])
        XCTAssertFalse(self.channel.client.isActive)
        for promise in holding.held { promise.succeed(.failure) }
    }

    /// After user authentication the client sends DISCONNECT; nothing is written after it, not the child
    /// channel's data and not a new channel's open, and the server hears the reason and text.
    func testDisconnectAfterAuthenticationIsTheLastWrite() throws {
        let events = UserEventExpecter()
        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))
        XCTAssertNoThrow(try self.channel.server.pipeline.syncOperations.addHandler(events))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())
        let child = try self.channel.createNewChannel()
        XCTAssertNoThrow(try self.channel.interactInMemory())

        self.channel.clientSSHHandler!.disconnect(reason: 11, description: "done")
        let childWrite = child.writeAndFlush(
            SSHChannelData(type: .channel, data: .byteBuffer(ByteBuffer(string: "x")))
        )
        let created = self.channel.client.eventLoop.makePromise(of: Channel.self)
        self.channel.clientSSHHandler!.createChannel(created) { channel, _ in
            channel.eventLoop.makeSucceededFuture(())
        }
        self.channel.run()
        XCTAssertThrowsError(try childWrite.wait())
        XCTAssertThrowsError(try created.futureResult.wait())

        let frame = try self.channel.client.readOutbound(as: IOData.self)
        XCTAssertNotNil(frame)
        XCTAssertNil(try self.channel.client.readOutbound(as: IOData.self))
        if let frame { _ = try? self.channel.server.writeInbound(frame) }
        self.channel.run()

        let disconnects = events.userEvents.compactMap { $0 as? NIOSSHRemoteDisconnect }
        XCTAssertEqual(disconnects, [NIOSSHRemoteDisconnect(reason: 11, description: "done")])
        XCTAssertFalse(self.channel.client.isActive)
        XCTAssertFalse(self.channel.server.isActive)
    }

    /// A second call, and a call on the closed connection, write nothing and close nothing more.
    func testSecondDisconnectAndDisconnectAfterCloseDoNothing() throws {
        let outbound = OutboundEventRecorder()
        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandler(outbound, position: .first))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())
        let handler = self.channel.clientSSHHandler!

        let mark = outbound.log.count
        handler.disconnect(reason: 11, description: "first")
        handler.disconnect(reason: 2, description: "second")
        self.channel.run()
        XCTAssertFalse(self.channel.client.isActive)
        handler.disconnect(reason: 2, description: "after close")
        self.channel.run()
        XCTAssertEqual(Array(outbound.log[mark...]), ["write", "flush", "close"])
        _ = try? self.channel.interactInMemory()
    }

    /// Before the first key exchange is done no DISCONNECT is written: the channel closes at once.
    func testDisconnectBeforeFirstKeyExchangeClosesWithoutWriting() throws {
        let outbound = OutboundEventRecorder()
        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandler(outbound, position: .first))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNotNil(try self.channel.client.readOutbound(as: IOData.self))  // the version line

        let mark = outbound.log.count
        self.channel.clientSSHHandler!.disconnect(reason: 11, description: "too early")
        self.channel.run()
        XCTAssertEqual(Array(outbound.log[mark...]), ["close"])
        XCTAssertNil(try self.channel.client.readOutbound(as: IOData.self))
        XCTAssertFalse(self.channel.client.isActive)
        _ = try self.channel.server.readOutbound(as: IOData.self)  // the server's version line, never read
    }

    /// A long description is cut at a scalar boundary to the bound, so the peer reads valid UTF-8.
    func testDisconnectDescriptionIsBoundedAtAScalarBoundary() throws {
        let events = UserEventExpecter()
        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))
        XCTAssertNoThrow(try self.channel.server.pipeline.syncOperations.addHandler(events))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        // 600 two-byte scalars: 1200 bytes, cut to 1022 so no scalar is split at the 1023-byte bound.
        self.channel.clientSSHHandler!.disconnect(reason: 11, description: String(repeating: "\u{E9}", count: 600))
        _ = try? self.channel.interactInMemory()

        let disconnects = events.userEvents.compactMap { $0 as? NIOSSHRemoteDisconnect }
        XCTAssertEqual(disconnects.map(\.description), [String(repeating: "\u{E9}", count: 511)])
        XCTAssertEqual(NIOSSHHandler.maximumDisconnectDescriptionLength, 1023)
    }

    /// A server's auth delegate may send DISCONNECT inside `requestReceived`, the natural place to end a
    /// connection on policy. It does not trap, the client hears the reason, and the DISCONNECT is the only
    /// write after the call: the auth answer the delegate gives after it is never sent.
    func testAServerAuthDelegateDisconnectingInsideARequestSendsOnlyTheDisconnect() throws {
        let serverAuth = CloseInsideRequestServerAuth()
        var harness = TestHarness()
        harness.serverAuthDelegate = serverAuth
        let events = UserEventExpecter()
        let outbound = OutboundEventRecorder()

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandler(events))
        XCTAssertNoThrow(try self.channel.server.pipeline.syncOperations.addHandler(outbound, position: .first))
        let handler = self.channel.serverSSHHandler!
        var mark: Int?
        serverAuth.endInstead = {
            mark = outbound.log.count
            handler.disconnect(reason: 11, description: "policy")
        }
        XCTAssertNoThrow(try self.channel.activate())
        _ = try? self.channel.interactInMemory()

        XCTAssertEqual(serverAuth.requests, 1)
        XCTAssertEqual(mark.map { Array(outbound.log[$0...]) }, ["write", "flush", "close"])
        XCTAssertFalse(self.channel.server.isActive)
        let disconnects = events.userEvents.compactMap { $0 as? NIOSSHRemoteDisconnect }
        XCTAssertEqual(disconnects, [NIOSSHRemoteDisconnect(reason: 11, description: "policy")])
        XCTAssertFalse(self.channel.client.isActive)
    }

    /// The client's auth delegate may send DISCONNECT while it is asked for an offer: no trap, the server
    /// hears the reason, and the offer the delegate gives after it never goes out.
    func testAClientAuthDelegateDisconnectingWhileAskedForAnOfferSendsOnlyTheDisconnect() throws {
        let clientAuth = CloseInsideOfferClientAuth()
        let serverAuth = CloseInsideRequestServerAuth()
        var harness = TestHarness()
        harness.clientAuthDelegate = clientAuth
        harness.serverAuthDelegate = serverAuth
        let events = UserEventExpecter()
        let outbound = OutboundEventRecorder()

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.server.pipeline.syncOperations.addHandler(events))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandler(outbound, position: .first))
        let handler = self.channel.clientSSHHandler!
        var mark: Int?
        clientAuth.endInstead = {
            mark = outbound.log.count
            handler.disconnect(reason: 11, description: "no offer")
        }
        XCTAssertNoThrow(try self.channel.activate())
        _ = try? self.channel.interactInMemory()

        XCTAssertEqual(clientAuth.asked, 1)
        XCTAssertEqual(mark.map { Array(outbound.log[$0...]) }, ["write", "flush", "close"])
        XCTAssertFalse(self.channel.client.isActive)
        XCTAssertEqual(serverAuth.requests, 0)
        let disconnects = events.userEvents.compactMap { $0 as? NIOSSHRemoteDisconnect }
        XCTAssertEqual(disconnects, [NIOSSHRemoteDisconnect(reason: 11, description: "no offer")])
    }

    /// The client's host-key delegate may call disconnect during the first key exchange: no trap, and since
    /// this side has not sent its NEWKEYS, nothing is written and the channel closes; no authentication starts.
    func testAHostKeyDelegateDisconnectingDuringTheKeyExchangeClosesWithoutWriting() throws {
        let hostKeys = CloseInsideHostKeyValidation()
        let serverAuth = CloseInsideRequestServerAuth()
        var harness = TestHarness()
        harness.clientServerAuthDelegate = hostKeys
        harness.serverAuthDelegate = serverAuth
        let outbound = OutboundEventRecorder()

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandler(outbound, position: .first))
        let handler = self.channel.clientSSHHandler!
        var mark: Int?
        hostKeys.endInstead = {
            mark = outbound.log.count
            handler.disconnect(reason: 11, description: "unknown host")
        }
        XCTAssertNoThrow(try self.channel.activate())
        _ = try? self.channel.interactInMemory()

        XCTAssertEqual(hostKeys.validations, 1)
        XCTAssertEqual(mark.map { Array(outbound.log[$0...]) }, ["close"])
        XCTAssertFalse(self.channel.client.isActive)
        XCTAssertEqual(serverAuth.requests, 0)
    }

    /// A DISCONNECT sent between the two KEXINITs of a rekey goes out under the keys in use; the peer reads
    /// its reason and text.
    func testDisconnectBetweenTheKexInitsOfARekeyReachesThePeer() throws {
        let events = UserEventExpecter()
        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))
        XCTAssertNoThrow(try self.channel.server.pipeline.syncOperations.addHandler(events))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        XCTAssertNoThrow(try self.channel.clientSSHHandler!._rekey())  // the client's KEXINIT, not yet read
        self.channel.clientSSHHandler!.disconnect(reason: 11, description: "mid kexinit")
        _ = try? self.channel.interactInMemory()

        let disconnects = events.userEvents.compactMap { $0 as? NIOSSHRemoteDisconnect }
        XCTAssertEqual(disconnects, [NIOSSHRemoteDisconnect(reason: 11, description: "mid kexinit")])
        XCTAssertFalse(self.channel.client.isActive)
        XCTAssertFalse(self.channel.server.isActive)
    }

    /// A DISCONNECT the server sends after its NEWKEYS of a rekey, before the client's NEWKEYS, goes out under
    /// the new keys; the client reads its reason and text.
    func testDisconnectBetweenTheNewKeysOfARekeyReachesThePeer() throws {
        let events = UserEventExpecter()
        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandler(events))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        XCTAssertNoThrow(try self.channel.clientSSHHandler!._rekey())
        XCTAssertNoThrow(try self.channel.deliverClientOutbound())  // client KEXINIT; the server answers its own
        XCTAssertNoThrow(try self.channel.deliverServerOutbound())  // server KEXINIT; the client sends its key share
        XCTAssertNoThrow(try self.channel.deliverClientOutbound())  // the server answers and sends its NEWKEYS
        self.channel.run()
        self.channel.serverSSHHandler!.disconnect(reason: 11, description: "mid newkeys")
        _ = try? self.channel.interactInMemory()

        let disconnects = events.userEvents.compactMap { $0 as? NIOSSHRemoteDisconnect }
        XCTAssertEqual(disconnects, [NIOSSHRemoteDisconnect(reason: 11, description: "mid newkeys")])
        XCTAssertFalse(self.channel.client.isActive)
        XCTAssertFalse(self.channel.server.isActive)
    }

    /// A global request still waiting for its answer fails when the connection ends with a DISCONNECT.
    func testDisconnectFailsAPendingGlobalRequest() throws {
        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        let err = NIOLoopBoundBox<Error?>(nil, eventLoop: self.channel.client.eventLoop)
        let promise = self.channel.client.eventLoop.makePromise(of: GlobalRequest.TCPForwardingResponse?.self)
        promise.futureResult.whenFailure { error in err.value = error }
        self.channel.clientSSHHandler!.sendTCPForwardingRequest(
            .listen(host: "localhost", port: 1234),
            promise: promise
        )
        XCTAssertNil(err.value)

        self.channel.clientSSHHandler!.disconnect(reason: 11, description: "done")
        _ = try? self.channel.interactInMemory()
        XCTAssertEqual(err.value as? ChannelError, .eof)
        XCTAssertFalse(self.channel.client.isActive)
    }

    /// A DISCONNECT whose write fails still closes the connection, and the write's error is not fired.
    func testDisconnectWhoseWriteFailsStillCloses() throws {
        let outbound = OutboundEventRecorder()
        let ends = ConnectionEndRecorder()
        XCTAssertNoThrow(try self.channel.configureWithHarness(TestHarness()))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandler(outbound, position: .first))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandler(ends))
        XCTAssertNoThrow(try self.channel.activate())
        XCTAssertNoThrow(try self.channel.interactInMemory())

        let mark = outbound.log.count
        outbound.failWrites = true
        self.channel.clientSSHHandler!.disconnect(reason: 11, description: "lost")
        self.channel.run()
        XCTAssertEqual(Array(outbound.log[mark...]), ["write", "flush", "close"])
        XCTAssertFalse(self.channel.client.isActive)
        XCTAssertEqual(ends.log, ["inactive"])
        _ = try? self.channel.interactInMemory()
    }

    /// A call made when the peer's DISCONNECT arrives writes nothing: a DISCONNECT already went the other way.
    func testDisconnectAfterThePeersDisconnectDoesNothing() throws {
        var harness = TestHarness()
        harness.serverAuthDelegate = DenyAllServerAuthDelegate()
        harness.serverMaxAuthAttempts = 1
        let outbound = OutboundEventRecorder()
        let ends = ConnectionEndRecorder()

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandler(outbound, position: .first))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandler(ends))
        let handler = self.channel.clientSSHHandler!
        var mark: Int?
        ends.onRemoteDisconnect = { _ in
            mark = outbound.log.count
            handler.disconnect(reason: 11, description: "too late")
        }
        XCTAssertNoThrow(try self.channel.activate())
        _ = try? self.channel.interactInMemory()

        XCTAssertNotNil(mark)
        XCTAssertEqual(mark.map { Array(outbound.log[$0...]).filter { $0 == "write" } }, [])
        XCTAssertEqual(ends.log, ["disconnect", "inactive"])
        XCTAssertFalse(self.channel.client.isActive)
    }

    /// After this side wrote its own DISCONNECT (the server's MaxAuthTries road, which does not close), a
    /// call writes no second DISCONNECT and closes the channel.
    func testDisconnectAfterOwnDisconnectClosesWithoutASecondOne() throws {
        var harness = TestHarness()
        harness.serverAuthDelegate = DenyAllServerAuthDelegate()
        harness.serverMaxAuthAttempts = 1
        let events = UserEventExpecter()
        let outbound = OutboundEventRecorder()

        XCTAssertNoThrow(try self.channel.configureWithHarness(harness))
        XCTAssertNoThrow(try self.channel.client.pipeline.syncOperations.addHandler(events))
        XCTAssertNoThrow(try self.channel.server.pipeline.syncOperations.addHandler(outbound, position: .first))
        XCTAssertNoThrow(try self.channel.activate())
        _ = try? self.channel.interactInMemory()
        let disconnects = events.userEvents.compactMap { $0 as? NIOSSHRemoteDisconnect }
        XCTAssertEqual(
            disconnects,
            [NIOSSHRemoteDisconnect(reason: 11, description: "Too many authentication failures")]
        )
        XCTAssertTrue(self.channel.server.isActive)

        let mark = outbound.log.count
        self.channel.serverSSHHandler!.disconnect(reason: 11, description: "again")
        XCTAssertEqual(Array(outbound.log[mark...]), ["close"])
        XCTAssertFalse(self.channel.server.isActive)
    }
}
