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

import NIOCore

/// A `ChannelDuplexHandler` that implements the SSH protocol.
///
/// SSH is a protocol originally designed to negotiate a secure transportation channel over
/// which a login shell can be run. This allows users to remotely log in to machines and
/// administrate them over the network securely.
///
/// However, in addition to the ability to open a remote shell, SSH supports a number of
/// other usage models, including port forwarding. It is also able to construct somewhat
/// arbitrary secure multiplexed channels.
public final class NIOSSHHandler {
    internal var channel: Channel? {
        self.context.map { $0.channel }
    }

    /// The state machine that drives the connection.
    private var stateMachine: SSHConnectionStateMachine

    /// A buffer used to provide scratch space for writing data to the network.
    ///
    /// This is an IUO because it should never be nil, but it is only initialized once the
    /// handler is added to a channel.
    private var outboundFrameBuffer: ByteBuffer

    /// Whether there's a pending unflushed write.
    private var pendingWrite: Bool

    private var context: ChannelHandlerContext?

    // Must be optional as we need to pass it a reference to self.
    private var multiplexer: SSHChannelMultiplexer?

    // Whether we're expecting a channelReadComplete.
    private var expectingChannelReadComplete: Bool = false

    // A buffer of pending channel initializations. A channel initialization is pending if
    // we're attempting to initialize a channel before user auth is complete.
    private var pendingChannelInitializations:
        CircularBuffer<
            (
                promise: EventLoopPromise<Channel>?, channelType: SSHChannelType,
                initializer: SSHChildChannel.Initializer?
            )
        >

    // A buffer of pending global requests. A global request is pending if we tried to send it before user auth completed.
    private var pendingGlobalRequests: CircularBuffer<(SSHMessage.GlobalRequestMessage, PendingGlobalRequestResponse?)>

    private var pendingGlobalRequestResponses: CircularBuffer<PendingGlobalRequestResponse?>

    /// Drives automatic client-initiated rekeying when a `RekeyLimit` is configured.
    /// `nil` (the default) means no automatic rekey.
    private var rekeyController: RekeyController?

    /// Promises awaiting *completion* of a manual `rekey()`. RFC 4253 §7.1
    /// forbids sending channel data between a peer's KEXINIT and its NEWKEYS,
    /// so the public `rekey()` resolves only once the connection is rekeyable
    /// again — letting callers wait out the window before writing. Accessed
    /// only on the channel's event loop.
    private var pendingRekeyCompletions: [EventLoopPromise<Void>] = []

    /// True while an asynchronous key-exchange or user-auth computation (a
    /// `possibleFutureMessage`) is outstanding. Inbound processing is paused
    /// while set so the next buffered message — e.g. a rekeying peer's NEWKEYS,
    /// which servers send back-to-back with KEX_ECDH_REPLY — is not consumed
    /// before we have emitted our own response. Accessed only on the event loop.
    private var keyExchangeFutureInFlight = false

    /// Set when the connection ends: when a full close passes this handler, or at `channelInactive`, whichever
    /// comes first. An asynchronous result that settles after that (a cancelled sign) does nothing, the packets
    /// buffered behind it are never processed, and `createChannel`, `rekey` and the global-request calls fail at
    /// once with `ChannelError.ioOnClosedChannel` without touching the state machine.
    private var connectionEnded = false

    /// True while the state machine processes one inbound message. A delegate it calls (a server's
    /// `requestReceived`, a client's auth or host-key delegate) may close the channel on the spot, and
    /// `channelInactive` then runs inside that access. Nothing may reach the state machine there, and the
    /// teardown runs user code (promises, child channels, the next handlers) that can, so the whole teardown
    /// waits until that processing returns (`teardownAfterProcessing`), and `channelUnregistered` waits behind
    /// it. A delegate, or a callback of the close it made, that calls `createChannel`, `rekey` or a global request
    /// after the close gets the closed-channel error at once. Calling those APIs from inside a delegate call on a
    /// connection that goes on is not supported: the state machine is being changed there.
    private var processingInboundMessage = false

    /// The DISCONNECT a delegate asked for while an inbound message was processed, sent when it returns.
    private var deferredDisconnect: SSHMessage.DisconnectMessage?

    /// Set when `channelInactive` arrived while an inbound message was being processed: the inbound pump runs
    /// the teardown once that processing returns.
    private var teardownAfterProcessing = false

    /// Set when `channelUnregistered` arrived while the teardown waited for processing to return: it is forwarded
    /// after the teardown, so the next handlers hear inactive, then unregistered.
    private var unregisteredAfterTeardown = false

    /// Connection-layer messages from child channels (channel data, EOF, window
    /// adjust, …) that arrived while a rekey was in flight. RFC 4253 §7.1 forbids
    /// sending anything but transport/KEX messages between a KEXINIT and the
    /// matching NEWKEYS, so rather than failing these writes — which would break
    /// any transfer large enough to cross the peer's RekeyLimit (~1 GB for
    /// OpenSSH) — we hold them here, in order, with their write promises, and
    /// replay them once the connection can send channel data again. Bounded by
    /// the child channels' flow-control windows. Accessed only on the event loop.
    private var bufferedOutboundChannelMessages: CircularBuffer<(SSHMessage, EventLoopPromise<Void>?)> =
        CircularBuffer(initialCapacity: 8)

    /// Test-only observable: the number of client-initiated rekeys this handler has
    /// begun (via `initiateRekey`). Used by the hermetic rekey-trigger tests to assert
    /// that a threshold actually fired without sniffing the encrypted KEX_INIT.
    internal private(set) var rekeyInitiationCount: Int = 0

    /// Construct a new ``NIOSSHHandler``.
    ///
    /// - parameters:
    ///     - role: The role of this channel in the connection, client or server.
    ///     - allocator: An allocator for `ByteBuffer`s
    ///     - inboundChildChannelInitializer: A callback that will be invoked whenever the remote peer attempts to construct a new SSH channel in a connection.
    public init(
        role: SSHConnectionRole,
        allocator: ByteBufferAllocator,
        inboundChildChannelInitializer: ((Channel, SSHChannelType) -> EventLoopFuture<Void>)?
    ) {
        self.stateMachine = SSHConnectionStateMachine(role: role, protectionSchemes: role.transportProtectionSchemes)
        self.pendingWrite = false
        self.outboundFrameBuffer = allocator.buffer(capacity: 1024)
        self.pendingChannelInitializations = CircularBuffer(initialCapacity: 4)
        self.pendingGlobalRequests = CircularBuffer(initialCapacity: 4)
        self.pendingGlobalRequestResponses = CircularBuffer(initialCapacity: 4)
        self.multiplexer = SSHChannelMultiplexer(
            delegate: self,
            allocator: allocator,
            childChannelInitializer: inboundChildChannelInitializer,
            maximumPacketSize: role.maximumPacketSize
        )
        if let limit = role.rekeyLimit {
            self.rekeyController = RekeyController(limit: limit)
        }
    }
}

@available(*, unavailable)
extension NIOSSHHandler: Sendable {}

extension NIOSSHHandler {
    enum PendingGlobalRequestResponse {
        case tcpForwarding(EventLoopPromise<GlobalRequest.TCPForwardingResponse?>)
        case unknown(EventLoopPromise<ByteBuffer?>)

        func succeed(_ result: SSHMessage.RequestSuccessMessage?) {
            switch self {
            case .tcpForwarding(let promise):
                promise.succeed(result.map(GlobalRequest.TCPForwardingResponse.init))
            case .unknown(let promise):
                promise.succeed(result?.buffer)
            }
        }

        func fail(_ error: Error) {
            switch self {
            case .tcpForwarding(let promise):
                promise.fail(error)
            case .unknown(let promise):
                promise.fail(error)
            }
        }
    }
}

extension NIOSSHHandler: ChannelDuplexHandler {
    public typealias InboundIn = ByteBuffer
    public typealias OutboundOut = ByteBuffer
    public typealias InboundOut = Never  // Temporary
    public typealias OutboundIn = Never  // Temporary

    public func handlerAdded(context: ChannelHandlerContext) {
        self.context = context
        if context.channel.isActive {
            self.initialize(context: context)
        }
    }

    public func handlerRemoved(context: ChannelHandlerContext) {
        self.context = nil

        self.rekeyController?.scheduled?.cancel()
        self.rekeyController?.scheduled = nil
        self.failPendingRekeyCompletions(ChannelError.eof)
        self.failBufferedOutboundChannelMessages(ChannelError.eof)

        // We don't actually need to nil out the multiplexer here (it will nil its reference to us)
        // but we _can_, and it doesn't hurt.
        self.multiplexer?.parentHandlerRemoved()
        self.multiplexer = nil

        self.dropAllPendingGlobalRequests(ChannelError.eof)
        self.dropUnsatisfiedGlobalRequests(ChannelError.eof)
        while let next = self.pendingChannelInitializations.popFirst() {
            next.promise?.fail(ChannelError.eof)
        }
    }

    public func channelActive(context: ChannelHandlerContext) {
        self.initialize(context: context)
    }

    private func initialize(context: ChannelHandlerContext) {
        // The connection is active, let's go yo. We have to flush here.
        if let message = self.stateMachine.start() {
            do {
                try self.writeMessage(message, context: context)
                self.pendingWrite = false
                context.flush()
                context.fireChannelActive()
            } catch {
                context.fireErrorCaught(error)
            }
        }
    }

    public func channelInactive(context: ChannelHandlerContext) {
        // The peer closed (no close of this side ended the connection first) while a pending answer held up
        // inbound processing: what it sent before closing is still buffered, and may hold its DISCONNECT.
        let peerClosedWhileProcessingWaited = !self.connectionEnded && self.keyExchangeFutureInFlight
        // `connectionEnded` is set first, so a sign cancelled below does not resume the inbound pump on a dead
        // connection, and the pump processes nothing more. When a delegate closed the channel inside an
        // inbound message's processing, the whole teardown waits until that processing returns
        // (`drainBufferedInboundMessages`): it runs user code that may reach the state machine.
        self.connectionEnded = true
        if self.processingInboundMessage {
            self.teardownAfterProcessing = true
            return
        }
        if peerClosedWhileProcessingWaited {
            self.deliverBufferedDisconnect(context: context)
        }
        self.tearDown(context: context)
    }

    /// Lets the peer's buffered DISCONNECT reach the pipeline once, before the end. The pending sign is cancelled
    /// first, so nothing can be signed or written any more; then the buffered packets are read for a DISCONNECT
    /// only, and it takes the road every DISCONNECT the pump reads takes. Nothing is written here.
    private func deliverBufferedDisconnect(context: ChannelHandlerContext) {
        self.cancelPendingUserAuthSign()
        guard let message = self.stateMachine.takeBufferedDisconnect() else { return }
        try? self.processInboundMessageResult(.disconnect(message), context: context)
    }

    public func channelUnregistered(context: ChannelHandlerContext) {
        // Held while the teardown waits, so the next handlers do not hear unregistered before inactive.
        if self.teardownAfterProcessing {
            self.unregisteredAfterTeardown = true
            return
        }
        context.fireChannelUnregistered()
    }

    public func close(context: ChannelHandlerContext, mode: CloseMode, promise: EventLoopPromise<Void>?) {
        // A full close ends the connection now: the close promise's callbacks run before `channelInactive`, and
        // may run inside an inbound message's processing, so the calls they make must already fail at once.
        if mode == .all {
            self.connectionEnded = true
        }
        context.close(mode: mode, promise: promise)
    }

    /// Ends the connection's work once the channel is inactive. A user authentication sign still running
    /// is cancelled; its late result is dropped. Cancelling settles its future at once, so this runs only
    /// while the state machine is not being changed.
    private func tearDown(context: ChannelHandlerContext) {
        self.cancelPendingUserAuthSign()
        self.rekeyController?.scheduled?.cancel()
        self.rekeyController?.scheduled = nil
        self.failPendingRekeyCompletions(ChannelError.eof)
        self.failBufferedOutboundChannelMessages(ChannelError.eof)
        self.multiplexer?.parentChannelInactive()
        // Every request and queued channel creation settles before the next handler hears the connection
        // ended, so none of their promises fails after it. `handlerRemoved` then finds nothing left.
        self.dropAllPendingGlobalRequests(ChannelError.eof)
        self.dropUnsatisfiedGlobalRequests(ChannelError.eof)
        while let next = self.pendingChannelInitializations.popFirst() {
            next.promise?.fail(ChannelError.eof)
        }
        context.fireChannelInactive()
    }

    public func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        self.expectingChannelReadComplete = true

        var data = self.unwrapInboundIn(data)
        let inboundByteCount = data.readableBytes
        self.stateMachine.bufferInboundData(&data)

        self.drainBufferedInboundMessages(context: context)

        self.considerRekey(transferredBytes: inboundByteCount, context: context)
    }

    /// Cancels a user authentication sign still running; its late result is dropped.
    private func cancelPendingUserAuthSign() {
        let pendingSign = self.stateMachine.takePendingUserAuthSign()
        pendingSign?.cancel()
    }

    /// The teardown a close made inside an inbound message's processing left for the pump, run once, and the
    /// `channelUnregistered` held behind it.
    private func tearDownIfDeferred(context: ChannelHandlerContext) {
        guard self.teardownAfterProcessing else { return }
        self.teardownAfterProcessing = false
        self.tearDown(context: context)
        if self.unregisteredAfterTeardown {
            self.unregisteredAfterTeardown = false
            context.fireChannelUnregistered()
        }
    }

    /// Process buffered inbound messages until the buffer is drained or an
    /// asynchronous key exchange suspends processing (`keyExchangeFutureInFlight`).
    /// Re-entered from the KEX future's completion to resume the remainder.
    private func drainBufferedInboundMessages(context: ChannelHandlerContext) {
        do {
            // A connection that ended (in any handler or callback) processes nothing more.
            while !self.keyExchangeFutureInFlight, !self.connectionEnded {
                self.processingInboundMessage = true
                let next: SSHConnectionStateMachine.StateMachineInboundProcessResult?
                do {
                    defer { self.processingInboundMessage = false }
                    next = try self.stateMachine.processInboundMessage(
                        allocator: context.channel.allocator,
                        loop: context.eventLoop
                    )
                }
                // The connection ended inside that message's processing: neither that message's result nor
                // anything buffered behind it is processed, and the teardown runs now.
                if self.connectionEnded {
                    self.sendDeferredDisconnect(context: context)
                    self.tearDownIfDeferred(context: context)
                    return
                }
                guard let result = next else { break }
                try self.processInboundMessageResult(result, context: context)
            }
        } catch {
            // A throw does not end the connection by itself: a live connection still wakes its rekey waiters
            // and replays its buffered writes below.
            self.sendDeferredDisconnect(context: context)
            self.tearDownIfDeferred(context: context)
            context.fireErrorCaught(error)
        }
        guard !self.connectionEnded else { return }

        // A completed rekey returns the connection to a rekeyable state; wake
        // any callers blocked in `rekey()` waiting for the window to close.
        self.resolveCompletedRekeyWaiters()

        // The same window-close lets us replay any channel data buffered while
        // the rekey was in flight (RFC 4253 §7.1).
        self.flushBufferedOutboundChannelMessages(context: context)
    }

    public func channelReadComplete(context: ChannelHandlerContext) {
        self.multiplexer?.parentChannelReadComplete()
        self.expectingChannelReadComplete = false

        if self.pendingWrite {
            self.pendingWrite = false
            context.flush()
        }

        self.createPendingChannelsIfPossible()
        self.sendGlobalRequestsIfPossible()
    }

    private func writeMessage(
        _ multiMessage: SSHMultiMessage,
        context: ChannelHandlerContext,
        promise: EventLoopPromise<Void>? = nil
    ) throws {
        self.outboundFrameBuffer.clear()

        for message in multiMessage {
            try self.stateMachine.processOutboundMessage(
                message,
                buffer: &self.outboundFrameBuffer,
                allocator: context.channel.allocator,
                loop: context.eventLoop
            )
            self.pendingWrite = true
        }

        context.write(self.wrapOutboundOut(self.outboundFrameBuffer), promise: promise)
        self.considerRekey(transferredBytes: self.outboundFrameBuffer.readableBytes, context: context)
    }

    private func processInboundMessageResult(
        _ result: SSHConnectionStateMachine.StateMachineInboundProcessResult,
        context: ChannelHandlerContext
    ) throws {
        switch result {
        case .emitMessage(let message):
            try self.writeMessage(message, context: context)
        case .noMessage:
            break
        case .possibleFutureMessage(let future):
            // A key-exchange or user-auth response is computed asynchronously.
            // Suspend inbound processing (checked in the caller's loop guard)
            // until it resolves, so a rekeying peer's NEWKEYS — which servers
            // send back-to-back with KEX_ECDH_REPLY — is not consumed before we
            // emit our own NEWKEYS.
            self.keyExchangeFutureInFlight = true
            future.hop(to: context.eventLoop).assumeIsolatedUnsafeUnchecked().whenComplete { result in
                self.keyExchangeFutureInFlight = false
                guard !self.connectionEnded else { return }
                switch result {
                case .success(.some(let message)):
                    do {
                        try self.writeMessage(message, context: context)
                    } catch {
                        context.fireErrorCaught(error)
                    }
                case .success(.none):
                    break
                case .failure(let error):
                    // The computation failed (e.g. a host-key rejection on a
                    // rekey). Unblock anyone awaiting a manual rekey so they see
                    // the error rather than hang, then surface it.
                    self.failPendingRekeyCompletions(error)
                    context.fireErrorCaught(error)
                }
                // Resume the inbound pump that was paused while the future was
                // outstanding (every outcome — a failure must not strand the
                // buffered peer messages on a surviving channel), then flush.
                self.drainBufferedInboundMessages(context: context)
                if self.pendingWrite {
                    self.pendingWrite = false
                    context.flush()
                }
            }
        case .forwardToMultiplexer(let message):
            try self.multiplexer?.receiveMessage(message)
        case .globalRequest(let message):
            try self.handleGlobalRequest(message)
        case .globalRequestResponse(let response):
            try self.handleGlobalRequestResponse(response)
        case .disconnect(let message):
            // The peer's reason and text go up the pipeline, then we immediately have to close.
            context.fireUserInboundEventTriggered(
                NIOSSHRemoteDisconnect(reason: message.reason, description: message.description)
            )
            context.close(promise: nil)
        case .event(let event):
            context.fireUserInboundEventTriggered(event)
        }
    }
}

// MARK: Create a child channel

extension NIOSSHHandler {
    /// Creates an SSH channel.
    ///
    /// This function is **not** thread-safe: it may only be called from on the channel.
    ///
    /// - parameters:
    ///     - promise: An `EventLoopPromise` that will be fulfilled with the channel when it becomes active.
    ///     - channelType: The type of the channel to create. Defaults to ``SSHChannelType/session`` for running remote processes.
    ///     - channelInitializer: A callback that will be invoked to initialize the channel.
    public func createChannel(
        _ promise: EventLoopPromise<Channel>? = nil,
        channelType: SSHChannelType = .session,
        _ channelInitializer: ((Channel, SSHChannelType) -> EventLoopFuture<Void>)?
    ) {
        guard !self.connectionEnded else {
            promise?.fail(ChannelError.ioOnClosedChannel)
            return
        }
        self.pendingChannelInitializations.append(
            (promise: promise, channelType: channelType, initializer: channelInitializer)
        )
        self.createPendingChannelsIfPossible()
    }

    private func createPendingChannelsIfPossible() {
        guard self.stateMachine.hasActivated, self.pendingChannelInitializations.count > 0 else {
            // No work to do
            return
        }

        if !self.stateMachine.disconnected, let multiplexer = self.multiplexer {
            while let next = self.pendingChannelInitializations.popFirst() {
                multiplexer.createChildChannel(next.promise, channelType: next.channelType, next.initializer)
            }
        } else {
            while let next = self.pendingChannelInitializations.popFirst() {
                next.promise?.fail(NIOSSHError.creatingChannelAfterClosure)
            }
        }
    }
}

// MARK: Create a global request

extension NIOSSHHandler {
    /// Send a TCP forwarding request, either to initiate or cancel remote TCP forwarding.
    ///
    /// This function is **not** thread-safe: it may only be called from on the channel.
    ///
    /// - parameters:
    ///     - request: The request to send.
    ///     - promise: An `EventLoopPromise` that will be fulfilled when the request is accepted. Will error
    ///         if the request was rejected or could not be sent.
    public func sendTCPForwardingRequest(
        _ request: GlobalRequest.TCPForwardingRequest,
        promise: EventLoopPromise<GlobalRequest.TCPForwardingResponse?>? = nil
    ) {
        guard !self.connectionEnded else {
            promise?.fail(ChannelError.ioOnClosedChannel)
            return
        }
        let message = SSHMessage.GlobalRequestMessage(wantReply: true, type: .init(request))
        self.pendingGlobalRequests.append((value: message, promise: promise.map { .tcpForwarding($0) }))
        self.sendGlobalRequestsIfPossible()
    }

    /// Sends a global request of any kind. This is commonly used for TCP forwarding requests, but can be used to extend the protocol.
    ///
    /// This function is **not** thread-safe: it may only be called from on the channel.
    func sendGlobalRequestMessage(
        _ message: SSHMessage.GlobalRequestMessage,
        promise: EventLoopPromise<ByteBuffer?>? = nil
    ) {
        guard !self.connectionEnded else {
            promise?.fail(ChannelError.ioOnClosedChannel)
            return
        }
        self.pendingGlobalRequests.append((value: message, promise: promise.map { .unknown($0) }))
        self.sendGlobalRequestsIfPossible()
    }

    /// Send a connection-level global request of arbitrary name and payload, optionally awaiting a reply.
    ///
    /// This can be used to extend the protocol with custom or non-standard global requests (for example
    /// `hostkeys-prove-00@openssh.com`). When `wantReply` is `true`, the `promise` is fulfilled with the
    /// body of the `SSH_MSG_REQUEST_SUCCESS` reply (or failed if the peer responds with
    /// `SSH_MSG_REQUEST_FAILURE`). When `wantReply` is `false`, the `promise` succeeds with `nil` once the
    /// request has been written.
    ///
    /// This function is **not** thread-safe: it may only be called from on the channel.
    ///
    /// - parameters:
    ///     - name: The global request name.
    ///     - data: The request-specific payload.
    ///     - wantReply: Whether a reply is requested from the peer.
    ///     - promise: An `EventLoopPromise` fulfilled with the reply body (or `nil` for no-reply requests).
    public func sendGlobalRequest(
        name: String,
        data: ByteBuffer,
        wantReply: Bool,
        promise: EventLoopPromise<ByteBuffer?>? = nil
    ) {
        let message = SSHMessage.GlobalRequestMessage(wantReply: wantReply, type: .unknown(name, data))
        self.sendGlobalRequestMessage(message, promise: promise)
    }

    /// The connection's session identifier (the first exchange hash). Non-`nil` only once the
    /// connection has reached the active state (after key exchange *and* user authentication, and
    /// while rekeying); `nil` before then. Intended for post-authentication use such as building
    /// `hostkeys-prove-00@openssh.com` proofs.
    public var sessionIdentifier: ByteBuffer? {
        self.stateMachine.sessionIdentifier
    }

    fileprivate func dropAllPendingGlobalRequests(_ error: Error) {
        while let next = self.pendingGlobalRequests.popFirst() {
            next.1?.fail(error)
        }
    }

    fileprivate func dropUnsatisfiedGlobalRequests(_ error: Error) {
        while let next = self.pendingGlobalRequestResponses.popFirst() {
            next?.fail(error)
        }
    }

    fileprivate func handleGlobalRequestResponse(
        _ response: SSHConnectionStateMachine.StateMachineInboundProcessResult.GlobalRequestResponse
    ) throws {
        guard let next = self.pendingGlobalRequestResponses.popFirst() else {
            throw NIOSSHError.unexpectedGlobalRequestResponse
        }

        switch response {
        case .success(let response):
            next?.succeed(response)
        case .failure:
            next?.fail(NIOSSHError.globalRequestRefused)
        }
    }

    fileprivate func handleGlobalRequest(_ message: SSHMessage.GlobalRequestMessage) throws {
        guard let context = context else {
            // Weird, somehow we're out of the channel now. Drop this.
            return
        }

        // It is defined but not initialized here so that code related to this promise isn't written twice
        // The `unknown` statement needs to return so that this promise isn't used before initialization
        // It cannot be initialized here, because that would lead to a leaked promise
        let responsePromise: EventLoopPromise<GlobalRequest.TCPForwardingResponse>

        switch message.type {
        case .unknown(let name, let payload):
            // Unknown global requests are delivered to the global request delegate, which may observe
            // protocol extensions (for example `hostkeys-00@openssh.com`). The default delegate
            // rejects them, preserving the historical `SSH_MSG_REQUEST_FAILURE` behavior. This arm is
            // self-contained and returns early without touching `responsePromise`, which is only used
            // by the TCP-forwarding arms below.
            let unknownPromise: EventLoopPromise<ByteBuffer?>? =
                message.wantReply ? context.eventLoop.makePromise() : nil

            if let unknownPromise {
                // The promise is created a few lines above on the context's event loop, so this is safe.
                unknownPromise.futureResult.assumeIsolatedUnsafeUnchecked().whenComplete { result in
                    // A reply the delegate gives after the connection ended is never sent.
                    guard !self.connectionEnded else { return }
                    do {
                        switch result {
                        case .success(let buffer):
                            let body = buffer ?? context.channel.allocator.buffer(capacity: 0)
                            try self.writeMessage(
                                .init(
                                    .requestSuccess(
                                        .init(.unknown(body), allocator: context.channel.allocator)
                                    )
                                ),
                                context: context
                            )
                            context.flush()
                        case .failure:
                            try self.writeMessage(.init(.requestFailure), context: context)
                            context.flush()
                        }
                    } catch {
                        context.fireErrorCaught(error)
                    }
                }
            }

            switch self.stateMachine.role {
            case .client(let config):
                config.globalRequestDelegate.unknownGlobalRequest(
                    name,
                    data: payload,
                    handler: self,
                    wantReply: message.wantReply,
                    promise: unknownPromise
                )
            case .server(let config):
                config.globalRequestDelegate.unknownGlobalRequest(
                    name,
                    data: payload,
                    handler: self,
                    wantReply: message.wantReply,
                    promise: unknownPromise
                )
            }
            return
        case .tcpipForward(let host, let port):
            responsePromise = context.eventLoop.makePromise()

            switch self.stateMachine.role {
            case .client(let config):
                config.globalRequestDelegate.tcpForwardingRequest(
                    .listen(host: host, port: Int(port)),
                    handler: self,
                    promise: responsePromise
                )
            case .server(let config):
                config.globalRequestDelegate.tcpForwardingRequest(
                    .listen(host: host, port: Int(port)),
                    handler: self,
                    promise: responsePromise
                )
            }
        case .cancelTcpipForward(let host, let port):
            responsePromise = context.eventLoop.makePromise()

            switch self.stateMachine.role {
            case .client(let config):
                config.globalRequestDelegate.tcpForwardingRequest(
                    .cancel(host: host, port: Int(port)),
                    handler: self,
                    promise: responsePromise
                )
            case .server(let config):
                config.globalRequestDelegate.tcpForwardingRequest(
                    .cancel(host: host, port: Int(port)),
                    handler: self,
                    promise: responsePromise
                )
            }
        }

        // The promise is created a few lines above on the context's event loop, so this is safe.
        responsePromise.futureResult.assumeIsolatedUnsafeUnchecked().whenComplete { result in
            // A reply the delegate gives after the connection ended is never sent.
            guard message.wantReply, !self.connectionEnded else {
                // Nothing to do.
                return
            }

            do {
                switch result {
                case .success(let tcpForwardingResponse):
                    try self.writeMessage(
                        .init(
                            .requestSuccess(
                                .init(.tcpForwarding(tcpForwardingResponse), allocator: context.channel.allocator)
                            )
                        ),
                        context: context
                    )
                    context.flush()
                case .failure:
                    // We don't care why, we just say no.
                    try self.writeMessage(.init(.requestFailure), context: context)
                    context.flush()
                }
            } catch {
                context.fireErrorCaught(error)
            }
        }
    }

    private func sendGlobalRequestsIfPossible() {
        guard let context = self.context else {
            self.dropAllPendingGlobalRequests(ChannelError.ioOnClosedChannel)
            return
        }

        guard self.stateMachine.isActive, self.pendingGlobalRequests.count > 0 else {
            // No work to do
            return
        }

        var didSend = false
        while let next = self.pendingGlobalRequests.popFirst() {
            didSend = true
            self.sendGlobalRequest(next.0, promise: next.1, context: context)
        }

        if didSend {
            context.flush()
        }
    }

    private func sendGlobalRequest(
        _ request: SSHMessage.GlobalRequestMessage,
        promise: PendingGlobalRequestResponse?,
        context: ChannelHandlerContext
    ) {
        // Sending a single global request is tricky, because we don't want to succeed the promise until we have the result of the
        // request. That means we need a buffer of promises for request success/failure messages, as well as to create new promises.
        let writePromise = context.eventLoop.makePromise(of: Void.self)
        writePromise.futureResult.assumeIsolatedUnsafeUnchecked().whenComplete { result in
            switch result {
            case .success:
                guard self.context != nil else {
                    // This write succeeded, but we're out of the pipeline anyway. Fail the promise.
                    promise?.fail(ChannelError.eof)
                    return
                }

                if request.wantReply {
                    // Great, we're still active. Now we wait for a response.
                    // We add the nil promise here too to maintain ordering.
                    self.pendingGlobalRequestResponses.append(promise)
                } else {
                    promise?.succeed(nil)
                }
            case .failure(let error):
                promise?.fail(error)
            }
        }

        do {
            try self.writeMessage(.init(.globalRequest(request)), context: context, promise: writePromise)
        } catch {
            writePromise.fail(error)
        }
    }
}

// MARK: Initiate rekeying

extension NIOSSHHandler {
    /// Accrue transferred bytes; install the time-task lazily on first I/O; rekey if a
    /// threshold is reached and the connection is currently rekeyable.
    private func considerRekey(transferredBytes: Int, context: ChannelHandlerContext) {
        guard self.rekeyController != nil, !self.connectionEnded else { return }
        self.installRekeyTimerIfNeeded(context: context)
        let crossed = self.rekeyController!.recordBytes(transferredBytes)
        if crossed, self.stateMachine.canRekey {
            self.initiateRekey(context: context)
        }
    }

    private func installRekeyTimerIfNeeded(context: ChannelHandlerContext) {
        guard var controller = self.rekeyController,
            let interval = controller.interval,
            controller.scheduled == nil
        else { return }
        controller.scheduled = context.eventLoop.assumeIsolated().scheduleTask(in: interval) { [weak self] in
            self?.rekeyTimerFired(context: context)
        }
        self.rekeyController = controller
    }

    private func rekeyTimerFired(context: ChannelHandlerContext) {
        guard self.rekeyController != nil else { return }
        self.rekeyController!.scheduled = nil
        if self.stateMachine.canRekey {
            self.initiateRekey(context: context)  // resets + reschedules
        } else {
            // Not rekeyable yet (handshake/rekey in flight) — try again next interval.
            self.installRekeyTimerIfNeeded(context: context)
        }
    }

    /// Begin a client-initiated rekey and rearm both triggers at initiation.
    private func initiateRekey(context: ChannelHandlerContext) {
        var buffer = context.channel.allocator.buffer(capacity: 1024)
        do {
            try self.stateMachine.beginRekeying(
                buffer: &buffer,
                allocator: context.channel.allocator,
                loop: context.eventLoop
            )
        } catch {
            context.fireErrorCaught(error)
            return
        }
        self.rekeyInitiationCount &+= 1
        context.writeAndFlush(self.wrapOutboundOut(buffer), promise: nil)
        // Rearm: reset the byte counter and reschedule the timer from "now".
        self.rekeyController?.reset()
        self.rekeyController?.scheduled?.cancel()
        self.rekeyController?.scheduled = nil
        self.installRekeyTimerIfNeeded(context: context)
    }

    // This function mostly exists for testing purposes: we don't initiate re-keying today because it's not
    // well-supported by evidence. But we want to be able to test against implementations who do, so we have support for
    // kicking it off.
    internal func _rekey() throws {
        self.initiateRekey(context: self.context!)
    }

    /// Request a client-initiated key re-exchange. Safe to call at any time:
    /// when a rekey/handshake is already in flight the request coalesces onto
    /// it (OpenSSH `~R` semantics). Must be called on the channel's event loop.
    ///
    /// The promise is fulfilled when the rekey **completes** — i.e. the
    /// connection has returned to a state where channel data may be sent again
    /// (RFC 4253 §7.1 forbids channel data between KEXINIT and NEWKEYS, so a
    /// write issued the instant a rekey is *initiated* would be rejected; wait
    /// on this promise first). The promise fails with `ChannelError.eof` if the
    /// connection tears down before the rekey completes, or
    /// `ChannelError.ioOnClosedChannel` if there is no live channel context or the connection has ended. A
    /// failure to serialize/send the KEXINIT surfaces via `fireErrorCaught`.
    public func rekey(promise: EventLoopPromise<Void>? = nil) {
        guard let context = self.context, !self.connectionEnded else {
            promise?.fail(ChannelError.ioOnClosedChannel)
            return
        }
        // Initiate only if currently rekeyable; otherwise a rekey/handshake is
        // already in flight and we coalesce onto it. Either way the promise is
        // fulfilled when the connection next becomes rekeyable (rekey complete)
        // — see `resolveCompletedRekeyWaiters(_:)`, invoked after inbound
        // processing — not now, because channel data cannot be sent until then.
        if self.stateMachine.canRekey {
            self.initiateRekey(context: context)
        }
        if let promise {
            self.pendingRekeyCompletions.append(promise)
        }
    }

    /// Fulfil any promises awaiting completion of a manual rekey once the
    /// connection is rekeyable again (i.e. the KEXINIT…NEWKEYS window closed).
    /// Called on the event loop after inbound messages are processed.
    private func resolveCompletedRekeyWaiters() {
        guard !self.pendingRekeyCompletions.isEmpty, self.stateMachine.canRekey else { return }
        let waiters = self.pendingRekeyCompletions
        self.pendingRekeyCompletions = []
        for waiter in waiters { waiter.succeed(()) }
    }

    /// Fail any pending manual-rekey completion promises (connection tearing down).
    private func failPendingRekeyCompletions(_ error: Error) {
        guard !self.pendingRekeyCompletions.isEmpty else { return }
        let waiters = self.pendingRekeyCompletions
        self.pendingRekeyCompletions = []
        for waiter in waiters { waiter.fail(error) }
    }

    /// Replay channel-layer messages that were buffered during a rekey window, in
    /// order, once the connection can send them again. A no-op when nothing is
    /// buffered or the window is still open. If a fresh rekey is triggered while
    /// flushing (a large replayed batch can re-cross the byte threshold), the
    /// `canSendChannelData` guard stops the drain and the remainder stays buffered
    /// for the next window — no message is dropped and order is preserved.
    private func flushBufferedOutboundChannelMessages(context: ChannelHandlerContext) {
        guard !self.bufferedOutboundChannelMessages.isEmpty, self.stateMachine.canSendChannelData else {
            return
        }
        var didWrite = false
        while self.stateMachine.canSendChannelData,
            let (message, promise) = self.bufferedOutboundChannelMessages.popFirst()
        {
            didWrite = true
            do {
                try self.writeMessage(SSHMultiMessage(message), context: context, promise: promise)
            } catch {
                promise?.fail(error)
            }
        }
        if didWrite {
            context.flush()
        }
    }

    /// Fail any channel messages still buffered for a rekey replay (connection
    /// tearing down). Their child channels have already handed off these writes,
    /// so only this handler can resolve their promises.
    private func failBufferedOutboundChannelMessages(_ error: Error) {
        while let (_, promise) = self.bufferedOutboundChannelMessages.popFirst() {
            promise?.fail(error)
        }
    }
}

// MARK: Disconnect

extension NIOSSHHandler {
    /// The longest `description` `disconnect(reason:description:)` sends, in UTF-8 bytes: OpenSSH's
    /// `sshpkt_disconnect` formats its text into 1024 bytes with the terminating NUL (packet.c).
    public static let maximumDisconnectDescriptionLength = 1023

    /// Ends the connection with `SSH_MSG_DISCONNECT` (RFC 4253 §11.1): writes the message, flushes it, and closes
    /// the channel once that write completes. Either role may call it. It takes the road every other
    /// DISCONNECT this handler sends takes (the state machine's outbound `.disconnect`), so nothing is written
    /// after it: a later write fails, and channel messages still buffered fail when the channel closes.
    ///
    /// - Before this side has sent its first NEWKEYS (the first key exchange is not done), no message is
    ///   written and the channel closes at once.
    /// - During a rekey the message goes out under the keys in use, as RFC 4253 §7.1 allows.
    /// - A second call or a call on a closed connection does nothing. A call after a DISCONNECT went either way
    ///   (the peer's, or this side's own, such as a server's after too many failed logins) writes nothing and
    ///   closes the channel.
    /// - Called by a delegate while this handler processes an inbound message (a server's authentication
    ///   request, a client's offer, a host key check), the connection ends at once and the message is sent when
    ///   that processing returns. Nothing is written before it, the pending authentication answer included.
    ///
    /// The close is a full close. A handler below this one that refuses a full close keeps the channel open,
    /// but this handler writes nothing more on it, and the promises still waiting settle only when the channel
    /// goes inactive or the handler is removed. A failed write of the message still closes; its error is not
    /// fired through the pipeline.
    ///
    /// It must be called on the channel's event loop; another thread traps.
    ///
    /// - Parameters:
    ///   - reason: the RFC 4253 §11.1 reason code, such as 11 (`SSH_DISCONNECT_BY_APPLICATION`).
    ///   - description: the text the peer receives. It is cut at a Unicode scalar boundary to at most
    ///     `maximumDisconnectDescriptionLength` UTF-8 bytes, so it is always valid UTF-8.
    public func disconnect(reason: UInt32, description: String) {
        guard let context = self.context else { return }
        context.eventLoop.preconditionInEventLoop()
        guard !self.connectionEnded else { return }
        let message = SSHMessage.DisconnectMessage(
            reason: reason,
            description: Self.boundedDisconnectDescription(description),
            tag: ""
        )
        self.connectionEnded = true
        // A delegate called while an inbound message is processed must not reach the state machine: the
        // processing loop sends this once that message's processing returns, and nothing else before it.
        if self.processingInboundMessage {
            self.deferredDisconnect = message
            return
        }
        self.sendDisconnect(message, context: context)
    }

    /// Sends the DISCONNECT a delegate asked for while an inbound message was processed, once.
    private func sendDeferredDisconnect(context: ChannelHandlerContext) {
        guard let message = self.deferredDisconnect else { return }
        self.deferredDisconnect = nil
        self.sendDisconnect(message, context: context)
    }

    /// Writes `message`, flushes it and closes once the write completes; closes at once when no DISCONNECT may
    /// be sent yet, and only closes once a DISCONNECT went either way. A failed write still closes; its error
    /// is not fired through the pipeline, as the connection is being ended on purpose.
    private func sendDisconnect(_ message: SSHMessage.DisconnectMessage, context: ChannelHandlerContext) {
        guard !self.stateMachine.disconnected, self.stateMachine.canSendDisconnect else {
            context.close(mode: .all, promise: nil)
            return
        }
        let written = context.eventLoop.makePromise(of: Void.self)
        written.futureResult.assumeIsolatedUnsafeUnchecked().whenComplete { _ in
            context.close(mode: .all, promise: nil)
        }
        do {
            try self.writeMessage(SSHMultiMessage(.disconnect(message)), context: context, promise: written)
        } catch {
            written.fail(error)
            return
        }
        self.pendingWrite = false
        context.flush()
    }

    /// `description` cut at a Unicode scalar boundary to at most `maximumDisconnectDescriptionLength` UTF-8 bytes.
    static func boundedDisconnectDescription(_ description: String) -> String {
        guard description.utf8.count > Self.maximumDisconnectDescriptionLength else { return description }
        var scalars = String.UnicodeScalarView()
        var length = 0
        for scalar in description.unicodeScalars {
            length += UTF8.width(scalar)
            if length > Self.maximumDisconnectDescriptionLength { break }
            scalars.append(scalar)
        }
        return String(scalars)
    }

    // This function is for testing purposes only: writes `message` past the state machine's checks.
    internal func _writeUnchecked(_ message: SSHMessage) throws {
        var buffer = self.context!.channel.allocator.buffer(capacity: 0)
        try self.stateMachine._testOnlySerializeUnchecked(message, to: &buffer)
        self.context!.writeAndFlush(self.wrapOutboundOut(buffer), promise: nil)
    }

    // This function is for testing purposes only.
    internal func _disconnect() throws {
        // As this is test-only there are a bunch of preconditions in here, we don't really mind if we hit them in testing.
        try self.writeMessage(.init(.disconnect(.init(reason: 0, description: "", tag: ""))), context: self.context!)
        self.context!.flush()
    }
}

// MARK: Functions called from the multiplexer

extension NIOSSHHandler: SSHMultiplexerDelegate {
    func writeFromChildChannel(_ message: SSHMessage, _ promise: EventLoopPromise<Void>?) {
        guard let context = self.context else {
            promise?.fail(ChannelError.ioOnClosedChannel)
            return
        }

        // RFC 4253 §7.1: no channel data may be sent during the KEXINIT…NEWKEYS
        // window of a (re)key exchange. Every message from a child channel is
        // connection-layer, so when the state machine cannot accept one we buffer
        // it (preserving order and its promise) and replay it on rekey completion
        // rather than failing the write — otherwise any transfer that crosses the
        // peer's RekeyLimit (~1 GB for OpenSSH) would break mid-stream. We also
        // keep buffering while a replay drain is still pending (buffer non-empty):
        // the window can reopen mid-drain and a fresh write must not overtake the
        // messages queued ahead of it.
        guard self.stateMachine.canSendChannelData, self.bufferedOutboundChannelMessages.isEmpty else {
            self.bufferedOutboundChannelMessages.append((message, promise))
            return
        }

        do {
            try self.writeMessage(SSHMultiMessage(message), context: context, promise: promise)
        } catch {
            promise?.fail(error)
        }
    }

    func flushFromChildChannel() {
        // If a child channel flushes and we aren't in a channelReadComplete loop, we need to flush. Otherwise
        // we can just wait.
        if !self.expectingChannelReadComplete {
            self.context?.flush()
        }
    }
}

/// The peer sent `SSH_MSG_DISCONNECT`. Fired inbound before the connection closes, once.
///
/// It also fires when the peer closes while this side waits on a pending answer (a host key check, an offer, a
/// sign, a keyboard-interactive reply, a server's login decision) and the DISCONNECT is still buffered behind it.
/// It does not when the DISCONNECT follows the peer's NEWKEYS that this side has not taken yet (the first key
/// exchange or a rekey while the host key check waits), or when an earlier buffered packet does not decrypt or
/// parse (including one compressed after a USERAUTH_SUCCESS that is never acted on); the end is then a plain close.
///
/// `description` is the peer's text, untrusted: escape it before showing it.
public struct NIOSSHRemoteDisconnect: Hashable, Sendable {
    /// The RFC 4253 §11.1 reason code.
    public var reason: UInt32

    /// The peer's description of why it disconnected.
    public var description: String

    public init(reason: UInt32, description: String) {
        self.reason = reason
        self.description = description
    }
}
