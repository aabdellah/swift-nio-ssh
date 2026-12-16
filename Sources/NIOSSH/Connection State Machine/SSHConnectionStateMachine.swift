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

import NIOCore

struct SSHConnectionStateMachine {
    private enum State {
        /// The connection has not begun.
        case idle(IdleState)

        /// We have sent our version message.
        case sentVersion(SentVersionState)

        /// We are in the process of actively performing a key exchange operation. Neither side has sent its newKeys message yet.
        case keyExchange(KeyExchangeState)

        /// We are performing a key exchange. We have sent our newKeys message, but not yet received one from our peer.
        case sentNewKeys(SentNewKeysState)

        /// We are performing a key exchange. We have received the peer newKeys message, but not yet sent one ourselves.
        case receivedNewKeys(ReceivedNewKeysState)

        /// We are currently performing a user authentication.
        case userAuthentication(UserAuthenticationState)

        /// The SSH connection is active.
        case active(ActiveState)

        /// We have received a KeyExchangeInit message from the active state, and so will be rekeying shortly.
        case receivedKexInitWhenActive(ReceivedKexInitWhenActiveState)

        /// We have sent a KeyExchangeInit message from the active state, and so will be rekeying shortly.
        case sentKexInitWhenActive(SentKexInitWhenActiveState)

        /// Both peers have sent KeyExchangeInit and are actively engaged in a key exchange to rekey.
        case rekeying(RekeyingState)

        /// We have sent our newKeys message, but have not yet received the peer newKeys for this rekeying operation.
        case rekeyingSentNewKeysState(RekeyingSentNewKeysState)

        /// We have received the peer newKeys message, but not yet sent our own for this rekeying operation.
        case rekeyingReceivedNewKeysState(RekeyingReceivedNewKeysState)

        case receivedDisconnect(SSHConnectionRole)

        case sentDisconnect(SSHConnectionRole)

        fileprivate mutating func bufferInboundData(_ data: inout ByteBuffer) {
            switch self {
            case .idle:
                preconditionFailure("Cannot receive inbound data in idle state")
            case .sentVersion(var state):
                state.bufferInboundData(&data)
                self = .sentVersion(state)
            case .keyExchange(var state):
                state.bufferInboundData(&data)
                self = .keyExchange(state)
            case .receivedNewKeys(var state):
                state.bufferInboundData(&data)
                self = .receivedNewKeys(state)
            case .sentNewKeys(var state):
                state.bufferInboundData(&data)
                self = .sentNewKeys(state)
            case .userAuthentication(var state):
                state.bufferInboundData(&data)
                self = .userAuthentication(state)
            case .active(var state):
                state.bufferInboundData(&data)
                self = .active(state)
            case .receivedKexInitWhenActive(var state):
                state.bufferInboundData(&data)
                self = .receivedKexInitWhenActive(state)
            case .sentKexInitWhenActive(var state):
                state.bufferInboundData(&data)
                self = .sentKexInitWhenActive(state)
            case .rekeying(var state):
                state.bufferInboundData(&data)
                self = .rekeying(state)
            case .rekeyingReceivedNewKeysState(var state):
                state.bufferInboundData(&data)
                self = .rekeyingReceivedNewKeysState(state)
            case .rekeyingSentNewKeysState(var state):
                state.bufferInboundData(&data)
                self = .rekeyingSentNewKeysState(state)
            case .receivedDisconnect, .sentDisconnect:
                // No more I/O, we're done.
                break
            }
        }

        /// The first DISCONNECT among the packets still buffered, read in order with the current keys. Every
        /// other message is dropped without running it. The read stops, finding nothing, at NEWKEYS (what follows
        /// is under keys this side has not taken), at an incomplete packet and at one that fails to decrypt or
        /// parse. Finding one moves to `.receivedDisconnect`.
        fileprivate mutating func takeBufferedDisconnect() -> SSHMessage.DisconnectMessage? {
            switch self {
            case .idle, .receivedDisconnect, .sentDisconnect:
                return nil
            case .sentVersion(var state):
                let found = Self.firstBufferedDisconnect(&state.parser)
                self = found == nil ? .sentVersion(state) : .receivedDisconnect(state.role)
                return found
            case .keyExchange(var state):
                let found = Self.firstBufferedDisconnect(&state.parser)
                self = found == nil ? .keyExchange(state) : .receivedDisconnect(state.role)
                return found
            case .sentNewKeys(var state):
                let found = Self.firstBufferedDisconnect(&state.parser)
                self = found == nil ? .sentNewKeys(state) : .receivedDisconnect(state.role)
                return found
            case .receivedNewKeys(var state):
                let found = Self.firstBufferedDisconnect(&state.parser)
                self = found == nil ? .receivedNewKeys(state) : .receivedDisconnect(state.role)
                return found
            case .userAuthentication(var state):
                let found = Self.firstBufferedDisconnect(&state.parser)
                self = found == nil ? .userAuthentication(state) : .receivedDisconnect(state.role)
                return found
            case .active(var state):
                let found = Self.firstBufferedDisconnect(&state.parser)
                self = found == nil ? .active(state) : .receivedDisconnect(state.role)
                return found
            case .receivedKexInitWhenActive(var state):
                let found = Self.firstBufferedDisconnect(&state.parser)
                self = found == nil ? .receivedKexInitWhenActive(state) : .receivedDisconnect(state.role)
                return found
            case .sentKexInitWhenActive(var state):
                let found = Self.firstBufferedDisconnect(&state.parser)
                self = found == nil ? .sentKexInitWhenActive(state) : .receivedDisconnect(state.role)
                return found
            case .rekeying(var state):
                let found = Self.firstBufferedDisconnect(&state.parser)
                self = found == nil ? .rekeying(state) : .receivedDisconnect(state.role)
                return found
            case .rekeyingReceivedNewKeysState(var state):
                let found = Self.firstBufferedDisconnect(&state.parser)
                self = found == nil ? .rekeyingReceivedNewKeysState(state) : .receivedDisconnect(state.role)
                return found
            case .rekeyingSentNewKeysState(var state):
                let found = Self.firstBufferedDisconnect(&state.parser)
                self = found == nil ? .rekeyingSentNewKeysState(state) : .receivedDisconnect(state.role)
                return found
            }
        }

        private static func firstBufferedDisconnect(
            _ parser: inout SSHPacketParser
        ) -> SSHMessage.DisconnectMessage? {
            while let message = try? parser.nextPacket() {
                switch message {
                case .disconnect(let message):
                    return message
                case .newKeys:
                    return nil
                default:
                    continue
                }
            }
            return nil
        }

        mutating func processInboundMessage(
            allocator: ByteBufferAllocator,
            loop: EventLoop
        ) throws -> StateMachineInboundProcessResult? {
            switch self {
            case .idle:
                preconditionFailure("Received messages before sending our first message.")
            case .sentVersion(var state):
                do {
                    guard let message = try state.parser.nextPacket() else {
                        self = .sentVersion(state)
                        return nil
                    }

                    switch message {
                    case .version(let version):
                        try state.receiveVersionMessage(version)
                        let newState = KeyExchangeState(
                            sentVersionState: state,
                            allocator: allocator,
                            loop: loop,
                            remoteVersion: version
                        )
                        let message = newState.keyExchangeStateMachine.createKeyExchangeMessage()
                        self = .keyExchange(newState)
                        return .emitMessage(SSHMultiMessage(.keyExchange(message)))

                    case .disconnect(let message):
                        self = .receivedDisconnect(state.role)
                        return .disconnect(message)

                    case .unimplemented(let unimplemented):
                        throw NIOSSHError.remotePeerDoesNotSupportMessage(unimplemented)

                    default:
                        throw NIOSSHError.protocolViolation(
                            protocolName: "transport",
                            violation: "Did not receive version message"
                        )
                    }
                } catch {
                    self = .sentVersion(state)
                    throw error
                }
            case .keyExchange(var state):
                do {
                    guard let message = try state.parser.nextPacket() else {
                        self = .keyExchange(state)
                        return nil
                    }

                    switch message {
                    case .keyExchange(let message):
                        let result = try state.receiveKeyExchangeMessage(message)
                        self = .keyExchange(state)
                        return result
                    case .keyExchangeInit(let message):
                        let result = try state.receiveKeyExchangeInitMessage(message)
                        self = .keyExchange(state)
                        return result
                    case .keyExchangeReply(let message):
                        let result = try state.receiveKeyExchangeReplyMessage(message)
                        self = .keyExchange(state)
                        return result
                    case .newKeys:
                        try state.receiveNewKeysMessage()

                        // Initial-KEX inbound NEWKEYS. `.zlib` (RFC 4253) activates per
                        // direction at NEWKEYS exactly where decryption is installed; this is
                        // the inbound side, so install the parser decompressor here. (Re-keys
                        // never reach this arm — they flow through `.rekeying*`.)
                        if state.keyExchangeStateMachine.negotiatedCompressionAlgorithm == .zlib {
                            state.parser.addCompression(try ZlibDecompressor())
                        }

                        self = .receivedNewKeys(.init(keyExchangeState: state, loop: loop))
                        return .noMessage
                    case .disconnect(let message):
                        self = .receivedDisconnect(state.role)
                        return .disconnect(message)
                    case .ignore, .debug:
                        // Ignore these
                        self = .keyExchange(state)
                        return .noMessage
                    case .unimplemented(let unimplemented):
                        throw NIOSSHError.remotePeerDoesNotSupportMessage(unimplemented)
                    default:
                        // TODO: enforce RFC 4253:
                        //
                        // > Once a party has sent a SSH_MSG_KEXINIT message for key exchange or
                        // > re-exchange, until it has sent a SSH_MSG_NEWKEYS message (Section
                        // > 7.3), it MUST NOT send any messages other than:
                        // >
                        // > o  Transport layer generic messages (1 to 19) (but
                        // >    SSH_MSG_SERVICE_REQUEST and SSH_MSG_SERVICE_ACCEPT MUST NOT be
                        // >    sent);
                        // >
                        // > o  Algorithm negotiation messages (20 to 29) (but further
                        // >    SSH_MSG_KEXINIT messages MUST NOT be sent);
                        // >
                        // > o  Specific key exchange method messages (30 to 49).
                        //
                        // We should enforce that, but right now we don't have a good mechanism by which to do so.
                        throw NIOSSHError.protocolViolation(
                            protocolName: "user auth",
                            violation: "Unexpected user auth message: \(message)"
                        )
                    }
                } catch {
                    self = .keyExchange(state)
                    throw error
                }
            case .sentNewKeys(var state):
                do {
                    guard let message = try state.parser.nextPacket() else {
                        self = .sentNewKeys(state)
                        return nil
                    }

                    switch message {
                    case .keyExchange(let message):
                        let result = try state.receiveKeyExchangeMessage(message)
                        self = .sentNewKeys(state)
                        return result
                    case .keyExchangeInit(let message):
                        let result = try state.receiveKeyExchangeInitMessage(message)
                        self = .sentNewKeys(state)
                        return result
                    case .keyExchangeReply(let message):
                        let result = try state.receiveKeyExchangeReplyMessage(message)
                        self = .sentNewKeys(state)
                        return result
                    case .newKeys:
                        try state.receiveNewKeysMessage()

                        // Initial-KEX inbound NEWKEYS (this side already sent its NEWKEYS).
                        // `.zlib` (immediate) activates the inbound decompressor here.
                        if state.keyExchangeStateMachine.negotiatedCompressionAlgorithm == .zlib {
                            state.parser.addCompression(try ZlibDecompressor())
                        }

                        self = .userAuthentication(.init(sentNewKeysState: state))
                        return .noMessage
                    case .disconnect(let message):
                        self = .receivedDisconnect(state.role)
                        return .disconnect(message)
                    case .ignore, .debug:
                        // Ignore these
                        self = .sentNewKeys(state)
                        return .noMessage
                    case .unimplemented(let unimplemented):
                        throw NIOSSHError.remotePeerDoesNotSupportMessage(unimplemented)

                    default:
                        // TODO: enforce RFC 4253:
                        //
                        // > Once a party has sent a SSH_MSG_KEXINIT message for key exchange or
                        // > re-exchange, until it has sent a SSH_MSG_NEWKEYS message (Section
                        // > 7.3), it MUST NOT send any messages other than:
                        // >
                        // > o  Transport layer generic messages (1 to 19) (but
                        // >    SSH_MSG_SERVICE_REQUEST and SSH_MSG_SERVICE_ACCEPT MUST NOT be
                        // >    sent);
                        // >
                        // > o  Algorithm negotiation messages (20 to 29) (but further
                        // >    SSH_MSG_KEXINIT messages MUST NOT be sent);
                        // >
                        // > o  Specific key exchange method messages (30 to 49).
                        //
                        // We should enforce that, but right now we don't have a good mechanism by which to do so.
                        throw NIOSSHError.protocolViolation(
                            protocolName: "key exchange",
                            violation: "Unexpected message: \(message)"
                        )
                    }
                } catch {
                    self = .sentNewKeys(state)
                    throw error
                }

            case .receivedNewKeys(var state):
                do {
                    // In this state we tolerate receiving service request messages. As we haven't sent newKeys, we cannot
                    // send any user auth messages yet, so by definition we can't receive any other user auth message.
                    guard let message = try state.parser.nextPacket() else {
                        self = .receivedNewKeys(state)
                        return nil
                    }

                    switch message {
                    case .serviceRequest(let message):
                        let result = try state.receiveServiceRequest(message)
                        self = .receivedNewKeys(state)
                        return result

                    case .disconnect(let message):
                        self = .receivedDisconnect(state.role)
                        return .disconnect(message)

                    case .ignore, .debug:
                        // Ignore these
                        self = .receivedNewKeys(state)
                        return .noMessage

                    case .serviceAccept, .userAuthRequest, .userAuthSuccess, .userAuthFailure:
                        throw NIOSSHError.protocolViolation(
                            protocolName: "user auth",
                            violation: "Unexpected user auth message: \(message)"
                        )

                    case .unimplemented(let unimplemented):
                        throw NIOSSHError.remotePeerDoesNotSupportMessage(unimplemented)

                    case .extInfo(let message):
                        state.receiveExtInfo(message)
                        self = .receivedNewKeys(state)
                        return .noMessage

                    default:
                        throw NIOSSHError.protocolViolation(
                            protocolName: "user auth",
                            violation: "Unexpected inbound message: \(message)"
                        )
                    }
                } catch {
                    self = .receivedNewKeys(state)
                    throw error
                }

            case .userAuthentication(var state):
                do {
                    // In this state we tolerate receiving user auth messages.
                    guard let message = try state.parser.nextPacket() else {
                        self = .userAuthentication(state)
                        return nil
                    }

                    switch message {
                    case .serviceRequest(let message):
                        let result = try state.receiveServiceRequest(message)
                        self = .userAuthentication(state)
                        return result

                    case .serviceAccept(let message):
                        let result = try state.receiveServiceAccept(message)
                        self = .userAuthentication(state)
                        return result

                    case .userAuthRequest(let message):
                        let result = try state.receiveUserAuthRequest(message)
                        self = .userAuthentication(state)
                        return result

                    case .userAuthSuccess:
                        let result = try state.receiveUserAuthSuccess()

                        // `zlib@openssh.com` (`.zlibDelayed`) activates BOTH directions at
                        // this side's USERAUTH_SUCCESS — for the client, that is when it
                        // RECEIVES userAuthSuccess. Install both codecs before copying the
                        // serializer/parser into ActiveState.
                        if state.negotiatedCompression == .zlibDelayed {
                            state.serializer.addCompression(try ZlibCompressor())
                            state.parser.addCompression(try ZlibDecompressor())
                        }

                        // Hey, auth succeeded!
                        self = .active(ActiveState(state))
                        return result

                    case .userAuthFailure(let message):
                        let result = try state.receiveUserAuthFailure(message)
                        self = .userAuthentication(state)
                        return result

                    case .userAuthPKOK(let message):
                        let result = try state.receiveUserAuthPKOK(message)
                        self = .userAuthentication(state)
                        return result

                    case .userAuthInfoRequest(let message):
                        let result = try state.receiveUserAuthInfoRequest(message)
                        self = .userAuthentication(state)
                        return result

                    case .userAuthBanner(let message):
                        let result = try state.receiveUserAuthBanner(message)
                        self = .userAuthentication(state)
                        return result

                    case .disconnect(let message):
                        self = .receivedDisconnect(state.role)
                        return .disconnect(message)

                    case .ignore, .debug:
                        // Ignore these
                        self = .userAuthentication(state)
                        return .noMessage

                    case .unimplemented(let unimplemented):
                        throw NIOSSHError.remotePeerDoesNotSupportMessage(unimplemented)

                    case .extInfo(let message):
                        state.receiveExtInfo(message)
                        self = .userAuthentication(state)
                        return .noMessage

                    default:
                        throw NIOSSHError.protocolViolation(
                            protocolName: "user auth",
                            violation: "Unexpected inbound message: \(message)"
                        )
                    }
                } catch {
                    self = .userAuthentication(state)
                    throw error
                }

            case .active(var state):
                do {
                    guard let message = try state.parser.nextPacket() else {
                        self = .active(state)
                        return nil
                    }

                    switch message {
                    case .channelOpen(let message):
                        try state.receiveChannelOpen(message)
                    case .channelOpenConfirmation(let message):
                        try state.receiveChannelOpenConfirmation(message)
                    case .channelOpenFailure(let message):
                        try state.receiveChannelOpenFailure(message)
                    case .channelEOF(let message):
                        try state.receiveChannelEOF(message)
                    case .channelClose(let message):
                        try state.receiveChannelClose(message)
                    case .channelWindowAdjust(let message):
                        try state.receiveChannelWindowAdjust(message)
                    case .channelData(let message):
                        try state.receiveChannelData(message)
                    case .channelExtendedData(let message):
                        try state.receiveChannelExtendedData(message)
                    case .channelRequest(let message):
                        try state.receiveChannelRequest(message)
                    case .channelSuccess(let message):
                        try state.receiveChannelSuccess(message)
                    case .channelFailure(let message):
                        try state.receiveChannelFailure(message)
                    case .globalRequest(let message):
                        try state.receiveGlobalRequest(message)
                        self = .active(state)
                        return .globalRequest(message)
                    case .requestSuccess(let message):
                        try state.receiveRequestSuccess(message)
                        self = .active(state)
                        return .globalRequestResponse(.success(message))
                    case .requestFailure:
                        try state.receiveRequestFailure()
                        self = .active(state)
                        return .globalRequestResponse(.failure)
                    case .keyExchange(let message):
                        // Attempting to rekey.
                        var newState = ReceivedKexInitWhenActiveState(state, allocator: allocator, loop: loop)
                        let result = try newState.receiveKeyExchangeMessage(message)
                        self = .receivedKexInitWhenActive(newState)
                        return result
                    case .disconnect(let message):
                        self = .receivedDisconnect(state.role)
                        return .disconnect(message)
                    case .ignore, .debug:
                        // Ignore these
                        self = .active(state)
                        return .noMessage
                    case .unimplemented(let unimplemented):
                        throw NIOSSHError.remotePeerDoesNotSupportMessage(unimplemented)

                    case .extInfo(let message):
                        state.receiveExtInfo(message)
                        self = .active(state)
                        return .noMessage

                    default:
                        throw NIOSSHError.protocolViolation(
                            protocolName: "connection",
                            violation: "Unexpected inbound message: \(message)"
                        )
                    }

                    self = .active(state)
                    return .forwardToMultiplexer(message)
                } catch {
                    self = .active(state)
                    throw error
                }

            case .receivedKexInitWhenActive(var state):
                // We've received a key exchange packet. We only expect the first two messages (key exchange and key exchange init) before
                // we have sent a reply.
                do {
                    guard let message = try state.parser.nextPacket() else {
                        self = .receivedKexInitWhenActive(state)
                        return nil
                    }

                    switch message {
                    case .keyExchange(let message):
                        let result = try state.receiveKeyExchangeMessage(message)
                        self = .receivedKexInitWhenActive(state)
                        return result
                    case .keyExchangeInit(let message):
                        let result = try state.receiveKeyExchangeInitMessage(message)
                        self = .receivedKexInitWhenActive(state)
                        return result
                    case .disconnect(let message):
                        self = .receivedDisconnect(state.role)
                        return .disconnect(message)
                    case .ignore, .debug:
                        // Ignore these
                        self = .receivedKexInitWhenActive(state)
                        return .noMessage
                    case .unimplemented(let unimplemented):
                        throw NIOSSHError.remotePeerDoesNotSupportMessage(unimplemented)
                    default:
                        // TODO: enforce RFC 4253:
                        //
                        // > Once a party has sent a SSH_MSG_KEXINIT message for key exchange or
                        // > re-exchange, until it has sent a SSH_MSG_NEWKEYS message (Section
                        // > 7.3), it MUST NOT send any messages other than:
                        // >
                        // > o  Transport layer generic messages (1 to 19) (but
                        // >    SSH_MSG_SERVICE_REQUEST and SSH_MSG_SERVICE_ACCEPT MUST NOT be
                        // >    sent);
                        // >
                        // > o  Algorithm negotiation messages (20 to 29) (but further
                        // >    SSH_MSG_KEXINIT messages MUST NOT be sent);
                        // >
                        // > o  Specific key exchange method messages (30 to 49).
                        //
                        // We should enforce that, but right now we don't have a good mechanism by which to do so.
                        throw NIOSSHError.protocolViolation(
                            protocolName: "key exchange",
                            violation: "Unexpected message: \(message)"
                        )
                    }
                } catch {
                    self = .receivedKexInitWhenActive(state)
                    throw error
                }

            case .sentKexInitWhenActive(var state):
                do {
                    // We've sent a key exchange packet. We expect channel messages _or_ a kexinit packet.
                    guard let message = try state.parser.nextPacket() else {
                        self = .sentKexInitWhenActive(state)
                        return nil
                    }

                    switch message {
                    case .keyExchange(let message):
                        let result = try state.receiveKeyExchangeMessage(message)
                        self = .rekeying(.init(state))
                        return result

                    case .channelOpen(let message):
                        try state.receiveChannelOpen(message)
                    case .channelOpenConfirmation(let message):
                        try state.receiveChannelOpenConfirmation(message)
                    case .channelOpenFailure(let message):
                        try state.receiveChannelOpenFailure(message)
                    case .channelEOF(let message):
                        try state.receiveChannelEOF(message)
                    case .channelClose(let message):
                        try state.receiveChannelClose(message)
                    case .channelWindowAdjust(let message):
                        try state.receiveChannelWindowAdjust(message)
                    case .channelData(let message):
                        try state.receiveChannelData(message)
                    case .channelExtendedData(let message):
                        try state.receiveChannelExtendedData(message)
                    case .channelRequest(let message):
                        try state.receiveChannelRequest(message)
                    case .channelSuccess(let message):
                        try state.receiveChannelSuccess(message)
                    case .channelFailure(let message):
                        try state.receiveChannelFailure(message)
                    case .globalRequest(let message):
                        try state.receiveGlobalRequest(message)
                        self = .sentKexInitWhenActive(state)
                        return .globalRequest(message)
                    case .requestSuccess(let message):
                        try state.receiveRequestSuccess(message)
                        self = .sentKexInitWhenActive(state)
                        return .globalRequestResponse(.success(message))
                    case .requestFailure:
                        try state.receiveRequestFailure()
                        self = .sentKexInitWhenActive(state)
                        return .globalRequestResponse(.failure)
                    case .disconnect(let message):
                        self = .receivedDisconnect(state.role)
                        return .disconnect(message)
                    case .ignore, .debug:
                        // Ignore these
                        self = .sentKexInitWhenActive(state)
                        return .noMessage
                    case .unimplemented(let unimplemented):
                        throw NIOSSHError.remotePeerDoesNotSupportMessage(unimplemented)

                    default:
                        throw NIOSSHError.protocolViolation(
                            protocolName: "connection",
                            violation: "Unexpected inbound message: \(message)"
                        )
                    }

                    self = .sentKexInitWhenActive(state)
                    return .forwardToMultiplexer(message)
                } catch {
                    self = .sentKexInitWhenActive(state)
                    throw error
                }

            case .rekeying(var state):
                do {
                    // This is basically the regular key exchange state.
                    guard let message = try state.parser.nextPacket() else {
                        self = .rekeying(state)
                        return nil
                    }

                    switch message {
                    case .keyExchange(let message):
                        let result = try state.receiveKeyExchangeMessage(message)
                        self = .rekeying(state)
                        return result
                    case .keyExchangeInit(let message):
                        let result = try state.receiveKeyExchangeInitMessage(message)
                        self = .rekeying(state)
                        return result
                    case .keyExchangeReply(let message):
                        let result = try state.receiveKeyExchangeReplyMessage(message)
                        self = .rekeying(state)
                        return result
                    case .newKeys:
                        try state.receiveNewKeysMessage()
                        // OpenSSH resets the compression stream at every re-key's NEWKEYS
                        // (a fresh zlib stream follows). Re-initialize the inbound
                        // decompressor so it tracks the peer's new stream; continuing the
                        // old stream desyncs (inflate Z_DATA_ERROR). See receiveNewKeysMessage
                        // (strict-KEX seqno reset) — the same NEWKEYS reset boundary.
                        if state.parser.isCompressionActive {
                            state.parser.addCompression(try ZlibDecompressor())
                        }
                        let newState = RekeyingReceivedNewKeysState(state)
                        self = .rekeyingReceivedNewKeysState(newState)
                        return .noMessage
                    case .disconnect(let message):
                        self = .receivedDisconnect(state.role)
                        return .disconnect(message)
                    case .ignore, .debug:
                        // Ignore these
                        self = .rekeying(state)
                        return .noMessage
                    case .unimplemented(let unimplemented):
                        throw NIOSSHError.remotePeerDoesNotSupportMessage(unimplemented)
                    default:
                        // TODO: enforce RFC 4253:
                        //
                        // > Once a party has sent a SSH_MSG_KEXINIT message for key exchange or
                        // > re-exchange, until it has sent a SSH_MSG_NEWKEYS message (Section
                        // > 7.3), it MUST NOT send any messages other than:
                        // >
                        // > o  Transport layer generic messages (1 to 19) (but
                        // >    SSH_MSG_SERVICE_REQUEST and SSH_MSG_SERVICE_ACCEPT MUST NOT be
                        // >    sent);
                        // >
                        // > o  Algorithm negotiation messages (20 to 29) (but further
                        // >    SSH_MSG_KEXINIT messages MUST NOT be sent);
                        // >
                        // > o  Specific key exchange method messages (30 to 49).
                        //
                        // We should enforce that, but right now we don't have a good mechanism by which to do so.
                        throw NIOSSHError.protocolViolation(
                            protocolName: "user auth",
                            violation: "Unexpected user auth message: \(message)"
                        )
                    }
                } catch {
                    self = .rekeying(state)
                    throw error
                }

            case .rekeyingReceivedNewKeysState(var state):
                do {
                    // This is basically a regular active state.
                    guard let message = try state.parser.nextPacket() else {
                        self = .rekeyingReceivedNewKeysState(state)
                        return nil
                    }

                    switch message {
                    // TODO(cory): One day soon we'll need to support re-keying in this state.
                    // For now we only support channel messages.
                    case .channelOpen(let message):
                        try state.receiveChannelOpen(message)
                    case .channelOpenConfirmation(let message):
                        try state.receiveChannelOpenConfirmation(message)
                    case .channelOpenFailure(let message):
                        try state.receiveChannelOpenFailure(message)
                    case .channelEOF(let message):
                        try state.receiveChannelEOF(message)
                    case .channelClose(let message):
                        try state.receiveChannelClose(message)
                    case .channelWindowAdjust(let message):
                        try state.receiveChannelWindowAdjust(message)
                    case .channelData(let message):
                        try state.receiveChannelData(message)
                    case .channelExtendedData(let message):
                        try state.receiveChannelExtendedData(message)
                    case .channelRequest(let message):
                        try state.receiveChannelRequest(message)
                    case .channelSuccess(let message):
                        try state.receiveChannelSuccess(message)
                    case .channelFailure(let message):
                        try state.receiveChannelFailure(message)
                    case .globalRequest(let message):
                        try state.receiveGlobalRequest(message)
                        self = .rekeyingReceivedNewKeysState(state)
                        return .globalRequest(message)
                    case .requestSuccess(let message):
                        try state.receiveRequestSuccess(message)
                        self = .rekeyingReceivedNewKeysState(state)
                        return .globalRequestResponse(.success(message))
                    case .requestFailure:
                        try state.receiveRequestFailure()
                        self = .rekeyingReceivedNewKeysState(state)
                        return .globalRequestResponse(.failure)
                    case .disconnect(let message):
                        self = .receivedDisconnect(state.role)
                        return .disconnect(message)
                    case .ignore, .debug:
                        // Ignore these
                        self = .rekeyingReceivedNewKeysState(state)
                        return .noMessage
                    case .unimplemented(let unimplemented):
                        throw NIOSSHError.remotePeerDoesNotSupportMessage(unimplemented)

                    default:
                        throw NIOSSHError.protocolViolation(
                            protocolName: "connection",
                            violation: "Unexpected inbound message: \(message)"
                        )
                    }

                    self = .rekeyingReceivedNewKeysState(state)
                    return .forwardToMultiplexer(message)
                } catch {
                    self = .rekeyingReceivedNewKeysState(state)
                    throw error
                }

            case .rekeyingSentNewKeysState(var state):
                do {
                    // This is key exchange state.
                    guard let message = try state.parser.nextPacket() else {
                        self = .rekeyingSentNewKeysState(state)
                        return nil
                    }

                    switch message {
                    case .keyExchange(let message):
                        let result = try state.receiveKeyExchangeMessage(message)
                        self = .rekeyingSentNewKeysState(state)
                        return result
                    case .keyExchangeInit(let message):
                        let result = try state.receiveKeyExchangeInitMessage(message)
                        self = .rekeyingSentNewKeysState(state)
                        return result
                    case .keyExchangeReply(let message):
                        let result = try state.receiveKeyExchangeReplyMessage(message)
                        self = .rekeyingSentNewKeysState(state)
                        return result
                    case .newKeys:
                        try state.receiveNewKeysMessage()
                        // Re-key NEWKEYS received: reset the inbound decompressor to track
                        // the peer's fresh zlib stream (OpenSSH resets compression per re-key).
                        if state.parser.isCompressionActive {
                            state.parser.addCompression(try ZlibDecompressor())
                        }
                        let newState = ActiveState(state)
                        self = .active(newState)
                        return .noMessage
                    case .disconnect(let message):
                        self = .receivedDisconnect(state.role)
                        return .disconnect(message)
                    case .ignore, .debug:
                        // Ignore these
                        self = .rekeyingSentNewKeysState(state)
                        return .noMessage
                    case .unimplemented(let unimplemented):
                        throw NIOSSHError.remotePeerDoesNotSupportMessage(unimplemented)

                    default:
                        // TODO: enforce RFC 4253:
                        //
                        // > Once a party has sent a SSH_MSG_KEXINIT message for key exchange or
                        // > re-exchange, until it has sent a SSH_MSG_NEWKEYS message (Section
                        // > 7.3), it MUST NOT send any messages other than:
                        // >
                        // > o  Transport layer generic messages (1 to 19) (but
                        // >    SSH_MSG_SERVICE_REQUEST and SSH_MSG_SERVICE_ACCEPT MUST NOT be
                        // >    sent);
                        // >
                        // > o  Algorithm negotiation messages (20 to 29) (but further
                        // >    SSH_MSG_KEXINIT messages MUST NOT be sent);
                        // >
                        // > o  Specific key exchange method messages (30 to 49).
                        //
                        // We should enforce that, but right now we don't have a good mechanism by which to do so.
                        throw NIOSSHError.protocolViolation(
                            protocolName: "key exchange",
                            violation: "Unexpected message: \(message)"
                        )
                    }
                } catch {
                    self = .rekeyingSentNewKeysState(state)
                    throw error
                }

            case .receivedDisconnect, .sentDisconnect:
                // We do no further I/O in these states.
                return nil
            }
        }
    }

    /// The state of this state machine.
    private var state: State

    init(
        role: SSHConnectionRole,
        protectionSchemes: [NIOSSHTransportProtection.Type] = Constants.bundledTransportProtectionSchemes
    ) {
        self.state = .idle(IdleState(role: role, protectionSchemes: protectionSchemes))
    }

    func start() -> SSHMultiMessage? {
        switch self.state {
        case .idle:
            return SSHMultiMessage(SSHMessage.version(Constants.version))
        case .sentVersion, .keyExchange, .sentNewKeys, .receivedNewKeys, .userAuthentication,
            .active, .receivedKexInitWhenActive, .sentKexInitWhenActive, .rekeying, .rekeyingReceivedNewKeysState,
            .rekeyingSentNewKeysState, .receivedDisconnect, .sentDisconnect:
            return nil
        }
    }

    mutating func bufferInboundData(_ data: inout ByteBuffer) {
        self.state.bufferInboundData(&data)
    }

    /// The peer closed while a pending answer held up inbound processing: the DISCONNECT it sent before closing,
    /// if one is buffered and readable, so its reason still reaches the pipeline. Nothing else buffered has an
    /// effect, and nothing is written.
    mutating func takeBufferedDisconnect() -> SSHMessage.DisconnectMessage? {
        self.state.takeBufferedDisconnect()
    }

    /// The connection closed: ends a user authentication query and hands back its pending sign, if any.
    /// The caller cancels it after this call returns.
    mutating func takePendingUserAuthSign() -> PendingUserAuthSign? {
        guard case .userAuthentication(var state) = self.state else { return nil }
        let pending = state.takePendingUserAuthSign()
        self.state = .userAuthentication(state)
        return pending
    }

    mutating func processInboundMessage(
        allocator: ByteBufferAllocator,
        loop: EventLoop
    ) throws -> StateMachineInboundProcessResult? {
        try self.state.processInboundMessage(allocator: allocator, loop: loop)
    }

    mutating func processOutboundMessage(
        _ message: SSHMessage,
        buffer: inout ByteBuffer,
        allocator: ByteBufferAllocator,
        loop: EventLoop
    ) throws {
        switch self.state {
        case .idle(var state):
            switch message {
            case .version:
                try state.serializer.serialize(message: message, to: &buffer)
                self.state = .sentVersion(.init(idleState: state, allocator: allocator))
            case .disconnect:
                try state.serializer.serialize(message: message, to: &buffer)
                self.state = .sentDisconnect(state.role)
            case .ignore, .debug, .unimplemented:
                try state.serializer.serialize(message: message, to: &buffer)
                self.state = .idle(state)
            default:
                preconditionFailure("First message sent must be version, not \(message)")
            }

        case .sentVersion:
            // We can't send anything else now.
            // TODO(cory): We could refactor the key exchange state machine to accept the delayed version from the
            // remote peer, and then we unlock the ability to remove another RTT to the remote peer.
            preconditionFailure("Cannot send other messages before receiving version.")

        case .keyExchange(var kex):
            switch message {
            case .keyExchange(let keyExchangeMessage):
                try kex.writeKeyExchangeMessage(keyExchangeMessage, into: &buffer)
                self.state = .keyExchange(kex)
            case .keyExchangeInit(let kexInit):
                try kex.writeKeyExchangeInitMessage(kexInit, into: &buffer)
                self.state = .keyExchange(kex)
            case .keyExchangeReply(let kexReply):
                try kex.writeKeyExchangeReplyMessage(kexReply, into: &buffer)
                self.state = .keyExchange(kex)
            case .newKeys:
                try kex.writeNewKeysMessage(into: &buffer)

                // Compression activation (initial KEX only — re-keys are handled by the
                // `.rekeying*` arms, which intentionally do NOT install, to preserve the
                // compression stream across re-keys). `.zlib` (RFC 4253) activates per
                // direction at NEWKEYS exactly where encryption is installed; this is the
                // outbound side, so install the serializer compressor here.
                if kex.keyExchangeStateMachine.negotiatedCompressionAlgorithm == .zlib {
                    kex.serializer.addCompression(try ZlibCompressor())
                }

                let newState = SentNewKeysState(keyExchangeState: kex, loop: loop)
                let possibleMessage = newState.userAuthStateMachine.beginAuthentication()
                self.state = .sentNewKeys(newState)

                // If we have a service request message, re-spin the state machine to process that too.
                if let additionalMessage = possibleMessage {
                    try self.processOutboundMessage(
                        .serviceRequest(additionalMessage),
                        buffer: &buffer,
                        allocator: allocator,
                        loop: loop
                    )
                }

            case .disconnect:
                try kex.serializer.serialize(message: message, to: &buffer)
                self.state = .sentDisconnect(kex.role)

            case .ignore, .debug, .unimplemented:
                try kex.serializer.serialize(message: message, to: &buffer)
                self.state = .keyExchange(kex)

            default:
                throw NIOSSHError.protocolViolation(
                    protocolName: "key exchange",
                    violation: "Sent unexpected message type: \(message)"
                )
            }

        case .receivedNewKeys(var kex):
            switch message {
            case .keyExchange(let keyExchangeMessage):
                try kex.writeKeyExchangeMessage(keyExchangeMessage, into: &buffer)
                self.state = .receivedNewKeys(kex)
            case .keyExchangeInit(let kexInit):
                try kex.writeKeyExchangeInitMessage(kexInit, into: &buffer)
                self.state = .receivedNewKeys(kex)
            case .keyExchangeReply(let kexReply):
                try kex.writeKeyExchangeReplyMessage(kexReply, into: &buffer)
                self.state = .receivedNewKeys(kex)
            case .newKeys:
                try kex.writeNewKeysMessage(into: &buffer)

                // Initial-KEX outbound NEWKEYS (this side already received the peer's
                // NEWKEYS). `.zlib` (immediate) activates the outbound compressor here.
                if kex.keyExchangeStateMachine.negotiatedCompressionAlgorithm == .zlib {
                    kex.serializer.addCompression(try ZlibCompressor())
                }

                let newState = UserAuthenticationState(receivedNewKeysState: kex)
                let possibleMessage = newState.userAuthStateMachine.beginAuthentication()
                self.state = .userAuthentication(newState)

                // If we have a service request message, re-spin the state machine to process that too.
                if let additionalMessage = possibleMessage {
                    try self.processOutboundMessage(
                        .serviceRequest(additionalMessage),
                        buffer: &buffer,
                        allocator: allocator,
                        loop: loop
                    )
                }

            case .disconnect:
                try kex.serializer.serialize(message: message, to: &buffer)
                self.state = .sentDisconnect(kex.role)

            case .ignore, .debug, .unimplemented:
                try kex.serializer.serialize(message: message, to: &buffer)
                self.state = .receivedNewKeys(kex)

            default:
                throw NIOSSHError.protocolViolation(
                    protocolName: "key exchange",
                    violation: "Sent unexpected message type: \(message)"
                )
            }

        case .sentNewKeys(var state):
            // In this state we tolerate sending service request. As we cannot have received any user auth messages
            // (we're still waiting for newKeys), we cannot possibly send any other user auth message
            switch message {
            case .serviceRequest(let message):
                try state.writeServiceRequest(message, into: &buffer)
                self.state = .sentNewKeys(state)

            case .serviceAccept, .userAuthRequest, .userAuthSuccess, .userAuthFailure:
                throw NIOSSHError.protocolViolation(
                    protocolName: "user auth",
                    violation: "Cannot send \(message) before receiving newKeys"
                )

            case .disconnect:
                try state.serializer.serialize(message: message, to: &buffer)
                self.state = .sentDisconnect(state.role)

            case .ignore, .debug, .unimplemented:
                try state.serializer.serialize(message: message, to: &buffer)
                self.state = .sentNewKeys(state)

            default:
                throw NIOSSHError.protocolViolation(
                    protocolName: "user auth",
                    violation: "Sent unexpected message type: \(message)"
                )
            }

        case .userAuthentication(var state):
            // In this state we tolerate sending user auth messages.
            switch message {
            case .serviceRequest(let message):
                try state.writeServiceRequest(message, into: &buffer)
                self.state = .userAuthentication(state)

            case .serviceAccept(let message):
                try state.writeServiceAccept(message, into: &buffer)
                self.state = .userAuthentication(state)

            case .userAuthBanner(let message):
                try state.writeUserAuthBanner(message, into: &buffer)
                self.state = .userAuthentication(state)

            case .userAuthRequest(let message):
                try state.writeUserAuthRequest(message, into: &buffer)
                // Keep the parser's #60 disambiguation in sync with the in-flight method.
                state.syncKeyboardInteractiveExpectation()
                self.state = .userAuthentication(state)

            case .userAuthInfoResponse(let message):
                try state.serializer.serialize(message: .userAuthInfoResponse(message), to: &buffer)
                self.state = .userAuthentication(state)

            case .userAuthSuccess:
                try state.writeUserAuthSuccess(into: &buffer)

                // `zlib@openssh.com` (`.zlibDelayed`) activates BOTH directions at this
                // side's USERAUTH_SUCCESS — for the server, that is when it SENDS
                // userAuthSuccess. Install both codecs before copying into ActiveState.
                if state.negotiatedCompression == .zlibDelayed {
                    state.serializer.addCompression(try ZlibCompressor())
                    state.parser.addCompression(try ZlibDecompressor())
                }

                // Ok we're good to go!
                self.state = .active(ActiveState(state))

            case .userAuthFailure(let message):
                try state.writeUserAuthFailure(message, into: &buffer)
                self.state = .userAuthentication(state)

            case .userAuthPKOK(let message):
                try state.writeUserAuthPKOK(message, into: &buffer)
                self.state = .userAuthentication(state)

            case .disconnect:
                try state.serializer.serialize(message: message, to: &buffer)
                self.state = .sentDisconnect(state.role)

            case .ignore, .debug, .unimplemented:
                try state.serializer.serialize(message: message, to: &buffer)
                self.state = .userAuthentication(state)

            default:
                throw NIOSSHError.protocolViolation(
                    protocolName: "user auth",
                    violation: "Sent unexpected message type: \(message)"
                )
            }

        case .active(var state):
            switch message {
            case .channelOpen(let message):
                try state.writeChannelOpen(message, into: &buffer)
            case .channelOpenConfirmation(let message):
                try state.writeChannelOpenConfirmation(message, into: &buffer)
            case .channelOpenFailure(let message):
                try state.writeChannelOpenFailure(message, into: &buffer)
            case .channelEOF(let message):
                try state.writeChannelEOF(message, into: &buffer)
            case .channelClose(let message):
                try state.writeChannelClose(message, into: &buffer)
            case .channelWindowAdjust(let message):
                try state.writeChannelWindowAdjust(message, into: &buffer)
            case .channelData(let message):
                try state.writeChannelData(message, into: &buffer)
            case .channelExtendedData(let message):
                try state.writeChannelExtendedData(message, into: &buffer)
            case .channelRequest(let message):
                try state.writeChannelRequest(message, into: &buffer)
            case .channelSuccess(let message):
                try state.writeChannelSuccess(message, into: &buffer)
            case .channelFailure(let message):
                try state.writeChannelFailure(message, into: &buffer)
            case .globalRequest(let message):
                try state.writeGlobalRequest(message, into: &buffer)
            case .requestSuccess(let message):
                try state.writeRequestSuccess(message, into: &buffer)
            case .requestFailure:
                try state.writeRequestFailure(into: &buffer)
            case .disconnect:
                try state.serializer.serialize(message: message, to: &buffer)
                self.state = .sentDisconnect(state.role)
                return
            case .ignore, .debug, .unimplemented:
                try state.serializer.serialize(message: message, to: &buffer)
            default:
                throw NIOSSHError.protocolViolation(
                    protocolName: "connection",
                    violation: "Sent unexpected message type: \(message)"
                )
            }

            self.state = .active(state)

        case .receivedKexInitWhenActive(var state):
            // In this state we only allow sending key exchange messages. In particular, the key exchange message is the only allowed one.
            switch message {
            case .keyExchange(let keyExchangeMessage):
                try state.writeKeyExchangeMessage(keyExchangeMessage, into: &buffer)
                self.state = .rekeying(.init(state))

            case .disconnect:
                try state.serializer.serialize(message: message, to: &buffer)
                self.state = .sentDisconnect(state.role)

            case .ignore, .debug, .unimplemented:
                try state.serializer.serialize(message: message, to: &buffer)
                self.state = .receivedKexInitWhenActive(state)

            default:
                throw NIOSSHError.protocolViolation(
                    protocolName: "key exchange",
                    violation: "Sent unexpected message type: \(message)"
                )
            }

        case .sentKexInitWhenActive(var state):
            // In this state we've send a key exchange init message, but not received one from the peer. We have nothing to send.
            switch message {
            case .disconnect:
                try state.serializer.serialize(message: message, to: &buffer)
                self.state = .sentDisconnect(state.role)

            case .ignore, .debug, .unimplemented:
                try state.serializer.serialize(message: message, to: &buffer)
                self.state = .sentKexInitWhenActive(state)

            default:
                throw NIOSSHError.protocolViolation(
                    protocolName: "key exchange",
                    violation: "Sent unexpected message type: \(message)"
                )
            }

        case .rekeying(var state):
            // This is a full key exchange state.
            switch message {
            case .keyExchange(let keyExchangeMessage):
                try state.writeKeyExchangeMessage(keyExchangeMessage, into: &buffer)
                self.state = .rekeying(state)
            case .keyExchangeInit(let kexInit):
                try state.writeKeyExchangeInitMessage(kexInit, into: &buffer)
                self.state = .rekeying(state)
            case .keyExchangeReply(let kexReply):
                try state.writeKeyExchangeReplyMessage(kexReply, into: &buffer)
                self.state = .rekeying(state)
            case .newKeys:
                try state.writeNewKeysMessage(into: &buffer)
                // Re-key NEWKEYS sent: reset the outbound compressor to a fresh zlib stream
                // so the peer (which resets its decompressor on receiving our NEWKEYS) can
                // decode our post-re-key packets. Matches OpenSSH's per-re-key compression reset.
                if state.serializer.isCompressionActive {
                    state.serializer.addCompression(try ZlibCompressor())
                }
                self.state = .rekeyingSentNewKeysState(.init(state))

            case .disconnect:
                try state.serializer.serialize(message: message, to: &buffer)
                self.state = .sentDisconnect(state.role)

            case .ignore, .debug, .unimplemented:
                try state.serializer.serialize(message: message, to: &buffer)
                self.state = .rekeying(state)

            default:
                throw NIOSSHError.protocolViolation(
                    protocolName: "key exchange",
                    violation: "Sent unexpected message type: \(message)"
                )
            }

        case .rekeyingReceivedNewKeysState(var state):
            // We may be doing any part of key exchange still.
            switch message {
            case .keyExchange(let keyExchangeMessage):
                try state.writeKeyExchangeMessage(keyExchangeMessage, into: &buffer)
                self.state = .rekeyingReceivedNewKeysState(state)
            case .keyExchangeInit(let kexInit):
                try state.writeKeyExchangeInitMessage(kexInit, into: &buffer)
                self.state = .rekeyingReceivedNewKeysState(state)
            case .keyExchangeReply(let kexReply):
                try state.writeKeyExchangeReplyMessage(kexReply, into: &buffer)
                self.state = .rekeyingReceivedNewKeysState(state)
            case .newKeys:
                try state.writeNewKeysMessage(into: &buffer)
                // Re-key NEWKEYS sent: reset the outbound compressor (fresh zlib stream),
                // matching OpenSSH's per-re-key compression reset.
                if state.serializer.isCompressionActive {
                    state.serializer.addCompression(try ZlibCompressor())
                }
                self.state = .active(.init(state))

            case .disconnect:
                try state.serializer.serialize(message: message, to: &buffer)
                self.state = .sentDisconnect(state.role)

            case .ignore, .debug, .unimplemented:
                try state.serializer.serialize(message: message, to: &buffer)
                self.state = .rekeyingReceivedNewKeysState(state)

            default:
                throw NIOSSHError.protocolViolation(
                    protocolName: "key exchange",
                    violation: "Sent unexpected message type: \(message)"
                )
            }

        case .rekeyingSentNewKeysState(var state):
            // We can send channel messages again.
            switch message {
            case .channelOpen(let message):
                try state.writeChannelOpen(message, into: &buffer)
            case .channelOpenConfirmation(let message):
                try state.writeChannelOpenConfirmation(message, into: &buffer)
            case .channelOpenFailure(let message):
                try state.writeChannelOpenFailure(message, into: &buffer)
            case .channelEOF(let message):
                try state.writeChannelEOF(message, into: &buffer)
            case .channelClose(let message):
                try state.writeChannelClose(message, into: &buffer)
            case .channelWindowAdjust(let message):
                try state.writeChannelWindowAdjust(message, into: &buffer)
            case .channelData(let message):
                try state.writeChannelData(message, into: &buffer)
            case .channelExtendedData(let message):
                try state.writeChannelExtendedData(message, into: &buffer)
            case .channelRequest(let message):
                try state.writeChannelRequest(message, into: &buffer)
            case .channelSuccess(let message):
                try state.writeChannelSuccess(message, into: &buffer)
            case .channelFailure(let message):
                try state.writeChannelFailure(message, into: &buffer)
            case .globalRequest(let message):
                try state.writeGlobalRequest(message, into: &buffer)
            case .requestSuccess(let message):
                try state.writeRequestSuccess(message, into: &buffer)
            case .requestFailure:
                try state.writeRequestFailure(into: &buffer)
            case .disconnect:
                try state.serializer.serialize(message: message, to: &buffer)
                self.state = .sentDisconnect(state.role)
                return
            case .ignore, .debug, .unimplemented:
                try state.serializer.serialize(message: message, to: &buffer)
                self.state = .rekeyingSentNewKeysState(state)
            default:
                throw NIOSSHError.protocolViolation(
                    protocolName: "connection",
                    violation: "Sent unexpected message type: \(message)"
                )
            }

            self.state = .rekeyingSentNewKeysState(state)

        case .sentDisconnect, .receivedDisconnect:
            // We don't allow more messages once disconnect has occured
            throw NIOSSHError.protocolViolation(protocolName: "transport", violation: "I/O after disconnect")
        }
    }
}

extension SSHConnectionStateMachine {
    /// The result of spinning the state machine with an inbound message.
    ///
    /// When the state machine processes a message, several things may happen. Firstly, it may generate an
    /// automatic message that should be sent. Secondly, it may generate a possibility of having a message in
    /// future. Thirdly, it may be a message targetted to one of the child channels. Fourthly, it may require us to disconnect.
    /// Fifthly, it may generate nothing.
    enum StateMachineInboundProcessResult {
        case emitMessage(SSHMultiMessage)
        case possibleFutureMessage(EventLoopFuture<SSHMultiMessage?>)
        case forwardToMultiplexer(SSHMessage)
        case globalRequestResponse(GlobalRequestResponse)
        case globalRequest(SSHMessage.GlobalRequestMessage)
        case disconnect(SSHMessage.DisconnectMessage)
        case noMessage
        case event(Any)

        enum GlobalRequestResponse {
            case success(SSHMessage.RequestSuccessMessage)
            case failure
        }
    }
}

// MARK: Rekeying

extension SSHConnectionStateMachine {
    // Called when we wish to re-key the connection.
    mutating func beginRekeying(buffer: inout ByteBuffer, allocator: ByteBufferAllocator, loop: EventLoop) throws {
        switch self.state {
        case .active(let state):
            // Trying to rekey.
            var newState = SentKexInitWhenActiveState(state, allocator: allocator, loop: loop)
            let message = newState.keyExchangeStateMachine.createKeyExchangeMessage()
            try newState.writeKeyExchangeMessage(message, into: &buffer)
            self.state = .sentKexInitWhenActive(newState)
            return
        case .idle, .sentVersion, .keyExchange, .receivedNewKeys, .sentNewKeys, .userAuthentication,
            .receivedKexInitWhenActive, .sentKexInitWhenActive, .rekeying, .rekeyingReceivedNewKeysState,
            .rekeyingSentNewKeysState, .receivedDisconnect, .sentDisconnect:
            preconditionFailure("May not rekey in this state: \(self.state)")
        }
    }

    /// True iff a client-initiated rekey may begin right now (i.e. we are fully
    /// active and not already rekeying). `beginRekeying` preconditionFailures
    /// otherwise, so callers MUST gate on this.
    var canRekey: Bool {
        if case .active = self.state { return true }
        return false
    }

    /// True iff connection-layer (channel) messages may be sent right now. That
    /// is the case when the connection is `.active`, or when a rekey is in flight
    /// but we have already sent our NEWKEYS (`.rekeyingSentNewKeysState`) — RFC
    /// 4253 §7.1 permits application data again once our NEWKEYS is on the wire.
    /// It is false during the KEXINIT…our-NEWKEYS window of a (re)key exchange
    /// (when channel data MUST be withheld), before the connection is active, and
    /// after disconnect. Callers buffer channel messages while this is false.
    var canSendChannelData: Bool {
        switch self.state {
        case .active, .rekeyingSentNewKeysState:
            return true
        case .idle, .sentVersion, .keyExchange, .receivedNewKeys, .sentNewKeys, .userAuthentication,
            .receivedKexInitWhenActive, .sentKexInitWhenActive, .rekeying, .rekeyingReceivedNewKeysState,
            .receivedDisconnect, .sentDisconnect:
            return false
        }
    }
}

// MARK: Helper properties

extension SSHConnectionStateMachine {
    var isActive: Bool {
        switch self.state {
        case .active:
            return true
        case .idle, .sentVersion, .keyExchange, .receivedNewKeys, .sentNewKeys, .userAuthentication,
            .receivedKexInitWhenActive, .sentKexInitWhenActive, .rekeying, .rekeyingReceivedNewKeysState,
            .rekeyingSentNewKeysState, .receivedDisconnect, .sentDisconnect:
            return false
        }
    }

    var disconnected: Bool {
        switch self.state {
        case .receivedDisconnect, .sentDisconnect:
            return true
        case .idle, .sentVersion, .keyExchange, .receivedNewKeys, .sentNewKeys, .userAuthentication, .active,
            .receivedKexInitWhenActive, .sentKexInitWhenActive, .rekeying, .rekeyingReceivedNewKeysState,
            .rekeyingSentNewKeysState:
            return false
        }
    }

    /// Whether this side may write `SSH_MSG_DISCONNECT` now: it has sent its first NEWKEYS, so the message goes
    /// out under negotiated keys, and no DISCONNECT has been sent or received. A rekey in progress does not
    /// stop it: RFC 4253 §7.1 allows transport messages inside a key exchange.
    var canSendDisconnect: Bool {
        switch self.state {
        case .sentNewKeys, .userAuthentication, .active, .receivedKexInitWhenActive, .sentKexInitWhenActive,
            .rekeying, .rekeyingReceivedNewKeysState, .rekeyingSentNewKeysState:
            return true
        case .idle, .sentVersion, .keyExchange, .receivedNewKeys, .receivedDisconnect, .sentDisconnect:
            return false
        }
    }

    /// Like `isActive`, but covers all states past `.active`.
    var hasActivated: Bool {
        switch self.state {
        case .active, .receivedKexInitWhenActive, .sentKexInitWhenActive, .rekeying, .rekeyingReceivedNewKeysState,
            .rekeyingSentNewKeysState, .receivedDisconnect, .sentDisconnect:
            return true
        case .idle, .sentVersion, .keyExchange, .receivedNewKeys, .sentNewKeys, .userAuthentication:
            return false
        }
    }

    /// Test-only: the name of the current state.
    var _testOnlyStateName: String {
        switch self.state {
        case .idle: return "idle"
        case .sentVersion: return "sentVersion"
        case .keyExchange: return "keyExchange"
        case .sentNewKeys: return "sentNewKeys"
        case .receivedNewKeys: return "receivedNewKeys"
        case .userAuthentication: return "userAuthentication"
        case .active: return "active"
        case .receivedKexInitWhenActive: return "receivedKexInitWhenActive"
        case .sentKexInitWhenActive: return "sentKexInitWhenActive"
        case .rekeying: return "rekeying"
        case .rekeyingReceivedNewKeysState: return "rekeyingReceivedNewKeysState"
        case .rekeyingSentNewKeysState: return "rekeyingSentNewKeysState"
        case .receivedDisconnect: return "receivedDisconnect"
        case .sentDisconnect: return "sentDisconnect"
        }
    }

    /// Test-only: serializes `message` under the user authentication state's keys, past every state check, so a
    /// test can play a server that sends what this one never would.
    mutating func _testOnlySerializeUnchecked(_ message: SSHMessage, to buffer: inout ByteBuffer) throws {
        guard case .userAuthentication(var state) = self.state else {
            preconditionFailure("only in user authentication")
        }
        try state.serializer.serialize(message: message, to: &buffer)
        self.state = .userAuthentication(state)
    }

    /// Test-only: the outbound packet sequence number while active. Used by strict-KEX
    /// rekey tests to assert the sequence number was reset after a re-key's NEWKEYS.
    var _testOnlyOutboundSequenceNumber: UInt32? {
        if case .active(let state) = self.state { return state.serializer.sequenceNumber }
        return nil
    }

    /// Test-only: the inbound packet sequence number while active.
    var _testOnlyInboundSequenceNumber: UInt32? {
        if case .active(let state) = self.state { return state.parser.sequenceNumber }
        return nil
    }

    /// Test-only: whether the active state's serializer has an outbound compressor installed.
    var _testOnlyOutboundCompressionActive: Bool {
        if case .active(let state) = self.state { return state.serializer.isCompressionActive }
        return false
    }

    /// Test-only: whether the active state's parser has an inbound decompressor installed.
    var _testOnlyInboundCompressionActive: Bool {
        if case .active(let state) = self.state { return state.parser.isCompressionActive }
        return false
    }

    /// The connection's session identifier (the first exchange hash), available once the initial key
    /// exchange has completed and the connection is active (including while rekeying). `nil` before the
    /// connection reaches the active state.
    var sessionIdentifier: ByteBuffer? {
        switch self.state {
        case .active(let state):
            return state.sessionIdentifier
        case .receivedKexInitWhenActive(let state):
            return state.sessionIdentifier
        case .sentKexInitWhenActive(let state):
            return state.sessionIdentitifier
        case .rekeying(let state):
            return state.sessionIdentifier
        case .rekeyingReceivedNewKeysState(let state):
            return state.sessionIdentifier
        case .rekeyingSentNewKeysState(let state):
            return state.sessionIdentifier
        case .idle, .sentVersion, .keyExchange, .sentNewKeys, .receivedNewKeys,
            .userAuthentication, .receivedDisconnect, .sentDisconnect:
            return nil
        }
    }

    var role: SSHConnectionRole {
        switch self.state {
        case .idle(let state):
            return state.role
        case .sentVersion(let state):
            return state.role
        case .keyExchange(let state):
            return state.role
        case .receivedNewKeys(let state):
            return state.role
        case .sentNewKeys(let state):
            return state.role
        case .userAuthentication(let state):
            return state.role
        case .active(let state):
            return state.role
        case .receivedKexInitWhenActive(let state):
            return state.role
        case .sentKexInitWhenActive(let state):
            return state.role
        case .rekeying(let state):
            return state.role
        case .rekeyingReceivedNewKeysState(let state):
            return state.role
        case .rekeyingSentNewKeysState(let state):
            return state.role
        case .receivedDisconnect(let role):
            return role
        case .sentDisconnect(let role):
            return role
        }
    }
}
