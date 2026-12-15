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

struct SSHKeyExchangeStateMachine {
    enum SSHKeyExchangeError: Error {
        case unexpectedMessage
        case inconsistentState
    }

    enum State {
        /// Key exchange has not begun yet.
        case idle

        /// We've sent our key exchange message.
        ///
        /// Either clients or servers can send this message: they are entitled to race. Thus, either
        /// party can enter this state.
        ///
        /// We store the message we sent for later.
        case keyExchangeSent(message: SSHMessage.KeyExchangeMessage)

        /// We've received a key exchange message.
        ///
        /// Either clients or servers can send this message: they are entitled to race. Thus, either
        /// party can enter this state. The remote peer may be sending a guess as well.
        ///
        /// We store the message we sent for later.
        case keyExchangeReceived(
            exchange: EllipticCurveKeyExchangeProtocol,
            negotiated: NegotiationResult,
            expectingGuess: Bool
        )

        /// The peer has guessed what key exchange init packet is coming, and guessed wrong. We need to wait for them to send that packet.
        case awaitingKeyExchangeInitInvalidGuess(
            exchange: EllipticCurveKeyExchangeProtocol,
            negotiated: NegotiationResult
        )

        /// Both sides have sent their initial key exchange message but we have not begun actually performing a key exchange.
        case awaitingKeyExchangeInit(exchange: EllipticCurveKeyExchangeProtocol, negotiated: NegotiationResult)

        /// We've received the key exchange init, but not sent our reply yet.
        case keyExchangeInitReceived(result: KeyExchangeResult, negotiated: NegotiationResult)

        /// We've sent our keyExchangeInit, but not received the keyExchangeReply.
        case keyExchangeInitSent(exchange: EllipticCurveKeyExchangeProtocol, negotiated: NegotiationResult)

        /// The keys have been exchanged.
        case keysExchanged(
            result: KeyExchangeResult,
            protection: NIOSSHTransportProtection,
            negotiated: NegotiationResult
        )

        /// We have received the remote peer's newKeys message, and are waiting to send our own.
        case newKeysReceived(
            result: KeyExchangeResult,
            protection: NIOSSHTransportProtection,
            negotiated: NegotiationResult
        )

        /// We have sent our newKeys message, and are waiting to receive the remote peer's.
        case newKeysSent(
            result: KeyExchangeResult,
            protection: NIOSSHTransportProtection,
            negotiated: NegotiationResult
        )

        /// We've completed the key exchange.
        case complete(result: KeyExchangeResult)
    }

    private let allocator: ByteBufferAllocator
    private let loop: EventLoop
    private let role: SSHConnectionRole
    private var state: State
    private var initialExchangeBytes: ByteBuffer
    private var protectionSchemes: [NIOSSHTransportProtection.Type]
    private var previousSessionIdentifier: ByteBuffer?

    /// Whether strict KEX (Terrapin CVE-2023-48795 mitigation) is enabled.
    ///
    /// On the INITIAL key exchange this is negotiated: set to true when both sides
    /// advertise the strict KEX extension. On a RE-key the extension is never
    /// re-advertised (it is a one-shot initial-KEX marker), so the value is inherited
    /// from the connection via the `strictKeyExchangeEnabled` initializer parameter.
    /// It governs whether the packet sequence numbers are reset after this exchange's
    /// SSH_MSG_NEWKEYS — which strict KEX requires after EVERY key exchange, including
    /// re-keys (draft-miller-sshm-strict-kex).
    private(set) var strictKexEnabled: Bool

    /// The compression algorithm negotiated for this connection. Stored (not derived from
    /// the state enum) so it survives the transition to `.complete`, which discards the
    /// `NegotiationResult`. Set during `negotiatedAlgorithms`. Read by the connection state
    /// machine to decide whether (and when) to install the zlib codec at NEWKEYS /
    /// USERAUTH_SUCCESS. Mirrors how `strictKexEnabled` is stored and survives `.complete`.
    private(set) var negotiatedCompressionAlgorithm: NIOSSHCompressionAlgorithm = .none

    /// Whether this is the initial key exchange (not a rekey).
    private var isInitialKeyExchange: Bool {
        self.previousSessionIdentifier == nil
    }

    init(
        allocator: ByteBufferAllocator,
        loop: EventLoop,
        role: SSHConnectionRole,
        remoteVersion: String,
        protectionSchemes: [NIOSSHTransportProtection.Type],
        previousSessionIdentifier: ByteBuffer?,
        strictKeyExchangeEnabled: Bool = false
    ) {
        self.allocator = allocator
        self.loop = loop
        self.role = role
        self.initialExchangeBytes = allocator.buffer(capacity: 1024)
        self.state = .idle
        self.protectionSchemes = protectionSchemes
        self.previousSessionIdentifier = previousSessionIdentifier
        // Initial KEX negotiates this in `negotiatedAlgorithms`; a rekey inherits the
        // connection's already-negotiated value (the marker is not re-sent on rekey).
        self.strictKexEnabled = strictKeyExchangeEnabled

        switch self.role {
        case .client:
            self.initialExchangeBytes.writeSSHString(Constants.version.utf8)
            self.initialExchangeBytes.writeSSHString(remoteVersion.utf8)
        case .server:
            self.initialExchangeBytes.writeSSHString(remoteVersion.utf8)
            self.initialExchangeBytes.writeSSHString(Constants.version.utf8)
        }
    }

    /// Currently we statically only use a single key exchange message. In future this will expand out to
    /// support arbitrary SSHTransportProtection schemes.
    func createKeyExchangeMessage() -> SSHMessage.KeyExchangeMessage {
        var rng = CSPRNG()

        let encryptionAlgorithms = self.supportedEncryptionAlgorithms
        let macAlgorithms = self.supportedMacAlgorithms

        // During initial key exchange, advertise the strict KEX extension.
        var kexAlgorithms = Self.supportedKeyExchangeAlgorithms
        if self.isInitialKeyExchange {
            switch self.role {
            case .client(let config):
                if config.enableStrictKeyExchange {
                    kexAlgorithms.append(Self.strictKexClientExtension)
                }
                // RFC 8308: advertise willingness to receive SSH_MSG_EXT_INFO.
                // Marker only — never a selectable KEX algorithm. Initial KEX only
                // (a rekey must NOT re-advertise).
                kexAlgorithms.append("ext-info-c")
            case .server(let config):
                if config.enableStrictKeyExchange {
                    kexAlgorithms.append(Self.strictKexServerExtension)
                }
            }
        }

        return .init(
            cookie: rng.randomCookie(allocator: self.allocator),
            keyExchangeAlgorithms: kexAlgorithms,
            serverHostKeyAlgorithms: self.supportedHostKeyAlgorithms,
            encryptionAlgorithmsClientToServer: encryptionAlgorithms,
            encryptionAlgorithmsServerToClient: encryptionAlgorithms,
            macAlgorithmsClientToServer: macAlgorithms,
            macAlgorithmsServerToClient: macAlgorithms,
            compressionAlgorithmsClientToServer: self.role.enableCompression
                ? NIOSSHCompressionAlgorithm.enabledOffer : NIOSSHCompressionAlgorithm.disabledOffer,
            compressionAlgorithmsServerToClient: self.role.enableCompression
                ? NIOSSHCompressionAlgorithm.enabledOffer : NIOSSHCompressionAlgorithm.disabledOffer,
            languagesClientToServer: [],
            languagesServerToClient: [],
            firstKexPacketFollows: false
        )
    }

    mutating func handle(keyExchange message: SSHMessage.KeyExchangeMessage) throws -> SSHMultiMessage? {
        switch self.state {
        case .keyExchangeSent(message: let ourMessage):
            switch self.role {
            case .client:
                self.addKeyExchangeInitMessagesToExchangeBytes(clientsMessage: ourMessage, serversMessage: message)

                // verify algorithms
                let negotiated = try self.negotiatedAlgorithms(message)
                let exchanger = try self.exchangerForAlgorithm(negotiated.negotiatedKeyExchangeAlgorithm)

                // Ok, we need to send the key exchange message.
                let message = SSHMessage.keyExchangeInit(
                    exchanger.initiateKeyExchangeClientSide(allocator: self.allocator)
                )
                self.state = .awaitingKeyExchangeInit(exchange: exchanger, negotiated: negotiated)
                return SSHMultiMessage(message)
            case .server:
                // Write their message in first, then ours.
                self.addKeyExchangeInitMessagesToExchangeBytes(clientsMessage: message, serversMessage: ourMessage)

                let negotiated = try self.negotiatedAlgorithms(message)
                let exchanger = try self.exchangerForAlgorithm(negotiated.negotiatedKeyExchangeAlgorithm)

                // Ok, we're waiting for them to go. They might be sending a wrong guess, which we want to ignore.
                if self.expectingIncorrectGuess(message) {
                    self.state = .awaitingKeyExchangeInitInvalidGuess(exchange: exchanger, negotiated: negotiated)
                } else {
                    self.state = .awaitingKeyExchangeInit(exchange: exchanger, negotiated: negotiated)
                }
                return nil
            }
        case .idle:
            // We received a key exchange message while idle. We will need to send our own key exchange message back,
            // and also follow immediately up with our own key exchange init message.
            let ourMessage = self.createKeyExchangeMessage()

            switch self.role {
            case .client:
                self.addKeyExchangeInitMessagesToExchangeBytes(clientsMessage: ourMessage, serversMessage: message)
            case .server:
                self.addKeyExchangeInitMessagesToExchangeBytes(clientsMessage: message, serversMessage: ourMessage)
            }

            let negotiated = try self.negotiatedAlgorithms(message)
            let exchanger = try self.exchangerForAlgorithm(negotiated.negotiatedKeyExchangeAlgorithm)

            let result: SSHMultiMessage
            switch self.role {
            case .client:
                result = SSHMultiMessage(
                    .keyExchange(ourMessage),
                    SSHMessage.keyExchangeInit(exchanger.initiateKeyExchangeClientSide(allocator: self.allocator))
                )
            case .server:
                result = SSHMultiMessage(.keyExchange(ourMessage))
            }

            self.state = .keyExchangeReceived(
                exchange: exchanger,
                negotiated: negotiated,
                expectingGuess: self.expectingIncorrectGuess(message)
            )
            return result

        case .keyExchangeReceived, .awaitingKeyExchangeInit, .awaitingKeyExchangeInitInvalidGuess,
            .keyExchangeInitReceived, .keyExchangeInitSent, .keysExchanged, .newKeysSent, .newKeysReceived, .complete:
            throw SSHKeyExchangeError.unexpectedMessage
        }
    }

    mutating func send(keyExchange message: SSHMessage.KeyExchangeMessage) {
        switch self.state {
        case .idle:
            self.state = .keyExchangeSent(message: message)
        case .keyExchangeReceived(let exchanger, let negotiated, let expectingGuess):
            switch self.role {
            case .server:
                // Ok, we're waiting for a key exchange init message.
                if expectingGuess {
                    self.state = .awaitingKeyExchangeInitInvalidGuess(exchange: exchanger, negotiated: negotiated)
                } else {
                    self.state = .awaitingKeyExchangeInit(exchange: exchanger, negotiated: negotiated)
                }

            case .client:
                // We're going to send a key exchange init message.
                self.state = .awaitingKeyExchangeInit(exchange: exchanger, negotiated: negotiated)
            }
        case .keyExchangeSent, .awaitingKeyExchangeInit, .awaitingKeyExchangeInitInvalidGuess, .keyExchangeInitReceived,
            .keyExchangeInitSent, .keysExchanged, .newKeysSent, .newKeysReceived, .complete:
            // This is a precondition not a throw because we control the sending of this message.
            preconditionFailure("Cannot send key exchange message after idle")
        }
    }

    mutating func handle(keyExchangeInit message: SSHMessage.KeyExchangeECDHInitMessage) throws -> SSHMultiMessage? {
        switch self.state {
        case .awaitingKeyExchangeInitInvalidGuess(exchange: let exchanger, let negotiated):
            // We're going to ignore this one, we already know it's wrong.
            assert(self.role.isServer, "Clients cannot be expecting invalid guess from the peer")
            self.state = .awaitingKeyExchangeInit(exchange: exchanger, negotiated: negotiated)
            return nil

        case .awaitingKeyExchangeInit(exchange: var exchanger, let negotiated):
            switch self.role {
            case .client:
                throw SSHKeyExchangeError.unexpectedMessage
            case .server(let configuration):
                let (hostKey, hostCertificate) = negotiated.negotiatedHostKey(configuration)
                let (result, reply) = try exchanger.completeKeyExchangeServerSide(
                    clientKeyExchangeMessage: message,
                    serverHostKey: hostKey,
                    serverHostCertificate: hostCertificate,
                    initialExchangeBytes: &self.initialExchangeBytes,
                    allocator: self.allocator,
                    expectedKeySizes: negotiated.negotiatedProtection.keySizes
                )

                let message = SSHMessage.keyExchangeReply(reply)
                self.state = .keyExchangeInitReceived(result: result, negotiated: negotiated)
                return SSHMultiMessage(message, .newKeys)
            }
        case .idle, .keyExchangeSent, .keyExchangeReceived, .keyExchangeInitReceived, .keyExchangeInitSent,
            .keysExchanged, .newKeysSent, .newKeysReceived, .complete:
            throw SSHKeyExchangeError.unexpectedMessage
        }
    }

    mutating func send(keyExchangeInit message: SSHMessage.KeyExchangeECDHInitMessage) {
        switch self.state {
        case .awaitingKeyExchangeInit(exchange: let exchanger, let negotiated):
            precondition(self.role.isClient, "Servers must not send ecdh key exchange init messages")
            self.state = .keyExchangeInitSent(exchange: exchanger, negotiated: negotiated)
        case .idle, .keyExchangeSent, .keyExchangeReceived, .awaitingKeyExchangeInitInvalidGuess, .keyExchangeInitSent,
            .keyExchangeInitReceived, .keysExchanged, .newKeysSent, .newKeysReceived, .complete:
            // This is a precondition not a throw because we control the sending of this message.
            preconditionFailure("Cannot send ECDH key exchange message in state \(self.state)")
        }
    }

    mutating func handle(
        keyExchangeReply message: SSHMessage.KeyExchangeECDHReplyMessage
    ) throws -> EventLoopFuture<SSHMultiMessage?> {
        switch self.state {
        case .keyExchangeInitSent(exchange: var exchanger, let negotiated):
            switch self.role {
            case .client:
                // RFC 8332: for RSA the wire key-blob prefix (`ssh-rsa`) differs
                // from the signature algorithm name ("rsa-sha2-256"/"rsa-sha2-512").
                // The negotiated value is the signature algorithm name; accept
                // either form so single-algorithm clients (probeHostKey) work.
                let acceptsKeyBlobPrefix = message.hostKey.keyPrefix.elementsEqual(negotiated.negotiatedHostKeyAlgorithm.utf8)
                let acceptsSignatureAlg = message.hostKey.signatureAlgorithm.elementsEqual(negotiated.negotiatedHostKeyAlgorithm.utf8)
                // A host key arriving on the wire is an `ssh-rsa` blob (parsed as `.rsaSHA256`),
                // so neither check above matches a negotiated `rsa-sha2-512`. RFC 8332 §1: a
                // single `ssh-rsa` key blob is valid for EITHER SHA-2 signature algorithm, so
                // accept any negotiated `rsa-sha2-*` when the presented blob is `ssh-rsa`.
                let keyIsRSA = message.hostKey.keyPrefix.elementsEqual("ssh-rsa".utf8)
                let negotiatedIsRSASHA2 =
                    negotiated.negotiatedHostKeyAlgorithm == "rsa-sha2-256"
                    || negotiated.negotiatedHostKeyAlgorithm == "rsa-sha2-512"
                guard acceptsKeyBlobPrefix || acceptsSignatureAlg || (keyIsRSA && negotiatedIsRSASHA2) else {
                    throw NIOSSHError.invalidHostKeyForKeyExchange(
                        expected: negotiated.negotiatedHostKeyAlgorithm,
                        got: message.hostKey.keyPrefix
                    )
                }

                let result = try exchanger.receiveServerKeyExchangePayload(
                    serverKeyExchangeMessage: message,
                    initialExchangeBytes: &self.initialExchangeBytes,
                    allocator: self.allocator,
                    expectedKeySizes: negotiated.negotiatedProtection.keySizes
                )

                self.state = .keysExchanged(
                    result: result,
                    protection: try negotiated.negotiatedProtection.init(initialKeys: result.keys),
                    negotiated: negotiated
                )

                // Ok, we've modified the state, now we can ask the user if they like this host key.
                guard case .client(let clientConfig) = self.role else {
                    preconditionFailure("Should not be in .keyExchangeInitSent as server")
                }
                let promise = self.loop.makePromise(of: Void.self)
                clientConfig.serverAuthDelegate.validateHostKey(
                    hostKey: message.hostKey,
                    validationCompletePromise: promise
                )
                return promise.futureResult.map {
                    SSHMultiMessage(SSHMessage.newKeys)
                }
            case .server:
                preconditionFailure("Servers cannot enter key exchange init sent.")
            }
        case .idle, .keyExchangeSent, .keyExchangeReceived, .awaitingKeyExchangeInit,
            .awaitingKeyExchangeInitInvalidGuess, .keyExchangeInitReceived, .keysExchanged, .newKeysSent,
            .newKeysReceived, .complete:
            throw SSHKeyExchangeError.unexpectedMessage
        }
    }

    mutating func send(keyExchangeReply message: SSHMessage.KeyExchangeECDHReplyMessage) throws {
        switch self.state {
        case .keyExchangeInitReceived(let result, let negotiated):
            precondition(self.role.isServer, "Clients cannot enter key exchange init received")
            self.state = .keysExchanged(
                result: result,
                protection: try negotiated.negotiatedProtection.init(initialKeys: result.keys),
                negotiated: negotiated
            )
        case .idle, .keyExchangeSent, .keyExchangeReceived, .awaitingKeyExchangeInit,
            .awaitingKeyExchangeInitInvalidGuess, .keyExchangeInitSent, .keysExchanged, .newKeysSent, .newKeysReceived,
            .complete:
            // This is a precondition not a throw because we control the sending of this message.
            preconditionFailure("Cannot send ECDH key exchange message in state \(self.state)")
        }
    }

    mutating func handleNewKeys() throws -> NIOSSHTransportProtection {
        switch self.state {
        case .keysExchanged(let result, let protection, let negotiated):
            self.state = .newKeysReceived(result: result, protection: protection, negotiated: negotiated)
            return protection
        case .newKeysSent(let result, let protection, _):
            self.state = .complete(result: result)
            return protection
        case .idle, .keyExchangeSent, .keyExchangeReceived, .awaitingKeyExchangeInit,
            .awaitingKeyExchangeInitInvalidGuess, .keyExchangeInitSent, .keyExchangeInitReceived, .newKeysReceived,
            .complete:
            throw SSHKeyExchangeError.unexpectedMessage
        }
    }

    mutating func sendNewKeys() -> NIOSSHTransportProtection {
        switch self.state {
        case .keysExchanged(let result, let protection, let negotiated):
            self.state = .newKeysSent(result: result, protection: protection, negotiated: negotiated)
            return protection
        case .newKeysReceived(let result, let protection, _):
            self.state = .complete(result: result)
            return protection
        case .idle, .keyExchangeSent, .keyExchangeReceived, .awaitingKeyExchangeInit,
            .awaitingKeyExchangeInitInvalidGuess, .keyExchangeInitSent, .keyExchangeInitReceived, .newKeysSent,
            .complete:
            // This is a precondition not a throw because we control the sending of this message.
            preconditionFailure("Cannot send ECDH key exchange message in state \(self.state)")
        }
    }

    private mutating func negotiatedAlgorithms(_ message: SSHMessage.KeyExchangeMessage) throws -> NegotiationResult {
        // During initial key exchange, detect strict KEX support from the peer.
        if self.isInitialKeyExchange {
            switch self.role {
            case .client(let config):
                // We're the client; check if the server advertised strict KEX.
                let serverSupports = message.keyExchangeAlgorithms.contains(Self.strictKexServerExtension[...])
                self.strictKexEnabled = config.enableStrictKeyExchange && serverSupports
            case .server(let config):
                // We're the server; check if the client advertised strict KEX.
                let clientSupports = message.keyExchangeAlgorithms.contains(Self.strictKexClientExtension[...])
                self.strictKexEnabled = config.enableStrictKeyExchange && clientSupports
            }
        }

        // Strip strict KEX extension names from the peer's algorithm list before negotiation.
        let peerKexAlgorithms = message.keyExchangeAlgorithms.filter {
            $0 != Self.strictKexClientExtension[...] && $0 != Self.strictKexServerExtension[...]
        }

        let (keyExchange, hostKey) = try self.negotiatedKeyExchangeAlgorithm(
            peerKeyExchangeAlgorithms: peerKexAlgorithms,
            peerKeyExchangeOffer: message.keyExchangeAlgorithms,
            peerHostKeyAlgorithms: message.serverHostKeyAlgorithms
        )
        // Each side checks the direction it receives in first, as OpenSSH does (kex.c, MODE_IN before MODE_OUT):
        // a client checks server-to-client first, a server client-to-server. When both directions fail, the
        // reported list is the one OpenSSH names.
        let clientToServer: (encryption: Substring, mac: Substring)
        let serverToClient: (encryption: Substring, mac: Substring)
        switch self.role {
        case .client:
            serverToClient = try self.negotiatedTransportProtection(
                peerEncryptionAlgorithms: message.encryptionAlgorithmsServerToClient,
                peerMacAlgorithms: message.macAlgorithmsServerToClient
            )
            clientToServer = try self.negotiatedTransportProtection(
                peerEncryptionAlgorithms: message.encryptionAlgorithmsClientToServer,
                peerMacAlgorithms: message.macAlgorithmsClientToServer
            )
        case .server:
            clientToServer = try self.negotiatedTransportProtection(
                peerEncryptionAlgorithms: message.encryptionAlgorithmsClientToServer,
                peerMacAlgorithms: message.macAlgorithmsClientToServer
            )
            serverToClient = try self.negotiatedTransportProtection(
                peerEncryptionAlgorithms: message.encryptionAlgorithmsServerToClient,
                peerMacAlgorithms: message.macAlgorithmsServerToClient
            )
        }
        let (clientEncryption, clientMAC) = clientToServer
        let (serverEncryption, serverMAC) = serverToClient

        // We only support symmetrical negotiation results.
        guard clientEncryption == serverEncryption, clientMAC == serverMAC else {
            throw NIOSSHError.keyExchangeNegotiationFailure
        }

        // Ok, now we need to find the right transport protection scheme. This can technically fail.
        guard
            let scheme = self.protectionSchemes.first(where: {
                $0.cipherName == clientEncryption && ($0.macName == nil || $0.macName! == clientMAC)
            })
        else {
            throw NIOSSHError.keyExchangeNegotiationFailure
        }

        // Negotiate compression using the client-preference list.
        let clientComp: [Substring]
        let serverComp: [Substring]
        switch self.role {
        case .client:
            clientComp = self.role.enableCompression
                ? NIOSSHCompressionAlgorithm.enabledOffer : NIOSSHCompressionAlgorithm.disabledOffer
            serverComp = message.compressionAlgorithmsClientToServer
        case .server:
            clientComp = message.compressionAlgorithmsClientToServer
            serverComp = self.role.enableCompression
                ? NIOSSHCompressionAlgorithm.enabledOffer : NIOSSHCompressionAlgorithm.disabledOffer
        }
        let compName = clientComp.first(where: { serverComp.contains($0) }) ?? "none"
        let negotiatedCompression = NIOSSHCompressionAlgorithm(wireName: compName) ?? .none

        // Persist the negotiated compression on the machine so it survives the `.complete`
        // transition (which drops the NegotiationResult). The connection state machine reads
        // this at NEWKEYS / USERAUTH_SUCCESS to install the codec.
        self.negotiatedCompressionAlgorithm = negotiatedCompression

        // Great, we have a protection scheme. Build the negotiation result.
        return NegotiationResult(
            negotiatedKeyExchangeAlgorithm: keyExchange,
            negotiatedHostKeyAlgorithm: hostKey,
            negotiatedProtection: scheme,
            negotiatedCompression: negotiatedCompression
        )
    }

    private func negotiatedKeyExchangeAlgorithm(
        peerKeyExchangeAlgorithms: [Substring],
        peerKeyExchangeOffer: [Substring],
        peerHostKeyAlgorithms: [Substring]
    ) throws -> (keyExchange: Substring, hostKey: Substring) {
        // From RFC 4253:
        //
        // > The first algorithm MUST be the preferred (and guessed) algorithm.  If
        // > both sides make the same guess, that algorithm MUST be used.
        // > Otherwise, the following algorithm MUST be used to choose a key
        // > exchange method: Iterate over client's kex algorithms, one at a
        // > time.  Choose the first algorithm that satisfies the following
        // > conditions:
        // >
        // > +  the server also supports the algorithm,
        // >
        // > +  if the algorithm requires an encryption-capable host key,
        // >    there is an encryption-capable algorithm on the server's
        // >    server_host_key_algorithms that is also supported by the
        // >    client, and
        // >
        // > +  if the algorithm requires a signature-capable host key,
        // >    there is a signature-capable algorithm on the server's
        // >    server_host_key_algorithms that is also supported by the
        // >    client.
        // >
        // > If no algorithm satisfying all these conditions can be found, the
        // > connection fails, and both sides MUST disconnect.

        // Ok, rephrase as client and server instead of us and them.
        let clientAlgorithms: [Substring]
        let serverAlgorithms: [Substring]
        let clientHostKeyAlgorithms: [Substring]
        let serverHostKeyAlgorithms: [Substring]

        switch self.role {
        case .client:
            clientAlgorithms = Self.supportedKeyExchangeAlgorithms
            serverAlgorithms = peerKeyExchangeAlgorithms
            clientHostKeyAlgorithms = self.supportedHostKeyAlgorithms
            serverHostKeyAlgorithms = peerHostKeyAlgorithms
        case .server:
            clientAlgorithms = peerKeyExchangeAlgorithms
            serverAlgorithms = Self.supportedKeyExchangeAlgorithms
            clientHostKeyAlgorithms = peerHostKeyAlgorithms
            serverHostKeyAlgorithms = self.supportedHostKeyAlgorithms
        }

        // Let's find the first protocol the client supports that the server does too.
        for algorithm in clientAlgorithms {
            guard serverAlgorithms.contains(algorithm) else {
                continue
            }

            // Ok, got one. We need a signing capable host key algorithm, which for us is all of them.
            // Again, we prefer the first one the client supports that the server does too.
            for hostKeyAlgorithm in clientHostKeyAlgorithms {
                guard serverHostKeyAlgorithms.contains(hostKeyAlgorithm) else {
                    continue
                }

                // Got one! This one works.
                return (keyExchange: algorithm, hostKey: hostKeyAlgorithm)
            }
        }

        // Completed the loop with usable protocols, we have to throw. Name the list that had nothing in
        // common, as OpenSSH does: the key exchange methods first, then the host key algorithms. The offer
        // is the peer's whole list, as it sent it.
        if clientAlgorithms.contains(where: { serverAlgorithms.contains($0) }) {
            throw NIOSSHError.noMatchingAlgorithm(.hostKey, peerOffer: peerHostKeyAlgorithms)
        }
        throw NIOSSHError.noMatchingAlgorithm(.keyExchange, peerOffer: peerKeyExchangeOffer)
    }

    private func negotiatedTransportProtection(
        peerEncryptionAlgorithms: [Substring],
        peerMacAlgorithms: [Substring]
    ) throws -> (encryption: Substring, mac: Substring) {
        // Ok, rephrase as client and server instead of us and them.
        let clientEncryptionAlgorithms: [Substring]
        let serverEncryptionAlgorithms: [Substring]
        let clientMACAlgorithms: [Substring]
        let serverMACAlgorithms: [Substring]

        switch self.role {
        case .client:
            clientEncryptionAlgorithms = self.supportedEncryptionAlgorithms
            clientMACAlgorithms = self.supportedMacAlgorithms
            serverEncryptionAlgorithms = peerEncryptionAlgorithms
            serverMACAlgorithms = peerMacAlgorithms
        case .server:
            clientEncryptionAlgorithms = peerEncryptionAlgorithms
            clientMACAlgorithms = peerMacAlgorithms
            serverEncryptionAlgorithms = self.supportedEncryptionAlgorithms
            serverMACAlgorithms = self.supportedMacAlgorithms
        }

        // Ok, the algorithm is that we choose the first encryption and MAC algorithm in the client's list that
        // is in the server's list as well.
        guard let encryption = clientEncryptionAlgorithms.first(where: { serverEncryptionAlgorithms.contains($0) })
        else {
            throw NIOSSHError.noMatchingAlgorithm(.cipher, peerOffer: peerEncryptionAlgorithms)
        }

        // Ok great, now work out what we negotiated as a MAC.
        guard let mac = clientMACAlgorithms.first(where: { serverMACAlgorithms.contains($0) }) else {
            throw NIOSSHError.noMatchingAlgorithm(.mac, peerOffer: peerMacAlgorithms)
        }

        return (encryption, mac)
    }

    private mutating func addKeyExchangeInitMessagesToExchangeBytes(
        clientsMessage: SSHMessage.KeyExchangeMessage,
        serversMessage: SSHMessage.KeyExchangeMessage
    ) {
        // Write the client's bytes to the exchange bytes first.
        self.initialExchangeBytes.writeCompositeSSHString { buffer in
            buffer.writeSSHMessage(.keyExchange(clientsMessage))
        }

        self.initialExchangeBytes.writeCompositeSSHString { buffer in
            buffer.writeSSHMessage(.keyExchange(serversMessage))
        }
    }

    private func exchangerForAlgorithm(_ algorithm: Substring) throws -> EllipticCurveKeyExchangeProtocol {
        for implementation in Self.supportedKeyExchangeImplementations {
            if implementation.keyExchangeAlgorithmNames.contains(algorithm) {
                return implementation.init(
                    ourRole: self.role,
                    previousSessionIdentifier: self.previousSessionIdentifier
                )
            }
        }

        // Huh, we didn't find it. Weird error.
        throw NIOSSHError.keyExchangeNegotiationFailure
    }

    private func expectingIncorrectGuess(_ kexMessage: SSHMessage.KeyExchangeMessage) -> Bool {
        // A guess is wrong if the key exchange algorithm and/or the host key algorithm differ from our preference.
        kexMessage.firstKexPacketFollows
            && (kexMessage.keyExchangeAlgorithms.first != Self.supportedKeyExchangeAlgorithms.first
                || kexMessage.serverHostKeyAlgorithms.first != self.supportedHostKeyAlgorithms.first)
    }

    // The host key algorithms supported by this peer, in order of preference.
    private var supportedHostKeyAlgorithms: [Substring] {
        switch self.role {
        case .client(let configuration):
            // Honor a caller-supplied preferred list when non-nil/non-empty, keeping only the names this
            // library verifies. A name it cannot verify (`ssh-rsa`, RSA over SHA-1) is never advertised; a
            // list left empty by that advertises nothing, so negotiation fails with
            // `keyExchangeNegotiationFailure` instead of widening to the built-in list.
            // Host certificate names are offered only when listed: the caller knows whether a certificate
            // authority it trusts covers this host, as OpenSSH's order_hostkeyalgs does.
            if let preferred = configuration.preferredHostKeyAlgorithms, !preferred.isEmpty {
                return preferred.filter {
                    Self.supportedServerHostKeyAlgorithms.contains($0)
                        || Self.supportedHostCertificateAlgorithms.contains($0)
                }
            }
            return Self.supportedServerHostKeyAlgorithms
        case .server(let configuration):
            return configuration.hostKeys.flatMap { key in
                configuration.hostCertificates.compactMap { $0.key == key.publicKey ? $0.hostKeyAlgorithm : nil }
                    + key.hostKeyAlgorithms
            }
        }
    }

    /// The encryption algorithms supported by this peer, in order of preference.
    ///
    /// Multiple registered schemes can share a cipher name (e.g. each `aes*-ctr` cipher is
    /// paired with four different MACs), so we de-duplicate by first-seen order to keep the
    /// advertised KEXINIT cipher list free of repeats while preserving preference ordering.
    private var supportedEncryptionAlgorithms: [Substring] {
        var seen = Set<Substring>()
        return self.protectionSchemes.compactMap {
            let n = Substring($0.cipherName)
            return seen.insert(n).inserted ? n : nil
        }
    }

    /// The MAC algorithms supported by this peer, in order of preference.
    private var supportedMacAlgorithms: [Substring] {
        var seen = Set<Substring>()
        let schemes = self.protectionSchemes.compactMap { $0.macName }.compactMap { name -> Substring? in
            let n = Substring(name)
            return seen.insert(n).inserted ? n : nil
        }

        // We do a weird thing here: if there are no MAC schemes, we lie and put one in. This is
        // because some schemes (such as AES-GCM in OpenSSH mode) ignore the MAC negotiation.
        // Worse case, we fail out later in the handshake because the peer actually wanted it.
        if schemes.isEmpty {
            return ["hmac-sha2-256"]
        } else {
            return schemes
        }
    }
}

extension SSHKeyExchangeStateMachine {
    // For now this is a static list.
    static let supportedKeyExchangeImplementations: [EllipticCurveKeyExchangeProtocol.Type] = {
        var implementations: [EllipticCurveKeyExchangeProtocol.Type] = [
            EllipticCurveKeyExchange<P384.KeyAgreement.PrivateKey>.self,
            EllipticCurveKeyExchange<P256.KeyAgreement.PrivateKey>.self,
            EllipticCurveKeyExchange<P521.KeyAgreement.PrivateKey>.self,
            EllipticCurveKeyExchange<Curve25519.KeyAgreement.PrivateKey>.self,
        ]
        // Post-quantum hybrid, advertised FIRST (highest preference), matching OpenSSH 9.9+ default:
        // a PQ-capable peer negotiates the hybrid; peers without it fall through to the classical
        // curves. Gated on macOS 26 / iOS 26 etc. because swift-crypto re-exports CryptoKit's
        // MLKEM768 on Apple platforms; below that floor the hybrid is simply absent (and on Linux the
        // `*` case is true, so it IS offered) — negotiation then uses classical, no API break.
        if #available(macOS 26.0, iOS 26.0, watchOS 26.0, tvOS 26.0, visionOS 26.0, *) {
            implementations.insert(MLKEM768X25519KeyExchange.self, at: 0)
        }
        return implementations
    }()

    static let supportedKeyExchangeAlgorithms: [Substring] = supportedKeyExchangeImplementations.flatMap {
        $0.keyExchangeAlgorithmNames
    }

    /// All known host key algorithms, in OpenSSH preference order.
    ///
    /// RSA SHA-2 variants are appended after the ed25519/ECDSA entries (`rsa-sha2-512`
    /// before `rsa-sha2-256`, matching OpenSSH preference). `ssh-rsa` (RFC 8332 legacy
    /// SHA-1) is not supported at all: this list is also the filter applied to
    /// `SSHClientConfiguration.preferredHostKeyAlgorithms`, so no configuration advertises it.
    static let supportedServerHostKeyAlgorithms: [Substring] = [
        "ssh-ed25519", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp521",
        "rsa-sha2-512", "rsa-sha2-256",
    ]

    /// The host certificate algorithms a client may list in `SSHClientConfiguration.preferredHostKeyAlgorithms`.
    /// None is offered by default. RSA certificates are absent: their wire blob name,
    /// `ssh-rsa-cert-v01@openssh.com`, is not read by this library.
    static let supportedHostCertificateAlgorithms: [Substring] = [
        "ssh-ed25519-cert-v01@openssh.com", "ecdsa-sha2-nistp256-cert-v01@openssh.com",
        "ecdsa-sha2-nistp384-cert-v01@openssh.com", "ecdsa-sha2-nistp521-cert-v01@openssh.com",
    ]

    /// Strict KEX extension names (Terrapin CVE-2023-48795 mitigation).
    static let strictKexClientExtension: Substring = "kex-strict-c-v00@openssh.com"
    static let strictKexServerExtension: Substring = "kex-strict-s-v00@openssh.com"
}

extension SSHKeyExchangeStateMachine {
    struct NegotiationResult {
        var negotiatedKeyExchangeAlgorithm: Substring

        var negotiatedHostKeyAlgorithm: Substring

        var negotiatedProtection: NIOSSHTransportProtection.Type

        var negotiatedCompression: NIOSSHCompressionAlgorithm

        /// The key that signs the exchange and, when a certificate name was negotiated, the certificate presented
        /// in its place.
        func negotiatedHostKey(
            _ configuration: SSHServerConfiguration
        ) -> (key: NIOSSHPrivateKey, certificate: NIOSSHCertifiedPublicKey?) {
            if let certificate = configuration.hostCertificates.first(where: { certificate in
                certificate.hostKeyAlgorithm == self.negotiatedHostKeyAlgorithm
                    && configuration.hostKeys.contains { $0.publicKey == certificate.key }
            }) {
                return (configuration.hostKeys.first { $0.publicKey == certificate.key }!, certificate)
            }
            // This force-unwrap is safe: to fail to obtain it is a programming error, as we must have negotiated
            // the host key algorithm.
            return (configuration.hostKeys.first { $0.hostKeyAlgorithms.contains(self.negotiatedHostKeyAlgorithm) }!, nil)
        }
    }

    /// Obtains the session ID, if we have one already.
    var sessionID: ByteBuffer? {
        switch self.state {
        case .keyExchangeInitReceived(let result, _),
            .keysExchanged(let result, _, _),
            .newKeysSent(let result, _, _),
            .newKeysReceived(let result, _, _),
            .complete(let result):
            return result.sessionID

        case .idle, .keyExchangeSent, .keyExchangeReceived, .awaitingKeyExchangeInit,
            .awaitingKeyExchangeInitInvalidGuess, .keyExchangeInitSent:
            return nil
        }
    }

    var _testOnly_negotiatedHostKeyAlgorithm: Substring? {
        switch self.state {
        case .idle, .keyExchangeSent, .complete:
            return nil

        case .keyExchangeReceived(_, let negotiated, _),
            .awaitingKeyExchangeInitInvalidGuess(_, let negotiated),
            .awaitingKeyExchangeInit(_, let negotiated),
            .keyExchangeInitReceived(_, let negotiated),
            .keyExchangeInitSent(_, let negotiated),
            .keysExchanged(_, _, let negotiated),
            .newKeysReceived(_, _, let negotiated),
            .newKeysSent(_, _, let negotiated):
            return negotiated.negotiatedHostKeyAlgorithm
        }
    }

    /// Test-only: the compression algorithm carried in the current negotiation state,
    /// or `nil` before negotiation completes / after the machine reaches `.complete`.
    /// Existing KEX tests read this immediately after `handle(keyExchange:)`, while the
    /// machine still carries the `NegotiationResult`. Non-test code should read the
    /// stored `negotiatedCompressionAlgorithm` instead, which survives `.complete`.
    var _testOnly_negotiatedCompression: NIOSSHCompressionAlgorithm? {
        switch self.state {
        case .idle, .keyExchangeSent, .complete:
            return nil

        case .keyExchangeReceived(_, let negotiated, _),
            .awaitingKeyExchangeInitInvalidGuess(_, let negotiated),
            .awaitingKeyExchangeInit(_, let negotiated),
            .keyExchangeInitReceived(_, let negotiated),
            .keyExchangeInitSent(_, let negotiated),
            .keysExchanged(_, _, let negotiated),
            .newKeysReceived(_, _, let negotiated),
            .newKeysSent(_, _, let negotiated):
            return negotiated.negotiatedCompression
        }
    }
}

extension CSPRNG {
    /// A SSH key exchange cookie is 16 random bytes.
    fileprivate mutating func randomCookie(allocator: ByteBufferAllocator) -> ByteBuffer {
        var buffer = allocator.buffer(capacity: 16)
        buffer.writeInteger(self.next())
        buffer.writeInteger(self.next())
        assert(buffer.readableBytes == 16)
        return buffer
    }
}
