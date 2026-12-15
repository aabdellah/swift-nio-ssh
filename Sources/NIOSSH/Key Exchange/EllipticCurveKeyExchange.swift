//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2019-2020 Apple Inc. and the SwiftNIO project authors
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
import NIOFoundationCompat

#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

/// This protocol defines a container used by the key exchange state machine to manage key exchange.
/// This type erases the specific key exchanger.
protocol EllipticCurveKeyExchangeProtocol: _NIOSSHSendableMetatype {
    init(ourRole: SSHConnectionRole, previousSessionIdentifier: ByteBuffer?)

    func initiateKeyExchangeClientSide(allocator: ByteBufferAllocator) -> SSHMessage.KeyExchangeECDHInitMessage

    /// `serverHostCertificate`, when present, certifies `serverHostKey`: it is the host key the reply carries and
    /// the exchange hash covers, while `serverHostKey` signs.
    mutating func completeKeyExchangeServerSide(
        clientKeyExchangeMessage message: SSHMessage.KeyExchangeECDHInitMessage,
        serverHostKey: NIOSSHPrivateKey,
        serverHostCertificate: NIOSSHCertifiedPublicKey?,
        initialExchangeBytes: inout ByteBuffer,
        allocator: ByteBufferAllocator,
        expectedKeySizes: ExpectedKeySizes
    ) throws -> (KeyExchangeResult, SSHMessage.KeyExchangeECDHReplyMessage)

    mutating func receiveServerKeyExchangePayload(
        serverKeyExchangeMessage message: SSHMessage.KeyExchangeECDHReplyMessage,
        initialExchangeBytes: inout ByteBuffer,
        allocator: ByteBufferAllocator,
        expectedKeySizes: ExpectedKeySizes
    ) throws -> KeyExchangeResult

    static var keyExchangeAlgorithmNames: [Substring] { get }
}

extension EllipticCurveKeyExchangeProtocol {
    /// The server side of the exchange presenting the plain host key.
    mutating func completeKeyExchangeServerSide(
        clientKeyExchangeMessage message: SSHMessage.KeyExchangeECDHInitMessage,
        serverHostKey: NIOSSHPrivateKey,
        initialExchangeBytes: inout ByteBuffer,
        allocator: ByteBufferAllocator,
        expectedKeySizes: ExpectedKeySizes
    ) throws -> (KeyExchangeResult, SSHMessage.KeyExchangeECDHReplyMessage) {
        try self.completeKeyExchangeServerSide(
            clientKeyExchangeMessage: message,
            serverHostKey: serverHostKey,
            serverHostCertificate: nil,
            initialExchangeBytes: &initialExchangeBytes,
            allocator: allocator,
            expectedKeySizes: expectedKeySizes
        )
    }
}

struct EllipticCurveKeyExchange<PrivateKey: ECDHCompatiblePrivateKey>: EllipticCurveKeyExchangeProtocol {
    private var previousSessionIdentifier: ByteBuffer?
    private var ourKey: PrivateKey
    private var theirKey: PrivateKey.PublicKey?
    private var ourRole: SSHConnectionRole
    private var sharedSecret: SharedSecret?

    init(ourRole: SSHConnectionRole, previousSessionIdentifier: ByteBuffer?) {
        self.ourRole = ourRole
        self.ourKey = PrivateKey()
        self.previousSessionIdentifier = previousSessionIdentifier
    }
}

extension EllipticCurveKeyExchange {
    static var keyExchangeAlgorithmNames: [Substring] {
        PrivateKey.keyExchangeAlgorithmNames
    }

    /// Initiates key exchange by producing an SSH message.
    ///
    /// For now, we just return the ByteBuffer containing the SSH string.
    func initiateKeyExchangeClientSide(allocator: ByteBufferAllocator) -> SSHMessage.KeyExchangeECDHInitMessage {
        precondition(self.ourRole.isClient, "Only clients may initiate the client side key exchange!")

        // The largest key we're likely to end up with here is 256 bytes.
        var buffer = allocator.buffer(capacity: 256)
        self.ourKey.publicKey.write(to: &buffer)

        return .init(publicKey: buffer)
    }

    /// Handles receiving the client key exchange payload on the server side.
    ///
    /// - parameters:
    ///     - message: The received client key exchange message.
    ///     - serverHostKey: The host key belonging to this server.
    ///     - serverHostCertificate: A certificate for `serverHostKey` to present in its place, if negotiated.
    ///     - initialExchangeBytes: The initial bytes of the exchange, suitable for writing into the exchange hash.
    ///     - allocator: A `ByteBufferAllocator` suitable for this connection.
    ///     - expectedKeySizes: The sizes of the keys we need to generate.
    mutating func completeKeyExchangeServerSide(
        clientKeyExchangeMessage message: SSHMessage.KeyExchangeECDHInitMessage,
        serverHostKey: NIOSSHPrivateKey,
        serverHostCertificate: NIOSSHCertifiedPublicKey?,
        initialExchangeBytes: inout ByteBuffer,
        allocator: ByteBufferAllocator,
        expectedKeySizes: ExpectedKeySizes
    ) throws -> (KeyExchangeResult, SSHMessage.KeyExchangeECDHReplyMessage) {
        precondition(self.ourRole.isServer, "Only servers may receive a client key exchange packet!")
        let presentedHostKey = serverHostCertificate.map(NIOSSHPublicKey.init) ?? serverHostKey.publicKey

        // With that, we have enough to finalize the key exchange.
        let kexResult = try self.finalizeKeyExchange(
            theirKeyBytes: message.publicKey,
            initialExchangeBytes: &initialExchangeBytes,
            serverHostKey: presentedHostKey,
            allocator: allocator,
            expectedKeySizes: expectedKeySizes
        )

        // We should now sign the exchange hash.
        let exchangeHashSignature = try serverHostKey.sign(digest: kexResult.exchangeHash)

        // Ok, time to write the final message. We need to write our public key into it.
        // The largest key we're likely to end up with here is 256 bytes.
        var publicKeyBytes = allocator.buffer(capacity: 256)
        self.ourKey.publicKey.write(to: &publicKeyBytes)

        // Now we have all we need.
        let responseMessage = SSHMessage.KeyExchangeECDHReplyMessage(
            hostKey: presentedHostKey,
            publicKey: publicKeyBytes,
            signature: exchangeHashSignature
        )

        return (KeyExchangeResult(kexResult), responseMessage)
    }

    /// Handles receiving the server key exchange payload on the client side.
    ///
    /// This function calculates the exchange hash and generates keys, and then verifies the exchange hash matches the server host key.
    ///
    /// - parameters:
    ///     - message: The received server key exchange message.
    ///     - initialExchangeBytes: The initial bytes of the exchange, suitable for writing into the exchange hash.
    ///     - allocator: A `ByteBufferAllocator` suitable for this connection.
    ///     - expectedKeySizes: The sizes of the keys we need to generate.
    mutating func receiveServerKeyExchangePayload(
        serverKeyExchangeMessage message: SSHMessage.KeyExchangeECDHReplyMessage,
        initialExchangeBytes: inout ByteBuffer,
        allocator: ByteBufferAllocator,
        expectedKeySizes: ExpectedKeySizes
    ) throws -> KeyExchangeResult {
        precondition(self.ourRole.isClient, "Only clients may receive a server key exchange packet!")

        // Ok, we have a few steps here. Firstly, we need to extract the server's public key and generate our shared
        // secret. Then we need to validate that we didn't generate a weak shared secret (possible under some cases),
        // as this must fail the key exchange process.
        //
        // With that done, we need to compute the exchange hash by appending the extra information we received from the
        // key exchange machinery. We then verify this hash using the server host key.
        //
        // Finally, we return our generated keys to the state machine.

        let kexResult = try self.finalizeKeyExchange(
            theirKeyBytes: message.publicKey,
            initialExchangeBytes: &initialExchangeBytes,
            serverHostKey: message.hostKey,
            allocator: allocator,
            expectedKeySizes: expectedKeySizes
        )

        // We can now verify signature over the exchange hash.
        guard message.hostKey.isValidSignature(message.signature, for: kexResult.exchangeHash) else {
            throw NIOSSHError.invalidExchangeHashSignature
        }

        // Great, all done here.
        return KeyExchangeResult(kexResult)
    }

    private mutating func finalizeKeyExchange(
        theirKeyBytes: ByteBuffer,
        initialExchangeBytes: inout ByteBuffer,
        serverHostKey: NIOSSHPublicKey,
        allocator: ByteBufferAllocator,
        expectedKeySizes: ExpectedKeySizes
    ) throws -> EllipticCurveKeyExchangeResult {
        self.theirKey = try PrivateKey.PublicKey(buffer: theirKeyBytes)
        self.sharedSecret = try self.ourKey.generatedSharedSecret(with: self.theirKey!)

        // Ok, we have a nice shared secret. Now we want to generate the exchange hash. We were given the initial
        // portion from the state machine: here we just need to append the Curve25519 parts. That is:
        //
        // - the public host key bytes, as an SSH string
        // - the client public key octet string
        // - the server public key octet string
        // - the shared secret, as an mpint.
        initialExchangeBytes.writeCompositeSSHString {
            $0.writeSSHHostKey(serverHostKey)
        }

        switch self.ourRole {
        case .client:
            initialExchangeBytes.writeCompositeSSHString { self.ourKey.publicKey.write(to: &$0) }
            initialExchangeBytes.writeCompositeSSHString { self.theirKey!.write(to: &$0) }
        case .server:
            initialExchangeBytes.writeCompositeSSHString { self.theirKey!.write(to: &$0) }
            initialExchangeBytes.writeCompositeSSHString { self.ourKey.publicKey.write(to: &$0) }
        }

        // Handling the shared secret is more awkward. We want to avoid putting the shared secret into unsecured
        // memory if we can, so rather than writing it into a bytebuffer, we'd like to hand it to CryptoKit directly
        // for signing. That means we need to set up our signing context.
        var hasher = PrivateKey.Hasher()
        hasher.update(data: initialExchangeBytes.readableBytesView)

        // Finally, we update with the shared secret
        hasher.updateAsMPInt(sharedSecret: self.sharedSecret!)

        // Ok, now finalize the exchange hash. If we don't have a previous session identifier at this stage, we do now!
        let exchangeHash = hasher.finalize()

        let sessionID: ByteBuffer
        if let previousSessionIdentifier = self.previousSessionIdentifier {
            sessionID = previousSessionIdentifier
        } else {
            var hashBytes = allocator.buffer(capacity: PrivateKey.Hasher.Digest.byteCount)
            hashBytes.writeContiguousBytes(exchangeHash)
            sessionID = hashBytes
        }

        // Now we can generate the keys.
        let keys = self.generateKeys(
            sharedSecret: self.sharedSecret!,
            exchangeHash: exchangeHash,
            sessionID: sessionID,
            expectedKeySizes: expectedKeySizes
        )

        // All done!
        return EllipticCurveKeyExchangeResult(sessionID: sessionID, exchangeHash: exchangeHash, keys: keys)
    }

    private func generateKeys(
        sharedSecret: SharedSecret,
        exchangeHash: PrivateKey.Hasher.Digest,
        sessionID: ByteBuffer,
        expectedKeySizes: ExpectedKeySizes
    ) -> NIOSSHSessionKeys {
        // Cool, now it's time to generate the keys. In my ideal world I'd have a mechanism to handle this digest securely, but this is
        // not available in CryptoKit so we're going to spill these keys all over the heap and the stack. This isn't ideal, but I don't
        // think the risk is too bad.
        //
        // We generate these as follows:
        //
        // - Initial IV client to server: HASH(K || H || "A" || session_id)
        //    (Here K is encoded as mpint and "A" as byte and session_id as raw
        //    data.  "A" means the single character A, ASCII 65).
        // - Initial IV server to client: HASH(K || H || "B" || session_id)
        // - Encryption key client to server: HASH(K || H || "C" || session_id)
        // - Encryption key server to client: HASH(K || H || "D" || session_id)
        // - Integrity key client to server: HASH(K || H || "E" || session_id)
        // - Integrity key server to client: HASH(K || H || "F" || session_id)
        //
        // As all of these hashes begin the same way we save a trivial amount of compute by
        // using the value semantics of the hasher.
        var baseHasher = PrivateKey.Hasher()
        baseHasher.updateAsMPInt(sharedSecret: sharedSecret)
        exchangeHash.withUnsafeBytes { hashPtr in
            baseHasher.update(bufferPointer: hashPtr)
        }

        switch self.ourRole {
        case .client:
            return NIOSSHSessionKeys(
                initialInboundIV: self.generateServerToClientIV(
                    baseHasher: baseHasher,
                    sessionID: sessionID,
                    expectedKeySize: expectedKeySizes.ivSize
                ),
                initialOutboundIV: self.generateClientToServerIV(
                    baseHasher: baseHasher,
                    sessionID: sessionID,
                    expectedKeySize: expectedKeySizes.ivSize
                ),
                inboundEncryptionKey: self.generateServerToClientEncryptionKey(
                    baseHasher: baseHasher,
                    sessionID: sessionID,
                    expectedKeySize: expectedKeySizes.encryptionKeySize
                ),
                outboundEncryptionKey: self.generateClientToServerEncryptionKey(
                    baseHasher: baseHasher,
                    sessionID: sessionID,
                    expectedKeySize: expectedKeySizes.encryptionKeySize
                ),
                inboundMACKey: self.generateServerToClientMACKey(
                    baseHasher: baseHasher,
                    sessionID: sessionID,
                    expectedKeySize: expectedKeySizes.macKeySize
                ),
                outboundMACKey: self.generateClientToServerMACKey(
                    baseHasher: baseHasher,
                    sessionID: sessionID,
                    expectedKeySize: expectedKeySizes.macKeySize
                )
            )
        case .server:
            return NIOSSHSessionKeys(
                initialInboundIV: self.generateClientToServerIV(
                    baseHasher: baseHasher,
                    sessionID: sessionID,
                    expectedKeySize: expectedKeySizes.ivSize
                ),
                initialOutboundIV: self.generateServerToClientIV(
                    baseHasher: baseHasher,
                    sessionID: sessionID,
                    expectedKeySize: expectedKeySizes.ivSize
                ),
                inboundEncryptionKey: self.generateClientToServerEncryptionKey(
                    baseHasher: baseHasher,
                    sessionID: sessionID,
                    expectedKeySize: expectedKeySizes.encryptionKeySize
                ),
                outboundEncryptionKey: self.generateServerToClientEncryptionKey(
                    baseHasher: baseHasher,
                    sessionID: sessionID,
                    expectedKeySize: expectedKeySizes.encryptionKeySize
                ),
                inboundMACKey: self.generateClientToServerMACKey(
                    baseHasher: baseHasher,
                    sessionID: sessionID,
                    expectedKeySize: expectedKeySizes.macKeySize
                ),
                outboundMACKey: self.generateServerToClientMACKey(
                    baseHasher: baseHasher,
                    sessionID: sessionID,
                    expectedKeySize: expectedKeySizes.macKeySize
                )
            )
        }
    }

    private func generateClientToServerIV(
        baseHasher: PrivateKey.Hasher,
        sessionID: ByteBuffer,
        expectedKeySize: Int
    ) -> [UInt8] {
        self.deriveKey(
            baseHasher: baseHasher,
            discriminatorByte: UInt8(ascii: "A"),
            sessionID: sessionID,
            length: expectedKeySize
        )
    }

    private func generateServerToClientIV(
        baseHasher: PrivateKey.Hasher,
        sessionID: ByteBuffer,
        expectedKeySize: Int
    ) -> [UInt8] {
        self.deriveKey(
            baseHasher: baseHasher,
            discriminatorByte: UInt8(ascii: "B"),
            sessionID: sessionID,
            length: expectedKeySize
        )
    }

    private func generateClientToServerEncryptionKey(
        baseHasher: PrivateKey.Hasher,
        sessionID: ByteBuffer,
        expectedKeySize: Int
    ) -> SymmetricKey {
        SymmetricKey(
            data: self.deriveKey(
                baseHasher: baseHasher,
                discriminatorByte: UInt8(ascii: "C"),
                sessionID: sessionID,
                length: expectedKeySize
            )
        )
    }

    private func generateServerToClientEncryptionKey(
        baseHasher: PrivateKey.Hasher,
        sessionID: ByteBuffer,
        expectedKeySize: Int
    ) -> SymmetricKey {
        SymmetricKey(
            data: self.deriveKey(
                baseHasher: baseHasher,
                discriminatorByte: UInt8(ascii: "D"),
                sessionID: sessionID,
                length: expectedKeySize
            )
        )
    }

    private func generateClientToServerMACKey(
        baseHasher: PrivateKey.Hasher,
        sessionID: ByteBuffer,
        expectedKeySize: Int
    ) -> SymmetricKey {
        SymmetricKey(
            data: self.deriveKey(
                baseHasher: baseHasher,
                discriminatorByte: UInt8(ascii: "E"),
                sessionID: sessionID,
                length: expectedKeySize
            )
        )
    }

    private func generateServerToClientMACKey(
        baseHasher: PrivateKey.Hasher,
        sessionID: ByteBuffer,
        expectedKeySize: Int
    ) -> SymmetricKey {
        SymmetricKey(
            data: self.deriveKey(
                baseHasher: baseHasher,
                discriminatorByte: UInt8(ascii: "F"),
                sessionID: sessionID,
                length: expectedKeySize
            )
        )
    }

    /// RFC 4253 §7.2 key derivation. The `baseHasher` must already be seeded with `K(mpint) ‖ H`.
    ///
    /// `K1 = HASH(K ‖ H ‖ X ‖ session_id)` where `X` is `discriminatorByte`, and for keys longer
    /// than a single digest, `Kn = HASH(K ‖ H ‖ K1 ‖ … ‖ K(n-1))`. The derived key is the
    /// first `length` bytes of `K1 ‖ K2 ‖ …`.
    private func deriveKey(
        baseHasher: PrivateKey.Hasher,      // already fed K(mpint) ‖ H
        discriminatorByte: UInt8,
        sessionID: ByteBuffer,
        length: Int
    ) -> [UInt8] {
        precondition(length <= 64, "C1 sanity bound: no current scheme needs > 64 bytes")
        var h = baseHasher
        h.update(byte: discriminatorByte)
        h.update(data: sessionID.readableBytesView)
        var out = Array(h.finalize())                 // K1
        while out.count < length {
            var hn = baseHasher                       // re-copy K‖H-seeded hasher
            hn.update(data: out)                      // feed K1‖…‖K(n-1)
            out.append(contentsOf: hn.finalize())     // append Kn
        }
        return Array(out.prefix(length))
    }
}

extension EllipticCurveKeyExchange {
    /// The internal result of a key exchange operation.
    ///
    /// This is like `KeyExchangeResult`, but includes the exchange hash for signing purposes.
    fileprivate struct EllipticCurveKeyExchangeResult {
        var sessionID: ByteBuffer

        var exchangeHash: PrivateKey.Hasher.Digest

        var keys: NIOSSHSessionKeys
    }
}

extension KeyExchangeResult {
    fileprivate init<PrivateKey: ECDHCompatiblePrivateKey>(
        _ innerResult: EllipticCurveKeyExchange<PrivateKey>.EllipticCurveKeyExchangeResult
    ) {
        self.keys = innerResult.keys
        self.sessionID = innerResult.sessionID
    }
}

extension HashFunction {
    fileprivate mutating func updateAsMPInt(sharedSecret: SharedSecret) {
        sharedSecret.withUnsafeBytes { secretBytesPtr in
            var secretBytesPtr = secretBytesPtr[...]

            // Here we treat this shared secret as an mpint by just treating these bytes as an unsigned
            // fixed-length integer in network byte order, as suggested by draft-ietf-curdle-ssh-curves-08,
            // and "prepending" it with a 32-bit length field. Note that instead of prepending, we just make
            // another call to update the hasher.
            //
            // Note that, as the integer is _unsigned_, it must be positive. That means we need to check the
            // top bit, because the SSH mpint format requires that the top bit only be set if the number is
            // negative. However, note that the SSH mpint format _also_ requires that we strip any leading
            // _unnecessary_ zero bytes. That means we have a small challenge.
            //
            // We address this by counting the number of zero bytes at the front of this pointer, and then
            // looking at the top bit of the _next_ byte. If the number of zero bytes at the front of this pointer
            // is 0, and the top bit of the next byte is 1, we hash an _extra_ zero byte before we hash the rest
            // of the body: we can put this zero byte into the buffer we've reserved for the length.
            //
            // If the number of zero bytes at the front of this pointer is more than 0, and the top bit of the
            // next byte is 1, we remove all but 1 of the zero bytes, and treat the rest as the body.
            //
            // Finally, if the number of zero bytes at the front of this pointer is more than 0, and the top
            // bit of the next byte is not 1, we remove all of the leading zero bytes, and treat the rest as the
            // body.
            guard let firstNonZeroByteIndex = secretBytesPtr.firstIndex(where: { $0 != 0 }) else {
                // Special case, this is the all zero secret. We shouldn't be able to hit this, as we check that this is a strong
                // secret above. Time to bail.
                preconditionFailure("Attempting to encode the all-zero secret as an mpint!")
            }
            let numberOfZeroBytes = firstNonZeroByteIndex - secretBytesPtr.startIndex
            let topBitOfFirstNonZeroByteIsSet = secretBytesPtr[firstNonZeroByteIndex] & 0x80 == 0x80

            // We need to hash a few extra bytes: specifically, we need a 4 byte length in network byte order,
            // and maybe a fifth as a zero byte.
            var lengthHelper = SharedSecretLengthHelper()

            switch (numberOfZeroBytes, topBitOfFirstNonZeroByteIsSet) {
            case (0, false):
                // This is the easy case, we just treat the whole thing as the body.
                lengthHelper.length = UInt8(secretBytesPtr.count)
                lengthHelper.useExtraZeroByte = false
            case (0, true):
                // This is an annoying case, we need to add a zero byte to the front.
                lengthHelper.length = UInt8(secretBytesPtr.count + 1)
                lengthHelper.useExtraZeroByte = true
            case (_, false):
                // Strip off all the leading zero bytes.
                secretBytesPtr = secretBytesPtr.dropFirst(numberOfZeroBytes)
                lengthHelper.length = UInt8(secretBytesPtr.count)
                lengthHelper.useExtraZeroByte = false
            case (_, true):
                // Strip off all but one of the leading zero bytes.
                secretBytesPtr = secretBytesPtr.dropFirst(numberOfZeroBytes - 1)
                lengthHelper.length = UInt8(secretBytesPtr.count)
                lengthHelper.useExtraZeroByte = false
            }

            // Now generate the hash.
            lengthHelper.update(hasher: &self)
            self.update(bufferPointer: UnsafeRawBufferPointer(rebasing: secretBytesPtr))
        }
    }
}

/// A helper structure that allows us to hash in the extra bytes required to represent our shared secret as an mpint.
///
/// An mpint is an SSH string, meaning that it is prefixed by a 4-byte length field. Additionally, in cases where the top
/// bit of our shared secret is set (50% of the time), that length also needs to be followed by an extra zero bit. To
/// avoid copying our shared secret into public memory, we fiddle about with those extra bytes in this structure, and
/// pass an interior pointer to it into the hasher in order to give good hashing performance.
private struct SharedSecretLengthHelper {
    // We need a 4 byte length in network byte order, and an optional fifth bit. As Curve25519 shared secrets are always
    // 32 bytes long (before the mpint transformation), we only ever actually need to modify one of these bytes:
    // the 4th.
    private var backingBytes = (UInt8(0), UInt8(0), UInt8(0), UInt8(0), UInt8(0))

    /// Whether we should hash an extra zero byte.
    var useExtraZeroByte: Bool = false

    /// The length to encode.
    var length: UInt8 {
        get {
            self.backingBytes.3
        }
        set {
            self.backingBytes.3 = newValue
        }
    }

    // Remove the elementwise initializer.
    init() {}

    func update<Hasher: HashFunction>(hasher: inout Hasher) {
        withUnsafeBytes(of: self.backingBytes) { bytesPtr in
            precondition(bytesPtr.count == 5)

            let bytesToHash: UnsafeRawBufferPointer
            if self.useExtraZeroByte {
                bytesToHash = bytesPtr
            } else {
                bytesToHash = UnsafeRawBufferPointer(rebasing: bytesPtr.prefix(4))
            }

            hasher.update(bufferPointer: bytesToHash)
        }
    }
}

extension HashFunction {
    fileprivate mutating func update(byte: UInt8) {
        withUnsafeBytes(of: byte) { bytePtr in
            assert(bytePtr.count == 1, "Why is this 8 bit integer so large?")
            self.update(bufferPointer: bytePtr)
        }
    }
}

/// A testable shim that exercises the *same* RFC 4253 §7.2 accumulation loop used in production
/// `EllipticCurveKeyExchange.deriveKey`. Reached from tests via `@testable import NIOSSH`.
///
/// Where the production helper takes a pre-seeded `K(mpint) ‖ H` hasher, this shim seeds an empty
/// hasher from `seed` so the test stays self-contained.
enum NIOSSHKeyDerivation {
    static func deriveForTest<H: HashFunction>(
        seed: [UInt8], discriminator: UInt8, sessionID: [UInt8], length: Int, hash: H.Type
    ) -> [UInt8] {
        var base = H()
        base.update(data: seed)
        var h = base
        h.update(data: [discriminator])
        h.update(data: sessionID)
        var out = Array(h.finalize())
        while out.count < length {
            var hn = base
            hn.update(data: out)
            out.append(contentsOf: hn.finalize())
        }
        return Array(out.prefix(length))
    }
}
