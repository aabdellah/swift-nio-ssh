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

@preconcurrency import Crypto
import Foundation
import NIOCore
import NIOFoundationCompat

/// An SSH public key.
///
/// This object identifies a single SSH server or user. It is used as part of the SSH handshake and key exchange process,
/// is presented to clients that want to validate that they are communicating with the appropriate server, and is also used
/// to validate users.
///
/// This key is not capable of signing, only verifying.
public struct NIOSSHPublicKey: Sendable, Hashable {
    /// The actual key structure used to perform the key operations.
    internal var backingKey: BackingKey

    internal init(backingKey: BackingKey) {
        self.backingKey = backingKey
    }

    /// Create a ``NIOSSHPublicKey`` from the OpenSSH public key string.
    public init(openSSHPublicKey: String) throws {
        // The OpenSSH public key format is like this: "algorithm-id base64-encoded-key comments"
        //
        // We split on spaces, no more than twice. We then check if we know about the algorithm identifier and, if we
        // do, we parse the key.
        var components = ArraySlice(
            openSSHPublicKey.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
        )
        guard let keyIdentifier = components.popFirst(), let keyData = components.popFirst() else {
            throw NIOSSHError.invalidOpenSSHPublicKey(reason: "invalid number of sections")
        }
        guard let rawBytes = Data(base64Encoded: String(keyData)) else {
            throw NIOSSHError.invalidOpenSSHPublicKey(reason: "could not base64-decode string")
        }

        var buffer = ByteBufferAllocator().buffer(capacity: rawBytes.count)
        buffer.writeContiguousBytes(rawBytes)
        guard let key = try buffer.readSSHHostKey() else {
            throw NIOSSHError.invalidOpenSSHPublicKey(reason: "incomplete key data")
        }
        // As OpenSSH's sshkey_from_blob: the key must be the whole blob.
        guard buffer.readableBytes == 0 else {
            throw NIOSSHError.invalidOpenSSHPublicKey(reason: "trailing bytes after key data")
        }
        guard key.keyPrefix.elementsEqual(keyIdentifier.utf8) else {
            throw NIOSSHError.invalidOpenSSHPublicKey(reason: "inconsistent key type within openssh key format")
        }
        self = key
    }

    /// Encapsulate a ``NIOSSHCertifiedPublicKey`` in a ``NIOSSHPublicKey``.
    ///
    /// This initializer can be used to "wrap" a ``NIOSSHCertifiedPublicKey`` into the interface of ``NIOSSHPublicKey``.
    /// It is typically used in cases where the fact that the key is certified is not relevant.
    public init(_ certifiedKey: NIOSSHCertifiedPublicKey) {
        self.backingKey = .certified(certifiedKey)
    }
}

extension NIOSSHPublicKey {
    /// Verifies that a given `NIOSSHSignature` was created by the holder of the private key associated with this
    /// public key.
    internal func isValidSignature<DigestBytes: Digest>(_ signature: NIOSSHSignature, for digest: DigestBytes) -> Bool {
        switch (self.backingKey, signature.backingSignature) {
        case (.ed25519(let key), .ed25519(let sig)):
            return digest.withUnsafeBytes { digestPtr in
                switch sig {
                case .byteBuffer(let buf):
                    return key.isValidSignature(buf.readableBytesView, for: digestPtr)
                case .data(let d):
                    return key.isValidSignature(d, for: digestPtr)
                }
            }
        case (.ecdsaP256(let key), .ecdsaP256(let sig)):
            return digest.withUnsafeBytes { digestPtr in
                key.isValidSignature(sig, for: digestPtr)
            }
        case (.ecdsaP384(let key), .ecdsaP384(let sig)):
            return digest.withUnsafeBytes { digestPtr in
                key.isValidSignature(sig, for: digestPtr)
            }
        case (.ecdsaP521(let key), .ecdsaP521(let sig)):
            return digest.withUnsafeBytes { digestPtr in
                key.isValidSignature(sig, for: digestPtr)
            }
        // RFC 8332 §3: rsa-sha2-256/512 sign SHA-256/512 of the message bytes (here, the
        // bytes of `digest`, the KEX exchange hash). The Security framework's message algorithm
        // hashes those bytes itself, matching the `for: bytes` overload and the sign path.
        //
        // A host key parsed from a handshake is an `ssh-rsa` wire blob, which `readSSHHostKey`
        // always tags `.rsaSHA256` regardless of the negotiated rsa-sha2-512. Both RSA backing
        // cases hold the IDENTICAL `NIOSSHRSAPublicKey`, so we select the SHA variant from
        // the SIGNATURE tag (which carries the correct rsa-sha2-256/512 from the wire) rather
        // than requiring the key tag to equal the signature tag (Option B cross-tag).
        case (.rsaSHA256(let key), .rsaSHA256(let sig)),
            (.rsaSHA512(let key), .rsaSHA256(let sig)):
            return key.isValidSignature(sig.rawBytes, for: digest.withUnsafeBytes { Data($0) }, hash: .sha256)
        case (.rsaSHA256(let key), .rsaSHA512(let sig)),
            (.rsaSHA512(let key), .rsaSHA512(let sig)):
            return key.isValidSignature(sig.rawBytes, for: digest.withUnsafeBytes { Data($0) }, hash: .sha512)
        case (.certified(let key), _):
            return key.isValidSignature(signature, for: digest)
        case (.ed25519, _),
            (.ecdsaP256, _),
            (.ecdsaP384, _),
            (.ecdsaP521, _),
            // RSA key vs a non-RSA signature (ed25519/ecdsa) — the RSA-vs-RSA tuples are fully
            // matched above, so these only catch genuine key/signature-type mismatches → false.
            (.rsaSHA256, _),
            (.rsaSHA512, _):
            return false
        }
    }

    /// Verify a signature over a raw block of bytes.
    ///
    /// This verifies that `signature` is a valid signature, made by the private key corresponding to
    /// this public key, over the bytes in `bytes`. This is the low-level verification primitive used,
    /// for example, when verifying `hostkeys-prove-00@openssh.com` proofs.
    ///
    /// - parameters:
    ///     - signature: The signature to verify.
    ///     - bytes: The data the signature is expected to cover.
    /// - returns: `true` if the signature is valid for this key and data, `false` otherwise.
    public func isValidSignature(_ signature: NIOSSHSignature, for bytes: ByteBuffer) -> Bool {
        switch (self.backingKey, signature.backingSignature) {
        case (.ed25519(let key), .ed25519(.byteBuffer(let buf))):
            return key.isValidSignature(buf.readableBytesView, for: bytes.readableBytesView)
        case (.ed25519(let key), .ed25519(.data(let buf))):
            return key.isValidSignature(buf, for: bytes.readableBytesView)
        case (.ecdsaP256(let key), .ecdsaP256(let sig)):
            return key.isValidSignature(sig, for: bytes.readableBytesView)
        case (.ecdsaP384(let key), .ecdsaP384(let sig)):
            return key.isValidSignature(sig, for: bytes.readableBytesView)
        case (.ecdsaP521(let key), .ecdsaP521(let sig)):
            return key.isValidSignature(sig, for: bytes.readableBytesView)
        // RSA cross-tag (same Option B as the Digest overload): a host key parsed from the wire
        // is an `ssh-rsa` blob always tagged `.rsaSHA256`, so select the SHA variant from the
        // SIGNATURE tag rather than requiring key tag == sig tag. Both RSA backing cases hold
        // the identical `NIOSSHRSAPublicKey`.
        case (.rsaSHA256(let key), .rsaSHA256(let sig)),
            (.rsaSHA512(let key), .rsaSHA256(let sig)):
            return key.isValidSignature(sig.rawBytes, for: bytes.readableBytesView, hash: .sha256)
        case (.rsaSHA256(let key), .rsaSHA512(let sig)),
            (.rsaSHA512(let key), .rsaSHA512(let sig)):
            return key.isValidSignature(sig.rawBytes, for: bytes.readableBytesView, hash: .sha512)
        case (.certified(let key), _):
            return key.isValidSignature(signature, for: bytes)
        case (.ed25519, _),
            (.ecdsaP256, _),
            (.ecdsaP384, _),
            (.ecdsaP521, _),
            (.rsaSHA256, _),
            (.rsaSHA512, _):
            return false
        }
    }

    internal func isValidSignature(_ signature: NIOSSHSignature, for payload: UserAuthSignablePayload) -> Bool {
        switch (self.backingKey, signature.backingSignature) {
        case (.ed25519(let key), .ed25519(.byteBuffer(let sig))):
            return key.isValidSignature(sig.readableBytesView, for: payload.bytes.readableBytesView)
        case (.ed25519(let key), .ed25519(.data(let sig))):
            return key.isValidSignature(sig, for: payload.bytes.readableBytesView)
        case (.ecdsaP256(let key), .ecdsaP256(let sig)):
            return key.isValidSignature(sig, for: payload.bytes.readableBytesView)
        case (.ecdsaP384(let key), .ecdsaP384(let sig)):
            return key.isValidSignature(sig, for: payload.bytes.readableBytesView)
        case (.ecdsaP521(let key), .ecdsaP521(let sig)):
            return key.isValidSignature(sig, for: payload.bytes.readableBytesView)
        case (.rsaSHA256(let key), .rsaSHA256(let sig)):
            return key.isValidSignature(sig.rawBytes, for: payload.bytes.readableBytesView, hash: .sha256)
        case (.rsaSHA512(let key), .rsaSHA512(let sig)):
            return key.isValidSignature(sig.rawBytes, for: payload.bytes.readableBytesView, hash: .sha512)
        case (.certified(let key), _):
            return key.isValidSignature(signature, for: payload)
        case (.ed25519, _),
            (.ecdsaP256, _),
            (.ecdsaP384, _),
            (.ecdsaP521, _),
            (.rsaSHA256, _),
            (.rsaSHA512, _):
            return false
        }
    }
}

// swift-format-ignore: DontRepeatTypeInStaticProperties
extension NIOSSHPublicKey {
    /// The various key types that can be used with NIOSSH.
    internal enum BackingKey {
        case ed25519(Curve25519.Signing.PublicKey)
        case ecdsaP256(P256.Signing.PublicKey)
        case ecdsaP384(P384.Signing.PublicKey)
        case ecdsaP521(P521.Signing.PublicKey)
        case rsaSHA256(NIOSSHRSAPublicKey)
        case rsaSHA512(NIOSSHRSAPublicKey)
        case certified(NIOSSHCertifiedPublicKey)  // This case recursively contains `NIOSSHPublicKey`.
    }

    /// The prefix of an Ed25519 public key.
    internal static let ed25519PublicKeyPrefix = "ssh-ed25519".utf8

    /// The prefix of a P256 ECDSA public key.
    internal static let ecdsaP256PublicKeyPrefix = "ecdsa-sha2-nistp256".utf8

    /// The prefix of a P384 ECDSA public key.
    internal static let ecdsaP384PublicKeyPrefix = "ecdsa-sha2-nistp384".utf8

    /// The prefix of a P521 ECDSA public key.
    internal static let ecdsaP521PublicKeyPrefix = "ecdsa-sha2-nistp521".utf8

    /// The prefix of an RSA public key (used for both rsa-sha2-256 and rsa-sha2-512 in key wire format).
    internal static let rsaPublicKeyPrefix = "ssh-rsa".utf8

    /// The algorithm identifier used in SSH user auth requests (RFC 8332).
    /// For RSA, this returns `rsa-sha2-256`/`rsa-sha2-512` instead of `ssh-rsa`,
    /// since modern OpenSSH (8.8+) rejects `ssh-rsa` signatures by default.
    internal var signatureAlgorithm: String.UTF8View {
        switch self.backingKey {
        case .rsaSHA256:
            return "rsa-sha2-256".utf8
        case .rsaSHA512:
            return "rsa-sha2-512".utf8
        default:
            return self.keyPrefix
        }
    }

    internal var keyPrefix: String.UTF8View {
        switch self.backingKey {
        case .ed25519:
            return Self.ed25519PublicKeyPrefix
        case .ecdsaP256:
            return Self.ecdsaP256PublicKeyPrefix
        case .ecdsaP384:
            return Self.ecdsaP384PublicKeyPrefix
        case .ecdsaP521:
            return Self.ecdsaP521PublicKeyPrefix
        case .rsaSHA256, .rsaSHA512:
            return Self.rsaPublicKeyPrefix
        case .certified(let base):
            return base.keyPrefix
        }
    }

    internal static var knownAlgorithms: [String.UTF8View] {
        [
            Self.ed25519PublicKeyPrefix, Self.ecdsaP384PublicKeyPrefix, Self.ecdsaP256PublicKeyPrefix,
            Self.ecdsaP521PublicKeyPrefix, Self.rsaPublicKeyPrefix,
            "rsa-sha2-256".utf8, "rsa-sha2-512".utf8,
        ]
    }

    private static let certificateSuffix = "-cert-v01@openssh.com"

    /// The key type an algorithm name stands for, so that names for one key compare equal:
    /// "ssh-rsa", "rsa-sha2-256" and "rsa-sha2-512" are all "ssh-rsa", and each certificate name maps
    /// the same way with its certificate suffix kept. Nil for a name this library does not know.
    internal static func keyTypeFamily(ofAlgorithmName name: String) -> String? {
        var base = Substring(name)
        var certificate = false
        if base.hasSuffix(Self.certificateSuffix) {
            base = base.dropLast(Self.certificateSuffix.utf8.count)
            certificate = true
        }
        let family: String
        switch base {
        case "ssh-rsa", "rsa-sha2-256", "rsa-sha2-512":
            family = "ssh-rsa"
        case "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
            family = String(base)
        default:
            return nil
        }
        return certificate ? family + Self.certificateSuffix : family
    }

    /// The raw RSA key and whether it is tagged for rsa-sha2-512, or nil for any other key.
    internal var rsaKeyAndIsSHA512: (key: NIOSSHRSAPublicKey, isSHA512: Bool)? {
        switch self.backingKey {
        case .rsaSHA256(let key): return (key, false)
        case .rsaSHA512(let key): return (key, true)
        default: return nil
        }
    }

    /// The key as it is written on the wire. Two keys are the same key when these bytes are equal.
    internal var wireBlob: ByteBuffer {
        var buffer = ByteBuffer()
        buffer.writeSSHHostKey(self)
        return buffer
    }
}

extension NIOSSHPublicKey.BackingKey: Equatable {
    static func == (lhs: NIOSSHPublicKey.BackingKey, rhs: NIOSSHPublicKey.BackingKey) -> Bool {
        // We implement equatable in terms of the key representation.
        switch (lhs, rhs) {
        case (.ed25519(let lhs), .ed25519(let rhs)):
            return lhs.rawRepresentation == rhs.rawRepresentation
        case (.ecdsaP256(let lhs), .ecdsaP256(let rhs)):
            return lhs.rawRepresentation == rhs.rawRepresentation
        case (.ecdsaP384(let lhs), .ecdsaP384(let rhs)):
            return lhs.rawRepresentation == rhs.rawRepresentation
        case (.ecdsaP521(let lhs), .ecdsaP521(let rhs)):
            return lhs.rawRepresentation == rhs.rawRepresentation
        case (.rsaSHA256(let lhs), .rsaSHA256(let rhs)),
            (.rsaSHA256(let lhs), .rsaSHA512(let rhs)),
            (.rsaSHA512(let lhs), .rsaSHA256(let rhs)),
            (.rsaSHA512(let lhs), .rsaSHA512(let rhs)):
            // One RSA key whatever signature hash it carries, as OpenSSH's single KEY_RSA compares (sshkey_equal).
            return lhs == rhs
        case (.certified(let lhs), .certified(let rhs)):
            return lhs == rhs
        case (.ed25519, _),
            (.ecdsaP256, _),
            (.ecdsaP384, _),
            (.ecdsaP521, _),
            (.rsaSHA256, _),
            (.rsaSHA512, _),
            (.certified, _):
            return false
        }
    }
}

extension NIOSSHPublicKey.BackingKey: Hashable {
    func hash(into hasher: inout Hasher) {
        switch self {
        case .ed25519(let pkey):
            hasher.combine(1)
            hasher.combine(pkey.rawRepresentation)
        case .ecdsaP256(let pkey):
            hasher.combine(2)
            hasher.combine(pkey.rawRepresentation)
        case .ecdsaP384(let pkey):
            hasher.combine(3)
            hasher.combine(pkey.rawRepresentation)
        case .ecdsaP521(let pkey):
            hasher.combine(4)
            hasher.combine(pkey.rawRepresentation)
        case .certified(let pkey):
            hasher.combine(5)
            hasher.combine(pkey)
        case .rsaSHA256(let pkey), .rsaSHA512(let pkey):
            // One identity for both signature hashes, matching ==.
            hasher.combine(6)
            hasher.combine(pkey)
        }
    }
}

extension ByteBuffer {
    /// Writes an SSH host key to this `ByteBuffer`.
    @discardableResult
    mutating func writeSSHHostKey(_ key: NIOSSHPublicKey) -> Int {
        var writtenBytes = 0

        switch key.backingKey {
        case .ed25519(let key):
            writtenBytes += self.writeSSHString(NIOSSHPublicKey.ed25519PublicKeyPrefix)
            writtenBytes += self.writeEd25519PublicKey(baseKey: key)
        case .ecdsaP256(let key):
            writtenBytes += self.writeSSHString(NIOSSHPublicKey.ecdsaP256PublicKeyPrefix)
            writtenBytes += self.writeECDSAP256PublicKey(baseKey: key)
        case .ecdsaP384(let key):
            writtenBytes += self.writeSSHString(NIOSSHPublicKey.ecdsaP384PublicKeyPrefix)
            writtenBytes += self.writeECDSAP384PublicKey(baseKey: key)
        case .ecdsaP521(let key):
            writtenBytes += self.writeSSHString(NIOSSHPublicKey.ecdsaP521PublicKeyPrefix)
            writtenBytes += self.writeECDSAP521PublicKey(baseKey: key)
        case .rsaSHA256(let key), .rsaSHA512(let key):
            writtenBytes += self.writeSSHString(NIOSSHPublicKey.rsaPublicKeyPrefix)
            writtenBytes += self.writeRSAPublicKey(baseKey: key)
        case .certified(let key):
            return self.writeCertifiedKey(key)
        }

        return writtenBytes
    }

    /// Writes an SSH host key to this `ByteBuffer`, without a prefix.
    ///
    /// This is mostly used as part of the certified key structure.
    @discardableResult
    mutating func writePublicKeyWithoutPrefix(_ key: NIOSSHPublicKey) -> Int {
        switch key.backingKey {
        case .ed25519(let key):
            return self.writeEd25519PublicKey(baseKey: key)
        case .ecdsaP256(let key):
            return self.writeECDSAP256PublicKey(baseKey: key)
        case .ecdsaP384(let key):
            return self.writeECDSAP384PublicKey(baseKey: key)
        case .ecdsaP521(let key):
            return self.writeECDSAP521PublicKey(baseKey: key)
        case .rsaSHA256(let key), .rsaSHA512(let key):
            return self.writeRSAPublicKey(baseKey: key)
        case .certified:
            preconditionFailure("Certified keys are the only callers of this method, and cannot contain themselves")
        }
    }

    mutating func readSSHHostKey() throws -> NIOSSHPublicKey? {
        try self.rewindOnNilOrError { buffer in
            // The wire format always begins with an SSH string containing the key format identifier. Let's grab that.
            guard let keyIdentifierBytes = buffer.readSSHString() else {
                return nil
            }

            // Now we need to check if they match our supported key algorithms.
            return try buffer.readPublicKeyWithoutPrefixForIdentifier(keyIdentifierBytes.readableBytesView)
        }
    }

    /// Reads a plain public key, as OpenSSH reads a certificate's signature key (allow_cert off): a
    /// certificate is refused by its name, before any of it is read.
    mutating func readSSHPlainHostKey() throws -> NIOSSHPublicKey? {
        try self.rewindOnNilOrError { buffer in
            guard let keyIdentifierBytes = buffer.readSSHString() else {
                return nil
            }
            return try buffer.readPublicKeyWithoutPrefixForIdentifier(
                keyIdentifierBytes.readableBytesView,
                allowingCertificate: false
            )
        }
    }

    mutating func readPublicKeyWithoutPrefixForIdentifier<Bytes: Collection>(
        _ keyIdentifierBytes: Bytes,
        allowingCertificate: Bool = true
    ) throws -> NIOSSHPublicKey? where Bytes.Element == UInt8 {
        try self.rewindOnNilOrError { buffer in
            if keyIdentifierBytes.elementsEqual(NIOSSHPublicKey.ed25519PublicKeyPrefix) {
                return try buffer.readEd25519PublicKey()
            } else if keyIdentifierBytes.elementsEqual(NIOSSHPublicKey.ecdsaP256PublicKeyPrefix) {
                return try buffer.readECDSAP256PublicKey()
            } else if keyIdentifierBytes.elementsEqual(NIOSSHPublicKey.ecdsaP384PublicKeyPrefix) {
                return try buffer.readECDSAP384PublicKey()
            } else if keyIdentifierBytes.elementsEqual(NIOSSHPublicKey.ecdsaP521PublicKeyPrefix) {
                return try buffer.readECDSAP521PublicKey()
            } else if keyIdentifierBytes.elementsEqual(NIOSSHPublicKey.rsaPublicKeyPrefix)
                || keyIdentifierBytes.elementsEqual("rsa-sha2-256".utf8)
                || keyIdentifierBytes.elementsEqual("rsa-sha2-512".utf8)
            {
                // As OpenSSH, which reads all three names as one KEY_RSA: the key is plain RSA whatever
                // signature name the blob carries, so it equals the same key read as ssh-rsa.
                return try buffer.readRSAPublicKey()
            } else if !allowingCertificate {
                let name = String(decoding: keyIdentifierBytes, as: UTF8.self)
                if name.hasSuffix("-cert-v01@openssh.com") {
                    throw NIOSSHError.invalidCertificate(diagnostics: "Certificate may not be signed by certified key")
                }
                throw NIOSSHError.unknownPublicKey(algorithm: name)
            } else {
                // We don't know this public key type. Maybe the certified keys do.
                return try buffer.readCertifiedKeyWithoutKeyPrefix(keyIdentifierBytes).map(NIOSSHPublicKey.init)
            }
        }
    }

    private mutating func writeEd25519PublicKey(baseKey: Curve25519.Signing.PublicKey) -> Int {
        // For Ed25519 the key format is  Q as a String.
        self.writeSSHString(baseKey.rawRepresentation)
    }

    private mutating func writeECDSAP256PublicKey(baseKey: P256.Signing.PublicKey) -> Int {
        // For ECDSA-P256, the key format is the string "nistp256", followed by the
        // the public point Q.
        var writtenBytes = 0
        writtenBytes += self.writeSSHString("nistp256".utf8)
        writtenBytes += self.writeSSHString(baseKey.x963Representation)
        return writtenBytes
    }

    private mutating func writeECDSAP384PublicKey(baseKey: P384.Signing.PublicKey) -> Int {
        // For ECDSA-P384, the key format is the string "nistp384", followed by the
        // the public point Q.
        var writtenBytes = 0
        writtenBytes += self.writeSSHString("nistp384".utf8)
        writtenBytes += self.writeSSHString(baseKey.x963Representation)
        return writtenBytes
    }

    private mutating func writeECDSAP521PublicKey(baseKey: P521.Signing.PublicKey) -> Int {
        // For ECDSA-P521, the key format is the string "nistp521", followed by the
        // the public point Q.
        var writtenBytes = 0
        writtenBytes += self.writeSSHString("nistp521".utf8)
        writtenBytes += self.writeSSHString(baseKey.x963Representation)
        return writtenBytes
    }

    private mutating func writeRSAPublicKey(baseKey: NIOSSHRSAPublicKey) -> Int {
        // For RSA, the key format is mpint e (public exponent) followed by mpint n (modulus).
        var writtenBytes = 0
        writtenBytes += self.writePositiveMPInt(baseKey.publicExponent)
        writtenBytes += self.writePositiveMPInt(baseKey.modulus)
        return writtenBytes
    }

    /// A helper function that reads an RSA public key.
    ///
    /// Not safe to call from arbitrary code as this does not return the reader index on failure: it relies on the caller performing
    /// the rewind.
    private mutating func readRSAPublicKey() throws -> NIOSSHPublicKey? {
        // For RSA the key format is mpint e (public exponent) followed by mpint n (modulus).
        guard let eBytes = self.readSSHString(),
            let nBytes = self.readSSHString()
        else {
            return nil
        }

        // An mpint with its high bit set is negative (RFC 4251 §5): no RSA component is.
        guard eBytes.readableBytesView.first.map({ $0 & 0x80 == 0 }) ?? true,
            nBytes.readableBytesView.first.map({ $0 & 0x80 == 0 }) ?? true
        else {
            throw NIOSSHError.invalidRSAKey(reason: "negative mpint")
        }
        // The initializer refuses a modulus outside 2048...16384 bits with `rsaKeySizeOutOfRange`.
        let key = try NIOSSHRSAPublicKey(modulus: nBytes.readableBytesView, publicExponent: eBytes.readableBytesView)
        return NIOSSHPublicKey(backingKey: .rsaSHA256(key))
    }

    /// A helper function that reads an Ed25519 public key.
    ///
    /// Not safe to call from arbitrary code as this does not return the reader index on failure: it relies on the caller performing
    /// the rewind.
    private mutating func readEd25519PublicKey() throws -> NIOSSHPublicKey? {
        // For ed25519 the key format is just Q encoded as a String.
        guard let qBytes = self.readSSHString() else {
            return nil
        }

        let key = try Curve25519.Signing.PublicKey(rawRepresentation: qBytes.readableBytesView)
        return NIOSSHPublicKey(backingKey: .ed25519(key))
    }

    /// A helper function that reads an ECDSA P-256 public key.
    ///
    /// Not safe to call from arbitrary code as this does not return the reader index on failure: it relies on the caller performing
    /// the rewind.
    private mutating func readECDSAP256PublicKey() throws -> NIOSSHPublicKey? {
        // For ECDSA-P256, the key format is the string "nistp256" followed by the
        // the public point Q.
        guard var domainParameter = self.readSSHString() else {
            return nil
        }
        guard domainParameter.readableBytesView.elementsEqual("nistp256".utf8) else {
            let unexpectedParameter =
                domainParameter.readString(length: domainParameter.readableBytes) ?? "<unknown domain parameter>"
            throw NIOSSHError.invalidDomainParametersForKey(parameters: unexpectedParameter)
        }

        guard let qBytes = self.readSSHString() else {
            return nil
        }

        let key = try P256.Signing.PublicKey(x963Representation: qBytes.readableBytesView)
        return NIOSSHPublicKey(backingKey: .ecdsaP256(key))
    }

    /// A helper function that reads an ECDSA P-384 public key.
    ///
    /// Not safe to call from arbitrary code as this does not return the reader index on failure: it relies on the caller performing
    /// the rewind.
    private mutating func readECDSAP384PublicKey() throws -> NIOSSHPublicKey? {
        // For ECDSA-P384, the key format is the string "nistp384" followed by the
        // the public point Q.
        guard var domainParameter = self.readSSHString() else {
            return nil
        }
        guard domainParameter.readableBytesView.elementsEqual("nistp384".utf8) else {
            let unexpectedParameter =
                domainParameter.readString(length: domainParameter.readableBytes) ?? "<unknown domain parameter>"
            throw NIOSSHError.invalidDomainParametersForKey(parameters: unexpectedParameter)
        }

        guard let qBytes = self.readSSHString() else {
            return nil
        }

        let key = try P384.Signing.PublicKey(x963Representation: qBytes.readableBytesView)
        return NIOSSHPublicKey(backingKey: .ecdsaP384(key))
    }

    /// A helper function that reads an ECDSA P-521 public key.
    ///
    /// Not safe to call from arbitrary code as this does not return the reader index on failure: it relies on the caller performing
    /// the rewind.
    private mutating func readECDSAP521PublicKey() throws -> NIOSSHPublicKey? {
        // For ECDSA-P521, the key format is the string "nistp521" followed by the
        // the public point Q.
        guard var domainParameter = self.readSSHString() else {
            return nil
        }
        guard domainParameter.readableBytesView.elementsEqual("nistp521".utf8) else {
            let unexpectedParameter =
                domainParameter.readString(length: domainParameter.readableBytes) ?? "<unknown domain parameter>"
            throw NIOSSHError.invalidDomainParametersForKey(parameters: unexpectedParameter)
        }

        guard let qBytes = self.readSSHString() else {
            return nil
        }

        let key = try P521.Signing.PublicKey(x963Representation: qBytes.readableBytesView)
        return NIOSSHPublicKey(backingKey: .ecdsaP521(key))
    }

    /// A helper function for complex readers that will reset a buffer on nil or on error, as though the read
    /// never occurred.
    internal mutating func rewindOnNilOrError<T>(_ body: (inout ByteBuffer) throws -> T?) rethrows -> T? {
        let originalSelf = self

        let returnValue: T?
        do {
            returnValue = try body(&self)
        } catch {
            self = originalSelf
            throw error
        }

        if returnValue == nil {
            self = originalSelf
        }

        return returnValue
    }
}

extension String {
    /// Takes a NIOSSHPublicKey and turns it into OpenSSH public key string in the format of "algorithm-id base64-encoded-key"
    public init(openSSHPublicKey: NIOSSHPublicKey) {
        var buffer = ByteBuffer()
        buffer.writeSSHHostKey(openSSHPublicKey)
        let next = Data(buffer.readableBytesView).base64EncodedString()
        let publicKeyString = String(openSSHPublicKey.keyPrefix) + " " + next
        self = publicKeyString
    }
}
