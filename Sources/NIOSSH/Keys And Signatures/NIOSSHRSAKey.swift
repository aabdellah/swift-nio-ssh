//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2026 the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import Foundation
import Security

/// The hash an RSA signature covers (RFC 8332): `rsa-sha2-256` or `rsa-sha2-512`.
///
/// The SHA-1 `ssh-rsa` signature algorithm has no case here, so no road can produce or accept one.
public enum NIOSSHRSASignatureHash: Sendable, Hashable {
    case sha256
    case sha512

    fileprivate var algorithm: SecKeyAlgorithm {
        switch self {
        case .sha256:
            return .rsaSignatureMessagePKCS1v15SHA256
        case .sha512:
            return .rsaSignatureMessagePKCS1v15SHA512
        }
    }
}

/// An RSA public key held by the Security framework.
///
/// Every initializer runs one validator before the Security framework sees the key. The modulus, counted in
/// bits with its leading zero bytes stripped, must lie in `minimumModulusBits...maximumModulusBits`, or the
/// key throws `NIOSSHError.ErrorType.rsaKeySizeOutOfRange`. The public exponent must be odd, at least 3 and
/// at most `maximumPublicExponentBits` bits long, or the key throws `invalidRSAKey`. No road (wire host
/// key, certificate, user key, generated key) can hold a key outside those bounds. The key lives in memory
/// only: no keychain item is created.
public struct NIOSSHRSAPublicKey: Sendable {
    /// The smallest modulus accepted, in bits: 2048, stricter than OpenSSH's `RequiredRSASize` default of
    /// 1024 (ssh-client-kit#163).
    public static let minimumModulusBits = 2048

    /// The largest modulus accepted, in bits. This is OpenSSH's `SSH_RSA_MAXIMUM_MODULUS_SIZE`; it bounds
    /// the work a server-supplied key can cause.
    public static let maximumModulusBits = 16384

    /// The longest public exponent accepted, in bits. A verify costs one modular squaring per bit of e, so
    /// this bounds the work a server-supplied key can cause. It is BoringSSL's `kMaxExponentBits`
    /// (crypto/fipsmodule/rsa/rsa_impl.cc.inc), which the swift-crypto RSA this type replaces enforced.
    /// OpenSSH defers to libcrypto: its `ssh_rsa_deserialize_private` applies OpenSSL's
    /// `OPENSSL_RSA_MAX_PUBEXP_BITS` (64) above `OPENSSL_RSA_SMALL_MODULUS_BITS` (3072), so 33 bits is
    /// the stricter bound, and it holds at every modulus size. Real keys use 65537 (17 bits) or 3.
    public static let maximumPublicExponentBits = 33

    /// The modulus n as a big-endian magnitude with no leading zero bytes.
    public let modulus: [UInt8]

    /// The public exponent e as a big-endian magnitude with no leading zero bytes.
    public let publicExponent: [UInt8]

    internal let secKey: RSASecKey

    /// Create a key from its modulus and public exponent, both big-endian unsigned magnitudes.
    ///
    /// - throws: `NIOSSHError` of type `rsaKeySizeOutOfRange`, `invalidRSAKey` or `rsaOperationFailed`.
    public init<Modulus: DataProtocol, Exponent: DataProtocol>(modulus: Modulus, publicExponent: Exponent) throws {
        let n = RSAInteger.stripped(modulus)
        let e = RSAInteger.stripped(publicExponent)
        try Self.validate(modulus: n, publicExponent: e)
        self.modulus = n
        self.publicExponent = e
        self.secKey = try RSASecKey(der: RSADER.publicKey(modulus: n, publicExponent: e), keyClass: kSecAttrKeyClassPublic)
    }

    /// Create a key from a PKCS#1 `RSAPublicKey` DER structure.
    public init<Bytes: DataProtocol>(pkcs1DERRepresentation der: Bytes) throws {
        var outer = RSADER.Reader(Array(der))
        var sequence = try outer.readSequence()
        let n = try sequence.readInteger()
        let e = try sequence.readInteger()
        guard sequence.isEmpty, outer.isEmpty else {
            throw NIOSSHError.invalidRSAKey(reason: "trailing bytes after RSAPublicKey")
        }
        try self.init(modulus: n, publicExponent: e)
    }

    /// The modulus length in bits.
    public var modulusBitCount: Int {
        RSAInteger.bitCount(self.modulus)
    }

    /// The PKCS#1 `RSAPublicKey` DER encoding of this key.
    public var pkcs1DERRepresentation: Data {
        Data(RSADER.publicKey(modulus: self.modulus, publicExponent: self.publicExponent))
    }

    /// Verify an RSASSA-PKCS1-v1_5 signature over `message`; the Security framework hashes the message.
    ///
    /// A signature shorter than the modulus is left-padded with zero bytes before verification, as OpenSSH
    /// does; a longer one is refused.
    public func isValidSignature<Signature: DataProtocol, Message: DataProtocol>(
        _ signature: Signature,
        for message: Message,
        hash: NIOSSHRSASignatureHash
    ) -> Bool {
        let modulusLength = self.modulus.count
        guard signature.count > 0, signature.count <= modulusLength else {
            return false
        }
        var padded = Data(count: modulusLength - signature.count)
        padded.append(contentsOf: signature)
        return SecKeyVerifySignature(self.secKey.key, hash.algorithm, Data(message) as CFData, padded as CFData, nil)
    }

    private static func validate(modulus n: [UInt8], publicExponent e: [UInt8]) throws {
        let bits = RSAInteger.bitCount(n)
        guard bits >= Self.minimumModulusBits, bits <= Self.maximumModulusBits else {
            throw NIOSSHError.rsaKeySizeOutOfRange(modulusBits: bits)
        }
        guard let lastN = n.last, lastN & 1 == 1 else {
            throw NIOSSHError.invalidRSAKey(reason: "even modulus")
        }
        guard let lastE = e.last, lastE & 1 == 1 else {
            throw NIOSSHError.invalidRSAKey(reason: "public exponent is even")
        }
        let exponentBits = RSAInteger.bitCount(e)
        guard exponentBits >= 2 else {
            throw NIOSSHError.invalidRSAKey(reason: "public exponent below 3")
        }
        guard exponentBits <= Self.maximumPublicExponentBits else {
            throw NIOSSHError.invalidRSAKey(reason: "public exponent too large")
        }
    }
}

extension NIOSSHRSAPublicKey: Hashable {
    public static func == (lhs: NIOSSHRSAPublicKey, rhs: NIOSSHRSAPublicKey) -> Bool {
        lhs.modulus == rhs.modulus && lhs.publicExponent == rhs.publicExponent
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(self.modulus)
        hasher.combine(self.publicExponent)
    }
}

/// An RSA private key held by the Security framework.
///
/// Every initializer builds the public half through `NIOSSHRSAPublicKey`, so the same modulus-size range
/// applies, and then signs a fixed probe and verifies it with that public half: a key whose private and public
/// parts disagree throws `invalidRSAKey` instead of producing signatures no peer accepts. The key lives in
/// memory only: no keychain item is created.
public struct NIOSSHRSAPrivateKey: Sendable {
    /// The public half of this key.
    public let publicKey: NIOSSHRSAPublicKey

    internal let secKey: RSASecKey

    /// Create a key from a PKCS#1 `RSAPrivateKey` DER structure (two-prime, version 0).
    public init<Bytes: DataProtocol>(pkcs1DERRepresentation der: Bytes) throws {
        let bytes = Array(der)
        var outer = RSADER.Reader(bytes)
        var sequence = try outer.readSequence()
        guard try sequence.readInteger().isEmpty else {
            throw NIOSSHError.invalidRSAKey(reason: "RSAPrivateKey version is not 0")
        }
        let n = try sequence.readInteger()
        let e = try sequence.readInteger()
        // privateExponent, prime1, prime2, exponent1, exponent2, coefficient
        var privateComponents: [[UInt8]] = []
        for _ in 0..<6 {
            privateComponents.append(try sequence.readInteger())
        }
        guard sequence.isEmpty, outer.isEmpty else {
            throw NIOSSHError.invalidRSAKey(reason: "trailing bytes after RSAPrivateKey")
        }
        let publicKey = try NIOSSHRSAPublicKey(modulus: n, publicExponent: e)
        try Self.validate(privateComponents, of: publicKey)
        try self.init(publicKey: publicKey, der: bytes)
    }

    /// Create a key from the components OpenSSH stores (n, e, d, iqmp, p, q), all big-endian unsigned magnitudes.
    ///
    /// The CRT exponents d mod (p-1) and d mod (q-1) are derived here; `coefficient` is q^-1 mod p.
    public init<Bytes: DataProtocol>(
        modulus: Bytes,
        publicExponent: Bytes,
        privateExponent: Bytes,
        prime1: Bytes,
        prime2: Bytes,
        coefficient: Bytes
    ) throws {
        let publicKey = try NIOSSHRSAPublicKey(modulus: modulus, publicExponent: publicExponent)
        let d = RSAInteger.stripped(privateExponent)
        let p = RSAInteger.stripped(prime1)
        let q = RSAInteger.stripped(prime2)
        let iqmp = RSAInteger.stripped(coefficient)
        try Self.validate([d, p, q, iqmp], of: publicKey)
        guard !d.isEmpty, !iqmp.isEmpty, let pLast = p.last, pLast & 1 == 1, let qLast = q.last, qLast & 1 == 1,
            RSAInteger.bitCount(p) > 1, RSAInteger.bitCount(q) > 1
        else {
            throw NIOSSHError.invalidRSAKey(reason: "private component out of range")
        }
        let dp = RSAInteger.remainder(d, modulo: RSAInteger.oddMinusOne(p))
        let dq = RSAInteger.remainder(d, modulo: RSAInteger.oddMinusOne(q))
        let der = RSADER.sequence([
            RSADER.integer([]),
            RSADER.integer(publicKey.modulus),
            RSADER.integer(publicKey.publicExponent),
            RSADER.integer(d),
            RSADER.integer(p),
            RSADER.integer(q),
            RSADER.integer(dp),
            RSADER.integer(dq),
            RSADER.integer(iqmp),
        ])
        try self.init(publicKey: publicKey, der: der)
    }

    /// Generate a new key with a modulus of `modulusBits` bits.
    public init(generatingModulusBits modulusBits: Int) throws {
        guard modulusBits >= NIOSSHRSAPublicKey.minimumModulusBits,
            modulusBits <= NIOSSHRSAPublicKey.maximumModulusBits
        else {
            throw NIOSSHError.rsaKeySizeOutOfRange(modulusBits: modulusBits)
        }
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits: modulusBits,
            kSecAttrIsPermanent: false,
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw NIOSSHError.rsaOperationFailed(operation: "generate key", code: RSASecKey.code(of: error))
        }
        try self.init(pkcs1DERRepresentation: RSASecKey(key: key).externalRepresentation())
    }

    /// Every private component is smaller than the modulus, so none can be longer than it: a byte-length
    /// check, run before any arithmetic or Security framework import.
    private static func validate(_ components: [[UInt8]], of publicKey: NIOSSHRSAPublicKey) throws {
        guard components.allSatisfy({ $0.count <= publicKey.modulus.count }) else {
            throw NIOSSHError.invalidRSAKey(reason: "private component longer than the modulus")
        }
    }

    private init(publicKey: NIOSSHRSAPublicKey, der: [UInt8]) throws {
        let secKey = try RSASecKey(der: der, keyClass: kSecAttrKeyClassPrivate)
        let probe = Data("NIOSSH RSA pairwise consistency".utf8)
        // The Security framework checks its own CRT signature, so a private half that does not belong to
        // the public half can fail to sign at all: either way the key is refused as inconsistent.
        guard let signature = try? secKey.sign(probe, hash: .sha256),
            publicKey.isValidSignature(signature, for: probe, hash: .sha256)
        else {
            throw NIOSSHError.invalidRSAKey(reason: "private key does not match its public key")
        }
        self.publicKey = publicKey
        self.secKey = secKey
    }

    /// The PKCS#1 `RSAPrivateKey` DER encoding of this key, as the Security framework exports it.
    public func pkcs1DERRepresentation() throws -> Data {
        try self.secKey.externalRepresentation()
    }

    /// Sign `message` with RSASSA-PKCS1-v1_5; the Security framework hashes the message.
    public func signature<Message: DataProtocol>(for message: Message, hash: NIOSSHRSASignatureHash) throws -> Data {
        try self.secKey.sign(Data(message), hash: hash)
    }
}

/// A `SecKey` reference. `SecKey` is an immutable Core Foundation object that the Security framework
/// documents as safe to use from any thread, which is what makes the unchecked conformance sound.
internal struct RSASecKey: @unchecked Sendable {
    let key: SecKey

    init(key: SecKey) {
        self.key = key
    }

    init(der: [UInt8], keyClass: CFString) throws {
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass: keyClass,
            kSecAttrIsPermanent: false,
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateWithData(Data(der) as CFData, attributes as CFDictionary, &error) else {
            throw NIOSSHError.rsaOperationFailed(operation: "create key", code: Self.code(of: error))
        }
        self.key = key
    }

    func sign(_ message: Data, hash: NIOSSHRSASignatureHash) throws -> Data {
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(self.key, hash.algorithm, message as CFData, &error) else {
            throw NIOSSHError.rsaOperationFailed(operation: "sign", code: Self.code(of: error))
        }
        return signature as Data
    }

    func externalRepresentation() throws -> Data {
        var error: Unmanaged<CFError>?
        guard let data = SecKeyCopyExternalRepresentation(self.key, &error) else {
            throw NIOSSHError.rsaOperationFailed(operation: "export key", code: Self.code(of: error))
        }
        return data as Data
    }

    /// The error code only: the framework's description is never echoed.
    static func code(of error: Unmanaged<CFError>?) -> Int? {
        error.map { CFErrorGetCode($0.takeRetainedValue()) }
    }
}

/// Big-endian unsigned integer helpers for RSA components.
internal enum RSAInteger {
    static func stripped<Bytes: DataProtocol>(_ bytes: Bytes) -> [UInt8] {
        Array(bytes.drop(while: { $0 == 0 }))
    }

    /// The bit length of a stripped magnitude.
    static func bitCount(_ magnitude: [UInt8]) -> Int {
        guard let first = magnitude.first else {
            return 0
        }
        return (magnitude.count - 1) * 8 + (8 - first.leadingZeroBitCount)
    }

    /// p - 1 for an odd p: clearing the low bit never borrows.
    static func oddMinusOne(_ p: [UInt8]) -> [UInt8] {
        var result = p
        result[result.count - 1] &= 0xFE
        return self.stripped(result)
    }

    /// `value` mod `modulus` for a non-zero modulus. One shift and one masked subtraction per bit of
    /// `value`, so the bits of a secret exponent choose no branch.
    static func remainder(_ value: [UInt8], modulo modulus: [UInt8]) -> [UInt8] {
        let width = (modulus.count + 3) / 4 + 1
        let m = self.limbs(modulus, width: width)
        var r = [UInt32](repeating: 0, count: width)
        var t = r
        for byte in value {
            for shift in stride(from: 7, through: 0, by: -1) {
                // r < m before the shift, so r < 2m after it and one subtraction reduces it.
                var carry = UInt32((byte >> UInt8(shift)) & 1)
                for i in 0..<width {
                    let next = r[i] >> 31
                    r[i] = (r[i] << 1) | carry
                    carry = next
                }
                var borrow: UInt64 = 0
                for i in 0..<width {
                    let difference = UInt64(r[i]) &- UInt64(m[i]) &- borrow
                    t[i] = UInt32(truncatingIfNeeded: difference)
                    borrow = difference >> 63
                }
                // Keep t when the subtraction did not borrow (r >= m).
                let keep = UInt32(truncatingIfNeeded: borrow) &- 1
                for i in 0..<width {
                    r[i] = (t[i] & keep) | (r[i] & ~keep)
                }
            }
        }
        var bytes: [UInt8] = []
        bytes.reserveCapacity(width * 4)
        for limb in r.reversed() {
            bytes.append(UInt8(truncatingIfNeeded: limb >> 24))
            bytes.append(UInt8(truncatingIfNeeded: limb >> 16))
            bytes.append(UInt8(truncatingIfNeeded: limb >> 8))
            bytes.append(UInt8(truncatingIfNeeded: limb))
        }
        return self.stripped(bytes)
    }

    /// Little-endian 32-bit limbs of a big-endian magnitude, zero-extended to `width` limbs.
    private static func limbs(_ magnitude: [UInt8], width: Int) -> [UInt32] {
        var result = [UInt32](repeating: 0, count: width)
        for (index, byte) in magnitude.reversed().enumerated() {
            result[index / 4] |= UInt32(byte) << UInt32((index % 4) * 8)
        }
        return result
    }
}

/// The DER subset PKCS#1 RSA keys use: SEQUENCE and non-negative INTEGER, definite minimal lengths.
internal enum RSADER {
    static func publicKey(modulus: [UInt8], publicExponent: [UInt8]) -> [UInt8] {
        self.sequence([self.integer(modulus), self.integer(publicExponent)])
    }

    static func sequence(_ elements: [[UInt8]]) -> [UInt8] {
        let body = elements.flatMap { $0 }
        return [0x30] + self.length(body.count) + body
    }

    /// A non-negative INTEGER from a stripped magnitude; an empty magnitude encodes zero.
    static func integer(_ magnitude: [UInt8]) -> [UInt8] {
        var body = magnitude
        if body.first.map({ $0 & 0x80 != 0 }) ?? true {
            body.insert(0, at: 0)
        }
        return [0x02] + self.length(body.count) + body
    }

    private static func length(_ count: Int) -> [UInt8] {
        guard count >= 0x80 else {
            return [UInt8(count)]
        }
        var bytes: [UInt8] = []
        var remaining = count
        while remaining > 0 {
            bytes.insert(UInt8(truncatingIfNeeded: remaining), at: 0)
            remaining >>= 8
        }
        return [0x80 | UInt8(bytes.count)] + bytes
    }

    struct Reader {
        private var bytes: ArraySlice<UInt8>

        init(_ bytes: [UInt8]) {
            self.bytes = bytes[...]
        }

        private init(slice: ArraySlice<UInt8>) {
            self.bytes = slice
        }

        var isEmpty: Bool {
            self.bytes.isEmpty
        }

        mutating func readSequence() throws -> Reader {
            Reader(slice: try self.read(tag: 0x30))
        }

        /// A non-negative INTEGER as a stripped magnitude.
        mutating func readInteger() throws -> [UInt8] {
            let body = try self.read(tag: 0x02)
            guard let first = body.first else {
                throw NIOSSHError.invalidRSAKey(reason: "empty DER INTEGER")
            }
            guard first & 0x80 == 0 else {
                throw NIOSSHError.invalidRSAKey(reason: "negative DER INTEGER")
            }
            if body.count > 1, first == 0, body[body.startIndex + 1] & 0x80 == 0 {
                throw NIOSSHError.invalidRSAKey(reason: "non-minimal DER INTEGER")
            }
            return RSAInteger.stripped(body)
        }

        private mutating func read(tag: UInt8) throws -> ArraySlice<UInt8> {
            guard self.bytes.first == tag else {
                throw NIOSSHError.invalidRSAKey(reason: "unexpected DER tag")
            }
            self.bytes = self.bytes.dropFirst()
            guard let lengthByte = self.bytes.first else {
                throw NIOSSHError.invalidRSAKey(reason: "truncated DER length")
            }
            self.bytes = self.bytes.dropFirst()
            var length = Int(lengthByte)
            if lengthByte >= 0x80 {
                let count = Int(lengthByte & 0x7F)
                guard count >= 1, count <= 4, self.bytes.count >= count, self.bytes.first != 0 else {
                    throw NIOSSHError.invalidRSAKey(reason: "invalid DER length")
                }
                length = 0
                for byte in self.bytes.prefix(count) {
                    length = (length << 8) | Int(byte)
                }
                self.bytes = self.bytes.dropFirst(count)
                guard length >= 0x80 else {
                    throw NIOSSHError.invalidRSAKey(reason: "non-minimal DER length")
                }
            }
            guard self.bytes.count >= length else {
                throw NIOSSHError.invalidRSAKey(reason: "truncated DER value")
            }
            let body = self.bytes.prefix(length)
            self.bytes = self.bytes.dropFirst(length)
            return body
        }
    }
}
