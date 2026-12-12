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
import Foundation
import NIOCore
import NIOFoundationCompat
import XCTest

@testable import NIOSSH

final class HostKeyTests: XCTestCase {
    func testBasicEd25519SigningFlow() throws {
        let edKey = Curve25519.Signing.PrivateKey()
        let sshKey = NIOSSHPrivateKey(ed25519Key: edKey)

        let digest = SHA256.hash(data: Array("hello, world!".utf8))
        let signature = try assertNoThrowWithValue(sshKey.sign(digest: digest))

        // Naturally, this should verify.
        XCTAssertNoThrow(XCTAssertTrue(sshKey.publicKey.isValidSignature(signature, for: digest)))

        // Now let's try round-tripping through bytebuffer.
        var buffer = ByteBufferAllocator().buffer(capacity: 1024)
        buffer.writeSSHSignature(signature)

        let newSignature = try assertNoThrowWithValue(buffer.readSSHSignature()!)
        XCTAssertNoThrow(XCTAssertTrue(sshKey.publicKey.isValidSignature(newSignature, for: digest)))
    }

    func testBasicECDSAP256SigningFlow() throws {
        let ecdsaKey = P256.Signing.PrivateKey()
        let sshKey = NIOSSHPrivateKey(p256Key: ecdsaKey)

        let digest = SHA256.hash(data: Array("hello, world!".utf8))
        let signature = try assertNoThrowWithValue(sshKey.sign(digest: digest))

        // Naturally, this should verify.
        XCTAssertNoThrow(XCTAssertTrue(sshKey.publicKey.isValidSignature(signature, for: digest)))

        // Now let's try round-tripping through bytebuffer.
        var buffer = ByteBufferAllocator().buffer(capacity: 1024)
        buffer.writeSSHSignature(signature)

        let newSignature = try assertNoThrowWithValue(buffer.readSSHSignature()!)
        XCTAssertNoThrow(XCTAssertTrue(sshKey.publicKey.isValidSignature(newSignature, for: digest)))
    }

    func testBasicECDSAP384SigningFlow() throws {
        let ecdsaKey = P384.Signing.PrivateKey()
        let sshKey = NIOSSHPrivateKey(p384Key: ecdsaKey)

        let digest = SHA384.hash(data: Array("hello, world!".utf8))
        let signature = try assertNoThrowWithValue(sshKey.sign(digest: digest))

        // Naturally, this should verify.
        XCTAssertNoThrow(XCTAssertTrue(sshKey.publicKey.isValidSignature(signature, for: digest)))

        // Now let's try round-tripping through bytebuffer.
        var buffer = ByteBufferAllocator().buffer(capacity: 1024)
        buffer.writeSSHSignature(signature)

        let newSignature = try assertNoThrowWithValue(buffer.readSSHSignature()!)
        XCTAssertNoThrow(XCTAssertTrue(sshKey.publicKey.isValidSignature(newSignature, for: digest)))
    }

    func testBasicECDSAP521SigningFlow() throws {
        let ecdsaKey = P521.Signing.PrivateKey()
        let sshKey = NIOSSHPrivateKey(p521Key: ecdsaKey)

        let digest = SHA512.hash(data: Array("hello, world!".utf8))
        let signature = try assertNoThrowWithValue(sshKey.sign(digest: digest))

        // Naturally, this should verify.
        XCTAssertNoThrow(XCTAssertTrue(sshKey.publicKey.isValidSignature(signature, for: digest)))

        // Now let's try round-tripping through bytebuffer.
        var buffer = ByteBufferAllocator().buffer(capacity: 1024)
        buffer.writeSSHSignature(signature)

        let newSignature = try assertNoThrowWithValue(buffer.readSSHSignature()!)
        XCTAssertNoThrow(XCTAssertTrue(sshKey.publicKey.isValidSignature(newSignature, for: digest)))
    }

    // MARK: Public raw-bytes verify + public signature parse (hostkeys-prove primitives)

    /// Sign raw bytes with each key type, serialize the signature, parse it back via the public
    /// `NIOSSHSignature(buffer:)` init, and verify it via the public `isValidSignature(_:for: ByteBuffer)`
    /// overload. A flipped-byte buffer and a signature checked under a different key must both fail
    /// verification. This exercises the two fork primitives used to verify
    /// `hostkeys-prove-00@openssh.com` proofs. `label` tags each assertion message so a failure
    /// identifies the key type and which check tripped.
    private func assertRawBytesSignVerifyRoundTrips(
        _ sshKey: NIOSSHPrivateKey,
        wrongKey: NIOSSHPrivateKey,
        _ label: String,
        line: UInt = #line
    ) throws {
        // Use the SHA256 digest of a message as the signed bytes. The `sign(digest:)` API and the
        // `isValidSignature(_:for: ByteBuffer)` overload are symmetric on these bytes for all key
        // types (ed25519/ecdsa sign/verify them directly; RSA hashes them identically on both sides).
        let digest = SHA256.hash(data: Array("hostkeys-prove-00@openssh.com proof payload".utf8))
        let signedBytes = ByteBuffer(bytes: Array(digest))

        let signature = try assertNoThrowWithValue(sshKey.sign(digest: digest))

        // Serialize the signature the way the wire reply carries it, then parse it back via the
        // PUBLIC init that wraps `readSSHSignature()`.
        var buffer = ByteBufferAllocator().buffer(capacity: 1024)
        buffer.writeSSHSignature(signature)

        let parsed = try assertNoThrowWithValue(NIOSSHSignature(buffer: &buffer))
        XCTAssertNotNil(parsed, "\(label): expected a parsed signature", line: line)
        XCTAssertEqual(buffer.readableBytes, 0, "\(label): init(buffer:) must consume the whole signature", line: line)

        guard let parsed else { return }

        // The PUBLIC raw-bytes verify overload accepts the parsed signature over the original bytes.
        XCTAssertTrue(
            sshKey.publicKey.isValidSignature(parsed, for: signedBytes),
            "\(label): valid signature must verify over the original bytes",
            line: line
        )

        // Negative (tampered message): flipping a byte of the signed data must fail verification.
        var tampered = Array(digest)
        tampered[0] ^= 0xFF
        XCTAssertFalse(
            sshKey.publicKey.isValidSignature(parsed, for: ByteBuffer(bytes: tampered)),
            "\(label): signature must not verify over tampered bytes",
            line: line
        )

        // Negative (wrong key — the host-key-rotation threat model): a proof signed by one key must
        // NOT verify under a different host key's public key, even over the correct bytes. This is the
        // attack `HostKeyUpdater` defends against, and is independent of how the signed bytes are built.
        XCTAssertFalse(
            wrongKey.publicKey.isValidSignature(parsed, for: signedBytes),
            "\(label): signature must not verify under a different key",
            line: line
        )
    }

    func testPublicRawBytesVerifyRoundTripsEd25519() throws {
        try self.assertRawBytesSignVerifyRoundTrips(
            NIOSSHPrivateKey(ed25519Key: .init()),
            wrongKey: NIOSSHPrivateKey(ed25519Key: .init()),
            "ed25519"
        )
    }

    func testPublicRawBytesVerifyRoundTripsECDSAP256() throws {
        try self.assertRawBytesSignVerifyRoundTrips(
            NIOSSHPrivateKey(p256Key: .init()),
            wrongKey: NIOSSHPrivateKey(p256Key: .init()),
            "ecdsa-p256"
        )
    }

    func testPublicRawBytesVerifyRoundTripsRSA() throws {
        try self.assertRawBytesSignVerifyRoundTrips(
            NIOSSHPrivateKey(rsaSHA256Key: try NIOSSHRSAPrivateKey(generatingModulusBits: 2048)),
            wrongKey: NIOSSHPrivateKey(rsaSHA256Key: try NIOSSHRSAPrivateKey(generatingModulusBits: 2048)),
            "rsa"
        )
    }

    func testPublicSignatureParseReturnsNilOnTruncatedBuffer() throws {
        // A buffer that does not contain a complete signature yields nil (not a throw).
        let sshKey = NIOSSHPrivateKey(ed25519Key: .init())
        let signature = try assertNoThrowWithValue(sshKey.sign(digest: SHA256.hash(data: Array("x".utf8))))
        var full = ByteBufferAllocator().buffer(capacity: 1024)
        full.writeSSHSignature(signature)

        // Slice off the trailing bytes so the signature is incomplete.
        var truncated = full.getSlice(at: full.readerIndex, length: full.readableBytes - 4)!
        let parsed = try NIOSSHSignature(buffer: &truncated)
        XCTAssertNil(parsed)
    }

    /// A crafted ECDSA signature whose `r`/`s` integer is longer than the curve point size must be
    /// REJECTED with a thrown error, never crash the process. Before the length guard in
    /// `ECDSASignatureHelper`, an over-length `r`/`s` produced a negative storage offset and a fatal
    /// range trap — uncatchable by `try`, and reachable from untrusted input via the public
    /// `NIOSSHSignature(buffer:)` (e.g. a `hostkeys-prove-00@openssh.com` reply from a malicious server).
    func testPublicSignatureParseRejectsOverLengthECDSAInsteadOfTrapping() throws {
        func sshString(_ bytes: [UInt8]) -> [UInt8] {
            let len = UInt32(bytes.count)
            return [
                UInt8(truncatingIfNeeded: len >> 24), UInt8(truncatingIfNeeded: len >> 16),
                UInt8(truncatingIfNeeded: len >> 8), UInt8(truncatingIfNeeded: len),
            ] + bytes
        }
        // (algorithm id, curve point size). The crafted `r` is pointSize+8 bytes with the high bit
        // clear (no leading zero for mpIntView to strip), so its length stays above the point size.
        let cases: [(String, Int)] = [
            ("ecdsa-sha2-nistp256", 32),
            ("ecdsa-sha2-nistp384", 48),
            ("ecdsa-sha2-nistp521", 66),
        ]
        for (algorithm, pointSize) in cases {
            let rOver = [UInt8](repeating: 0x7f, count: pointSize + 8)
            let sOk = [UInt8](repeating: 0x7f, count: pointSize)
            let inner = sshString(rOver) + sshString(sOk)
            let wire = sshString(Array(algorithm.utf8)) + sshString(inner)
            var buffer = ByteBuffer(bytes: wire)
            XCTAssertThrowsError(
                try NIOSSHSignature(buffer: &buffer),
                "\(algorithm): over-length r must throw, not trap"
            ) { error in
                XCTAssertTrue(error is NIOSSHError, "\(algorithm): expected NIOSSHError, got \(error)")
            }
        }
    }

    func testEd25519FailsVerificationWithDifferentKeys() throws {
        let edKey = Curve25519.Signing.PrivateKey()
        let sshKey = NIOSSHPrivateKey(ed25519Key: edKey)

        let digest = SHA256.hash(data: Array("hello, world!".utf8))
        let signature = try assertNoThrowWithValue(sshKey.sign(digest: digest))

        let otherSSHKey = NIOSSHPrivateKey(ed25519Key: .init())

        // Naturally, this should not verify.
        XCTAssertNoThrow(XCTAssertFalse(otherSSHKey.publicKey.isValidSignature(signature, for: digest)))

        // Now let's try round-tripping through bytebuffer.
        var buffer = ByteBufferAllocator().buffer(capacity: 1024)
        buffer.writeSSHSignature(signature)

        let newSignature = try assertNoThrowWithValue(buffer.readSSHSignature()!)
        XCTAssertNoThrow(XCTAssertFalse(otherSSHKey.publicKey.isValidSignature(newSignature, for: digest)))
    }

    func testECDASP256FailsVerificationWithDifferentKeys() throws {
        let ecdsaKey = P256.Signing.PrivateKey()
        let sshKey = NIOSSHPrivateKey(p256Key: ecdsaKey)

        let digest = SHA256.hash(data: Array("hello, world!".utf8))
        let signature = try assertNoThrowWithValue(sshKey.sign(digest: digest))

        let otherSSHKey = NIOSSHPrivateKey(p256Key: .init())

        // Naturally, this should not verify.
        XCTAssertNoThrow(XCTAssertFalse(otherSSHKey.publicKey.isValidSignature(signature, for: digest)))

        // Now let's try round-tripping through bytebuffer.
        var buffer = ByteBufferAllocator().buffer(capacity: 1024)
        buffer.writeSSHSignature(signature)

        let newSignature = try assertNoThrowWithValue(buffer.readSSHSignature()!)
        XCTAssertNoThrow(XCTAssertFalse(otherSSHKey.publicKey.isValidSignature(newSignature, for: digest)))
    }

    func testECDASP384FailsVerificationWithDifferentKeys() throws {
        let ecdsaKey = P384.Signing.PrivateKey()
        let sshKey = NIOSSHPrivateKey(p384Key: ecdsaKey)

        let digest = SHA384.hash(data: Array("hello, world!".utf8))
        let signature = try assertNoThrowWithValue(sshKey.sign(digest: digest))

        let otherSSHKey = NIOSSHPrivateKey(p384Key: .init())

        // Naturally, this should not verify.
        XCTAssertNoThrow(XCTAssertFalse(otherSSHKey.publicKey.isValidSignature(signature, for: digest)))

        // Now let's try round-tripping through bytebuffer.
        var buffer = ByteBufferAllocator().buffer(capacity: 1024)
        buffer.writeSSHSignature(signature)

        let newSignature = try assertNoThrowWithValue(buffer.readSSHSignature()!)
        XCTAssertNoThrow(XCTAssertFalse(otherSSHKey.publicKey.isValidSignature(newSignature, for: digest)))
    }

    func testECDASP521FailsVerificationWithDifferentKeys() throws {
        let ecdsaKey = P521.Signing.PrivateKey()
        let sshKey = NIOSSHPrivateKey(p521Key: ecdsaKey)

        let digest = SHA512.hash(data: Array("hello, world!".utf8))
        let signature = try assertNoThrowWithValue(sshKey.sign(digest: digest))

        let otherSSHKey = NIOSSHPrivateKey(p521Key: .init())

        // Naturally, this should not verify.
        XCTAssertNoThrow(XCTAssertFalse(otherSSHKey.publicKey.isValidSignature(signature, for: digest)))

        // Now let's try round-tripping through bytebuffer.
        var buffer = ByteBufferAllocator().buffer(capacity: 1024)
        buffer.writeSSHSignature(signature)

        let newSignature = try assertNoThrowWithValue(buffer.readSSHSignature()!)
        XCTAssertNoThrow(XCTAssertFalse(otherSSHKey.publicKey.isValidSignature(newSignature, for: digest)))
    }

    func testEd25519FailsVerificationWithWrongAlgorithms() throws {
        let edKey = Curve25519.Signing.PrivateKey()
        let sshKey = NIOSSHPrivateKey(ed25519Key: edKey)

        let digest = SHA256.hash(data: Array("hello, world!".utf8))
        let signature = try assertNoThrowWithValue(sshKey.sign(digest: digest))

        let otherSSHKey = NIOSSHPrivateKey(p256Key: .init())

        // Naturally, this should not verify.
        XCTAssertNoThrow(XCTAssertFalse(otherSSHKey.publicKey.isValidSignature(signature, for: digest)))

        // Now let's try round-tripping through bytebuffer.
        var buffer = ByteBufferAllocator().buffer(capacity: 1024)
        buffer.writeSSHSignature(signature)

        let newSignature = try assertNoThrowWithValue(buffer.readSSHSignature()!)
        XCTAssertNoThrow(XCTAssertFalse(otherSSHKey.publicKey.isValidSignature(newSignature, for: digest)))
    }

    func testECDASP256FailsVerificationWithWrongAlgorithms() throws {
        let ecdsaKey = P256.Signing.PrivateKey()
        let sshKey = NIOSSHPrivateKey(p256Key: ecdsaKey)

        let digest = SHA256.hash(data: Array("hello, world!".utf8))
        let signature = try assertNoThrowWithValue(sshKey.sign(digest: digest))

        let otherSSHKey = NIOSSHPrivateKey(ed25519Key: .init())

        // Naturally, this should not verify.
        XCTAssertNoThrow(XCTAssertFalse(otherSSHKey.publicKey.isValidSignature(signature, for: digest)))

        // Now let's try round-tripping through bytebuffer.
        var buffer = ByteBufferAllocator().buffer(capacity: 1024)
        buffer.writeSSHSignature(signature)

        let newSignature = try assertNoThrowWithValue(buffer.readSSHSignature()!)
        XCTAssertNoThrow(XCTAssertFalse(otherSSHKey.publicKey.isValidSignature(newSignature, for: digest)))
    }

    func testECDASP384FailsVerificationWithWrongAlgorithms() throws {
        let ecdsaKey = P384.Signing.PrivateKey()
        let sshKey = NIOSSHPrivateKey(p384Key: ecdsaKey)

        let digest = SHA384.hash(data: Array("hello, world!".utf8))
        let signature = try assertNoThrowWithValue(sshKey.sign(digest: digest))

        let otherSSHKey = NIOSSHPrivateKey(ed25519Key: .init())

        // Naturally, this should not verify.
        XCTAssertNoThrow(XCTAssertFalse(otherSSHKey.publicKey.isValidSignature(signature, for: digest)))

        // Now let's try round-tripping through bytebuffer.
        var buffer = ByteBufferAllocator().buffer(capacity: 1024)
        buffer.writeSSHSignature(signature)

        let newSignature = try assertNoThrowWithValue(buffer.readSSHSignature()!)
        XCTAssertNoThrow(XCTAssertFalse(otherSSHKey.publicKey.isValidSignature(newSignature, for: digest)))
    }

    func testECDASP521FailsVerificationWithWrongAlgorithms() throws {
        let ecdsaKey = P521.Signing.PrivateKey()
        let sshKey = NIOSSHPrivateKey(p521Key: ecdsaKey)

        let digest = SHA512.hash(data: Array("hello, world!".utf8))
        let signature = try assertNoThrowWithValue(sshKey.sign(digest: digest))

        let otherSSHKey = NIOSSHPrivateKey(ed25519Key: .init())

        // Naturally, this should not verify.
        XCTAssertNoThrow(XCTAssertFalse(otherSSHKey.publicKey.isValidSignature(signature, for: digest)))

        // Now let's try round-tripping through bytebuffer.
        var buffer = ByteBufferAllocator().buffer(capacity: 1024)
        buffer.writeSSHSignature(signature)

        let newSignature = try assertNoThrowWithValue(buffer.readSSHSignature()!)
        XCTAssertNoThrow(XCTAssertFalse(otherSSHKey.publicKey.isValidSignature(newSignature, for: digest)))
    }

    func testUnrecognisedKey() throws {
        // A genuinely unknown algorithm id must still be rejected. `ssh-rsa` is now a
        // RECOGNISED host-key type (C3), so use `ssh-dss` (DSA, unsupported) which routes
        // through readCertifiedKeyWithoutKeyPrefix → baseKeyPrefixForKeyPrefix → throws.
        var buffer = ByteBufferAllocator().buffer(capacity: 1024)
        buffer.writeSSHString("ssh-dss".utf8)

        XCTAssertThrowsError(try buffer.readSSHHostKey()) { error in
            XCTAssertEqual((error as? NIOSSHError).map { $0.type }, .unknownPublicKey)
        }
    }

    func testRSAHostKeyIsRecognised() throws {
        // ssh-rsa is now a RECOGNIZED host-key type (C3). A full ssh-rsa blob round-trips
        // through write/read and reads back as the same recognized RSA public key.
        let rsa = NIOSSHPrivateKey(rsaSHA256Key: try NIOSSHRSAPrivateKey(generatingModulusBits: 2048))
        var buffer = ByteBufferAllocator().buffer(capacity: 1024)
        buffer.writeSSHHostKey(rsa.publicKey)
        let parsed = try XCTUnwrap(try buffer.readSSHHostKey())
        XCTAssertEqual(parsed, rsa.publicKey)
    }

    // MARK: - RSA size floor (2048 bits, counted from the modulus) on every road

    /// A synthetic odd modulus of exactly `bits` bits: the floor check runs before any key math, so the
    /// value need not be a product of primes.
    private func syntheticModulus(bits: Int) -> [UInt8] {
        var modulus = [UInt8](repeating: 0x5A, count: (bits + 7) / 8)
        let topBits = bits % 8 == 0 ? 8 : bits % 8
        modulus[0] = UInt8(1 << (topBits - 1)) | 0x01
        modulus[modulus.count - 1] |= 0x01
        return modulus
    }

    private func sshRSABlob(modulus: [UInt8], exponent: [UInt8] = [0x01, 0x00, 0x01]) -> ByteBuffer {
        var buffer = ByteBufferAllocator().buffer(capacity: modulus.count + 32)
        buffer.writeSSHString("ssh-rsa".utf8)
        buffer.writePositiveMPInt(exponent)
        buffer.writePositiveMPInt(modulus)
        return buffer
    }

    private func assertRSASizeRefused(_ body: @autoclosure () throws -> Any, _ label: String, line: UInt = #line) {
        XCTAssertThrowsError(try body(), label, line: line) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .rsaKeySizeOutOfRange, label, line: line)
        }
    }

    func testRSAHostKeyBelow2048BitsIsRefusedOnTheWire() throws {
        var buffer = self.sshRSABlob(modulus: self.syntheticModulus(bits: 1024))
        self.assertRSASizeRefused(try buffer.readSSHHostKey() as Any, "1024-bit ssh-rsa host key")
        // 2047 bits: the floor counts bits from the modulus, not bytes.
        var oneShort = self.sshRSABlob(modulus: self.syntheticModulus(bits: 2047))
        self.assertRSASizeRefused(try oneShort.readSSHHostKey() as Any, "2047-bit ssh-rsa host key")
    }

    func testRSAHostKeyWithLeadingZeroBytesCountsTheModulus() throws {
        // Zero bytes before a 1024-bit modulus do not lift it over the floor.
        var buffer = ByteBufferAllocator().buffer(capacity: 512)
        buffer.writeSSHString("ssh-rsa".utf8)
        buffer.writePositiveMPInt([0x01, 0x00, 0x01])
        buffer.writeSSHString([UInt8](repeating: 0, count: 200) + self.syntheticModulus(bits: 1024))
        self.assertRSASizeRefused(try buffer.readSSHHostKey() as Any, "zero-padded 1024-bit modulus")
    }

    func testRSAHostKeyAbove16384BitsIsRefused() throws {
        var buffer = self.sshRSABlob(modulus: self.syntheticModulus(bits: 16385))
        self.assertRSASizeRefused(try buffer.readSSHHostKey() as Any, "16385-bit ssh-rsa host key")
    }

    func testRSAPublicKeyComponentsBelow2048BitsAreRefused() throws {
        self.assertRSASizeRefused(
            try NIOSSHRSAPublicKey(modulus: self.syntheticModulus(bits: 1024), publicExponent: [0x01, 0x00, 0x01]),
            "1024-bit public key from components"
        )
        let der = RSADER.publicKey(modulus: self.syntheticModulus(bits: 1024), publicExponent: [0x01, 0x00, 0x01])
        self.assertRSASizeRefused(try NIOSSHRSAPublicKey(pkcs1DERRepresentation: der), "1024-bit RSAPublicKey DER")
    }

    func testRSAPrivateKeyBelow2048BitsIsRefused() throws {
        let one: [UInt8] = [0x01]
        let n = self.syntheticModulus(bits: 1024)
        let der = RSADER.sequence(
            [RSADER.integer([]), RSADER.integer(n), RSADER.integer([0x01, 0x00, 0x01])]
                + Array(repeating: RSADER.integer([0x03]), count: 6)
        )
        self.assertRSASizeRefused(try NIOSSHRSAPrivateKey(pkcs1DERRepresentation: der), "1024-bit RSAPrivateKey DER")
        self.assertRSASizeRefused(
            try NIOSSHRSAPrivateKey(
                modulus: n,
                publicExponent: [0x01, 0x00, 0x01],
                privateExponent: one,
                prime1: [0x03],
                prime2: [0x05],
                coefficient: one
            ),
            "1024-bit private key from OpenSSH components"
        )
        self.assertRSASizeRefused(try NIOSSHRSAPrivateKey(generatingModulusBits: 1024), "1024-bit generation")
    }

    // MARK: - RSA public exponent: odd, at least 3, at most 33 bits, on every road

    private func assertInvalidRSAKey(
        _ body: @autoclosure () throws -> Any,
        reason: String,
        _ label: String,
        line: UInt = #line
    ) {
        XCTAssertThrowsError(try body(), label, line: line) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .invalidRSAKey, label, line: line)
            XCTAssertEqual(String(describing: error), "NIOSSHError.invalidRSAKey: \(reason)", label, line: line)
        }
    }

    /// Exponents every road must refuse, with the reason the one validator gives. A 2048-bit exponent costs
    /// about 2048 modular squarings per verify instead of 17.
    private var refusedExponents: [(label: String, exponent: [UInt8], reason: String)] {
        [
            ("2048-bit exponent", self.syntheticModulus(bits: 2048), "public exponent too large"),
            ("34-bit exponent", [0x02, 0x00, 0x00, 0x00, 0x01], "public exponent too large"),
            ("even exponent 65536", [0x01, 0x00, 0x00], "public exponent is even"),
            ("zero exponent", [0x00], "public exponent is even"),
            ("empty exponent", [], "public exponent is even"),
            ("exponent 1", [0x01], "public exponent below 3"),
        ]
    }

    func testRSAPublicExponentIsBoundedOnEveryRoad() throws {
        let n = self.syntheticModulus(bits: 2048)
        let one: [UInt8] = [0x01]
        for (label, e, reason) in self.refusedExponents {
            self.assertInvalidRSAKey(
                try NIOSSHRSAPublicKey(modulus: n, publicExponent: e),
                reason: reason,
                "components: \(label)"
            )
            self.assertInvalidRSAKey(
                try NIOSSHRSAPublicKey(pkcs1DERRepresentation: RSADER.publicKey(modulus: n, publicExponent: e)),
                reason: reason,
                "RSAPublicKey DER: \(label)"
            )
            var wire = self.sshRSABlob(modulus: n, exponent: e)
            self.assertInvalidRSAKey(try wire.readSSHHostKey() as Any, reason: reason, "ssh-rsa wire key: \(label)")
            let privateDER = RSADER.sequence(
                [RSADER.integer([]), RSADER.integer(n), RSADER.integer(e)]
                    + Array(repeating: RSADER.integer([0x03]), count: 6)
            )
            self.assertInvalidRSAKey(
                try NIOSSHRSAPrivateKey(pkcs1DERRepresentation: privateDER),
                reason: reason,
                "RSAPrivateKey DER: \(label)"
            )
            self.assertInvalidRSAKey(
                try NIOSSHRSAPrivateKey(
                    modulus: n,
                    publicExponent: e,
                    privateExponent: one,
                    prime1: [0x03],
                    prime2: [0x05],
                    coefficient: one
                ),
                reason: reason,
                "OpenSSH components: \(label)"
            )
        }
    }

    func testRSAPublicExponentAt33BitsIsAccepted() throws {
        // 2^32 + 1 is 33 bits: the bound itself is accepted, under a real 2048-bit modulus.
        let real = try NIOSSHRSAPrivateKey(generatingModulusBits: 2048).publicKey
        let key = try NIOSSHRSAPublicKey(modulus: real.modulus, publicExponent: [0x01, 0x00, 0x00, 0x00, 0x01])
        XCTAssertEqual(key.publicExponent, [0x01, 0x00, 0x00, 0x00, 0x01])
        XCTAssertEqual(NIOSSHRSAPublicKey.maximumPublicExponentBits, 33)
        XCTAssertEqual(try NIOSSHRSAPublicKey(modulus: real.modulus, publicExponent: [0x03]).publicExponent, [0x03])
    }

    func testRSAPrivateComponentLongerThanTheModulusIsRefused() throws {
        // Checked by byte length before any arithmetic or Security framework import, on both private roads.
        let n = self.syntheticModulus(bits: 2048)
        let e: [UInt8] = [0x01, 0x00, 0x01]
        let long = [0x01] + n
        let short: [UInt8] = [0x03]
        for position in 0..<6 {
            var components = Array(repeating: short, count: 6)
            components[position] = long
            let der = RSADER.sequence(
                [RSADER.integer([]), RSADER.integer(n), RSADER.integer(e)] + components.map { RSADER.integer($0) }
            )
            self.assertInvalidRSAKey(
                try NIOSSHRSAPrivateKey(pkcs1DERRepresentation: der),
                reason: "private component longer than the modulus",
                "RSAPrivateKey DER component \(position)"
            )
        }
        for position in 0..<4 {
            var components = Array(repeating: short, count: 4)
            components[position] = long
            self.assertInvalidRSAKey(
                try NIOSSHRSAPrivateKey(
                    modulus: n,
                    publicExponent: e,
                    privateExponent: components[0],
                    prime1: components[1],
                    prime2: components[2],
                    coefficient: components[3]
                ),
                reason: "private component longer than the modulus",
                "OpenSSH component \(position)"
            )
        }
    }

    // MARK: - RSADER.Reader refuses every malformed PKCS#1 shape

    func testMalformedRSAPublicKeyDERIsRefused() throws {
        let n = RSADER.integer(self.syntheticModulus(bits: 2048))
        let e = RSADER.integer([0x01, 0x00, 0x01])
        let body = n + e
        // The long form of the SEQUENCE length (body is 2048 bits plus a few bytes: two length bytes).
        let lengthBytes: [UInt8] = [UInt8(body.count >> 8), UInt8(body.count & 0xFF)]
        let valid = [0x30, 0x82] + lengthBytes + body
        XCTAssertNoThrow(try NIOSSHRSAPublicKey(pkcs1DERRepresentation: valid))

        let cases: [(label: String, der: [UInt8], reason: String)] = [
            ("negative INTEGER", [0x30, 0x82] + lengthBytes.adding(-2) + n + [0x02, 0x01, 0x81], "negative DER INTEGER"),
            ("non-minimal INTEGER", [0x30, 0x82] + lengthBytes.adding(1) + n + [0x02, 0x04, 0x00, 0x01, 0x00, 0x01],
                "non-minimal DER INTEGER"),
            ("empty INTEGER", [0x30, 0x82] + lengthBytes.adding(-3) + n + [0x02, 0x00], "empty DER INTEGER"),
            ("non-minimal length", [0x30, 0x82] + lengthBytes.adding(1) + n + [0x02, 0x81, 0x03, 0x01, 0x00, 0x01],
                "non-minimal DER length"),
            ("indefinite length", [0x30, 0x80] + body + [0x00, 0x00], "invalid DER length"),
            ("five-byte length of length", [0x30, 0x85, 0x00, 0x00, 0x00] + lengthBytes + body, "invalid DER length"),
            ("length with a leading zero byte", [0x30, 0x83, 0x00] + lengthBytes + body, "invalid DER length"),
            ("trailing bytes after the SEQUENCE", valid + [0x00], "trailing bytes after RSAPublicKey"),
            ("a third INTEGER in the SEQUENCE", [0x30, 0x82] + lengthBytes.adding(3) + body + [0x02, 0x01, 0x03],
                "trailing bytes after RSAPublicKey"),
            ("wrong outer tag", [0x31, 0x82] + lengthBytes + body, "unexpected DER tag"),
            ("truncated value", Array(valid.dropLast()), "truncated DER value"),
            ("truncated length", [0x30], "truncated DER length"),
        ]
        for (label, der, reason) in cases {
            self.assertInvalidRSAKey(try NIOSSHRSAPublicKey(pkcs1DERRepresentation: der), reason: reason, label)
        }
    }

    func testRSAComponentsRebuildTheSameKeyAsSecurity() throws {
        // The CRT exponents derived from (n, e, d, iqmp, p, q) must equal the ones the Security framework
        // generated: the rebuilt key exports byte-identical PKCS#1 DER.
        let generated = try NIOSSHRSAPrivateKey(generatingModulusBits: 2048)
        let der = try generated.pkcs1DERRepresentation()
        var outer = RSADER.Reader(Array(der))
        var sequence = try outer.readSequence()
        _ = try sequence.readInteger()
        let n = try sequence.readInteger()
        let e = try sequence.readInteger()
        let d = try sequence.readInteger()
        let p = try sequence.readInteger()
        let q = try sequence.readInteger()
        _ = try sequence.readInteger()
        _ = try sequence.readInteger()
        let iqmp = try sequence.readInteger()

        let rebuilt = try NIOSSHRSAPrivateKey(
            modulus: n,
            publicExponent: e,
            privateExponent: d,
            prime1: p,
            prime2: q,
            coefficient: iqmp
        )
        XCTAssertEqual(try rebuilt.pkcs1DERRepresentation(), der)
        XCTAssertEqual(rebuilt.publicKey, generated.publicKey)
        XCTAssertEqual(rebuilt.publicKey.modulusBitCount, 2048)

        // A private exponent from another key fails the pairwise check instead of signing garbage.
        let other = try NIOSSHRSAPrivateKey(generatingModulusBits: 2048)
        var otherOuter = RSADER.Reader(Array(try other.pkcs1DERRepresentation()))
        var otherSequence = try otherOuter.readSequence()
        for _ in 0..<3 { _ = try otherSequence.readInteger() }
        let otherD = try otherSequence.readInteger()
        XCTAssertThrowsError(
            try NIOSSHRSAPrivateKey(
                modulus: n,
                publicExponent: e,
                privateExponent: otherD,
                prime1: p,
                prime2: q,
                coefficient: iqmp
            )
        ) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .invalidRSAKey)
        }
    }

    func testRSARemainderMatchesSmallValues() {
        // 65536 mod 7 = 2; 2^64 mod (2^61 - 1) = 8; a value below the modulus is returned unchanged.
        XCTAssertEqual(RSAInteger.remainder([0x01, 0x00, 0x00], modulo: [0x07]), [0x02])
        XCTAssertEqual(
            RSAInteger.remainder([0x01] + [UInt8](repeating: 0, count: 8), modulo: [0x1F] + [UInt8](repeating: 0xFF, count: 7)),
            [0x08]
        )
        XCTAssertEqual(RSAInteger.remainder([0x05], modulo: [0x01, 0x00]), [0x05])
        XCTAssertEqual(RSAInteger.remainder([0x0E], modulo: [0x07]), [])
    }

    func testInvalidDomainParametersForECDSAP256() throws {
        var buffer = ByteBufferAllocator().buffer(capacity: 1024)
        buffer.writeSSHString("ecdsa-sha2-nistp256".utf8)
        buffer.writeSSHString("nistp384".utf8)  // Surprise!

        XCTAssertThrowsError(try buffer.readSSHHostKey()) { error in
            XCTAssertEqual((error as? NIOSSHError).map { $0.type }, .invalidDomainParametersForKey)
        }
    }

    func testInvalidDomainParametersForECDSAP384() throws {
        var buffer = ByteBufferAllocator().buffer(capacity: 1024)
        buffer.writeSSHString("ecdsa-sha2-nistp384".utf8)
        buffer.writeSSHString("nistp256".utf8)  // Surprise!

        XCTAssertThrowsError(try buffer.readSSHHostKey()) { error in
            XCTAssertEqual((error as? NIOSSHError).map { $0.type }, .invalidDomainParametersForKey)
        }
    }

    func testInvalidDomainParametersForECDSAP521() throws {
        var buffer = ByteBufferAllocator().buffer(capacity: 1024)
        buffer.writeSSHString("ecdsa-sha2-nistp521".utf8)
        buffer.writeSSHString("nistp384".utf8)  // Surprise!

        XCTAssertThrowsError(try buffer.readSSHHostKey()) { error in
            XCTAssertEqual((error as? NIOSSHError).map { $0.type }, .invalidDomainParametersForKey)
        }
    }

    func testUnrecognisedSignature() throws {
        var buffer = ByteBufferAllocator().buffer(capacity: 1024)
        buffer.writeSSHString("ssh-rsa".utf8)

        XCTAssertThrowsError(try buffer.readSSHSignature()) { error in
            XCTAssertEqual((error as? NIOSSHError).map { $0.type }, .unknownSignature)
        }
    }

    func testLoadingEd25519KeyFromFileRoundTrips() throws {
        let keyData =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJfkNV4OS33ImTXvorZr72q4v5XhVEQKfvqsxOEJ/XaR lukasa@MacBook-Pro.local"
        XCTAssertNoThrow(
            try self.roundTripKey(keyData: keyData, label: "ssh-ed25519", comment: " lukasa@MacBook-Pro.local")
        )
    }

    func testLoadingP256KeyFromFileRoundTrips() throws {
        let keyData =
            "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBIZS1APJofiPeoATC/VC4kKi7xRPdz934nSkFLTc0whYi3A8hEKHAOX9edgL1UWxRqRGQZq2wvvAIjAO9kCeiQA= lukasa@MacBook-Pro.local"
        XCTAssertNoThrow(
            try self.roundTripKey(keyData: keyData, label: "ecdsa-sha2-nistp256", comment: " lukasa@MacBook-Pro.local")
        )
    }

    func testLoadingP384KeyFromFileRoundTrips() throws {
        let keyData =
            "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBJPOgAXHijSxoZBiyhSDOR3eUELUoc+hqh/SY1Wq4/562jThf6Q+tjVzZTMWZMAP4S6DD2qZswsRvisxXkcZDOw5bvyk0WmezYvjUP6TZII/0BDVTotCf4SxukEtcqBZqg== lukasa@MacBook-Pro.local"
        XCTAssertNoThrow(
            try self.roundTripKey(keyData: keyData, label: "ecdsa-sha2-nistp384", comment: " lukasa@MacBook-Pro.local")
        )
    }

    func testLoadingP521KeyFromFileRoundTrips() throws {
        let keyData =
            "ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBACkfM3aZf9sgjAkncWtK6A295sdghn1GG1BKJ+hQfD2VBIJxSQDnPOocNIQQZEo3zs1kvwUXOIgWANJqbOiv77tCACxWRRYmAvM3hzgcEOhPROROG+KGvuDAWW6ZuCkaW0QnseR7Yn0+q/+/jai3tNNDWrbVLDesDj5Aq5xq1yrKDHGEA== lukasa@MacBook-Pro.local"
        XCTAssertNoThrow(
            try self.roundTripKey(keyData: keyData, label: "ecdsa-sha2-nistp521", comment: " lukasa@MacBook-Pro.local")
        )
    }

    func testMissingCommentIsTolerated() throws {
        let keyData = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJfkNV4OS33ImTXvorZr72q4v5XhVEQKfvqsxOEJ/XaR"
        XCTAssertNoThrow(try self.roundTripKey(keyData: keyData, label: "ssh-ed25519", comment: ""))
    }

    func testDripFeedingKey() throws {
        let keyData = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJfkNV4OS33ImTXvorZr72q4v5XhVEQKfvqsxOEJ/XaR"
        for index in keyData.indices.dropLast() {
            XCTAssertThrowsError(try NIOSSHPublicKey(openSSHPublicKey: String(keyData[..<index]))) { error in
                XCTAssertEqual((error as? NIOSSHError)?.type, .invalidOpenSSHPublicKey)
            }
        }
    }

    func testKeyLiesAboutItsType() throws {
        // Secretly P384
        let keyData =
            "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBJPOgAXHijSxoZBiyhSDOR3eUELUoc+hqh/SY1Wq4/562jThf6Q+tjVzZTMWZMAP4S6DD2qZswsRvisxXkcZDOw5bvyk0WmezYvjUP6TZII/0BDVTotCf4SxukEtcqBZqg== lukasa@MacBook-Pro.local"
        XCTAssertThrowsError(try NIOSSHPublicKey(openSSHPublicKey: keyData)) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .invalidOpenSSHPublicKey)
        }
    }

    private func roundTripKey(keyData: String, label: String, comment: String) throws {
        let key = try assertNoThrowWithValue(NIOSSHPublicKey(openSSHPublicKey: keyData))
        var keyBuffer = ByteBufferAllocator().buffer(capacity: 1024)
        keyBuffer.writeSSHHostKey(key)
        let expectedKeyData =
            "\(label) \(keyBuffer.readData(length: keyBuffer.readableBytes)!.base64EncodedString())\(comment)"
        XCTAssertEqual(keyData, expectedKeyData)
    }
}

extension Array where Element == UInt8 {
    /// A two-byte big-endian length adjusted by `delta`, for building malformed DER around a valid body.
    fileprivate func adding(_ delta: Int) -> [UInt8] {
        let value = (Int(self[0]) << 8 | Int(self[1])) + delta
        return [UInt8(value >> 8), UInt8(value & 0xFF)]
    }
}
