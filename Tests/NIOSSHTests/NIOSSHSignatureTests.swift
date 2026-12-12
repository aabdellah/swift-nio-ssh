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

import NIOCore
import XCTest

@testable import NIOSSH

final class NIOSSHSignatureTests: XCTestCase {
    /// Builds the wire representation of an ECDSA signature with attacker-chosen `r` and `s` values.
    ///
    /// Format is `string signature-identifier` followed by `string(mpint r || mpint s)`, matching what
    /// `readECDSAP*Signature()` expects.
    private func ecdsaSignatureBuffer(identifier: String, r: [UInt8], s: [UInt8]) -> ByteBuffer {
        var inner = ByteBufferAllocator().buffer(capacity: r.count + s.count + 8)
        inner.writeSSHString(r)
        inner.writeSSHString(s)

        var buffer = ByteBufferAllocator().buffer(capacity: inner.readableBytes + identifier.utf8.count + 8)
        buffer.writeSSHString(Array(identifier.utf8))
        buffer.writeSSHString(&inner)
        return buffer
    }

    func testOversizedECDSARComponentIsRejected() throws {
        // `r` is far wider than the P-256 point size (32 bytes). Leading byte is non-zero so `mpIntView`
        // does not strip it, keeping the length oversized.
        var buffer = self.ecdsaSignatureBuffer(
            identifier: "ecdsa-sha2-nistp256",
            r: Array(repeating: 0x01, count: 4096),
            s: Array(repeating: 0x02, count: 32)
        )

        XCTAssertThrowsError(try buffer.readSSHSignature()) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .invalidSSHMessage)
        }
    }

    func testOversizedECDSASComponentIsRejected() throws {
        var buffer = self.ecdsaSignatureBuffer(
            identifier: "ecdsa-sha2-nistp256",
            r: Array(repeating: 0x01, count: 32),
            s: Array(repeating: 0x02, count: 4096)
        )

        XCTAssertThrowsError(try buffer.readSSHSignature()) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .invalidSSHMessage)
        }
    }

    func testSSHRSASHA1SignatureIsRefused() throws {
        // `ssh-rsa` names RSA over SHA-1 (RFC 8332 legacy): no signature of that algorithm parses.
        var buffer = ByteBufferAllocator().buffer(capacity: 300)
        buffer.writeSSHString(Array("ssh-rsa".utf8))
        buffer.writeSSHString([UInt8](repeating: 0x5A, count: 256))
        XCTAssertThrowsError(try buffer.readSSHSignature()) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .unknownSignature)
        }
    }

    func testRSASignatureLongerThanTheModulusIsRejected() throws {
        let key = try NIOSSHRSAPrivateKey(generatingModulusBits: 2048)
        let message = Array("rsa-sha2-256 length check".utf8)
        let signature = try key.signature(for: message, hash: .sha256)
        XCTAssertTrue(key.publicKey.isValidSignature(signature, for: message, hash: .sha256))
        XCTAssertFalse(key.publicKey.isValidSignature(signature, for: message, hash: .sha512))
        XCTAssertFalse(key.publicKey.isValidSignature([0] + signature, for: message, hash: .sha256))
        XCTAssertFalse(key.publicKey.isValidSignature([UInt8](), for: message, hash: .sha256))
    }
}
