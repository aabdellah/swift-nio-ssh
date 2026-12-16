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
import NIOPosix
import XCTest

@testable import NIOSSH

private enum Fixtures {
    // P256 ECDSA key, generated using `ssh-keygen -m PEM -t ecdsa`
    static let privateKey = """
        -----BEGIN EC PRIVATE KEY-----
        MHcCAQEEIJFqt5pH9xGvuoaI5kzisthTa0EXVgy+fC4bAtdwBR07oAoGCCqGSM49
        AwEHoUQDQgAEyJP6dnY46GvyP65L9FgFxNdN+rNWy4PqIwCrwJWY6ss/sTSbMkdA
        4D7gh+fWyft3EdRtcAsw3raU/G2S+N1iAA==
        -----END EC PRIVATE KEY-----
        """

    // Raw private key data, since `PrivateKey(pemRepresentation:)` is not available on every supported platform
    static let privateKeyRaw = Data([
        145, 106, 183, 154, 71, 247, 17, 175, 186, 134, 136, 230, 76, 226, 178, 216, 83, 107, 65, 23, 86, 12, 190, 124,
        46, 27, 2, 215, 112, 5, 29, 59,
    ])

    // A P256 user key. id "User P256 key" serial 0 for foo,bar valid from 2020-06-03T17:50:15 to 2070-04-02T17:51:15
    // Generated using ssh-keygen -s ca-key -I "User P256 key" -n "foo,bar" -V "-1m:+2600w" user-p256
    static let certificateKey = """
        ecdsa-sha2-nistp256-cert-v01@openssh.com AAAAKGVjZHNhLXNoYTItbmlzdHAyNTYtY2VydC12MDFAb3BlbnNzaC5jb20AAAAgHmvoERZ+BRKhlCAKoPlVQLcHO5oNxyGeXHnmI0DLL/8AAAAIbmlzdHAyNTYAAABBBMiT+nZ2OOhr8j+uS/RYBcTXTfqzVsuD6iMAq8CVmOrLP7E0mzJHQOA+4Ifn1sn7dxHUbXALMN62lPxtkvjdYgAAAAAAAAAAAAAAAAEAAAANVXNlciBQMjU2IGtleQAAAA4AAAADZm9vAAAAA2JhcgAAAABgABLaAAAAAL26NxYAAAAAAAAAggAAABVwZXJtaXQtWDExLWZvcndhcmRpbmcAAAAAAAAAF3Blcm1pdC1hZ2VudC1mb3J3YXJkaW5nAAAAAAAAABZwZXJtaXQtcG9ydC1mb3J3YXJkaW5nAAAAAAAAAApwZXJtaXQtcHR5AAAAAAAAAA5wZXJtaXQtdXNlci1yYwAAAAAAAAAAAAAAiAAAABNlY2RzYS1zaGEyLW5pc3RwMzg0AAAACG5pc3RwMzg0AAAAYQR2JTEl2nF7dd6AS6TFxD9DkjMOaJHeXOxt4aIptTEf0x1DsjktgFUChKi2bPrXd2OsmAq6uUxlgzRmNnXyhV/fZy6iQqtpMUf/wj91IXq5GZ5+ruHluG4iy+8Tg6jTs5EAAACDAAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAABoAAAAMHIoH34qNeg6LDTiSUF13KvPImQljh1Se5cxtrZZ3bCBAK2DUZQsAitxc8Ju4jY2zQAAADBkQfjSYa5wr2y61D54kWSIDiqOjgEAnfjJkyglQcYU4P1ULCFXJ15tIg3GRBY4U/s= artemredkin@Artems-MacBook-Pro.local
        """
}

/// An authentication delegate that yields passwords forever.
final class InfinitePasswordDelegate: NIOSSHClientUserAuthenticationDelegate {
    func nextAuthenticationType(
        availableMethods: NIOSSHAvailableUserAuthenticationMethods,
        nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
    ) {
        let request = NIOSSHUserAuthenticationOffer(
            username: "foo",
            serviceName: "",
            offer: .password(.init(password: "bar"))
        )
        nextChallengePromise.succeed(request)
    }
}

final class InfinitePrivateKeyDelegate: NIOSSHClientUserAuthenticationDelegate {
    let key = NIOSSHPrivateKey(p256Key: .init())

    func nextAuthenticationType(
        availableMethods: NIOSSHAvailableUserAuthenticationMethods,
        nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
    ) {
        let request = NIOSSHUserAuthenticationOffer(
            username: "foo",
            serviceName: "",
            offer: .privateKey(.init(privateKey: self.key))
        )
        nextChallengePromise.succeed(request)
    }
}

final class InfiniteCertificateDelegate: NIOSSHClientUserAuthenticationDelegate {
    let privateKey: NIOSSHPrivateKey
    let certifiedKey: NIOSSHCertifiedPublicKey

    init() throws {
        self.privateKey = try NIOSSHPrivateKey(
            p256Key: P256.Signing.PrivateKey(rawRepresentation: Fixtures.privateKeyRaw)
        )
        self.certifiedKey = try NIOSSHCertifiedPublicKey(NIOSSHPublicKey(openSSHPublicKey: Fixtures.certificateKey))!
    }

    func nextAuthenticationType(
        availableMethods: NIOSSHAvailableUserAuthenticationMethods,
        nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
    ) {
        let request = NIOSSHUserAuthenticationOffer(
            username: "foo",
            serviceName: "",
            offer: .privateKey(.init(privateKey: self.privateKey, certifiedKey: self.certifiedKey))
        )
        nextChallengePromise.succeed(request)
    }
}

/// A client delegate that offers a password and records partial-success notifications.
final class RecordingPartialSuccessDelegate: NIOSSHClientUserAuthenticationDelegate {
    var partialSuccessCount = 0
    var lastRemainingMethods: NIOSSHAvailableUserAuthenticationMethods?

    func nextAuthenticationType(
        availableMethods: NIOSSHAvailableUserAuthenticationMethods,
        nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
    ) {
        nextChallengePromise.succeed(
            NIOSSHUserAuthenticationOffer(
                username: "foo",
                serviceName: "",
                offer: .password(.init(password: "bar"))
            )
        )
    }

    func partialAuthenticationSucceeded(remainingMethods: NIOSSHAvailableUserAuthenticationMethods) {
        self.partialSuccessCount += 1
        self.lastRemainingMethods = remainingMethods
    }
}

/// An authentication delegate that denies some number of requests and then accepts exactly one and fails the rest.
final class DenyThenAcceptDelegate: NIOSSHServerUserAuthenticationDelegate {
    let supportedAuthenticationMethods: NIOSSHAvailableUserAuthenticationMethods = .all

    private var messagesToDeny: Int

    init(messagesToDeny: Int) {
        self.messagesToDeny = messagesToDeny
    }

    func requestReceived(
        request: NIOSSHUserAuthenticationRequest,
        responsePromise: EventLoopPromise<NIOSSHUserAuthenticationOutcome>
    ) {
        let messages = self.messagesToDeny
        self.messagesToDeny -= 1

        switch messages {
        case 0:
            responsePromise.succeed(.success)
        default:
            responsePromise.succeed(.failure)
        }
    }
}

final class UserAuthenticationStateMachineTests: XCTestCase {
    var loop: EmbeddedEventLoop!
    var hostKey: NIOSSHPrivateKey!
    var sessionID: ByteBuffer!

    override func setUp() {
        self.loop = EmbeddedEventLoop()
        self.hostKey = NIOSSHPrivateKey(ed25519Key: Curve25519.Signing.PrivateKey())

        // We use a SHA256-sized session ID, not that it matters much.
        var buffer = ByteBufferAllocator().buffer(capacity: 32)
        buffer.writeBytes(0..<32)
        self.sessionID = buffer
    }

    override func tearDown() {
        try! self.loop.syncShutdownGracefully()
        self.loop = nil
        self.hostKey = nil
    }

    func beginAuthentication(stateMachine: inout UserAuthenticationStateMachine) throws {
        let expectedMessage = SSHMessage.ServiceRequestMessage(service: "ssh-userauth")
        let request: SSHMessage.ServiceRequestMessage? = try assertNoThrowWithValue(stateMachine.beginAuthentication())
        XCTAssertEqual(request, expectedMessage)
    }

    func serviceRequested(
        service: String,
        nextMessage expectedMessage: SSHMessage.ServiceAcceptMessage?,
        stateMachine: inout UserAuthenticationStateMachine
    ) throws {
        let request = SSHMessage.ServiceRequestMessage(service: service)
        let response = try assertNoThrowWithValue(stateMachine.receiveServiceRequest(request))
        XCTAssertEqual(response, expectedMessage)
    }

    func serviceAccepted(
        service: String,
        nextMessage expectedMessage: SSHMessage.UserAuthRequestMessage?,
        userAuthPayload: UserAuthSignablePayload? = nil,
        stateMachine: inout UserAuthenticationStateMachine
    ) throws {
        let future = try assertNoThrowWithValue(stateMachine.receiveServiceAccept(.init(service: service)))
        XCTAssertNotNil(future)
        guard let future = future else {
            return
        }

        let request = NIOLoopBoundBox<SSHMessage.UserAuthRequestMessage?>(nil, eventLoop: future.eventLoop)
        future.whenComplete {
            switch $0 {
            case .success(let message):
                request.value = message
            case .failure(let error):
                XCTFail("Unexpected error: \(error)")
            }
        }
        self.loop.run()

        // For signed methods we need to be a bit careful: we can't assume that the signature will have a bitwise match, so we have to validate it
        // instead.
        if case .some(.publicKey(.known(let expectedKey, _))) = expectedMessage.map({ $0.method }),
            case .some(.publicKey(.known(let actualKey, let actualSignature))) = request.value.map({ $0.method }),
            let userAuthPayload = userAuthPayload
        {
            XCTAssertEqual(expectedMessage!.username, request.value!.username)
            XCTAssertEqual(expectedMessage!.service, request.value!.service)
            XCTAssertEqual(expectedKey, actualKey)
            XCTAssertTrue(expectedKey.isValidSignature(actualSignature!, for: userAuthPayload))
        } else {
            XCTAssertEqual(request.value, expectedMessage)
        }
    }

    func authFailed(
        failure: SSHMessage.UserAuthFailureMessage,
        nextMessage expectedMessage: SSHMessage.UserAuthRequestMessage?,
        userAuthPayload: UserAuthSignablePayload? = nil,
        stateMachine: inout UserAuthenticationStateMachine
    ) throws {
        let future = try assertNoThrowWithValue(stateMachine.receiveUserAuthFailure(failure))

        XCTAssertNotNil(future)
        guard let future = future else {
            return
        }

        let request = NIOLoopBoundBox<SSHMessage.UserAuthRequestMessage?>(nil, eventLoop: future.eventLoop)
        future.whenComplete {
            switch $0 {
            case .success(let message):
                request.value = message
            case .failure(let error):
                XCTFail("Unexpected error: \(error)")
            }
        }
        self.loop.run()

        // For signed methods we need to be a bit careful: we can't assume that the signature will have a bitwise match, so we have to validate it
        // instead.
        if case .some(.publicKey(.known(let expectedKey, _))) = expectedMessage.map({ $0.method }),
            case .some(.publicKey(.known(let actualKey, let actualSignature))) = request.value.map({ $0.method }),
            let userAuthPayload = userAuthPayload
        {
            XCTAssertEqual(expectedMessage!.username, request.value!.username)
            XCTAssertEqual(expectedMessage!.service, request.value!.service)
            XCTAssertEqual(expectedKey, actualKey)
            XCTAssertTrue(expectedKey.isValidSignature(actualSignature!, for: userAuthPayload))
        } else {
            XCTAssertEqual(request.value, expectedMessage)
        }
    }

    func expectAuthRequestToFailSynchronously(
        request: SSHMessage.UserAuthRequestMessage,
        expecting result: SSHMessage.UserAuthFailureMessage,
        stateMachine: inout UserAuthenticationStateMachine
    ) throws {
        let future = try assertNoThrowWithValue(try stateMachine.receiveUserAuthRequest(request))
        XCTAssertNotNil(future)
        guard let future = future else {
            return
        }

        let message = NIOLoopBoundBox<SSHMessage.UserAuthFailureMessage?>(nil, eventLoop: future.eventLoop)
        future.whenComplete {
            switch $0 {
            case .success(.failure(let response)):
                message.value = response
            case .success(.publicKeyOK):
                XCTFail("Unexpected public key ok")
            case .success(.success):
                XCTFail("Unexpected success")
            case .success(.disconnect):
                XCTFail("Unexpected disconnect")
            case .failure(let error):
                XCTFail("Unexpected error: \(error)")
            }
        }
        self.loop.run()

        XCTAssertEqual(message.value, result)
    }

    func expectAuthRequestToSucceedSynchronously(
        request: SSHMessage.UserAuthRequestMessage,
        stateMachine: inout UserAuthenticationStateMachine
    ) throws {
        let future = try assertNoThrowWithValue(try stateMachine.receiveUserAuthRequest(request))
        XCTAssertNotNil(future)
        guard let future = future else {
            return
        }

        let completed = NIOLoopBoundBox(false, eventLoop: future.eventLoop)
        future.whenComplete {
            switch $0 {
            case .success(.success):
                completed.value = true
            case .success(.publicKeyOK):
                XCTFail("Unexpected public key ok")
            case .success(.failure):
                XCTFail("Unexpected failure")
            case .success(.disconnect):
                XCTFail("Unexpected disconnect")
            case .failure(let error):
                XCTFail("Unexpected error: \(error)")
            }
        }
        self.loop.run()

        XCTAssertTrue(completed.value)
    }

    func expectAuthRequestToReturnPKOKSynchronously(
        request: SSHMessage.UserAuthRequestMessage,
        expecting: SSHMessage.UserAuthPKOKMessage,
        stateMachine: inout UserAuthenticationStateMachine
    ) throws {
        let future = try assertNoThrowWithValue(try stateMachine.receiveUserAuthRequest(request))
        XCTAssertNotNil(future)
        guard let future = future else {
            return
        }

        let message = NIOLoopBoundBox<SSHMessage.UserAuthPKOKMessage?>(nil, eventLoop: future.eventLoop)
        future.whenComplete {
            switch $0 {
            case .success(.publicKeyOK(let response)):
                message.value = response
            case .success(.success):
                XCTFail("Unexpected success")
            case .success(.failure):
                XCTFail("Unexpected failure")
            case .success(.disconnect):
                XCTFail("Unexpected disconnect")
            case .failure(let error):
                XCTFail("Unexpected error: \(error)")
            }
        }
        self.loop.run()

        XCTAssertEqual(message.value, expecting)
    }

    func expectAuthRequestToDisconnectSynchronously(
        request: SSHMessage.UserAuthRequestMessage,
        expectingDisconnect disconnect: SSHMessage.DisconnectMessage,
        stateMachine: inout UserAuthenticationStateMachine
    ) throws {
        let future = try assertNoThrowWithValue(try stateMachine.receiveUserAuthRequest(request))
        XCTAssertNotNil(future)
        guard let future = future else {
            return
        }

        let result = NIOLoopBoundBox<SSHMessage.DisconnectMessage?>(nil, eventLoop: future.eventLoop)
        future.whenComplete {
            switch $0 {
            case .success(.disconnect(let d)):
                result.value = d
            case .success(.failure):
                XCTFail("Unexpected plain failure")
            case .success(.publicKeyOK):
                XCTFail("Unexpected public key ok")
            case .success(.success):
                XCTFail("Unexpected success")
            case .failure(let error):
                XCTFail("Unexpected error: \(error)")
            }
        }
        self.loop.run()

        XCTAssertEqual(result.value, disconnect)
    }

    func testBasicHappyClientFlow() throws {
        let delegate = SimplePasswordDelegate(username: "foo", password: "bar")
        var stateMachine = UserAuthenticationStateMachine(
            role: .client(.init(userAuthDelegate: delegate, serverAuthDelegate: AcceptAllHostKeysDelegate())),
            loop: self.loop,
            sessionID: self.sessionID
        )

        XCTAssertNoThrow(try self.beginAuthentication(stateMachine: &stateMachine))
        stateMachine.sendServiceRequest(.init(service: "ssh-userauth"))

        let firstMessage = SSHMessage.UserAuthRequestMessage(
            username: "foo",
            service: "ssh-connection",
            method: .password("bar")
        )
        XCTAssertNoThrow(
            try self.serviceAccepted(service: "ssh-userauth", nextMessage: firstMessage, stateMachine: &stateMachine)
        )
        stateMachine.sendUserAuthRequest(firstMessage)

        // Let's say we got a success. Happy path!
        XCTAssertNoThrow(try stateMachine.receiveUserAuthSuccess())
    }

    func testServerSignatureAlgorithmsCaching() throws {
        let delegate = SimplePasswordDelegate(username: "foo", password: "bar")
        var stateMachine = UserAuthenticationStateMachine(
            role: .client(.init(userAuthDelegate: delegate, serverAuthDelegate: AcceptAllHostKeysDelegate())),
            loop: self.loop,
            sessionID: self.sessionID
        )

        // No EXT_INFO received yet ⇒ conservative default (nil).
        XCTAssertNil(stateMachine.serverSignatureAlgorithms)

        stateMachine.setServerSignatureAlgorithms(["rsa-sha2-512", "rsa-sha2-256"])
        XCTAssertEqual(stateMachine.serverSignatureAlgorithms, ["rsa-sha2-512", "rsa-sha2-256"])
    }

    func testBasicSadClientFlow() throws {
        let delegate = SimplePasswordDelegate(username: "foo", password: "bar")
        var stateMachine = UserAuthenticationStateMachine(
            role: .client(.init(userAuthDelegate: delegate, serverAuthDelegate: AcceptAllHostKeysDelegate())),
            loop: self.loop,
            sessionID: self.sessionID
        )

        XCTAssertNoThrow(try self.beginAuthentication(stateMachine: &stateMachine))
        stateMachine.sendServiceRequest(.init(service: "ssh-userauth"))

        let firstMessage = SSHMessage.UserAuthRequestMessage(
            username: "foo",
            service: "ssh-connection",
            method: .password("bar")
        )
        XCTAssertNoThrow(
            try self.serviceAccepted(service: "ssh-userauth", nextMessage: firstMessage, stateMachine: &stateMachine)
        )
        stateMachine.sendUserAuthRequest(firstMessage)

        // Oh no, a failure!
        let failure = SSHMessage.UserAuthFailureMessage(authentications: ["password"], partialSuccess: false)
        try self.authFailed(failure: failure, nextMessage: nil, stateMachine: &stateMachine)

        // We're done.
        stateMachine.noFurtherMethods()
    }

    func testBasicSadThenHappyClientFlow() throws {
        let delegate = InfinitePasswordDelegate()
        var stateMachine = UserAuthenticationStateMachine(
            role: .client(.init(userAuthDelegate: delegate, serverAuthDelegate: AcceptAllHostKeysDelegate())),
            loop: self.loop,
            sessionID: self.sessionID
        )

        XCTAssertNoThrow(try self.beginAuthentication(stateMachine: &stateMachine))
        stateMachine.sendServiceRequest(.init(service: "ssh-userauth"))

        let firstMessage = SSHMessage.UserAuthRequestMessage(
            username: "foo",
            service: "ssh-connection",
            method: .password("bar")
        )
        XCTAssertNoThrow(
            try self.serviceAccepted(service: "ssh-userauth", nextMessage: firstMessage, stateMachine: &stateMachine)
        )
        stateMachine.sendUserAuthRequest(firstMessage)

        // Oh no, a failure! We'll try again.
        let failure = SSHMessage.UserAuthFailureMessage(authentications: ["password"], partialSuccess: false)
        try self.authFailed(failure: failure, nextMessage: firstMessage, stateMachine: &stateMachine)
        stateMachine.sendUserAuthRequest(firstMessage)

        // Let's say we got a success. Happy path!
        XCTAssertNoThrow(try stateMachine.receiveUserAuthSuccess())
    }

    func testPartialSuccessNotifiesClientDelegate() throws {
        let delegate = RecordingPartialSuccessDelegate()
        var stateMachine = UserAuthenticationStateMachine(
            role: .client(.init(userAuthDelegate: delegate, serverAuthDelegate: AcceptAllHostKeysDelegate())),
            loop: self.loop,
            sessionID: self.sessionID
        )

        XCTAssertNoThrow(try self.beginAuthentication(stateMachine: &stateMachine))
        stateMachine.sendServiceRequest(.init(service: "ssh-userauth"))
        let firstMessage = SSHMessage.UserAuthRequestMessage(
            username: "foo",
            service: "ssh-connection",
            method: .password("bar")
        )
        XCTAssertNoThrow(
            try self.serviceAccepted(service: "ssh-userauth", nextMessage: firstMessage, stateMachine: &stateMachine)
        )
        stateMachine.sendUserAuthRequest(firstMessage)

        // PARTIAL_SUCCESS: the first stage passed; the server now requires another method.
        let partial = SSHMessage.UserAuthFailureMessage(
            authentications: ["keyboard-interactive"],
            partialSuccess: true
        )
        try self.authFailed(failure: partial, nextMessage: firstMessage, stateMachine: &stateMachine)

        XCTAssertEqual(delegate.partialSuccessCount, 1, "partial-success must notify the client delegate exactly once")
        XCTAssertEqual(
            try XCTUnwrap(delegate.lastRemainingMethods),
            NIOSSHAvailableUserAuthenticationMethods(partial)
        )
    }

    func testNonPartialFailureDoesNotSignalPartialSuccess() throws {
        let delegate = RecordingPartialSuccessDelegate()
        var stateMachine = UserAuthenticationStateMachine(
            role: .client(.init(userAuthDelegate: delegate, serverAuthDelegate: AcceptAllHostKeysDelegate())),
            loop: self.loop,
            sessionID: self.sessionID
        )

        XCTAssertNoThrow(try self.beginAuthentication(stateMachine: &stateMachine))
        stateMachine.sendServiceRequest(.init(service: "ssh-userauth"))
        let firstMessage = SSHMessage.UserAuthRequestMessage(
            username: "foo",
            service: "ssh-connection",
            method: .password("bar")
        )
        XCTAssertNoThrow(
            try self.serviceAccepted(service: "ssh-userauth", nextMessage: firstMessage, stateMachine: &stateMachine)
        )
        stateMachine.sendUserAuthRequest(firstMessage)

        let failure = SSHMessage.UserAuthFailureMessage(authentications: ["password"], partialSuccess: false)
        try self.authFailed(failure: failure, nextMessage: firstMessage, stateMachine: &stateMachine)

        XCTAssertEqual(delegate.partialSuccessCount, 0, "a non-partial failure must not signal partial-success")
    }

    func testAuthMessagesAfterSuccessAreIgnored() throws {
        let delegate = SimplePasswordDelegate(username: "foo", password: "bar")
        var stateMachine = UserAuthenticationStateMachine(
            role: .client(.init(userAuthDelegate: delegate, serverAuthDelegate: AcceptAllHostKeysDelegate())),
            loop: self.loop,
            sessionID: self.sessionID
        )

        XCTAssertNoThrow(try self.beginAuthentication(stateMachine: &stateMachine))
        stateMachine.sendServiceRequest(.init(service: "ssh-userauth"))

        let firstMessage = SSHMessage.UserAuthRequestMessage(
            username: "foo",
            service: "ssh-connection",
            method: .password("bar")
        )
        XCTAssertNoThrow(
            try self.serviceAccepted(service: "ssh-userauth", nextMessage: firstMessage, stateMachine: &stateMachine)
        )
        stateMachine.sendUserAuthRequest(firstMessage)

        // Let's say we got a success. Happy path!
        XCTAssertNoThrow(try stateMachine.receiveUserAuthSuccess())

        // Ok, the following two messages should be ignored.
        XCTAssertNoThrow(try stateMachine.receiveUserAuthSuccess())
        XCTAssertNoThrow(
            try stateMachine.receiveUserAuthFailure(.init(authentications: ["password"], partialSuccess: false))
        )
    }

    func testUnsolicitedResponseBeforeInitIsInvalid() throws {
        let delegate = SimplePasswordDelegate(username: "foo", password: "bar")
        var stateMachine = UserAuthenticationStateMachine(
            role: .client(.init(userAuthDelegate: delegate, serverAuthDelegate: AcceptAllHostKeysDelegate())),
            loop: self.loop,
            sessionID: self.sessionID
        )

        XCTAssertThrowsError(try stateMachine.receiveUserAuthSuccess()) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }
        XCTAssertThrowsError(
            try stateMachine.receiveUserAuthFailure(.init(authentications: ["password"], partialSuccess: false))
        ) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }
    }

    func testUnsolicitedResponseAfterInitBeforeSendingIsInvalid() throws {
        let delegate = SimplePasswordDelegate(username: "foo", password: "bar")
        var stateMachine = UserAuthenticationStateMachine(
            role: .client(.init(userAuthDelegate: delegate, serverAuthDelegate: AcceptAllHostKeysDelegate())),
            loop: self.loop,
            sessionID: self.sessionID
        )

        // Let's request the first message but not deliver it.
        _ = stateMachine.beginAuthentication()

        XCTAssertThrowsError(try stateMachine.receiveUserAuthSuccess()) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }
        XCTAssertThrowsError(
            try stateMachine.receiveUserAuthFailure(.init(authentications: ["password"], partialSuccess: false))
        ) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }
    }

    func testUnsolicitedResponseAfterFailureBeforeNextRequestIsInvalid() throws {
        let delegate = SimplePasswordDelegate(username: "foo", password: "bar")
        var stateMachine = UserAuthenticationStateMachine(
            role: .client(.init(userAuthDelegate: delegate, serverAuthDelegate: AcceptAllHostKeysDelegate())),
            loop: self.loop,
            sessionID: self.sessionID
        )

        XCTAssertNoThrow(try self.beginAuthentication(stateMachine: &stateMachine))
        stateMachine.sendServiceRequest(.init(service: "ssh-userauth"))

        let firstMessage = SSHMessage.UserAuthRequestMessage(
            username: "foo",
            service: "ssh-connection",
            method: .password("bar")
        )
        XCTAssertNoThrow(
            try self.serviceAccepted(service: "ssh-userauth", nextMessage: firstMessage, stateMachine: &stateMachine)
        )
        stateMachine.sendUserAuthRequest(firstMessage)

        // Oh no, a failure!
        let failure = SSHMessage.UserAuthFailureMessage(authentications: ["password"], partialSuccess: false)
        try self.authFailed(failure: failure, nextMessage: nil, stateMachine: &stateMachine)

        // Don't tell the state machine that there are no more records, deliver the responses now.
        XCTAssertThrowsError(try stateMachine.receiveUserAuthSuccess()) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }
        XCTAssertThrowsError(
            try stateMachine.receiveUserAuthFailure(.init(authentications: ["password"], partialSuccess: false))
        ) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }
    }

    func testUnsolicitedResponseAfterCompleteFailureIsInvalid() throws {
        let delegate = SimplePasswordDelegate(username: "foo", password: "bar")
        var stateMachine = UserAuthenticationStateMachine(
            role: .client(.init(userAuthDelegate: delegate, serverAuthDelegate: AcceptAllHostKeysDelegate())),
            loop: self.loop,
            sessionID: self.sessionID
        )

        XCTAssertNoThrow(try self.beginAuthentication(stateMachine: &stateMachine))
        stateMachine.sendServiceRequest(.init(service: "ssh-userauth"))

        let firstMessage = SSHMessage.UserAuthRequestMessage(
            username: "foo",
            service: "ssh-connection",
            method: .password("bar")
        )
        XCTAssertNoThrow(
            try self.serviceAccepted(service: "ssh-userauth", nextMessage: firstMessage, stateMachine: &stateMachine)
        )
        stateMachine.sendUserAuthRequest(firstMessage)

        // Oh no, a failure!
        let failure = SSHMessage.UserAuthFailureMessage(authentications: ["password"], partialSuccess: false)
        try self.authFailed(failure: failure, nextMessage: nil, stateMachine: &stateMachine)

        // Tell the state machine we've truly failed.
        stateMachine.noFurtherMethods()

        // These responses are invalid.
        XCTAssertThrowsError(try stateMachine.receiveUserAuthSuccess()) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }
        XCTAssertThrowsError(
            try stateMachine.receiveUserAuthFailure(.init(authentications: ["password"], partialSuccess: false))
        ) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }
    }

    func testServersMayNotReceiveUserAuthSuccessMessages() throws {
        var stateMachine = UserAuthenticationStateMachine(
            role: .server(.init(hostKeys: [self.hostKey], userAuthDelegate: DenyAllServerAuthDelegate())),
            loop: self.loop,
            sessionID: self.sessionID
        )

        // Deliver a user auth success message
        XCTAssertThrowsError(try stateMachine.receiveUserAuthSuccess()) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }
    }

    func testServersMayNotReceiveUserAuthFailureMessages() throws {
        var stateMachine = UserAuthenticationStateMachine(
            role: .server(.init(hostKeys: [self.hostKey], userAuthDelegate: DenyAllServerAuthDelegate())),
            loop: self.loop,
            sessionID: self.sessionID
        )

        // Deliver a user auth failure message
        let message = SSHMessage.UserAuthFailureMessage(authentications: [], partialSuccess: false)
        XCTAssertThrowsError(try stateMachine.receiveUserAuthFailure(message)) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }
    }

    func testBasicServerRejections() throws {
        var stateMachine = UserAuthenticationStateMachine(
            role: .server(.init(hostKeys: [self.hostKey], userAuthDelegate: DenyAllServerAuthDelegate())),
            loop: self.loop,
            sessionID: self.sessionID
        )

        // Begin by doing the service accept dance.
        let serviceAccept = SSHMessage.ServiceAcceptMessage(service: "ssh-userauth")
        XCTAssertNoThrow(
            try self.serviceRequested(service: "ssh-userauth", nextMessage: serviceAccept, stateMachine: &stateMachine)
        )
        stateMachine.sendServiceAccept(serviceAccept)

        // User asks a question, it fails.
        let authRequest = SSHMessage.UserAuthRequestMessage(
            username: "foo",
            service: "ssh-connection",
            method: .password("bar")
        )
        let failure = SSHMessage.UserAuthFailureMessage(
            authentications: ["password", "publickey", "hostbased"],
            partialSuccess: false
        )
        try self.expectAuthRequestToFailSynchronously(
            request: authRequest,
            expecting: failure,
            stateMachine: &stateMachine
        )
        stateMachine.sendUserAuthFailure(failure)

        // User asks again, fails again.
        try self.expectAuthRequestToFailSynchronously(
            request: authRequest,
            expecting: failure,
            stateMachine: &stateMachine
        )
        stateMachine.sendUserAuthFailure(failure)
    }

    func testManyAuthRequestsInFlightAtOnce() throws {
        var stateMachine = UserAuthenticationStateMachine(
            role: .server(.init(hostKeys: [self.hostKey], userAuthDelegate: DenyAllServerAuthDelegate())),
            loop: self.loop,
            sessionID: self.sessionID
        )

        // Begin by doing the service accept dance.
        let serviceAccept = SSHMessage.ServiceAcceptMessage(service: "ssh-userauth")
        XCTAssertNoThrow(
            try self.serviceRequested(service: "ssh-userauth", nextMessage: serviceAccept, stateMachine: &stateMachine)
        )
        stateMachine.sendServiceAccept(serviceAccept)

        // The user can ask many questions in parallel.
        let authRequest = SSHMessage.UserAuthRequestMessage(
            username: "foo",
            service: "ssh-connection",
            method: .password("bar")
        )
        let failure = SSHMessage.UserAuthFailureMessage(
            authentications: ["password", "publickey", "hostbased"],
            partialSuccess: false
        )

        for _ in 0..<10 {
            try self.expectAuthRequestToFailSynchronously(
                request: authRequest,
                expecting: failure,
                stateMachine: &stateMachine
            )
        }
        for _ in 0..<10 {
            stateMachine.sendUserAuthFailure(failure)
        }
    }

    func testSimpleServerHappyPath() throws {
        var stateMachine = UserAuthenticationStateMachine(
            role: .server(.init(hostKeys: [self.hostKey], userAuthDelegate: DenyThenAcceptDelegate(messagesToDeny: 0))),
            loop: self.loop,
            sessionID: self.sessionID
        )

        // Begin by doing the service accept dance.
        let serviceAccept = SSHMessage.ServiceAcceptMessage(service: "ssh-userauth")
        XCTAssertNoThrow(
            try self.serviceRequested(service: "ssh-userauth", nextMessage: serviceAccept, stateMachine: &stateMachine)
        )
        stateMachine.sendServiceAccept(serviceAccept)

        // We get a request.
        let authRequest = SSHMessage.UserAuthRequestMessage(
            username: "foo",
            service: "ssh-connection",
            method: .password("bar")
        )
        try self.expectAuthRequestToSucceedSynchronously(request: authRequest, stateMachine: &stateMachine)
        stateMachine.sendUserAuthSuccess()
    }

    func testServerIgnoresMessagesAfterSuccess() throws {
        var stateMachine = UserAuthenticationStateMachine(
            role: .server(.init(hostKeys: [self.hostKey], userAuthDelegate: DenyThenAcceptDelegate(messagesToDeny: 0))),
            loop: self.loop,
            sessionID: self.sessionID
        )

        // Begin by doing the service accept dance.
        let serviceAccept = SSHMessage.ServiceAcceptMessage(service: "ssh-userauth")
        XCTAssertNoThrow(
            try self.serviceRequested(service: "ssh-userauth", nextMessage: serviceAccept, stateMachine: &stateMachine)
        )
        stateMachine.sendServiceAccept(serviceAccept)

        // We get a request, which succeeds.
        let authRequest = SSHMessage.UserAuthRequestMessage(
            username: "foo",
            service: "ssh-connection",
            method: .password("bar")
        )
        try self.expectAuthRequestToSucceedSynchronously(request: authRequest, stateMachine: &stateMachine)
        stateMachine.sendUserAuthSuccess()

        // Let's try getting another request. This will be ignored.
        let future = try assertNoThrowWithValue(stateMachine.receiveUserAuthRequest(authRequest))
        XCTAssertNil(future)
    }

    func testClientRejectsUserAuthRequests() throws {
        let delegate = SimplePasswordDelegate(username: "foo", password: "bar")
        var stateMachine = UserAuthenticationStateMachine(
            role: .client(.init(userAuthDelegate: delegate, serverAuthDelegate: AcceptAllHostKeysDelegate())),
            loop: self.loop,
            sessionID: self.sessionID
        )
        let authRequest = SSHMessage.UserAuthRequestMessage(
            username: "foo",
            service: "ssh-connection",
            method: .password("bar")
        )

        XCTAssertThrowsError(try stateMachine.receiveUserAuthRequest(authRequest)) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }
    }

    func testSimplePasswordDelegateOnlyTriesPassword() throws {
        // This branch isn't really reachable in the current code, but we should verify SimplePasswordDelegate only likes
        // passwords!
        let delegate = SimplePasswordDelegate(username: "foo", password: "bar")
        let challengePromise = self.loop.makePromise(of: NIOSSHUserAuthenticationOffer?.self)
        delegate.nextAuthenticationType(
            availableMethods: NIOSSHAvailableUserAuthenticationMethods.all.subtracting(.password),
            nextChallengePromise: challengePromise
        )
        self.loop.run()

        let result = try assertNoThrowWithValue(challengePromise.futureResult.wait())
        XCTAssertNil(result)
    }

    func testBeginningAuthenticationOnServersDoesNothing() throws {
        let stateMachine = UserAuthenticationStateMachine(
            role: .server(.init(hostKeys: [self.hostKey], userAuthDelegate: DenyThenAcceptDelegate(messagesToDeny: 0))),
            loop: self.loop,
            sessionID: self.sessionID
        )
        XCTAssertNil(stateMachine.beginAuthentication())
    }

    func testRejectUnexpectedServices() throws {
        var stateMachine = UserAuthenticationStateMachine(
            role: .server(.init(hostKeys: [self.hostKey], userAuthDelegate: DenyThenAcceptDelegate(messagesToDeny: 0))),
            loop: self.loop,
            sessionID: self.sessionID
        )

        let request = SSHMessage.ServiceRequestMessage(service: "ssh-connection")
        XCTAssertThrowsError(try stateMachine.receiveServiceRequest(request)) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }
    }

    func testRepeatedServiceRequestsDontWork() throws {
        var stateMachine = UserAuthenticationStateMachine(
            role: .server(.init(hostKeys: [self.hostKey], userAuthDelegate: DenyThenAcceptDelegate(messagesToDeny: 0))),
            loop: self.loop,
            sessionID: self.sessionID
        )

        // Begin by doing the service accept dance.
        let serviceAccept = SSHMessage.ServiceAcceptMessage(service: "ssh-userauth")
        XCTAssertNoThrow(
            try self.serviceRequested(service: "ssh-userauth", nextMessage: serviceAccept, stateMachine: &stateMachine)
        )

        // A second received service request is rejected.
        let request = SSHMessage.ServiceRequestMessage(service: "ssh-userauth")
        XCTAssertThrowsError(try stateMachine.receiveServiceRequest(request)) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }

        stateMachine.sendServiceAccept(serviceAccept)

        // And here too.
        XCTAssertThrowsError(try stateMachine.receiveServiceRequest(request)) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }

        // We get a request.
        let authRequest = SSHMessage.UserAuthRequestMessage(
            username: "foo",
            service: "ssh-connection",
            method: .password("bar")
        )
        try self.expectAuthRequestToSucceedSynchronously(request: authRequest, stateMachine: &stateMachine)

        // And here too.
        XCTAssertThrowsError(try stateMachine.receiveServiceRequest(request)) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }

        stateMachine.sendUserAuthSuccess()

        // Now a duplicate service request is ignored.
        XCTAssertNoThrow(XCTAssertNil(try stateMachine.receiveServiceRequest(request)))
    }

    func testClientsRejectUserAuthRequests() throws {
        let delegate = SimplePasswordDelegate(username: "foo", password: "bar")
        var stateMachine = UserAuthenticationStateMachine(
            role: .client(.init(userAuthDelegate: delegate, serverAuthDelegate: AcceptAllHostKeysDelegate())),
            loop: self.loop,
            sessionID: self.sessionID
        )

        XCTAssertThrowsError(try stateMachine.receiveServiceRequest(.init(service: "ssh-userauth"))) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }
    }

    func testClientsRejectUnexpectedAuthServices() throws {
        let delegate = SimplePasswordDelegate(username: "foo", password: "bar")
        var stateMachine = UserAuthenticationStateMachine(
            role: .client(.init(userAuthDelegate: delegate, serverAuthDelegate: AcceptAllHostKeysDelegate())),
            loop: self.loop,
            sessionID: self.sessionID
        )

        XCTAssertNoThrow(try self.beginAuthentication(stateMachine: &stateMachine))
        stateMachine.sendServiceRequest(.init(service: "ssh-userauth"))

        let response = SSHMessage.ServiceAcceptMessage(service: "ssh-connection")
        XCTAssertThrowsError(try stateMachine.receiveServiceAccept(response)) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }
    }

    func testClientsRejectServiceAcceptOutOfSequence() throws {
        let delegate = SimplePasswordDelegate(username: "foo", password: "bar")
        var stateMachine = UserAuthenticationStateMachine(
            role: .client(.init(userAuthDelegate: delegate, serverAuthDelegate: AcceptAllHostKeysDelegate())),
            loop: self.loop,
            sessionID: self.sessionID
        )

        // Before we start the client rejects service accepts.
        let accept = SSHMessage.ServiceAcceptMessage(service: "ssh-userauth")
        XCTAssertThrowsError(try stateMachine.receiveServiceAccept(accept)) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }

        XCTAssertNoThrow(try self.beginAuthentication(stateMachine: &stateMachine))
        stateMachine.sendServiceRequest(.init(service: "ssh-userauth"))

        let firstMessage = SSHMessage.UserAuthRequestMessage(
            username: "foo",
            service: "ssh-connection",
            method: .password("bar")
        )
        XCTAssertNoThrow(
            try self.serviceAccepted(service: "ssh-userauth", nextMessage: firstMessage, stateMachine: &stateMachine)
        )

        // Here the client rejects service accepts.
        XCTAssertThrowsError(try stateMachine.receiveServiceAccept(accept)) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }

        stateMachine.sendUserAuthRequest(firstMessage)

        // And here.
        XCTAssertThrowsError(try stateMachine.receiveServiceAccept(accept)) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }

        var stateCopy = stateMachine

        // Let's say we got a success. Happy path!
        XCTAssertNoThrow(try stateCopy.receiveUserAuthSuccess())

        // Here the client ignores the message.
        XCTAssertNoThrow(XCTAssertNil(try stateCopy.receiveServiceAccept(accept)))

        // And let's instead say we failed.
        let failure = SSHMessage.UserAuthFailureMessage(authentications: ["password"], partialSuccess: false)
        let futureResult = try assertNoThrowWithValue(stateMachine.receiveUserAuthFailure(failure))!
        XCTAssertNoThrow(XCTAssertNil(try futureResult.wait()))

        // Here the client rejects the message.
        XCTAssertThrowsError(try stateMachine.receiveServiceAccept(accept)) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }
    }

    func testServerRejectsServiceAccepts() throws {
        var stateMachine = UserAuthenticationStateMachine(
            role: .server(.init(hostKeys: [self.hostKey], userAuthDelegate: DenyAllServerAuthDelegate())),
            loop: self.loop,
            sessionID: self.sessionID
        )

        XCTAssertThrowsError(try stateMachine.receiveServiceAccept(.init(service: "ssh-userauth"))) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }
    }

    func testUserAuthRequestsMustAskForSSHConnection() throws {
        var stateMachine = UserAuthenticationStateMachine(
            role: .server(.init(hostKeys: [self.hostKey], userAuthDelegate: DenyAllServerAuthDelegate())),
            loop: self.loop,
            sessionID: self.sessionID
        )

        // Begin by doing the service accept dance.
        let serviceAccept = SSHMessage.ServiceAcceptMessage(service: "ssh-userauth")
        XCTAssertNoThrow(
            try self.serviceRequested(service: "ssh-userauth", nextMessage: serviceAccept, stateMachine: &stateMachine)
        )
        stateMachine.sendServiceAccept(serviceAccept)

        // User asks a question, it fails.
        let authRequest = SSHMessage.UserAuthRequestMessage(
            username: "foo",
            service: "ssh-something-weird",
            method: .password("bar")
        )
        XCTAssertThrowsError(try stateMachine.receiveUserAuthRequest(authRequest)) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }
    }

    func testUserAuthBeforeServiceAcceptIsRejected() throws {
        var stateMachine = UserAuthenticationStateMachine(
            role: .server(.init(hostKeys: [self.hostKey], userAuthDelegate: DenyAllServerAuthDelegate())),
            loop: self.loop,
            sessionID: self.sessionID
        )

        // User asks a question too early.
        let authRequest = SSHMessage.UserAuthRequestMessage(
            username: "foo",
            service: "ssh-connection",
            method: .password("bar")
        )
        XCTAssertThrowsError(try stateMachine.receiveUserAuthRequest(authRequest)) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }

        // Begin by doing the service accept dance.
        let serviceAccept = SSHMessage.ServiceAcceptMessage(service: "ssh-userauth")
        XCTAssertNoThrow(
            try self.serviceRequested(service: "ssh-userauth", nextMessage: serviceAccept, stateMachine: &stateMachine)
        )

        // Still not allowed here.
        XCTAssertThrowsError(try stateMachine.receiveUserAuthRequest(authRequest)) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }
    }

    func testPrivateKeyServerAuthFlowP256() throws {
        try self.privateKeyServerAuthFlow(.init(p256Key: .init()))
    }

    func testPrivateKeyServerAuthFlowP384() throws {
        try self.privateKeyServerAuthFlow(.init(p384Key: .init()))
    }

    func testPrivateKeyServerAuthFlowP521() throws {
        try self.privateKeyServerAuthFlow(.init(p521Key: .init()))
    }

    func testServerPKOKEchoesTheQueriedRSASignatureAlgorithm() throws {
        var stateMachine = UserAuthenticationStateMachine(
            role: .server(.init(hostKeys: [self.hostKey], userAuthDelegate: DenyThenAcceptDelegate(messagesToDeny: 1))),
            loop: self.loop,
            sessionID: self.sessionID
        )
        let serviceAccept = SSHMessage.ServiceAcceptMessage(service: "ssh-userauth")
        XCTAssertNoThrow(
            try self.serviceRequested(service: "ssh-userauth", nextMessage: serviceAccept, stateMachine: &stateMachine)
        )
        stateMachine.sendServiceAccept(serviceAccept)

        let rsa = try NIOSSHRSAPrivateKey(generatingModulusBits: 2048)
        let queried = NIOSSHPrivateKey(rsaSHA512Key: rsa).publicKey
        let query = SSHMessage.UserAuthRequestMessage(
            username: "foo",
            service: "ssh-connection",
            method: .publicKey(.known(key: queried, signature: nil))
        )
        let response = SSHMessage.UserAuthPKOKMessage(algorithm: "rsa-sha2-512", key: queried)
        try self.expectAuthRequestToReturnPKOKSynchronously(
            request: query,
            expecting: response,
            stateMachine: &stateMachine
        )

        // The name survives the wire, and the client's reader takes it for the queried key.
        var buffer = ByteBuffer()
        buffer.writeSSHMessage(.userAuthPKOK(response))
        guard case .some(.userAuthPKOK(let decoded)) = try buffer.readSSHMessage() else {
            return XCTFail("Expected a PK_OK")
        }
        XCTAssertEqual(decoded.algorithm, "rsa-sha2-512")
        XCTAssertEqual(decoded.key.wireBlob, queried.wireBlob)
    }

    func privateKeyServerAuthFlow(_ newKey: NIOSSHPrivateKey) throws {
        var stateMachine = UserAuthenticationStateMachine(
            role: .server(.init(hostKeys: [self.hostKey], userAuthDelegate: DenyThenAcceptDelegate(messagesToDeny: 1))),
            loop: self.loop,
            sessionID: self.sessionID
        )

        // Begin by doing the service accept dance.
        let serviceAccept = SSHMessage.ServiceAcceptMessage(service: "ssh-userauth")
        XCTAssertNoThrow(
            try self.serviceRequested(service: "ssh-userauth", nextMessage: serviceAccept, stateMachine: &stateMachine)
        )
        stateMachine.sendServiceAccept(serviceAccept)

        // User first issues a private key query. We auto-accept this, it doesn't affect the delegate.
        let query = SSHMessage.UserAuthRequestMessage(
            username: "foo",
            service: "ssh-connection",
            method: .publicKey(.known(key: self.hostKey.publicKey, signature: nil))
        )
        let response = SSHMessage.UserAuthPKOKMessage(
            algorithm: String(decoding: self.hostKey.publicKey.keyPrefix, as: UTF8.self),
            key: self.hostKey.publicKey
        )
        try self.expectAuthRequestToReturnPKOKSynchronously(
            request: query,
            expecting: response,
            stateMachine: &stateMachine
        )
        stateMachine.sendUserAuthPKOK(response)

        // Now the user issues the actual query. This fails.
        let payload = UserAuthSignablePayload(
            sessionIdentifier: self.sessionID,
            userName: "foo",
            serviceName: "ssh-connection",
            publicKey: self.hostKey.publicKey
        )
        let signature = try self.hostKey.sign(payload)
        let request = SSHMessage.UserAuthRequestMessage(
            username: "foo",
            service: "ssh-connection",
            method: .publicKey(.known(key: self.hostKey.publicKey, signature: signature))
        )
        try self.expectAuthRequestToFailSynchronously(
            request: request,
            expecting: .init(
                authentications: NIOSSHAvailableUserAuthenticationMethods.all.strings,
                partialSuccess: false
            ),
            stateMachine: &stateMachine
        )
        stateMachine.sendUserAuthFailure(
            .init(authentications: NIOSSHAvailableUserAuthenticationMethods.all.strings, partialSuccess: false)
        )

        // Ok, let's do another query with a different key type. This time we won't bother with the little preamble dance, we'll just go straight to
        // querying: this should be fine too.
        let payload2 = UserAuthSignablePayload(
            sessionIdentifier: self.sessionID,
            userName: "foo",
            serviceName: "ssh-connection",
            publicKey: newKey.publicKey
        )
        let newSignature = try newKey.sign(payload2)
        let request2 = SSHMessage.UserAuthRequestMessage(
            username: "foo",
            service: "ssh-connection",
            method: .publicKey(.known(key: newKey.publicKey, signature: newSignature))
        )
        try self.expectAuthRequestToSucceedSynchronously(request: request2, stateMachine: &stateMachine)
        stateMachine.sendUserAuthSuccess()
    }

    func testServerPerformsValidationsOnSignatures() throws {
        var stateMachine = UserAuthenticationStateMachine(
            role: .server(.init(hostKeys: [self.hostKey], userAuthDelegate: DenyThenAcceptDelegate(messagesToDeny: 0))),
            loop: self.loop,
            sessionID: self.sessionID
        )

        // Begin by doing the service accept dance.
        let serviceAccept = SSHMessage.ServiceAcceptMessage(service: "ssh-userauth")
        XCTAssertNoThrow(
            try self.serviceRequested(service: "ssh-userauth", nextMessage: serviceAccept, stateMachine: &stateMachine)
        )
        stateMachine.sendServiceAccept(serviceAccept)

        // We're going to sign the wrong data.
        let signature = try self.hostKey.sign(
            digest: SHA256.hash(data: Array("this is not the data we should be signing".utf8))
        )
        let request = SSHMessage.UserAuthRequestMessage(
            username: "foo",
            service: "ssh-connection",
            method: .publicKey(.known(key: self.hostKey.publicKey, signature: signature))
        )
        try self.expectAuthRequestToFailSynchronously(
            request: request,
            expecting: .init(
                authentications: NIOSSHAvailableUserAuthenticationMethods.all.strings,
                partialSuccess: false
            ),
            stateMachine: &stateMachine
        )
        stateMachine.sendUserAuthFailure(
            .init(authentications: NIOSSHAvailableUserAuthenticationMethods.all.strings, partialSuccess: false)
        )
    }

    func testPrivateKeyClientAuthFlow() throws {
        let delegate = InfinitePrivateKeyDelegate()
        var stateMachine = UserAuthenticationStateMachine(
            role: .client(.init(userAuthDelegate: delegate, serverAuthDelegate: AcceptAllHostKeysDelegate())),
            loop: self.loop,
            sessionID: self.sessionID
        )

        XCTAssertNoThrow(try self.beginAuthentication(stateMachine: &stateMachine))
        stateMachine.sendServiceRequest(.init(service: "ssh-userauth"))

        let dataToSign = UserAuthSignablePayload(
            sessionIdentifier: self.sessionID,
            userName: "foo",
            serviceName: "ssh-connection",
            publicKey: delegate.key.publicKey
        )
        let signature = try delegate.key.sign(dataToSign)
        let firstMessage = SSHMessage.UserAuthRequestMessage(
            username: "foo",
            service: "ssh-connection",
            method: .publicKey(.known(key: delegate.key.publicKey, signature: signature))
        )
        XCTAssertNoThrow(
            try self.serviceAccepted(
                service: "ssh-userauth",
                nextMessage: firstMessage,
                userAuthPayload: dataToSign,
                stateMachine: &stateMachine
            )
        )
        stateMachine.sendUserAuthRequest(firstMessage)

        // Oh no, a failure! We'll try again.
        let failure = SSHMessage.UserAuthFailureMessage(authentications: ["publickey"], partialSuccess: false)
        try self.authFailed(
            failure: failure,
            nextMessage: firstMessage,
            userAuthPayload: dataToSign,
            stateMachine: &stateMachine
        )
        stateMachine.sendUserAuthRequest(firstMessage)

        // Let's say we got a success. Happy path!
        XCTAssertNoThrow(try stateMachine.receiveUserAuthSuccess())
    }

    func testCertificateClientAuthFlow() throws {
        let delegate = try InfiniteCertificateDelegate()
        var stateMachine = UserAuthenticationStateMachine(
            role: .client(.init(userAuthDelegate: delegate, serverAuthDelegate: AcceptAllHostKeysDelegate())),
            loop: self.loop,
            sessionID: self.sessionID
        )

        XCTAssertNoThrow(try self.beginAuthentication(stateMachine: &stateMachine))
        stateMachine.sendServiceRequest(.init(service: "ssh-userauth"))

        let dataToSign = UserAuthSignablePayload(
            sessionIdentifier: self.sessionID,
            userName: "foo",
            serviceName: "ssh-connection",
            publicKey: NIOSSHPublicKey(delegate.certifiedKey)
        )
        let signature = try delegate.privateKey.sign(dataToSign)

        let firstMessage = SSHMessage.UserAuthRequestMessage(
            username: "foo",
            service: "ssh-connection",
            method: .publicKey(.known(key: NIOSSHPublicKey(delegate.certifiedKey), signature: signature))
        )
        XCTAssertNoThrow(
            try self.serviceAccepted(
                service: "ssh-userauth",
                nextMessage: firstMessage,
                userAuthPayload: dataToSign,
                stateMachine: &stateMachine
            )
        )
        stateMachine.sendUserAuthRequest(firstMessage)

        // Oh no, a failure! We'll try again.
        let failure = SSHMessage.UserAuthFailureMessage(authentications: ["publickey"], partialSuccess: false)
        try self.authFailed(
            failure: failure,
            nextMessage: firstMessage,
            userAuthPayload: dataToSign,
            stateMachine: &stateMachine
        )
        stateMachine.sendUserAuthRequest(firstMessage)

        // Let's say we got a success. Happy path!
        XCTAssertNoThrow(try stateMachine.receiveUserAuthSuccess())
    }

    func testServerDisconnectsAfterMaxAuthAttempts() throws {
        let maxAttempts = 4
        var config: SSHServerConfiguration = .init(
            hostKeys: [self.hostKey],
            userAuthDelegate: DenyAllServerAuthDelegate(),
        )
        config.maxAuthAttempts = maxAttempts
        var stateMachine = UserAuthenticationStateMachine(
            role: .server(config),
            loop: self.loop,
            sessionID: self.sessionID
        )

        let serviceAccept = SSHMessage.ServiceAcceptMessage(service: "ssh-userauth")
        XCTAssertNoThrow(
            try self.serviceRequested(service: "ssh-userauth", nextMessage: serviceAccept, stateMachine: &stateMachine)
        )
        stateMachine.sendServiceAccept(serviceAccept)

        let authRequest = SSHMessage.UserAuthRequestMessage(
            username: "foo",
            service: "ssh-connection",
            method: .password("bar")
        )
        let failure = SSHMessage.UserAuthFailureMessage(
            authentications: ["password", "publickey", "hostbased"],
            partialSuccess: false
        )

        // The cap allows exactly `maxAttempts` requests; each is rejected one at a time.
        for _ in 0..<maxAttempts {
            try self.expectAuthRequestToFailSynchronously(
                request: authRequest,
                expecting: failure,
                stateMachine: &stateMachine
            )
            stateMachine.sendUserAuthFailure(failure)
        }

        // The next request trips the cap and disconnects.
        let disconnect = SSHMessage.DisconnectMessage(
            reason: 11,
            description: "Too many authentication failures",
            tag: ""
        )
        try self.expectAuthRequestToDisconnectSynchronously(
            request: authRequest,
            expectingDisconnect: disconnect,
            stateMachine: &stateMachine
        )
    }

    func testServerIgnoresRequestsAfterDisconnect() throws {
        let maxAttempts = 4
        var config: SSHServerConfiguration = .init(
            hostKeys: [self.hostKey],
            userAuthDelegate: DenyAllServerAuthDelegate(),
        )
        config.maxAuthAttempts = maxAttempts
        var stateMachine = UserAuthenticationStateMachine(
            role: .server(config),
            loop: self.loop,
            sessionID: self.sessionID
        )

        let serviceAccept = SSHMessage.ServiceAcceptMessage(service: "ssh-userauth")
        XCTAssertNoThrow(
            try self.serviceRequested(service: "ssh-userauth", nextMessage: serviceAccept, stateMachine: &stateMachine)
        )
        stateMachine.sendServiceAccept(serviceAccept)

        let authRequest = SSHMessage.UserAuthRequestMessage(
            username: "foo",
            service: "ssh-connection",
            method: .password("bar")
        )
        let failure = SSHMessage.UserAuthFailureMessage(
            authentications: ["password", "publickey", "hostbased"],
            partialSuccess: false
        )

        for _ in 0..<maxAttempts {
            try self.expectAuthRequestToFailSynchronously(
                request: authRequest,
                expecting: failure,
                stateMachine: &stateMachine
            )
            stateMachine.sendUserAuthFailure(failure)
        }

        // Trip the cap.
        let disconnect = SSHMessage.DisconnectMessage(
            reason: 11,
            description: "Too many authentication failures",
            tag: ""
        )
        try self.expectAuthRequestToDisconnectSynchronously(
            request: authRequest,
            expectingDisconnect: disconnect,
            stateMachine: &stateMachine
        )

        // A late in-flight request must be ignored, not trapped.
        XCTAssertNil(try stateMachine.receiveUserAuthRequest(authRequest))

        // A late service request must also be ignored.
        XCTAssertNil(try stateMachine.receiveServiceRequest(.init(service: "ssh-userauth")))
    }

    func testProbesCountTowardTheCap() throws {
        let maxAttempts = 4
        var config: SSHServerConfiguration = .init(
            hostKeys: [self.hostKey],
            userAuthDelegate: DenyAllServerAuthDelegate(),
        )
        config.maxAuthAttempts = maxAttempts
        var stateMachine = UserAuthenticationStateMachine(
            role: .server(config),
            loop: self.loop,
            sessionID: self.sessionID
        )

        let serviceAccept = SSHMessage.ServiceAcceptMessage(service: "ssh-userauth")
        XCTAssertNoThrow(
            try self.serviceRequested(service: "ssh-userauth", nextMessage: serviceAccept, stateMachine: &stateMachine)
        )
        stateMachine.sendServiceAccept(serviceAccept)

        let password = SSHMessage.UserAuthRequestMessage(
            username: "foo",
            service: "ssh-connection",
            method: .password("bar")
        )
        let failure = SSHMessage.UserAuthFailureMessage(
            authentications: ["password", "publickey", "hostbased"],
            partialSuccess: false
        )

        // Use up all but one of the budget with rejected password attempts.
        for _ in 0..<(maxAttempts - 1) {
            try self.expectAuthRequestToFailSynchronously(
                request: password,
                expecting: failure,
                stateMachine: &stateMachine
            )
            stateMachine.sendUserAuthFailure(failure)
        }

        // A public-key probe (no signature) returns PK_OK — and still consumes the last unit of budget.
        let probeKey = NIOSSHPrivateKey(p256Key: .init()).publicKey
        let probe = SSHMessage.UserAuthRequestMessage(
            username: "foo",
            service: "ssh-connection",
            method: .publicKey(.known(key: probeKey, signature: nil))
        )
        try self.expectAuthRequestToReturnPKOKSynchronously(
            request: probe,
            expecting: .init(algorithm: String(decoding: probeKey.keyPrefix, as: UTF8.self), key: probeKey),
            stateMachine: &stateMachine
        )
        stateMachine.sendUserAuthPKOK(
            .init(algorithm: String(decoding: probeKey.keyPrefix, as: UTF8.self), key: probeKey)
        )

        // Budget is now exhausted: the next request — even another probe — disconnects.
        let disconnect = SSHMessage.DisconnectMessage(
            reason: 11,
            description: "Too many authentication failures",
            tag: ""
        )
        try self.expectAuthRequestToDisconnectSynchronously(
            request: probe,
            expectingDisconnect: disconnect,
            stateMachine: &stateMachine
        )
    }

    func testPipelinedRequestsCannotBypassTheCap() throws {
        let maxAttempts = 4
        var config: SSHServerConfiguration = .init(
            hostKeys: [self.hostKey],
            userAuthDelegate: DenyAllServerAuthDelegate(),
        )
        config.maxAuthAttempts = maxAttempts
        var stateMachine = UserAuthenticationStateMachine(
            role: .server(config),
            loop: self.loop,
            sessionID: self.sessionID
        )

        let serviceAccept = SSHMessage.ServiceAcceptMessage(service: "ssh-userauth")
        XCTAssertNoThrow(
            try self.serviceRequested(service: "ssh-userauth", nextMessage: serviceAccept, stateMachine: &stateMachine)
        )
        stateMachine.sendServiceAccept(serviceAccept)

        let authRequest = SSHMessage.UserAuthRequestMessage(
            username: "foo",
            service: "ssh-connection",
            method: .password("bar")
        )

        // Pipeline the entire budget WITHOUT answering any request, so each is counted on
        // enqueue while all prior ones are still in flight (pending grows to the full budget).
        // This proves the cap gates on the accumulated `attempts`, not on `pending`.
        for _ in 0..<maxAttempts {
            XCTAssertNotNil(try stateMachine.receiveUserAuthRequest(authRequest))
        }

        // The next enqueue trips the cap synchronously, even though nothing has been answered.
        let disconnect = SSHMessage.DisconnectMessage(
            reason: 11,
            description: "Too many authentication failures",
            tag: ""
        )
        try self.expectAuthRequestToDisconnectSynchronously(
            request: authRequest,
            expectingDisconnect: disconnect,
            stateMachine: &stateMachine
        )
    }
}

// MARK: Query, then an external signer

/// A signer the test scripts. It records each call, and signs as its key would when the script says so.
final class ScriptedSigner: NIOSSHUserAuthenticationSigner {
    enum Script: Sendable {
        /// Signs the payload it is given with this key.
        case sign(NIOSSHPrivateKey)
        /// Throws instead of signing.
        case throwError
        /// Waits until its task is cancelled, then throws.
        case waitForCancellation
        /// Waits for `release()`, ignoring cancellation, then signs with this key.
        case ignoreCancellationThenSign(NIOSSHPrivateKey)
    }

    struct Log: Sendable {
        var calls = 0
        var algorithms: [String] = []
        var payloadMatched: [Bool] = []
        var sawCancellation = false
        var finished = false
        var released = false
        var gate: CheckedContinuation<Void, Never>?
    }

    struct SignFailed: Error {}

    let script: Script
    let sessionID: ByteBuffer
    let log = NIOLockedValueBox(Log())
    private let onFinish: @Sendable () -> Void

    init(_ script: Script, sessionID: ByteBuffer, onFinish: @escaping @Sendable () -> Void = {}) {
        self.script = script
        self.sessionID = sessionID
        self.onFinish = onFinish
    }

    var snapshot: Log { self.log.withLockedValue { $0 } }

    func release() {
        let gate = self.log.withLockedValue { log -> CheckedContinuation<Void, Never>? in
            log.released = true
            defer { log.gate = nil }
            return log.gate
        }
        gate?.resume()
    }

    func sign(payload: ByteBuffer, algorithm: String, publicKey: NIOSSHPublicKey) async throws -> NIOSSHSignature {
        let expected = UserAuthSignablePayload(
            sessionIdentifier: self.sessionID,
            userName: "foo",
            serviceName: "ssh-connection",
            publicKey: publicKey
        )
        self.log.withLockedValue {
            $0.calls += 1
            $0.algorithms.append(algorithm)
            $0.payloadMatched.append(expected.bytes == payload)
        }
        defer {
            self.log.withLockedValue {
                $0.sawCancellation = Task.isCancelled
                $0.finished = true
            }
            self.onFinish()
        }

        switch self.script {
        case .sign(let key):
            return try key.sign(expected)
        case .throwError:
            throw SignFailed()
        case .waitForCancellation:
            try await Task.sleep(nanoseconds: 3_600_000_000_000)
            throw SignFailed()
        case .ignoreCancellationThenSign(let key):
            await withCheckedContinuation { (gate: CheckedContinuation<Void, Never>) in
                let resumeNow = self.log.withLockedValue { log -> Bool in
                    if log.released { return true }
                    log.gate = gate
                    return false
                }
                if resumeNow { gate.resume() }
            }
            return try key.sign(expected)
        }
    }
}

/// Offers one signer-backed key, then a password on every later turn.
final class SignerThenPasswordDelegate: NIOSSHClientUserAuthenticationDelegate {
    let publicKey: NIOSSHPublicKey
    let signer: ScriptedSigner
    private(set) var offers = 0

    init(publicKey: NIOSSHPublicKey, signer: ScriptedSigner) {
        self.publicKey = publicKey
        self.signer = signer
    }

    func nextAuthenticationType(
        availableMethods: NIOSSHAvailableUserAuthenticationMethods,
        nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
    ) {
        self.offers += 1
        let offer: NIOSSHUserAuthenticationOffer.Offer =
            self.offers == 1
            ? .privateKey(.init(publicKey: self.publicKey, signer: self.signer))
            : .password(.init(password: "bar"))
        nextChallengePromise.succeed(.init(username: "foo", serviceName: "", offer: offer))
    }
}

extension UserAuthenticationStateMachineTests {
    private static let passwordRequest = SSHMessage.UserAuthRequestMessage(
        username: "foo",
        service: "ssh-connection",
        method: .password("bar")
    )

    /// Runs a client to its first request, the query for `delegate`'s key, on `loop`, a real event loop:
    /// the signer runs in a task and settles its promise from another thread.
    private func sendSignerQuery(
        _ delegate: SignerThenPasswordDelegate,
        loop: EventLoop,
        serverSignatureAlgorithms: [Substring]? = nil
    ) throws -> (UserAuthenticationStateMachine, SSHMessage.UserAuthRequestMessage) {
        var stateMachine = UserAuthenticationStateMachine(
            role: .client(.init(userAuthDelegate: delegate, serverAuthDelegate: AcceptAllHostKeysDelegate())),
            loop: loop,
            sessionID: self.sessionID
        )
        if let serverSignatureAlgorithms {
            stateMachine.setServerSignatureAlgorithms(serverSignatureAlgorithms)
        }
        XCTAssertNoThrow(try self.beginAuthentication(stateMachine: &stateMachine))
        stateMachine.sendServiceRequest(.init(service: "ssh-userauth"))
        let query = try XCTUnwrap(
            try XCTUnwrap(stateMachine.receiveServiceAccept(.init(service: "ssh-userauth"))).wait()
        )
        stateMachine.sendUserAuthRequest(query)
        return (stateMachine, query)
    }

    private func pkOK(for key: NIOSSHPublicKey) -> SSHMessage.UserAuthPKOKMessage {
        .init(algorithm: String(decoding: key.keyPrefix, as: UTF8.self), key: key)
    }

    func testSignerOfferQueriesBeforeSigning() throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        defer { XCTAssertNoThrow(try group.syncShutdownGracefully()) }
        let key = NIOSSHPrivateKey(ed25519Key: .init())
        let signer = ScriptedSigner(.sign(key), sessionID: self.sessionID)
        let delegate = SignerThenPasswordDelegate(publicKey: key.publicKey, signer: signer)

        let (_, query) = try self.sendSignerQuery(delegate, loop: group.next())

        XCTAssertEqual(query.method, .publicKey(.known(key: key.publicKey, signature: nil)))
        XCTAssertEqual(signer.snapshot.calls, 0)
    }

    func testRefusedQueryGetsZeroSignCalls() throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        defer { XCTAssertNoThrow(try group.syncShutdownGracefully()) }
        let key = NIOSSHPrivateKey(ed25519Key: .init())
        let signer = ScriptedSigner(.sign(key), sessionID: self.sessionID)
        let delegate = SignerThenPasswordDelegate(publicKey: key.publicKey, signer: signer)
        var (stateMachine, _) = try self.sendSignerQuery(delegate, loop: group.next())

        let failure = SSHMessage.UserAuthFailureMessage(
            authentications: ["publickey", "password"],
            partialSuccess: false
        )
        let next = try XCTUnwrap(stateMachine.receiveUserAuthFailure(failure)).wait()

        XCTAssertEqual(next, Self.passwordRequest)
        XCTAssertEqual(signer.snapshot.calls, 0)
    }

    func testPKOKForAnotherKeyEndsTheConnectionWithZeroSignCalls() throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        defer { XCTAssertNoThrow(try group.syncShutdownGracefully()) }
        let key = NIOSSHPrivateKey(ed25519Key: .init())
        let signer = ScriptedSigner(.sign(key), sessionID: self.sessionID)
        let delegate = SignerThenPasswordDelegate(publicKey: key.publicKey, signer: signer)
        var (stateMachine, _) = try self.sendSignerQuery(delegate, loop: group.next())

        let otherKey = NIOSSHPrivateKey(ed25519Key: .init()).publicKey
        XCTAssertThrowsError(try stateMachine.receiveUserAuthPKOK(self.pkOK(for: otherKey))) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }
        XCTAssertEqual(signer.snapshot.calls, 0)
    }

    func testPKOKEchoingRSASHA512ForAnRSAKeyIsSigned() throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        defer { XCTAssertNoThrow(try group.syncShutdownGracefully()) }
        let rsa = try NIOSSHRSAPrivateKey(generatingModulusBits: 2048)
        let signingKey = NIOSSHPrivateKey(rsaSHA512Key: rsa)
        let offeredKey = NIOSSHPrivateKey(rsaSHA256Key: rsa).publicKey
        let signer = ScriptedSigner(.sign(signingKey), sessionID: self.sessionID)
        let delegate = SignerThenPasswordDelegate(publicKey: offeredKey, signer: signer)
        var (stateMachine, query) = try self.sendSignerQuery(
            delegate,
            loop: group.next(),
            serverSignatureAlgorithms: ["rsa-sha2-512"]
        )
        guard case .publicKey(.known(let queriedKey, nil)) = query.method else {
            return XCTFail("Expected a publickey query, got \(query.method)")
        }
        XCTAssertEqual(String(decoding: queriedKey.signatureAlgorithm, as: UTF8.self), "rsa-sha2-512")

        let echo = SSHMessage.UserAuthPKOKMessage(algorithm: "rsa-sha2-512", key: offeredKey)
        let signed = try XCTUnwrap(try XCTUnwrap(stateMachine.receiveUserAuthPKOK(echo)).wait())

        guard case .publicKey(.known(let key, .some(let signature))) = signed.method else {
            return XCTFail("Expected a signed publickey request, got \(signed.method)")
        }
        let payload = UserAuthSignablePayload(
            sessionIdentifier: self.sessionID,
            userName: "foo",
            serviceName: "ssh-connection",
            publicKey: key
        )
        XCTAssertTrue(key.isValidSignature(signature, for: payload))
        XCTAssertEqual(signer.snapshot.algorithms, ["rsa-sha2-512"])
        XCTAssertEqual(signer.snapshot.payloadMatched, [true])
        stateMachine.sendUserAuthRequest(signed)
        XCTAssertNoThrow(try stateMachine.receiveUserAuthSuccess())
    }

    func testCertificateSignerOfferIsSignedUnderItsCertificateAlgorithm() throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        defer { XCTAssertNoThrow(try group.syncShutdownGracefully()) }
        let certificateDelegate = try InfiniteCertificateDelegate()
        let certifiedKey = NIOSSHPublicKey(certificateDelegate.certifiedKey)
        let signer = ScriptedSigner(.sign(certificateDelegate.privateKey), sessionID: self.sessionID)
        let delegate = SignerThenPasswordDelegate(publicKey: certifiedKey, signer: signer)
        var (stateMachine, _) = try self.sendSignerQuery(delegate, loop: group.next())

        let signed = try XCTUnwrap(try XCTUnwrap(stateMachine.receiveUserAuthPKOK(self.pkOK(for: certifiedKey))).wait())

        guard case .publicKey(.known(let key, .some(let signature))) = signed.method else {
            return XCTFail("Expected a signed publickey request, got \(signed.method)")
        }
        XCTAssertEqual(key, certifiedKey)
        let payload = UserAuthSignablePayload(
            sessionIdentifier: self.sessionID,
            userName: "foo",
            serviceName: "ssh-connection",
            publicKey: key
        )
        XCTAssertTrue(key.isValidSignature(signature, for: payload))
        XCTAssertEqual(signer.snapshot.algorithms, ["ecdsa-sha2-nistp256-cert-v01@openssh.com"])
        XCTAssertEqual(delegate.offers, 1)
    }

    func testFailedSignSendsNothingAndAsksForTheNextOffer() throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        defer { XCTAssertNoThrow(try group.syncShutdownGracefully()) }
        let ed25519 = NIOSSHPrivateKey(ed25519Key: .init())
        let rsa = try NIOSSHRSAPrivateKey(generatingModulusBits: 2048)
        let cases: [(name: String, offered: NIOSSHPublicKey, script: ScriptedSigner.Script)] = [
            ("signer throws", ed25519.publicKey, .throwError),
            ("signature does not verify", ed25519.publicKey, .sign(NIOSSHPrivateKey(ed25519Key: .init()))),
            (
                "wrong algorithm", NIOSSHPrivateKey(rsaSHA512Key: rsa).publicKey,
                .sign(NIOSSHPrivateKey(rsaSHA256Key: rsa))
            ),
        ]

        for testCase in cases {
            let signer = ScriptedSigner(testCase.script, sessionID: self.sessionID)
            let delegate = SignerThenPasswordDelegate(publicKey: testCase.offered, signer: signer)
            var (stateMachine, _) = try self.sendSignerQuery(
                delegate,
                loop: group.next(),
                serverSignatureAlgorithms: ["rsa-sha2-512"]
            )

            let next = try XCTUnwrap(stateMachine.receiveUserAuthPKOK(self.pkOK(for: testCase.offered))).wait()

            XCTAssertEqual(next, Self.passwordRequest, testCase.name)
            XCTAssertEqual(signer.snapshot.calls, 1, testCase.name)
            XCTAssertEqual(delegate.offers, 2, testCase.name)
            stateMachine.sendUserAuthRequest(Self.passwordRequest)
        }
    }

    func testCancellingThePendingSignDropsItsLateResult() throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        defer { XCTAssertNoThrow(try group.syncShutdownGracefully()) }
        let key = NIOSSHPrivateKey(ed25519Key: .init())
        let finished = self.expectation(description: "signer finished")
        let signer = ScriptedSigner(.ignoreCancellationThenSign(key), sessionID: self.sessionID) { finished.fulfill() }
        let delegate = SignerThenPasswordDelegate(publicKey: key.publicKey, signer: signer)
        var (stateMachine, _) = try self.sendSignerQuery(delegate, loop: group.next())

        let pending = try XCTUnwrap(stateMachine.receiveUserAuthPKOK(self.pkOK(for: key.publicKey)))
        stateMachine.takePendingSign()?.cancel()

        XCTAssertNil(try pending.wait())
        signer.release()
        self.wait(for: [finished], timeout: 30)
        XCTAssertTrue(signer.snapshot.sawCancellation)
        XCTAssertEqual(delegate.offers, 1)
    }

    func testCancellingTheSignerTaskEndsTheOffer() throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        defer { XCTAssertNoThrow(try group.syncShutdownGracefully()) }
        let key = NIOSSHPrivateKey(ed25519Key: .init())
        let finished = self.expectation(description: "signer finished")
        let signer = ScriptedSigner(.waitForCancellation, sessionID: self.sessionID) { finished.fulfill() }
        let delegate = SignerThenPasswordDelegate(publicKey: key.publicKey, signer: signer)
        var (stateMachine, _) = try self.sendSignerQuery(delegate, loop: group.next())

        let pending = try XCTUnwrap(stateMachine.receiveUserAuthPKOK(self.pkOK(for: key.publicKey)))
        stateMachine.takePendingSign()?.cancel()

        XCTAssertNil(try pending.wait())
        self.wait(for: [finished], timeout: 30)
        XCTAssertTrue(signer.snapshot.sawCancellation)
        XCTAssertEqual(delegate.offers, 1)
        // The offer is over: a PK_OK for it now is unsolicited.
        XCTAssertThrowsError(try stateMachine.receiveUserAuthPKOK(self.pkOK(for: key.publicKey))) { error in
            XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation)
        }
    }

    func testASignThatSettlesJustBeforeTheCloseIsStillDropped() throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        defer { XCTAssertNoThrow(try group.syncShutdownGracefully()) }
        let loop = group.next()
        let key = NIOSSHPrivateKey(ed25519Key: .init())
        let signer = ScriptedSigner(.ignoreCancellationThenSign(key), sessionID: self.sessionID)
        let delegate = SignerThenPasswordDelegate(publicKey: key.publicKey, signer: signer)
        var (stateMachine, _) = try self.sendSignerQuery(delegate, loop: loop)

        let pending = try XCTUnwrap(stateMachine.receiveUserAuthPKOK(self.pkOK(for: key.publicKey)))
        let sign = try XCTUnwrap(stateMachine.takePendingSign())
        // The loop is held while the signature settles the sign, so its result cannot be read before the
        // close lands: the signed request exists and must still not be sent.
        let settled = try loop.submit { () -> Bool in
            signer.release()
            let deadline = NIODeadline.now() + .seconds(30)
            while !sign.isSettled, NIODeadline.now() < deadline {
                Thread.sleep(forTimeInterval: 0.001)
            }
            sign.cancel()
            return sign.isSettled
        }.wait()

        XCTAssertTrue(settled)
        XCTAssertNil(try pending.wait())
        XCTAssertTrue(sign.isClosed)
        XCTAssertEqual(signer.snapshot.calls, 1)
        XCTAssertFalse(signer.snapshot.sawCancellation)
        XCTAssertEqual(delegate.offers, 1)
    }

    func testPKOKAnsweringARequestThatWasNotAQueryEndsTheConnection() throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        defer { XCTAssertNoThrow(try group.syncShutdownGracefully()) }
        let key = NIOSSHPrivateKey(ed25519Key: .init())
        let cases: [(name: String, delegate: NIOSSHClientUserAuthenticationDelegate)] = [
            ("password", InfinitePasswordDelegate()),
            ("key-backed signed request", PrivateKeyClientAuth(key)),
        ]

        for testCase in cases {
            var stateMachine = UserAuthenticationStateMachine(
                role: .client(
                    .init(userAuthDelegate: testCase.delegate, serverAuthDelegate: AcceptAllHostKeysDelegate())
                ),
                loop: group.next(),
                sessionID: self.sessionID
            )
            XCTAssertNoThrow(try self.beginAuthentication(stateMachine: &stateMachine), testCase.name)
            stateMachine.sendServiceRequest(.init(service: "ssh-userauth"))
            let request = try XCTUnwrap(
                try XCTUnwrap(stateMachine.receiveServiceAccept(.init(service: "ssh-userauth"))).wait(),
                testCase.name
            )
            XCTAssertNil(request.querySigner, testCase.name)
            stateMachine.sendUserAuthRequest(request)

            XCTAssertThrowsError(try stateMachine.receiveUserAuthPKOK(self.pkOK(for: key.publicKey)), testCase.name) {
                error in
                XCTAssertEqual((error as? NIOSSHError)?.type, .protocolViolation, testCase.name)
            }
        }
    }
}
