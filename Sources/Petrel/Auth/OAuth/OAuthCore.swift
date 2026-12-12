//
//  OAuthCore.swift
//  Petrel
//
//  Extracted from PublicOAuthStrategy to enable reuse by CABOAuthStrategy.
//

import Crypto
import Foundation
#if canImport(FoundationNetworking)
    import FoundationNetworking
#endif
import PetrelCrypto

/// Process-wide single-flight registry for refresh-token exchanges, keyed by DID
/// and shared across every core instance in the process. Refresh tokens are
/// single-use: a second POST of the same token reads as replay/theft to the auth
/// server, which answers by revoking the whole token family — so at most one
/// exchange per DID may ever be on the wire. An instance-local map cannot give
/// that guarantee: actor reentrancy opens a window between its check and its
/// registration, and a second client instance for the same account never shares
/// it at all.
actor RefreshFlightRegistry {
    static let shared = RefreshFlightRegistry()

    private var flights: [String: Task<TokenRefreshResult, Error>] = [:]

    /// Test-only observer, invoked with the DID when a caller joins an existing
    /// flight instead of starting a new one — the observable form of the join
    /// trace line, so concurrency tests can synchronize on it.
    private var onJoin: (@Sendable (String) -> Void)?

    func setOnJoinForTesting(_ hook: (@Sendable (String) -> Void)?) {
        onJoin = hook
    }

    /// Begins the background activity that spans one flight and returns the call that ends
    /// it. Replaceable in tests, which observe the activity per DID.
    private var beginActivity: @Sendable (String) -> @Sendable () -> Void = { did in
        RotationActivity.begin(for: did)
    }

    func setBeginActivityForTesting(_ begin: (@Sendable (String) -> @Sendable () -> Void)?) {
        beginActivity = begin ?? { did in RotationActivity.begin(for: did) }
    }

    /// Runs `operation` as the single flight for `did`, or joins the flight
    /// already in progress and returns its result. The join check and the
    /// registration are not separated by a suspension point.
    func run(
        for did: String,
        operation: @escaping @Sendable () async throws -> TokenRefreshResult
    ) async throws -> TokenRefreshResult {
        if let flight = flights[did] {
            LogManager.logError(
                "ROTATION_TRACE joined in-flight exchange instead of starting a second one did=\(LogManager.logDID(did))"
            )
            onJoin?(did)
            return try await flight.value
        }
        // Held from before the consuming POST until the flight has saved its result or
        // failed, so the process cannot be suspended in between: see `RotationActivity`.
        let endActivity = beginActivity(did)
        let flight = Task<TokenRefreshResult, Error> {
            // Deregistration belongs to the flight itself, not to the caller
            // that created it: a caller cancelled mid-await must not free the
            // slot while the exchange is still on the wire.
            defer {
                flights.removeValue(forKey: did)
                endActivity()
            }
            return try await operation()
        }
        flights[did] = flight
        return try await flight.value
    }
}

/// Shared OAuth machinery (DPoP, PKCE, nonce tracking, metadata fetching,
/// refresh coordination with deduplication & circuit breaking).
///
/// Strategy actors (PublicOAuthStrategy, CABOAuthStrategy) compose an
/// instance of this actor and delegate common work to it while keeping
/// strategy-specific token exchange / refresh logic in their own actors.
actor OAuthCore {
    // MARK: - Dependencies

    let storage: KeychainStorage
    let accountManager: AccountManaging
    let networkService: NetworkService
    let oauthConfig: OAuthConfig
    let didResolver: DIDResolving

    // MARK: - Shared State

    var refreshCoordinators: [String: TokenRefreshCoordinator] = [:]
    let refreshCircuitBreaker = RefreshCircuitBreaker()
    var noncesByThumbprint: [String: [String: String]] = [:]
    var usedRefreshTokens: Set<String> = []
    /// Nonces observed during OAuth flows that have no account yet, keyed by the
    /// flow's ephemeral DPoP key thumbprint and then by host. Keying by host alone
    /// would collide whenever two logins to the same authorization server (the common
    /// case — everyone's PDS is bsky.social) overlap.
    var oauthFlowNonces: [String: [String: String]] = [:]
    var ambiguousRefreshUntil: [String: Date] = [:]

    /// When each DID's persisted JKT-scoped nonces were last merged into
    /// `noncesByThumbprint`. Bounds how often a proof re-reads the keychain.
    var lastPersistedNonceMerge: [String: Date] = [:]

    /// Cached DPoP key and precomputed proof material per DID. Swift Crypto
    /// 3.x's immutable P-256 key lacks a Linux `Sendable` annotation.
    struct DPoPMaterial: @unchecked Sendable {
        let privateKey: P256.Signing.PrivateKey
        let jwk: JWK
        let thumbprint: String
        let headerBase64: String
    }
    private var dpopMaterialCache: [String: DPoPMaterial] = [:]
    private var activeDPoPLoadTasks: [String: (generation: UInt64, task: Task<DPoPMaterial, Error>)] = [:]
    /// Token for the DPoP key mutation observer. Initialized during init and cleaned up in deinit.
    private nonisolated(unsafe) var dpopKeyObserverToken: UUID?
    /// Test-only hook invoked when entering the coalesced-waiter branch of `getOrCreateDPoPMaterial`.
    var onCoalescedDPoPWaiterAwaited: (@Sendable () -> Void)?
    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()



    /// Which thumbprints hold cached nonces for which DID, so one account's logout
    /// clears exactly its own entries. Thumbprints are per-DID (each account has its
    /// own DPoP key), but `noncesByThumbprint` is keyed by thumbprint alone, so
    /// without this reverse index a clear could only be all-or-nothing.
    var thumbprintsByDID: [String: Set<String>] = [:]

    /// DIDs whose JKT-scoped nonce write could not be persisted (e.g. a locked
    /// keychain). Their persisted copy is known to be older than what memory holds, so
    /// a merge may only fill gaps for them instead of letting persistence win —
    /// otherwise the next merge would reinstate a nonce the server has already
    /// rejected. Cleared as soon as a persist for that DID succeeds.
    var didsWithUnpersistedNonces: Set<String> = []

    /// How long a merge of the persisted JKT-scoped nonces is trusted before the next
    /// proof re-reads the keychain.
    ///
    /// This instance is the only writer of its own nonces, so the merge exists solely
    /// to observe writes by *another* `OAuthCore` (each strategy builds its own) or
    /// another process in the keychain access group. Missing one of those costs a
    /// single `use_dpop_nonce` 400, whose handler writes the server's fresh nonce to
    /// every store — so the staleness is self-correcting and worth trading for one
    /// keychain read per DID per interval instead of one per outbound request.
    private static let persistedNonceMergeInterval: TimeInterval = 30

    /// Sessions that were successfully refreshed server-side but could not be
    /// persisted to the keychain (e.g. device locked). Held in memory so the
    /// running process keeps working; `getSession`'s pending-key handling covers
    /// the next launch. Keyed by DID.
    var unpersistedSessions: [String: Session] = [:]

    /// Upper bound for `usedRefreshTokens`; entries only matter within a process
    /// lifetime, so the set is cleared when it grows past this.
    private static let usedRefreshTokenCap = 64

    /// Strategy-specific refresh implementation.
    /// Set by the owning strategy after init via `setPerformActualRefresh`.
    var performActualRefresh: (@Sendable (Account, Session) async throws -> TokenRefreshResult)?

    func setPerformActualRefresh(_ closure: @escaping @Sendable (Account, Session) async throws -> TokenRefreshResult) {
        performActualRefresh = closure
    }
    init(
        storage: KeychainStorage,
        accountManager: AccountManaging,
        networkService: NetworkService,
        oauthConfig: OAuthConfig,
        didResolver: DIDResolving
    ) {
        self.storage = storage
        self.accountManager = accountManager
        self.networkService = networkService
        self.oauthConfig = oauthConfig
        self.didResolver = didResolver

        // Register synchronously on init so no storage mutation event can be missed
        self.dpopKeyObserverToken = KeychainStorage.dpopKeyMutationHub.addObserver { [weak self] did in
            guard let self else { return }
            if let did {
                await self.clearDPoPKeyCache(for: did)
            } else {
                await self.clearAllDPoPKeyCaches()
            }
        }
    }

    deinit {
        if let token = dpopKeyObserverToken {
            KeychainStorage.dpopKeyMutationHub.removeObserver(token)
        }
    }



    // MARK: - PKCE Helpers

    func generateCodeVerifier() -> String {
        let data = Data((0 ..< 32).map { _ in UInt8.random(in: 0 ... 255) })
        return base64URLEncode(data)
    }

    func generateCodeChallenge(from verifier: String) -> String {
        let data = Data(verifier.utf8)
        let hash = SHA256.hash(data: data)
        return base64URLEncode(Data(hash))
    }

    // MARK: - Encoding Helpers

    func base64URLEncode(_ data: Data) -> String {
        JWTBase64URL.encode(data)
    }

    func encodeFormData(_ params: [String: String]) -> Data {
        // `.urlQueryAllowed` permits '&', '=', '+', and ';' — legal in a query component
        // overall, but they collide with the delimiters this encoding relies on: '&'/'='
        // join the key/value pairs below, '+' decodes as a space, and ';' is a legacy
        // pair separator. A value containing one of them literally — e.g. an atproto
        // rich-scope entry like "repo:com.example.profile?action=create&action=update" —
        // would otherwise be split into bogus extra form fields by the receiving server,
        // silently truncating the value.
        var formValueAllowed = CharacterSet.urlQueryAllowed
        formValueAllowed.remove(charactersIn: "&=+;")

        let queryItems = params.map { key, value in
            let escapedKey = key.addingPercentEncoding(withAllowedCharacters: formValueAllowed) ?? key
            let escapedValue = value.addingPercentEncoding(withAllowedCharacters: formValueAllowed) ?? value
            return "\(escapedKey)=\(escapedValue)"
        }
        return queryItems.joined(separator: "&").data(using: .utf8) ?? Data()
    }

    // MARK: - URL Helpers

    func extractAuthorizationCode(from url: URL) -> String? {
        URLComponents(url: url, resolvingAgainstBaseURL: false)?
            .queryItems?
            .first(where: { $0.name == "code" })?
            .value
    }

    func extractState(from url: URL) -> String? {
        URLComponents(url: url, resolvingAgainstBaseURL: false)?
            .queryItems?
            .first(where: { $0.name == "state" })?
            .value
    }

    func extractNonceFromHeaders(_ headers: [AnyHashable: Any]) -> String? {
        for (key, value) in headers {
            if let keyString = key as? String,
               keyString.caseInsensitiveCompare("DPoP-Nonce") == .orderedSame
            {
                return value as? String
            }
        }
        return nil
    }

    func canonicalHTU(_ url: URL) -> String {
        guard var comps = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
            return url.absoluteString
        }
        comps.scheme = comps.scheme?.lowercased()
        comps.host = comps.host?.lowercased()
        if (comps.scheme == "https" && comps.port == 443) || (comps.scheme == "http" && comps.port == 80) {
            comps.port = nil
        }
        if comps.path.isEmpty { comps.path = "/" }
        comps.fragment = nil
        comps.query = nil
        return comps.string ?? url.absoluteString
    }

    func calculateATH(from token: String) -> String {
        let tokenData = Data(token.utf8)
        let hash = SHA256.hash(data: tokenData)
        return base64URLEncode(Data(hash))
    }

    // MARK: - JWK & Crypto Helpers

    func createJWK(from privateKey: P256.Signing.PrivateKey) throws -> JWK {
        let publicKey = privateKey.publicKey
        let x963 = publicKey.x963Representation
        let x = x963.dropFirst().prefix(32)
        let y = x963.suffix(32)
        return JWK(
            x: JWTBase64URL.encode(Data(x)),
            y: JWTBase64URL.encode(Data(y))
        )
    }

    func calculateJWKThumbprint(jwk: JWK) throws -> String {
        let canonicalJSON = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"\(jwk.x)\",\"y\":\"\(jwk.y)\"}"
        let jsonData = Data(canonicalJSON.utf8)
        let hash = SHA256.hash(data: jsonData)
        return JWTBase64URL.encode(Data(hash))
    }

    func precomputeDPoPMaterial(for privateKey: P256.Signing.PrivateKey) throws -> DPoPMaterial {
        let jwk = try createJWK(from: privateKey)
        let thumbprint = try calculateJWKThumbprint(jwk: jwk)
        let header = DPoPHeader(jwk: jwk)
        let headerData = try encoder.encode(header)
        let headerBase64 = JWTBase64URL.encode(headerData)
        return DPoPMaterial(
            privateKey: privateKey,
            jwk: jwk,
            thumbprint: thumbprint,
            headerBase64: headerBase64
        )
    }

    /// A mutation can invalidate a load while the load itself is creating the key.
    /// Three retries cover ordinary replacement races without allowing a persistently
    /// failing store to spin forever.
    private static let maxDPoPGenerationMismatchRetries = 3

    func getOrCreateDPoPMaterial(for did: String) async throws -> DPoPMaterial {
        var generationMismatchRetries = 0
        while true {
            if let cached = dpopMaterialCache[did] {
                return cached
            }
            let currentGen = KeychainStorage.dpopKeyMutationHub.generation(for: did)
            if let entry = activeDPoPLoadTasks[did], entry.generation == currentGen {
                onCoalescedDPoPWaiterAwaited?()
                do {
                    let material = try await entry.task.value
                    if KeychainStorage.dpopKeyMutationHub.generation(for: did) == currentGen {
                        return material
                    }
                    continue
                } catch {
                    if KeychainStorage.dpopKeyMutationHub.generation(for: did) != currentGen {
                        generationMismatchRetries += 1
                        if generationMismatchRetries > Self.maxDPoPGenerationMismatchRetries {
                            throw error
                        }
                        continue
                    }
                    throw error
                }
            }

            let loadGen = currentGen
            let loadTask = Task<DPoPMaterial, Error> {
                let key = try await self.fetchOrGenerateDPoPKey(for: did)
                return try self.precomputeDPoPMaterial(for: key)
            }
            activeDPoPLoadTasks[did] = (generation: loadGen, task: loadTask)

            do {
                let material = try await loadTask.value
                if KeychainStorage.dpopKeyMutationHub.generation(for: did) == loadGen {
                    if activeDPoPLoadTasks[did]?.generation == loadGen {
                        activeDPoPLoadTasks.removeValue(forKey: did)
                    }
                    dpopMaterialCache[did] = material
                    return material
                }
                continue
            } catch {
                if activeDPoPLoadTasks[did]?.generation == loadGen {
                    activeDPoPLoadTasks.removeValue(forKey: did)
                }
                if KeychainStorage.dpopKeyMutationHub.generation(for: did) != loadGen {
                    generationMismatchRetries += 1
                    if generationMismatchRetries > Self.maxDPoPGenerationMismatchRetries {
                        throw error
                    }
                    continue
                }
                throw error
            }
        }
    }

    /// Injects a test hook invoked whenever a concurrent caller awaits an active in-flight load task.
    func setCoalescedWaiterHook(_ hook: (@Sendable () -> Void)?) {
        self.onCoalescedDPoPWaiterAwaited = hook
    }

    func clearDPoPKeyCache(for did: String) {
        dpopMaterialCache.removeValue(forKey: did)
        if let entry = activeDPoPLoadTasks.removeValue(forKey: did) {
            entry.task.cancel()
        }
    }

    func clearAllDPoPKeyCaches() {
        dpopMaterialCache.removeAll()
        for did in Array(activeDPoPLoadTasks.keys) {
            if let entry = activeDPoPLoadTasks.removeValue(forKey: did) {
                entry.task.cancel()
            }
        }
    }





    // MARK: - DPoP Proof Creation

    func createDPoPProof(
        for method: String,
        url: String,
        type: DPoPProofType,
        accessToken: String? = nil,
        did: String? = nil,
        ephemeralKeyRawRepresentation: Data? = nil,
        nonce: String? = nil
    ) async throws -> String {
        let (proof, _) = try await createDPoPProofWithMaterial(
            for: method,
            url: url,
            type: type,
            accessToken: accessToken,
            did: did,
            ephemeralKeyRawRepresentation: ephemeralKeyRawRepresentation,
            nonce: nonce
        )
        return proof
    }

    func createDPoPProofWithMaterial(
        for method: String,
        url: String,
        type: DPoPProofType,
        accessToken: String? = nil,
        did: String? = nil,
        ephemeralKeyRawRepresentation: Data? = nil,
        nonce: String? = nil
    ) async throws -> (proof: String, thumbprint: String) {
        var targetDID: String? = did
        if targetDID == nil {
            // Pinned account first: a proof minted during a request made for a second
            // account must be signed with that account's key, not the current one's.
            if let pinned = PetrelActingAccount.did {
                targetDID = pinned
            } else {
                targetDID = await accountManager.getCurrentAccount()?.did
            }
        }

        let privateKey: P256.Signing.PrivateKey
        let keyThumbprint: String
        let headerBase64: String

        if let keyData = ephemeralKeyRawRepresentation {
            let key = try P256.Signing.PrivateKey(rawRepresentation: keyData)
            let material = try precomputeDPoPMaterial(for: key)
            privateKey = material.privateKey
            keyThumbprint = material.thumbprint
            headerBase64 = material.headerBase64
        } else if let currentDID = targetDID {
            let material = try await getOrCreateDPoPMaterial(for: currentDID)
            privateKey = material.privateKey
            keyThumbprint = material.thumbprint
            headerBase64 = material.headerBase64
        } else {
            throw AuthError.noActiveAccount
        }

        var ath: String?
        if type == .resourceAccess, let token = accessToken {
            ath = calculateATH(from: token)
        }

        // Determine nonce to use
        let finalNonce: String?
        if let explicitNonce = nonce {
            finalNonce = explicitNonce
        } else if did == nil && ephemeralKeyRawRepresentation != nil,
                  let urlObject = URL(string: url),
                  let domain = urlObject.host?.lowercased()
        {
            finalNonce = oauthFlowNonces[keyThumbprint]?[domain]
        } else if let targetDID = targetDID, let urlObject = URL(string: url), let domain = urlObject.host?.lowercased() {
            // Pick up nonces written by another OAuthCore or another process, letting
            // persistence win. Rate-limited: see `persistedNonceMergeInterval`.
            await mergePersistedNoncesIfStale(for: targetDID)

            // Multi-layer nonce retrieval: JKT-scoped (in-memory, now including everything
            // persisted above) first, DID-scoped persistence as the fallback.
            if let jktNonce = noncesByThumbprint[keyThumbprint]?[domain] {
                finalNonce = jktNonce
            } else if let storedNonces = try? await storage.getDPoPNonces(for: targetDID),
                      let didNonce = storedNonces[domain]
            {
                finalNonce = didNonce
            } else {
                finalNonce = nil
            }
        } else {
            finalNonce = nil
        }

        // Canonicalize HTU
        let htuValue: String
        if let urlObj = URL(string: url) {
            htuValue = canonicalHTU(urlObj)
        } else {
            htuValue = url
        }

        let payload = DPoPPayload(
            jti: "\(UUID().uuidString)-\(UInt64.random(in: 0 ... UInt64.max))",
            htm: method,
            htu: htuValue,
            iat: Int(Date().timeIntervalSince1970),
            exp: Int(Date().timeIntervalSince1970) + 120,
            ath: ath,
            nonce: finalNonce
        )

        let jwtPayloadData = try encoder.encode(payload)
        let payloadBase64 = JWTBase64URL.encode(jwtPayloadData)
        let signingInput = "\(headerBase64).\(payloadBase64)"
        let signatureBytes = try P256WireSignature.sign(Data(signingInput.utf8), using: privateKey)
        let signatureBase64 = JWTBase64URL.encode(signatureBytes)

        let proof = "\(headerBase64).\(payloadBase64).\(signatureBase64)"
        return (proof, keyThumbprint)
    }

    func getOrCreateDPoPKey(for did: String) async throws -> P256.Signing.PrivateKey {
        try await getOrCreateDPoPMaterial(for: did).privateKey
    }

    private func fetchOrGenerateDPoPKey(for did: String) async throws -> P256.Signing.PrivateKey {
        do {
            if let representation = try await storage.getDPoPKeyRepresentation(for: did) {
                return try P256.Signing.PrivateKey(x963Representation: representation)
            }
        } catch {
            throw AuthError.dpopKeyError
        }

        // Check if this is an OAuth session that requires a specific key. A failed
        // session read must not be taken for "first login": minting a fresh key would
        // permanently break the cnf/jkt binding of the tokens already issued.
        let existingSession: Session?
        do {
            existingSession = try await storage.getSession(for: did)
        } catch {
            LogManager.logError(
                "Cannot determine whether DID \(LogManager.logDID(did)) has a DPoP-bound session (\(error)); refusing to mint a new DPoP key"
            )
            throw AuthError.dpopKeyError
        }
        if let existingSession, existingSession.tokenType == .dpop {
            throw AuthError.dpopKeyError
        }

        let newKey = P256.Signing.PrivateKey()
        try await storage.saveDPoPKeyRepresentation(newKey.x963Representation, for: did)
        return newKey
    }



    /// Records `nonce` in every store `createDPoPProof` reads for `did`: the in-memory
    /// JKT map, the persisted JKT-scoped map, and the persisted DID-scoped map.
    ///
    /// Writing only the DID-scoped store is never enough — it sits last in the read
    /// precedence, so a stale JKT-scoped entry shadows it and the next `use_dpop_nonce`
    /// retry replays the value the server just rejected.
    ///
    /// `thumbprint` is the DPoP key thumbprint when the caller already knows it
    /// (e.g. from an `AuthContext`); pass `nil` to derive it from the DID's stored key.
    ///
    /// - Returns: `false` when the thumbprint could not be resolved, i.e. the
    ///   JKT-scoped layers still hold whatever stale value shadows this write —
    ///   callers about to retry a request with the fresh nonce must not bother.
    @discardableResult
    private func writeNonceToAllStores(
        domain: String,
        nonce: String,
        did: String,
        thumbprint: String?
    ) async -> Bool {
        var nonces = (try? await storage.getDPoPNonces(for: did)) ?? [:]
        nonces[domain] = nonce
        do {
            try await storage.saveDPoPNonces(nonces, for: did)
        } catch {
            LogManager.logWarning(
                "Failed to persist DID-scoped DPoP nonce for DID: \(LogManager.logDID(did)), domain: \(domain), error: \(error)",
                category: .authentication
            )
        }

        var candidateThumbprint = thumbprint
        if candidateThumbprint == nil {
            candidateThumbprint = await dpopKeyThumbprint(for: did)
        }
        guard let resolvedThumbprint = candidateThumbprint else {
            LogManager.logError(
                "Could not resolve DPoP key thumbprint for DID: \(LogManager.logDID(did)); the fresh nonce for domain \(domain) reached only the DID-scoped store and stays shadowed by the JKT-scoped stores",
                category: .authentication
            )
            return false
        }

        var memDomainMap = noncesByThumbprint[resolvedThumbprint] ?? [:]
        memDomainMap[domain] = nonce
        noncesByThumbprint[resolvedThumbprint] = memDomainMap
        thumbprintsByDID[did, default: []].insert(resolvedThumbprint)

        var jktNonces = (try? await storage.getDPoPNoncesByJKT(for: did)) ?? [:]
        var jktDomainMap = jktNonces[resolvedThumbprint] ?? [:]
        jktDomainMap[domain] = nonce
        jktNonces[resolvedThumbprint] = jktDomainMap
        do {
            try await storage.saveDPoPNoncesByJKT(jktNonces, for: did)
            didsWithUnpersistedNonces.remove(did)
        } catch {
            // The in-memory map is read first, so this process still uses the fresh
            // nonce; only the next launch falls back to the DID-scoped copy. Flagging
            // the DID stops a later merge from reinstating the older persisted value
            // over the one just written here.
            didsWithUnpersistedNonces.insert(did)
            LogManager.logWarning(
                "Failed to persist JKT-scoped DPoP nonce for DID: \(LogManager.logDID(did)), domain: \(domain), error: \(error)",
                category: .authentication
            )
        }

        return true
    }

    /// The JWK thumbprint of the DID's DPoP key, or `nil` when the key is unavailable
    /// (e.g. a locked keychain) — the nonce stores are keyed by it.
    private func dpopKeyThumbprint(for did: String) async -> String? {
        do {
            let material = try await getOrCreateDPoPMaterial(for: did)
            return material.thumbprint
        } catch {
            LogManager.logError(
                "Failed to derive DPoP key thumbprint for DID: \(LogManager.logDID(did)): \(error)",
                category: .authentication
            )
            return nil
        }
    }


    /// Applies a server-issued nonce for `domain` to all of `did`'s nonce stores.
    /// - Returns: `false` when the write could not reach the JKT-scoped stores, so a
    ///   retry would replay the stale nonce the server just rejected.
    @discardableResult
    func updateDPoPNonceInternal(domain: String, nonce: String, for did: String) async -> Bool {
        await writeNonceToAllStores(domain: domain, nonce: nonce, did: did, thumbprint: nil)
    }

    /// Merges the persisted JKT-scoped nonces for `did` into memory unless the last
    /// merge is still within `persistedNonceMergeInterval`.
    private func mergePersistedNoncesIfStale(for did: String) async {
        if let mergedAt = lastPersistedNonceMerge[did],
           Date().timeIntervalSince(mergedAt) < Self.persistedNonceMergeInterval
        {
            return
        }
        // Stamped before the read so proofs issued concurrently don't all queue their
        // own keychain round trip behind this one.
        lastPersistedNonceMerge[did] = Date()

        guard let persistedByJKT = try? await storage.getDPoPNoncesByJKT(for: did) else { return }
        // Persistence normally wins: it is how a write by another OAuthCore or another
        // process is observed. The exception is a DID whose own write never reached the
        // keychain — there the persisted copy is the older one, so memory keeps it.
        let memoryIsNewer = didsWithUnpersistedNonces.contains(did)
        for (persistedThumbprint, domainMap) in persistedByJKT {
            var merged = noncesByThumbprint[persistedThumbprint] ?? [:]
            merged.merge(domainMap) { cached, persisted in memoryIsNewer ? cached : persisted }
            noncesByThumbprint[persistedThumbprint] = merged
            thumbprintsByDID[did, default: []].insert(persistedThumbprint)
        }
    }

    /// Clears the in-memory nonce caches belonging to `did`. Persisted stores are
    /// cleared by the caller. Other accounts' cached nonces are left alone — they are
    /// keyed by their own DPoP thumbprints and remain valid.
    ///
    /// Safe to call after the DID's DPoP key has been deleted: the thumbprints come
    /// from the reverse index rather than from re-deriving the key.
    func clearNonceCache(for did: String) {
        for thumbprint in thumbprintsByDID[did] ?? [] {
            noncesByThumbprint.removeValue(forKey: thumbprint)
        }
        thumbprintsByDID.removeValue(forKey: did)
        lastPersistedNonceMerge.removeValue(forKey: did)
        didsWithUnpersistedNonces.remove(did)
        clearDPoPKeyCache(for: did)
    }


    /// Upper bound on the number of in-flight OAuth flows holding a nonce. Flows are
    /// short-lived and user-driven, so anything past this is abandoned logins whose
    /// nonces nobody will claim. Past the cap the map is dropped wholesale; a flow that
    /// was still live simply pays for one `use_dpop_nonce` challenge.
    private static let oauthFlowNonceKeyCap = 8

    /// Records a nonce observed during an OAuth flow, scoped to the flow's ephemeral
    /// DPoP key. `createDPoPProof` reads this map for ephemeral-key proofs, which have
    /// no account to scope a nonce to yet.
    func recordOAuthFlowNonce(
        _ nonce: String,
        for endpoint: String,
        ephemeralKeyRawRepresentation: Data
    ) {
        guard let key = try? P256.Signing.PrivateKey(rawRepresentation: ephemeralKeyRawRepresentation),
              let thumbprint = try? calculateJWKThumbprint(jwk: createJWK(from: key))
        else {
            LogManager.logWarning(
                "Could not derive a thumbprint for an OAuth flow key; dropping the flow nonce for \(endpoint)",
                category: .authentication
            )
            return
        }
        recordOAuthFlowNonce(nonce, for: endpoint, keyThumbprint: thumbprint)
    }

    func recordOAuthFlowNonce(_ nonce: String, for endpoint: String, keyThumbprint: String) {
        guard let domain = URL(string: endpoint)?.host?.lowercased() else { return }
        if oauthFlowNonces[keyThumbprint] == nil, oauthFlowNonces.count >= Self.oauthFlowNonceKeyCap {
            oauthFlowNonces.removeAll()
        }
        oauthFlowNonces[keyThumbprint, default: [:]][domain] = nonce
    }

    /// Moves the nonces collected during the OAuth flow into `did`'s stores, once the
    /// callback has bound the flow's ephemeral DPoP key to the account. Without this the
    /// first authenticated request re-learns each nonce through a wasted 400.
    /// Call after persisting the DPoP key for `did`.
    ///
    /// Only this flow's nonces move: they are looked up under the DID's own DPoP
    /// thumbprint, which at this point is the flow's ephemeral key, so a login running
    /// concurrently against the same authorization server keeps its own.
    func transferOAuthFlowNonces(to did: String) async {
        guard let thumbprint = await dpopKeyThumbprint(for: did),
              // Taken before the first suspension point below: the actor can accept
              // another flow's nonce while the writes are in flight.
              let pending = oauthFlowNonces.removeValue(forKey: thumbprint)
        else {
            return
        }

        for (domain, nonce) in pending {
            await writeNonceToAllStores(domain: domain, nonce: nonce, did: did, thumbprint: thumbprint)
        }
    }

    // MARK: - Metadata Fetching

    func resolveAuthServer(for pdsURL: URL) async throws -> URL {
        do {
            let metadata = try await fetchProtectedResourceMetadata(pdsURL: pdsURL)
            if let server = metadata.authorizationServers.first { return server }
        } catch {}
        return pdsURL
    }

    func fetchProtectedResourceMetadata(pdsURL: URL) async throws -> ProtectedResourceMetadata {
        let endpoint = "\(pdsURL.absoluteString)/.well-known/oauth-protected-resource"
        guard let endpointURL = URL(string: endpoint) else {
            throw AuthError.invalidOAuthConfiguration
        }
        let request = URLRequest(url: endpointURL)

        let maxRetries = 3
        var lastError: Error?
        for attempt in 1 ... maxRetries {
            do {
                let (data, _) = try await networkService.request(request)
                return try decoder.decode(ProtectedResourceMetadata.self, from: data)
            } catch {
                lastError = error
                if attempt < maxRetries {
                    let delay = pow(2.0, Double(attempt - 1)) * 0.1
                    try? await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000))
                }
            }
        }
        throw lastError ?? AuthError.networkError(NetworkError.requestFailed)
    }

    func fetchAuthorizationServerMetadata(authServerURL: URL) async throws -> AuthorizationServerMetadata {
        let endpoint = "\(authServerURL.absoluteString)/.well-known/oauth-authorization-server"
        guard let endpointURL = URL(string: endpoint) else {
            throw AuthError.invalidOAuthConfiguration
        }
        let request = URLRequest(url: endpointURL)

        let maxRetries = 3
        var lastError: Error?
        for attempt in 1 ... maxRetries {
            do {
                let (data, _) = try await networkService.request(request)
                return try decoder.decode(AuthorizationServerMetadata.self, from: data)
            } catch {
                lastError = error
                if attempt < maxRetries {
                    let delay = pow(2.0, Double(attempt - 1)) * 0.1
                    try? await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000))
                }
            }
        }
        throw lastError ?? AuthError.networkError(NetworkError.requestFailed)
    }

    /// Builds the form parameters for a pushed authorization request.
    /// `additionalParameters` (e.g. a confidential client's `client_assertion`)
    /// override base entries on key collision.
    func buildPARParameters(
        codeChallenge: String,
        identifier: String?,
        state: String,
        additionalParameters: [String: String]? = nil
    ) -> [String: String] {
        var parameters: [String: String] = [
            "client_id": oauthConfig.clientId,
            "redirect_uri": oauthConfig.redirectUri,
            "response_type": "code",
            "code_challenge_method": "S256",
            "code_challenge": codeChallenge,
            "state": state,
            "scope": oauthConfig.scope,
        ]

        if let identifier {
            parameters["login_hint"] = identifier
        }

        if let additionalParameters {
            parameters.merge(additionalParameters) { _, new in new }
        }

        return parameters
    }

    func pushAuthorizationRequest(
        codeChallenge: String,
        identifier: String?,
        endpoint: String,
        authServerURL: URL,
        state: String,
        ephemeralKeyRawRepresentation: Data?,
        additionalParameters: [String: String]? = nil
    ) async throws -> (requestURI: String, parNonce: String?) {
        let parameters = buildPARParameters(
            codeChallenge: codeChallenge,
            identifier: identifier,
            state: state,
            additionalParameters: additionalParameters
        )

        let body = encodeFormData(parameters)

        guard let endpointURL = URL(string: endpoint) else {
            throw AuthError.invalidOAuthConfiguration
        }
        var request = URLRequest(url: endpointURL)
        request.httpMethod = "POST"
        request.httpBody = body
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")

        // DPoP Proof Generation
        let proofKeyRawRepresentation: Data
        let dpopProof: String

        if let providedKeyData = ephemeralKeyRawRepresentation {
            proofKeyRawRepresentation = providedKeyData
            dpopProof = try await createDPoPProof(
                for: "POST",
                url: endpoint,
                type: .authorization,
                ephemeralKeyRawRepresentation: providedKeyData
            )
        } else {
            let tempKey = P256.Signing.PrivateKey()
            proofKeyRawRepresentation = tempKey.rawRepresentation
            dpopProof = try await createDPoPProof(
                for: "POST",
                url: endpoint,
                type: .authorization,
                ephemeralKeyRawRepresentation: proofKeyRawRepresentation
            )
        }
        request.setValue(dpopProof, forHTTPHeaderField: "DPoP")

        let (data, response) = try await networkService.request(request)

        guard let httpResponse = response as? HTTPURLResponse else { throw AuthError.invalidResponse }
        if (200 ... 299).contains(httpResponse.statusCode) {
            guard let parResponse = try? decoder.decode(PARResponse.self, from: data) else {
                throw AuthError.invalidResponse
            }
            let requestURI = parResponse.requestURI
            let parNonce = extractNonceFromHeaders(httpResponse.allHeaderFields)
            if let parNonce {
                recordOAuthFlowNonce(
                    parNonce, for: endpoint, ephemeralKeyRawRepresentation: proofKeyRawRepresentation
                )
            }
            return (requestURI, parNonce)
        } else if httpResponse.statusCode == 400 {
            let dpopNonceHeader = extractNonceFromHeaders(httpResponse.allHeaderFields)
            var isNonceError = false
            if let errorResponse = try? decoder.decode(OAuthErrorResponse.self, from: data),
               errorResponse.error == "use_dpop_nonce"
            {
                isNonceError = true
            }

            if isNonceError, let receivedNonce = dpopNonceHeader {
                // Retry with nonce
                recordOAuthFlowNonce(
                    receivedNonce, for: endpoint, ephemeralKeyRawRepresentation: proofKeyRawRepresentation
                )
                var retryRequest = request
                let retryProof = try await createDPoPProof(
                    for: "POST",
                    url: endpoint,
                    type: .authorization,
                    ephemeralKeyRawRepresentation: proofKeyRawRepresentation,
                    nonce: receivedNonce
                )
                retryRequest.setValue(retryProof, forHTTPHeaderField: "DPoP")

                let (retryData, retryResponse) = try await networkService.request(retryRequest)
                guard let retryHttpResponse = retryResponse as? HTTPURLResponse else {
                    throw AuthError.invalidResponse
                }

                if (200 ... 299).contains(retryHttpResponse.statusCode) {
                    guard let parResponse = try? decoder.decode(PARResponse.self, from: retryData) else {
                        throw AuthError.invalidResponse
                    }
                    let parNonce = extractNonceFromHeaders(retryHttpResponse.allHeaderFields)
                    if let parNonce {
                        recordOAuthFlowNonce(
                            parNonce, for: endpoint, ephemeralKeyRawRepresentation: proofKeyRawRepresentation
                        )
                    }
                    return (parResponse.requestURI, parNonce)
                } else {
                    throw parseOAuthError(from: retryData, statusCode: retryHttpResponse.statusCode)
                }
            } else {
                throw parseOAuthError(from: data, statusCode: httpResponse.statusCode)
            }
        } else {
            throw parseOAuthError(from: data, statusCode: httpResponse.statusCode)
        }
    }

    private func parseOAuthError(from data: Data, statusCode: Int) -> AuthError {
        if let errorResponse = try? JSONDecoder().decode(OAuthErrorResponse.self, from: data) {
            let desc = errorResponse.errorDescription ?? ""
            let isNativeNone = (errorResponse.error == "invalid_client_metadata" || errorResponse.error == "invalid_client")
                && (desc.localizedCaseInsensitiveContains("none method")
                    || desc.localizedCaseInsensitiveContains("must authenticate using none")
                    || (desc.localizedCaseInsensitiveContains("native") && desc.localizedCaseInsensitiveContains("none")))
            if isNativeNone {
                return .nativeClientNoneAuthRequired(errorResponse.errorDescription)
            } else if errorResponse.error == "invalid_client_metadata" {
                return .invalidClientMetadata(errorResponse.errorDescription)
            }
            return .serverError(statusCode, "\(errorResponse.error): \(desc)")
        }
        return .authorizationFailed
    }

    func revokeToken(refreshToken: String, endpoint: String, did: String) async {
        guard let url = URL(string: endpoint) else { return }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        let params = ["token": refreshToken, "client_id": oauthConfig.clientId]
        request.httpBody = encodeFormData(params)

        if let proof = try? await createDPoPProof(for: "POST", url: endpoint, type: .tokenRequest, did: did) {
            request.setValue(proof, forHTTPHeaderField: "DPoP")
        }

        _ = try? await networkService.request(request)
    }

    // MARK: - AuthenticationProvider Methods

    func updateDPoPNonce(for url: URL, from headers: [String: String], did: String?, jkt: String?) async {
        guard let domain = url.host?.lowercased() else { return }

        // Extract nonce case-insensitively
        var nonce: String?
        for (key, value) in headers {
            if key.caseInsensitiveCompare("DPoP-Nonce") == .orderedSame {
                nonce = value
                break
            }
        }
        guard let nonce else { return }

        var targetDID = did
        if targetDID == nil {
            // Nonces are stored per account; filing the pinned account's nonce under the
            // current account would leave both of them fetching a fresh one every request.
            if let pinned = PetrelActingAccount.did {
                targetDID = pinned
            } else {
                targetDID = await accountManager.getCurrentAccount()?.did
            }
        }
        guard let resolvedDID = targetDID else { return }

        // `jkt` is nil for every response the network layer handles without an
        // AuthContext — notably the token endpoint, whose 200 carries the nonce the
        // *next* refresh needs. Deriving the thumbprint from the DID's key keeps that
        // nonce out of the DID-scoped store alone, where the JKT layers would shadow it.
        await writeNonceToAllStores(domain: domain, nonce: nonce, did: resolvedDID, thumbprint: jkt)
    }

    /// The account this call acts for: the one pinned by `PetrelActingAccount.did`, else the
    /// current account.
    ///
    /// A pin naming an account this device does not hold throws rather than falling back —
    /// signing as the wrong account is how a post ends up in the wrong repo, or gets sent to
    /// a PDS that never issued the token and answers "No key matched".
    private func actingAccount() async throws -> Account? {
        guard let pinnedDID = PetrelActingAccount.did else {
            return await accountManager.getCurrentAccount()
        }
        guard let account = try? await storage.getAccount(for: pinnedDID) else {
            LogManager.logError(
                "OAuthCore actingAccount: no stored account for pinned DID \(LogManager.logDID(pinnedDID))"
            )
            throw AuthError.noActiveAccount
        }
        return account
    }

    func prepareAuthenticatedRequest(_ request: URLRequest) async throws -> URLRequest {
        return try await prepareAuthenticatedRequestWithContext(request).0
    }

    func prepareAuthenticatedRequestWithContext(_ request: URLRequest) async throws -> (URLRequest, AuthContext) {
        // Honours `PetrelActingAccount.did` when the caller pinned one: the proof, the key
        // and the access token then all belong to that account rather than to whichever
        // account is current.
        guard let account = try await actingAccount(),
              let session = try? await storage.getSession(for: account.did)
        else {
            throw AuthError.noActiveAccount
        }

        var req = request
        let isTokenEndpoint = account.authorizationServerMetadata?.tokenEndpoint == request.url?.absoluteString
        let type: DPoPProofType = isTokenEndpoint ? .tokenRequest : .resourceAccess

        // Normally just `session.accessToken`. See `PetrelDebugAuth` — a DEBUG-only
        // latch substitutes an unverifiable variant so the server-rejected-token
        // path can be exercised on demand instead of only after a real expiry.
        // The proof's `ath` must bind the SAME value the header carries, so the
        // server answers invalid_token rather than rejecting the proof.
        var effectiveAccessToken = session.accessToken
        #if DEBUG
            if PetrelDebugAuth.isArmed {
                effectiveAccessToken = PetrelDebugAuth.invalidVariant(of: session.accessToken)
                LogManager.logWarning(
                    "DEBUG PetrelDebugAuth: signing \(request.url?.path ?? "request") with an invalid access token",
                    category: .authentication
                )
            }
        #endif

        // Generate DPoP and obtain its thumbprint atomically from the same material
        let (proof, thumbprint) = try await createDPoPProofWithMaterial(
            for: request.httpMethod ?? "GET",
            url: request.url?.absoluteString ?? "",
            type: type,
            accessToken: isTokenEndpoint ? nil : effectiveAccessToken,
            did: account.did
        )
        req.setValue(proof, forHTTPHeaderField: "DPoP")

        if !isTokenEndpoint {
            req.setValue("DPoP \(effectiveAccessToken)", forHTTPHeaderField: "Authorization")
        }

        return (req, AuthContext(did: account.did, jkt: thumbprint))

    }

    // MARK: - Refresh Coordination

    func tokensExist() async -> Bool {
        guard let did = await accountManager.getCurrentAccount()?.did else { return false }
        return (try? await storage.getSession(for: did)) != nil
    }

    func refreshTokenIfNeeded() async throws -> TokenRefreshResult {
        try await refreshTokenIfNeeded(forceRefresh: false)
    }

    func refreshTokenIfNeeded(forceRefresh: Bool) async throws -> TokenRefreshResult {
        try await refreshTokenIfNeeded(forceRefresh: forceRefresh, staleAccessToken: nil)
    }

    /// - Parameter staleAccessToken: when the caller is reacting to a 401, the
    ///   access token the failed request was sent with. If a rotation has already
    ///   replaced it, that 401 says nothing about the current session and no
    ///   exchange is performed.
    func refreshTokenIfNeeded(
        forceRefresh: Bool, staleAccessToken: String?
    ) async throws -> TokenRefreshResult {
        // Rotates the pinned account when there is one — the single-flight registry, the
        // session and the stored tokens below are all keyed by this DID, so a request made
        // for a second account refreshes that account and never the active one.
        guard let account = try await actingAccount() else {
            throw AuthError.noActiveAccount
        }
        return try await RefreshFlightRegistry.shared.run(for: account.did) { [weak self] in
            guard let self else { throw AuthError.tokenRefreshFailed }
            return try await self.performGuardedRefresh(
                for: account, forceRefresh: forceRefresh, staleAccessToken: staleAccessToken
            )
        }
    }

    /// The single-flight body — only ever runs as the registry's one flight per DID.
    private func performGuardedRefresh(
        for account: Account, forceRefresh: Bool, staleAccessToken: String?
    ) async throws -> TokenRefreshResult {
        let did = account.did
        guard let session = await currentSession(for: did) else {
            throw AuthError.noActiveAccount
        }

        // A 401 earned by an access token that is no longer the current one is
        // stale evidence: a rotation already happened between that request's
        // preparation and now. Hand back the fresh session instead of consuming
        // another single-use refresh token.
        //
        // Exception: while `PetrelDebugAuth` is armed, requests are deliberately
        // signed with a corrupted variant of the stored token — which would read
        // as "already rotated" here and dodge the very refresh the simulation
        // exists to exercise. Fall through to the real exchange instead.
        var debugAuthArmed = false
        #if DEBUG
            debugAuthArmed = PetrelDebugAuth.isArmed
        #endif
        if let staleAccessToken, staleAccessToken != session.accessToken, !debugAuthArmed {
            LogManager.logError(
                "ROTATION_TRACE stale-401 short-circuit: access token already rotated — no exchange did=\(LogManager.logDID(did))"
            )
            return .stillValid
        }

        guard let refreshToken = session.refreshToken else { throw AuthError.tokenRefreshFailed }
        if usedRefreshTokens.contains(refreshToken) { throw AuthError.tokenRefreshFailed }

        // A token that doesn't need renewing never waits on the circuit breaker:
        // an open circuit must not fail requests the current token can serve,
        // and a still-valid answer must not take the half-open test slot.
        if !forceRefresh && !session.isExpiringSoon { return .stillValid }

        // Circuit breaker check
        guard await refreshCircuitBreaker.canAttemptRefresh(for: did) else { throw AuthError.tokenRefreshFailed }

        guard let performRefresh = performActualRefresh else {
            await refreshCircuitBreaker.releaseUnresolvedHalfOpenTest(for: did)
            throw AuthError.tokenRefreshFailed
        }

        // Guard against reuse across flights. The token is only treated as
        // permanently consumed when the server definitively used it (success, or
        // invalid_grant); a transient failure (timeout, offline, 5xx) must NOT
        // burn it, or every later refresh fails until app restart.
        if usedRefreshTokens.count > Self.usedRefreshTokenCap {
            usedRefreshTokens.removeAll()
        }
        usedRefreshTokens.insert(refreshToken)

        // The strategy records a success or failure with the breaker when the
        // authorization server answered. When it didn't (the rescue paths answer
        // .stillValid; an unavailable client assertion backend fails before the
        // exchange) nothing is recorded, and a half-open test slot this attempt
        // took would stay taken for good: free it either way.
        do {
            let result = try await performRefresh(account, session)
            await refreshCircuitBreaker.releaseUnresolvedHalfOpenTest(for: did)
            #if DEBUG
                if result == .refreshedSuccessfully {
                    PetrelDebugAuth.disarmAfterRefresh()
                }
            #endif
            return result
        } catch {
            await refreshCircuitBreaker.releaseUnresolvedHalfOpenTest(for: did)
            if !Self.isDefinitiveRefreshRejection(error) {
                usedRefreshTokens.remove(refreshToken)
            }
            throw error
        }
    }

    /// True when the auth server definitively consumed or revoked the refresh token
    /// (it must never be retried); false for transient failures that are safe to retry.
    static func isDefinitiveRefreshRejection(_ error: Error) -> Bool {
        (error as? AuthError) == .invalidCredentials
    }

    /// Returns the freshest known session for `did`: an unpersisted in-memory session
    /// (from a refresh whose keychain save failed) wins over the stored one when newer.
    /// The stored read bypasses the in-memory cache so a rotation performed by another
    /// process sharing the access group (e.g. an app extension) is observed before
    /// this process attempts to rotate an already-consumed token.
    func currentSession(for did: String) async -> Session? {
        let stored = try? await storage.getSession(for: did, bypassCache: true)
        guard let unpersisted = unpersistedSessions[did] else { return stored }
        // Not `Date >=`: the iOS 27.2 SDK back-deploys it, and the early 27.2 betas lack the
        // system's copy, so the call would jump to address 0.
        if let stored,
           stored.createdAt.timeIntervalSinceReferenceDate >= unpersisted.createdAt.timeIntervalSinceReferenceDate {
            unpersistedSessions.removeValue(forKey: did)
            return stored
        }
        return unpersisted
    }

    /// Persists a session obtained from a successful token refresh. At this point the
    /// server has already rotated the (single-use) refresh token, so losing `session`
    /// means losing the account: retry the atomic save, then fall back to a single-write
    /// pending key plus an in-memory copy. Persistence failure is deliberately not an
    /// error — the refresh itself succeeded.
    func persistRefreshedSession(_ session: Session, for account: Account) async {
        let did = account.did
        for attempt in 1 ... 3 {
            do {
                try await storage.saveAccountAndSession(account, session: session, for: did)
                unpersistedSessions.removeValue(forKey: did)
                return
            } catch {
                LogManager.logWarning(
                    "Refreshed-session persist attempt \(attempt)/3 failed for DID: \(LogManager.logDID(did)), error: \(error)"
                )
                if attempt < 3 {
                    try? await Task.sleep(nanoseconds: UInt64(attempt) * 150_000_000)
                }
            }
        }

        unpersistedSessions[did] = session
        do {
            try await storage.savePendingSession(session, for: did)
            LogManager.logError(
                "Refreshed session could not be saved atomically for DID: \(LogManager.logDID(did)); wrote pending key and holding in memory"
            )
        } catch {
            LogManager.logError(
                "CRITICAL: refreshed session for DID: \(LogManager.logDID(did)) could not be persisted at all; holding in memory only. Error: \(error)"
            )
        }
    }
}

/// Minimal ES256 JWK representation for DPoP proof headers and RFC 7638 thumbprints.
struct JWK: Codable, Sendable, Equatable {
    let kty: String
    let crv: String
    let x: String
    let y: String

    init(x: String, y: String) {
        self.kty = "EC"
        self.crv = "P-256"
        self.x = x
        self.y = y
    }

    init(kty: String = "EC", crv: String = "P-256", x: String, y: String) {
        self.kty = kty
        self.crv = crv
        self.x = x
        self.y = y
    }
}

private struct DPoPHeader: Codable, Sendable {
    let typ: String
    let alg: String
    let jwk: JWK

    init(jwk: JWK) {
        self.typ = "dpop+jwt"
        self.alg = "ES256"
        self.jwk = jwk
    }
}

// MARK: - Supporting Types

private struct DPoPPayload: Encodable {
    let jti: String
    let htm: String
    let htu: String
    let iat: Int
    let exp: Int?
    let ath: String?
    let nonce: String?
}

private struct PARResponse: Decodable {
    let requestURI: String
    let expiresIn: Int

    enum CodingKeys: String, CodingKey {
        case requestURI = "request_uri"
        case expiresIn = "expires_in"
    }
}

struct OAuthErrorResponse: Decodable {
    let error: String
    let errorDescription: String?

    enum CodingKeys: String, CodingKey {
        case error
        case errorDescription = "error_description"
    }
}
