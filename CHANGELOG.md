# Changelog

## 0.6.0 (2026-12-28)

Breaking: `scroll` is removed from the chain names.

- `ChainName` and `CHAIN_IDS`: `scroll` (534352) is removed. Scroll becomes a private network on
  January 6, 2027 and closes public access, and InsumerAPI answers a request naming it with a 400.
  The count of EVM chains goes from 31 to 30. Code that names `'scroll'` no longer compiles; point
  it at the chain the collection lives on now.
- No other change.

## 0.5.0 (2026-12-09)

Breaking: the post-quantum signature is required by default.

Every InsumerAPI attestation is signed twice: ES256 and a post-quantum ML-DSA-65 signature
(`pqJwt`). The State Attestation Spec (Check 6, 2026-12-09) now recommends that a live access
decision require the post-quantum signature: otherwise whoever recovers the classical key can issue
JWTs with the ES256 signature alone.

- `pqRequiredFrom` now defaults to `2026-09-01T00:00:00Z` (exported as
  `DEFAULT_PQ_REQUIRED_FROM`). From that date, by this process's clock, an attestation whose
  post-quantum signature is absent or cannot be checked rejects the pass. A refuted one always did.
- `pqRequiredFrom: null` turns the requirement off (the verdict is still reported as
  `req.skyemetaAccess.pq`).
- `@noble/post-quantum` is now a dependency (it was an optional peer), so a default install can
  check the signature. Requires Node 20.19 or newer.

Upgrade: run Node 20.19+. To keep the 0.4.0 behaviour, set `pqRequiredFrom: null`.

## 0.4.0 (2026-11-13)

- `ChainName` and `CHAIN_IDS`: `blast` (81457) is removed. The network has shut down and
  InsumerAPI answers a request naming it with a 400. `tempo` (4217) is added. The count of EVM
  chains is unchanged at 31. Code that names `'blast'` no longer compiles; point it at the chain
  the collection lives on now.

## 0.3.1 (2026-11-10)

Documentation only; no code changes.

- README: buying an InsumerAPI key with `/v1/keys/buy` is USDC only (Ethereum, Base, Polygon,
  Arbitrum, Optimism, BNB Chain, Avalanche or Solana); USDT, Bitcoin and Tron are refused. The
  example request now includes the required `senderSignature`, and the text to sign is described.

## 0.3.0 (2026-11-09)

Security: the sign-in message parser is strict and runs in linear time.

Before 0.3.0 the `Authorization: Wallet` message was matched with a pattern that backtracked
quadratically on a long run of spaces in its first line, before any signature or nonce check.
A 12 KB header cost about 60 ms of blocked event loop per request on Node 22; it now costs
well under a millisecond. The parser also followed EIP-4361 loosely.

- The header is refused above 8 KB and the message above 4 KB, before anything is parsed
  (`MAX_AUTHORIZATION_HEADER_LENGTH`, `MAX_SIWE_MESSAGE_LENGTH`).
- The message is read line by line in EIP-4361 order. Refused now: a domain with whitespace, an
  address that is not EIP-55 checksummed, a Version other than `1`, fields out of order or
  repeated, unknown lines, a nonce shorter than 8 letters or digits, and timestamps that do not
  parse.
- Expiration Time and Not Before are enforced when the signer includes them, on top of the
  existing five-minute window after Issued At.
- `ParsedSiwe` carries `expirationTime`, `notBefore` and `requestId` when present.
- Regression tests in `test/siwe.test.mjs`.

Upgrade: `npm install @skyemeta/access@0.3.0`. No configuration changes. Clients that build the
message with viem's `createSiweMessage`, or with `account.address` as in the example agent,
already produce what 0.3.0 accepts. A client that lowercases the address must send the
checksummed form.

## 0.2.7 (2026-11-09)

Security: the attestation cache is now keyed on the wallet, the chain and the contract address.

Before 0.2.7 the cache key held only the wallet and the contract address. In one `Access`
instance, two tiers that use the same contract address on different chains (common with
deterministic deployments) shared one cached verdict, so a holder on one chain could pass
the other chain's tier from cache. The window was the cache TTL (2 seconds by default), plus
up to 60 seconds through the stale fallback while /v1/attest was unreachable.

Found in an internal review. It is the same kind of flaw as the advisory for the sibling package
`@insumermodel/mppx-condition-gate` (GHSA-jxpm-8jpg-38xc, fixed in 3.2.2), where a cache key
left out `matchMode`.

Also in this release:

- `localMode.mockAttest` now receives the collection's chain as a third argument. Existing
  two-argument mocks keep working.
- Regression tests (`npm test`): same address on two chains, repeat hits, and the stale fallback.

Upgrade: `npm install @skyemeta/access@0.2.7`. No configuration changes.
