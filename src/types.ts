export interface NonceStore {
  /**
   * Atomically record a nonce as seen if it has not been seen before.
   * Returns true on first insert, false if the nonce was already present (replay).
   *
   * MUST be atomic: between the existence check and the insert, no other call
   * can observe a missing-then-present transition. In-memory implementations
   * achieve this naturally in single-threaded Node. Shared stores must use
   * primitives like Redis `SET NX` or Firestore transactions.
   */
  setIfAbsent(nonce: string, ttlMs: number): Promise<boolean> | boolean;
  ttlMs?: number;
}

export interface CollectionConfig {
  address: string;
  chain: ChainName;
}

// EVM chain names supported by InsumerAPI /v1/attest.
// Non-EVM chains (solana, xrpl, bitcoin, tron, stellar, sui) are reachable
// via direct /v1/attest only; the SDK's nft_ownership middleware is EVM-only in v1.
export type ChainName =
  | 'ethereum'
  | 'bnb'
  | 'base'
  | 'robinhood'
  | 'avalanche'
  | 'polygon'
  | 'arbitrum'
  | 'optimism'
  | 'chiliz'
  | 'soneium'
  | 'plume'
  | 'worldchain'
  | 'sonic'
  | 'gnosis'
  | 'mantle'
  | 'scroll'
  | 'linea'
  | 'zksync'
  | 'celo'
  | 'opbnb'
  | 'unichain'
  | 'ink'
  | 'sei'
  | 'berachain'
  | 'apechain'
  | 'taiko'
  | 'ronin'
  | 'viction'
  | 'xdc'
  | 'arc'
  | 'tempo';

export interface LocalModeConfig {
  /**
   * Development stand-in for /v1/attest. Receives the collection's contract address and chain;
   * the result is cached per (wallet, chain, address), the same as a real attestation.
   */
  mockAttest: (wallet: string, collection: string, chain: ChainName) => Promise<boolean> | boolean;
}

export interface AccessConfig {
  insumerApiKey: string;
  collections: Record<string, CollectionConfig>;
  nonceStore?: NonceStore;
  cacheTtlMs?: number;
  attestRetryCount?: number;
  siweDomain?: string;
  disabled?: boolean;
  localMode?: LocalModeConfig;
  attestBaseUrl?: string;
  jwksUrl?: string;
  /**
   * Post-quantum policy. InsumerAPI returns an ML-DSA-65 post-quantum signature (`pqJwt`) beside the
   * ES256 JWT. It is always checked and reported. One that is present and FAILS always rejects the
   * pass. From this date (judged by this process's clock) an absent or unverifiable one rejects the
   * pass too. Default: `DEFAULT_PQ_REQUIRED_FROM` (2026-09-01T00:00:00Z), as the State Attestation
   * Spec recommends for a live access decision. `null` turns the requirement off.
   */
  pqRequiredFrom?: string | Date | null;
}

export interface SiweEnvelope {
  message: string;
  signature: string;
}

export interface ParsedSiwe {
  domain: string;
  address: string;
  uri: string;
  version: string;
  chainId: number;
  nonce: string;
  issuedAt: string;
  /** EIP-4361 Expiration Time, when the signer set one. Enforced. */
  expirationTime?: string;
  /** EIP-4361 Not Before, when the signer set one. Enforced. */
  notBefore?: string;
  /** EIP-4361 Request ID, when present. */
  requestId?: string;
  statement?: string;
}

export interface AttestationResult {
  pass: boolean;
  conditionHash?: string;
  blockNumber?: string;
  blockTimestamp?: string;
  attestedAt?: string;
}

export const CHAIN_IDS: Record<ChainName, number> = {
  ethereum: 1,
  bnb: 56,
  base: 8453,
  robinhood: 4663,
  avalanche: 43114,
  polygon: 137,
  arbitrum: 42161,
  optimism: 10,
  chiliz: 88888,
  soneium: 1868,
  plume: 98866,
  worldchain: 480,
  sonic: 146,
  gnosis: 100,
  mantle: 5000,
  scroll: 534352,
  linea: 59144,
  zksync: 324,
  celo: 42220,
  opbnb: 204,
  unichain: 130,
  ink: 57073,
  sei: 1329,
  berachain: 80094,
  apechain: 33139,
  taiko: 167000,
  ronin: 2020,
  viction: 88,
  xdc: 50,
  arc: 5042,
  tempo: 4217,
};
