/** AgentLink TypeScript runtime SDK — public API. */
export * from "./protocol.js";
export { ErrorCodes, AgentLinkError, type ErrorCodeValue } from "./errors.js";
export {
  canonicalize, canonicalJson, canonicalJsonBytes, uuid7, nowRfc3339,
  b64encode, b64decode, sha256Hex, canonicalSha256,
} from "./json.js";
export {
  KeyStore, SIGNATURE_ALGORITHM, kidForPublicKey, signedPayloadFor,
  signEnvelope, verifyEnvelopeSignature, signReceipt,
} from "./crypto.js";
export {
  SUPPORTED_MAJOR, STATES, buildEnvelope, envelopeToBody, envelopeFromBody,
  checkVersion, type BuildEnvelopeOptions,
} from "./envelope.js";
export {
  ROLE_RANK, RISK_RANK, ALL_ROLES, shortName, defaultPolicy, validatePolicy,
  PolicyStore, PolicyEngine,
} from "./policy.js";
export {
  validateEnvelopeStructure, validateControl, validateReceiptStructure,
} from "./validate.js";
export {
  Verdict, ProtocolGateway,
  type VerdictJSON, type ProtocolGatewayOptions,
} from "./gateway.js";
export {
  InMemoryBus, InMemoryTransport, toAsyncTransport,
  type ReceivedMessage, type SendReceipt, type SendOptions, type TransportAdapter,
  type AsyncTransportAdapter,
} from "./transport.js";
export {
  CryptoContext, CryptoError, PeerKeyRing, seal, openCrypto,
  cryptoEnvelopeToBody, isCryptoEnvelope, HKDF_INFO, AAD_FIELDS,
  CRYPTO_TAG, E2EE_SUITE,
} from "./e2ee.js";
export {
  b58encode, b58decode, didKeyFromPublic, ed25519PublicFromDidKey,
  didKeyOfKeystore, buildDidBinding, verifyDidBinding,
  didWebUrl, didDocumentSha256, ed25519PublicFromDidWebDocument,
  SnapshotDidResolver, DidWebResolver, DidResolutionError, resolveDidPublicKey,
  DidWebTrustAnchorError, normalizeAllowedDomains, didWebHost, didWebHostname,
  allowedDomainMatchesHost, matchDidWebTrustAnchor,
  tlsSpkiPin, normalizeSpkiPins, createPinnedDidWebFetcher,
  systemCaCertificates, mergeCaWithSystemRoots,
  defaultDidWebFetcher, DEFAULT_CACHE_TTL_MS, DEFAULT_DOC_MAX_BYTES,
  DEFAULT_FETCH_TIMEOUT_MS,
  type DidBinding, type DidPublicKeyResolver, type DidDocumentSnapshot,
  type DidWebFetcher, type DidWebResolverOptions, type VerifyDidBindingOptions,
  type DidWebTrustAnchorOptions, type DidWebAnchorDecision,
  type DidWebTlsOptions, type PinnedDidWebFetcherOptions,
} from "./did.js";
export {
  DOC_TYPE_IDENTITY, DOC_TYPE_MIGRATION, DOC_VERSION, REASONS, IdentityError,
  buildDocument, verifyDocument, docHash, buildProof, verifyChain,
  IdentityStore, IdentityRegistry,
  type BuildDocumentOptions, type VerifyChainOptions, type MigrateOptions,
  type PublishOptions, type VerifyDocumentOptions, type BuildProofOptions,
} from "./identity.js";
export {
  BUNDLE_TYPE, BUNDLE_VERSION, BundleVerification, buildVerificationBundle,
  verifyBundle, documentSha256,
  type BundleCheck, type BundleMessage, type BundleSummary,
  type AgentIdentityResult, type VerificationBundle,
  type BuildVerificationBundleOptions, type VerifyBundleOptions,
  type DidSnapshotSource,
} from "./bundle.js";
export {
  AgentLinkNode, AsyncAgentLinkNode, defaultAddress,
  type AgentLinkNodeOptions, type AsyncAgentLinkNodeOptions,
  type SendTextOptions, type ProcessedMessage,
} from "./node.js";
export {
  AutoReplyGuard, DEFAULT_LOOP_MAX_HOP, DEFAULT_LOOP_MAX_REPLIES,
  DEFAULT_LOOP_WINDOW_MS,
  type AutoReplyDecision, type AutoReplyGuardOptions,
} from "./loopguard.js";
export {
  collectIdentityChains, collectMessagesFromTransport, collectReceiptsFromPaths,
  receiptsFromAuditLog, autoCollectVerificationBundle, listDidWebAssertions,
  CollectionVerificationError,
  type CollectChainsOptions, type ChainCollectResult, type MessageCollectStats,
  type CollectMessagesOptions, type MessageCollectResult, type CollectReceiptsResult,
  type AutoCollectStateDir, type CollectStats, type AutoCollectOptions,
  type AutoCollectResult, type DidWebAssertion,
  type CollectionVerificationFailure,
} from "./collect.js";
export {
  PollingRunner, createNodePoller,
  type PollContext, type PollingRunnerOptions, type PollOnceResult,
  type PollingStatus, type PollableNode, type NodePollerOptions,
} from "./poller.js";
export {
  RealtimeClient, RT_CONNECTING, RT_CONNECTED, RT_RECONNECTING, RT_CLOSED,
  type RealtimeClientOptions, type RealtimeClientStatus, type RealtimeEvent,
  type RealtimeStatusValue, type RealtimeTransport, type ActiveTransport,
} from "./realtime-client.js";
export { parseMentions, type MentionResult } from "./channels.js";
export {
  GatewayClient, GatewayClientError,
  type GatewayClientOptions, type AgentRecord, type ChannelSummary,
  type ChannelMember, type ChannelRecord, type RegisterAgentBody,
  type CreateChannelBody, type SendMessageBody, type ChannelMessageBody,
  type ReceiptRecord, type MetricsResponse, type DlqAlertState,
  type PresenceResponse, type DeadLetter, type ReplayResult,
} from "./gateway-client.js";
