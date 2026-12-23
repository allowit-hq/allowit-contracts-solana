/**
 * The Solana rail plugin for the AllowIt SDK registry. Hosts never import this module directly: the SDK
 * registration imports it, and hosts render its elements through `<allowit-rail kind network>`.
 * Importing it touches no DOM; `define()` registers the elements on first use.
 */
import type {AssetDisplay, WalletKindId} from '@allowit/core';
import {defineElements, ELEMENTS} from './elements/index.js';
import {explorerUrl as explorerLink, type ExplorerKind} from './elements/display.js';
import {address} from './message.js';
import {DEVNET, NETWORKS, USDC_DEVNET, assets, canonicalNetwork, type AssetInfo, type RailNetwork} from './networks.js';
import {ownerChain} from './owner-chain.js';
import {ADK_OWNER_FRAGMENT, adkParamLines, parseReviewLink, reviewAgentPrompt, type AdkProposal} from './review.js';

export type ElementKind = 'address'|'explorer-link'|'amount'|'wallet-sign-in'|'owner-sign'|'owner-answer'|'receipt'|'binding-review';
export type Feature = 'transfer'|'swap'|'deposit'|'redeem'|'owner-setup'|'deploy'|'fund'|'activate'|'binding-review'|'explorer-links';
export type {AssetInfo, RailNetwork};
export {NETWORKS, assets, canonicalNetwork};

const KINDS: readonly WalletKindId[] = Object.freeze(['native', 'simple', 'standard', 'custom']);
const NO_KINDS: readonly WalletKindId[] = Object.freeze([]);
/**
 * A Solana network offers every kind that the rail crate offers: the Native wallet (the owner's token account with the
 * agent and the server as its delegate) and the vault wallets Simple, Standard and Custom.
 */
export function walletKinds(network: string): readonly WalletKindId[] {
  return canonicalNetwork(network) ? KINDS : NO_KINDS;
}

export function closesPolicyWalletInOneStep(network: string, kind: WalletKindId): boolean {
  return canonicalNetwork(network) !== null && (kind === 'simple' || kind === 'standard' || kind === 'custom');
}

const record = (value: unknown): Record<string, unknown> | null =>
  value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : null;
/**
 * The wallet kind that a policy, draft, wallet profile or installation binds, or null when it binds none yet.
 * It reads the route of `runtime.instanceBinding`, of `config` or of the document itself. A Native wallet has no tier;
 * a vault is Simple (`simple`), Standard (`common`) or Custom (`custom`), as the rail crate writes its documents.
 */
export function walletKind(document: unknown): WalletKindId | null {
  const top = record(document);
  const binding = record(record(top?.runtime)?.instanceBinding) ?? record(top?.config) ?? top;
  const route = binding?.route ?? top?.route, tier = binding?.tier;
  if (route === 'native') return tier === undefined || tier === null ? 'native' : null;
  // `vault` is the route of a vault's document and of the draft that creates one, as the server writes it.
  if (route === 'vault') {
    return tier === 'simple' ? 'simple' : tier === 'common' ? 'standard' : tier === 'custom' ? 'custom' : null;
  }
  return null;
}

const display = (asset: AssetInfo): AssetDisplay => ({symbol: asset.symbol, decimals: asset.decimals, name: asset.label, native: asset.symbol === 'SOL'});
/** SOL: the native asset and the fee asset of every Solana network. */
export function nativeAsset(network: string): AssetDisplay | null {
  const native = assets(network)[0];
  return native ? display(native) : null;
}
/**
 * Display metadata of an asset reference: `native`, a listed code, or the mint of a listed token. A mint that the rail
 * does not list has no known unit, so the result is null and never a placeholder.
 */
export function assetDisplay(network: string, asset: string): AssetDisplay | null {
  const list = assets(network);
  if (!list.length || typeof asset !== 'string') return null;
  const listed = asset === 'native' ? list[0] : list.find(item => item.symbol === asset || item.id === asset);
  return listed ? display(listed) : null;
}

/** True for a 32-byte base58 address on a network of the rail. */
export function validateAddress(network: string, text: string): boolean {
  return canonicalNetwork(network) !== null && address(text) !== null;
}
export function explorerUrl(network: string, kind: ExplorerKind, id: string): string | null {
  return explorerLink(network, kind, id);
}

const plugin = Object.freeze({
  id: 'solana',
  networks: NETWORKS,
  elements: ELEMENTS,
  define: defineElements,
  /**
   * `owner-sign` compares every step with the owner's intent (`data.intent`, Core's `OwnerIntent`) before the wallet
   * opens, and signs no transaction step without one (`owner-intent.ts`). A host offers the owner steps of a rail only
   * when its plugin states this.
   */
  ownerSignComparesIntent: true as const,
  validateAddress,
  explorerUrl,
  assets,
  walletKinds,
  closesPolicyWalletInOneStep,
  walletKind,
  nativeAsset,
  assetDisplay,
  /** Review and sign links: the fragment, its parser, the agent prompt and the owner-readable params. */
  review: Object.freeze({fragment: ADK_OWNER_FRAGMENT, parseLink: parseReviewLink, agentPrompt: reviewAgentPrompt,
    paramLines: (params: AdkProposal['params'], network: string) => adkParamLines(params, assets(network))}),
  /**
   * What the SDK's owner workflows read from Solana and check with its keys: transaction records, the record of an
   * expired step, the Native wallet's setup and the owner's approval. The SDK holds the workflows and their journal.
   */
  ownerChain,
  test: Object.freeze({
    network: DEVNET,
    skips: Object.freeze({
      swap: 'Solana does not provide a swap operation',
      deposit: 'the shared fixture is Native; deposits use a Simple or Standard vault',
      redeem: 'the shared fixture is Native; redemptions use a Simple or Standard vault',
      deploy: 'the shared fixture is Native; deployment uses a vault wallet',
    } as Partial<Record<Feature, string>>),
    fixtures: Object.freeze({
      address: 'AKnL4NNf3DGWZJS6cPknBuEGnVsV4A4m5tgebLHaRSZ9',
      /** Two more keys, each distinct from `address`, for a test that needs several roles, such as a wallet setup. */
      accounts: Object.freeze(['9hSR6S7WPtxmTojgo6GG3k4yDPecgJY292j7xrsUGWBu', 'GyGKxMyg1p9SsHfm15MkNUu1u9TN2JtTspcdmrtGUdse']),
      invalidAddress: 'AKnL4NNf3DGWZJS6cPknBuEGnVsV4A4m5tgebLHaRSZ0',
      txHash: 'KW8ZFo7QWDums1FiKwn3YvBTTRxGyF1KGJEUAPZSb4jTS9ZGVW7Wb2GxnNBrNYroDE2VWmrAR3s5zWPpdzdTsMA',
      asset: USDC_DEVNET,
      // Server declaration, checked against the rail crate in the capability tests.
      oneStepPolicyWalletClose: Object.freeze({
        [DEVNET]: Object.freeze(['simple', 'standard', 'custom'] as const),
      }),
    }),
  }),
});
export default plugin;
