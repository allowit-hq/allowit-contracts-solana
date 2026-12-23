/**
 * The rail's reading of a policy source in the browser: `policy-translator.wasm`, the rail crate's own translator of
 * a source to the rules that its wallet enforces on chain (`crates/allowit-solana/src/custom_plan.rs`, compiled a
 * second time by `npm/solana/translator`), pinned by its hash. The page derives the standard rules of a Standard
 * wallet and the rules plan of a Custom wallet from the source that the owner reviewed, so an owner step is compared
 * with the owner's own policy and never with what a service states of it.
 */
import {hex, sha256, utf8} from './bytes.js';

/** What a wallet of one policy source enforces on chain. */
export interface Translated {
  /** The canonical checks that a Standard wallet enforces, in source order; or why the source makes none. */
  standard: {rules: string[]} | {error: string};
  /**
   * The rules plan of a Custom wallet, in its stored form as hexadecimal text, with the params that it reads; `refusal`
   * for a source without a plan, whose wallet takes a check program of its own; or why the source makes no wallet.
   * `kept` is the number of bytes that the wallet's check state holds after the owner's values: the length of the
   * state that the policy keeps on chain and its room. `state` names the state keys that the policy keeps on chain.
   */
  custom: {plan: string; keys: string[]; kept: number; state: string[]} | {refusal: string; kept: number; state: string[]} | {error: string};
}

type Translator = {memory: WebAssembly.Memory; input: () => number; read: (length: number) => number};

/** The most bytes of a source and of an answer: the buffer of the translator. */
const BUFFER_BYTES = 512 * 1024;
const translatorHash = 'f228832d393a7be57155db212eda845bc1e103a6416041daa3502debf914a8c3';
let translator: Promise<Translator> | undefined;

const unavailable = (message: string) => Object.assign(new Error(message), {code: 'network_unavailable'});

async function load(send: typeof fetch): Promise<Translator> {
  const response = await send(new URL('./policy-translator.wasm', import.meta.url));
  if (!response.ok) throw unavailable('The policy translator of this page could not be loaded, so the step cannot be compared with your policy. Try again.');
  const wasm = await response.arrayBuffer();
  // The translator decides what the owner signs for: only the reviewed build is run.
  if (hex(sha256(new Uint8Array(wasm))) !== translatorHash) throw new Error('The policy translator of this page differs from the reviewed build.');
  const {instance} = await WebAssembly.instantiate(wasm);
  const {memory, policy_input: input, policy_read: read} = instance.exports;
  if (!(memory instanceof WebAssembly.Memory) || typeof input !== 'function' || typeof read !== 'function') throw new Error('The policy translator of this page is invalid.');
  return {memory, input: () => Number(input()), read: length => Number(read(length))};
}

const object = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v);
const texts = (v: unknown): v is string[] => Array.isArray(v) && v.every(item => typeof item === 'string');

/** The answer of the translator, or null for an answer of another shape. */
function answerOf(value: unknown): Translated | null {
  if (!object(value) || !object(value.standard) || !object(value.custom)) return null;
  const {standard, custom} = value;
  const rules = texts(standard.rules) ? {rules: standard.rules} : typeof standard.error === 'string' ? {error: standard.error} : null;
  const kept = Number.isSafeInteger(custom.kept) && (custom.kept as number) >= 4 ? custom.kept as number : null;
  const state = texts(custom.state) ? custom.state : null;
  const plan = typeof custom.plan === 'string' && /^([0-9a-f]{2})+$/.test(custom.plan) && texts(custom.keys) && kept !== null && state ? {plan: custom.plan, keys: custom.keys, kept, state}
    : typeof custom.refusal === 'string' && kept !== null && state ? {refusal: custom.refusal, kept, state} : typeof custom.error === 'string' ? {error: custom.error} : null;
  return rules && plan ? {standard: rules, custom: plan} : null;
}

/**
 * What a wallet of the policy `source` enforces on chain, as the rail crate reads the source. Throws when the
 * translator cannot be loaded (code `network_unavailable`), is not the reviewed build, or gives no answer.
 */
export async function translate(source: string, send: typeof fetch = fetch): Promise<Translated> {
  const bytes = utf8(source);
  if (bytes.length > BUFFER_BYTES) throw new Error('The policy source is larger than a wallet of this network holds.');
  translator ??= load(send).catch(error => {
    translator = undefined;
    throw error;
  });
  const module = await translator;
  try {
    const at = module.input();
    new Uint8Array(module.memory.buffer, at, bytes.length).set(bytes);
    const length = module.read(bytes.length);
    const answer = length > 0 ? answerOf(JSON.parse(new TextDecoder().decode(new Uint8Array(module.memory.buffer, at, length).slice()))) : null;
    if (!answer) throw new Error('The policy translator of this page gave no answer for this policy source.');
    return answer;
  } catch (error) {
    // A trap leaves the instance unusable: the next call loads a new one.
    if (error instanceof WebAssembly.RuntimeError) translator = undefined;
    throw error;
  }
}
