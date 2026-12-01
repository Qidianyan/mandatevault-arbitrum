# MandateVault · Arbitrum-Native Trifecta Protocol (`Stylus Rust × ZeroDev ERC-7579/EIP-7702 × Aave V3 / x402`)

**MandateVault** is a non-custodial smart-contract treasury, ERC-7579 modular session-key validator, and autonomous payment firewall built natively for **Arbitrum One (`Chain ID 42161`)** and **Arbitrum Stylus (`Chain ID 421614`)**. It unites all three Arbitrum Open House featured partner tracks — **Arbitrum Stylus (Rust)**, **ZeroDev Account Abstraction (Kernel v3.1 / ERC-7579 / EIP-7702 Session Keys)**, and **Arbitrum DeFi (Aave V3 Native USDC + HTTP `x402` + `ERC-8004`)** — enabling AI Agents to settle HTTP `402 Payment Required` API and compute challenges while keeping 100% of idle treasury capital continuously earning real yield inside **Arbitrum One Aave V3 (`aArbUSDCn`)**, and deterministically reverting prompt-injection drains, `delegatecall` takeovers, ERC-1271 Permit2/Seaport signing bypasses, 24-hour Sybil split-order bursts, and unverified service providers on-chain.

> **Demo Video (1080p, 2m 29s)**: https://youtu.be/0-qLbQt01qU *(Covers core Vault + Aave V3 + x402 + ERC-8004 + Obsidian Terminal flow; subsequent ZeroDev ERC-7579 & R1 security hardenings are verified live via `npm run test:all` and `npm run serve:gateway`.)*

---

## Arbitrum Native Trifecta Architecture & What Was Built Fresh

Inspired by our earlier Web2 research into human-signed AP2 procurement mandates, **100% of the Solidity `0.8.28` smart contracts, ZeroDev Kernel v3.1 ERC-7579 Validator module, Rust Stylus `wasm32` cryptographic coprocessor, TypeScript/Python x402 SDKs, 10,000-run EVM fuzz suite, and Obsidian Vault Terminal in this repository were engineered from scratch specifically for Arbitrum**:

```mermaid
flowchart LR
    Owner["Human Treasury Owner"] -->|"Signs EIP-712 or Ed25519 AP2 Mandate"| Kernel["ZeroDev Kernel v3.1 / EIP-7702 Account"]
    Owner -->|"deposit(USDC)"| Vault["MandateVault.sol (Arbitrum One)"]
    SessionKey["Ephemeral AI Agent Session Key"] -->|"Signs ERC-4337 PackedUserOperation"| EntryPoint["ERC-4337 EntryPoint v0.7"]
    EntryPoint -->|"validateUserOp()"| ZDValidator["ZeroDevMandateValidator.sol (ERC-7579 Type 1)"]
    ZDValidator -.->|"ERC-1271 Disabled (0xffffffff) + Live Cap/Sig Check"| Vault
    ZDValidator -.->|"Live Reputation & Allowlist Gate"| Registry["ERC8004AgentRegistry.sol"]
    EntryPoint -->|"execute(CALLTYPE_SINGLE)"| Kernel
    Kernel -->|"settleX402Payment()"| Vault
    Vault <-->|"Zero-Idle Supply & Atomic Principal Withdraw"| Aave["Arbitrum One Aave V3 Pool (0x794a...14aD / aArbUSDCn)"]
    Kernel <-->|"HTTP 402 Challenge / X-Payment-Proof"| Gateway["x402 Service Provider API"]
    Vault -->|"Track A: secp256k1 Mainnet"| EipVerifier["Eip712MandateVerifier.sol"]
    Vault -->|"Track B: Ed25519 wasm32 vm_hooks"| StylusVerifier["stylus_verifier (Rust WASM Coprocessor)"]
    Vault -->|"Reputation +25 bps (>= $0.25, 100 bps/day cap) / -1500 bps"| Registry
```

### Three Featured Partner Tracks Unified End-to-End
1. **Track 1 — Arbitrum One Aave V3 Zero-Idle Yield + `x402` + `ERC-8004`**:
   - Integrates Circle Native USDC (`0xaf88d065e77c8cC2239327C5EDb3A432268e5831`) and Arbitrum One's Aave V3 `aArbUSDCn` reserve (`0x794a61358D6845594F94dc1DB02A252b5b4814aD`, `$155,724,235.29` TVL @ `5.1252%` APR / `5.2588%` APY verified live via `https://arb1.arbitrum.io/rpc` at Block `#529,232,582` on Dec 1, 2026).
   - Agent settlements withdraw *only* exact principal (`principalDeposited -= amount`), ring-fencing 100% of accrued `aArbUSDCn` interest strictly for the human Vault Owner (`harvestYield()`).
   - Enforces **per-mandate isolated** rolling 24h tx-count bounds (`256` max active txs per `mandateId`, immune to cross-mandate `$0.0256` DoS), `uint192` overflow bounds, `paused` / `emergencyExited` guards on `resolveDispute` + `emergencyRecoverEscrow`, two-step `transferOwnership`/`acceptOwnership`, and ERC-8004 anti-micro-farming (`$0.25` minimum settlement floor + `100 bps/day` reward cap).
2. **Track 2 — ZeroDev Account Abstraction (`Kernel v3.1` / `ERC-7579` / `EIP-7702` Session Keys)**:
   - `contracts/ZeroDevMandateValidator.sol` (`9,715 B` runtime) implements the canonical **ERC-7579 `IERC7579Validator` (Module Type `1`)** interface (`onInstall`, `onUninstall`, `isModuleType`, `isInitialized`, `validateUserOp`, `isValidSignatureWithSender`) for **ZeroDev Kernel v3.1+** smart accounts and **EIP-7702** delegated EOAs.
   - **Arbitrary ERC-1271 Disabled (`0xffffffff`)**: `isValidSignatureWithSender` unconditionally returns `0xffffffff`, preventing compromised AI session keys from signing Permit2, Seaport, CoW Swap, or EIP-2612 off-chain permits outside `validateUserOp`.
   - Enforces non-zero `boundMandateId`, `CALLTYPE_SINGLE` (`bytes32(0)`) strict callData decoding (`delegatecall`/`batch`/ETH drain/admin selectors blocked), full `mandateSignature` verification inside `validateUserOp` (defeating bundler gas-griefing), both session & mandate Merkle roots, O(1) `installEpoch` isolation, and ERC-4337 packed `ValidationData`. *(Note: per ERC-4337 ERC-7562 storage rules, cross-contract validation against `MandateVault` and `ERC8004AgentRegistry` requires staking the validator on EntryPoint v0.7 or bundler allowlisting in production.)*
3. **Track 3 — Arbitrum Stylus (Rust `wasm32`) Dual-Track Cryptographic Coprocessor**:
   - Aligned with the October 2, 2026 Arbitrum Security Council governance safeguard (raising new Arbitrum One WASM activation gas limits to `2^64 - 1`), `MandateVault.sol` decouples custody from signature verification via `IMandateVerifier` (`0xf45d01ce`).
   - **Track A (Arbitrum One EVM)**: `Eip712MandateVerifier.sol` (`680 B` runtime) enforces EIP-2 non-malleable `secp256k1` EIP-712 signatures.
   - **Track B (Rust `wasm32-unknown-unknown` Coprocessor)**: `stylus_verifier/` compiles cleanly with `--target wasm32-unknown-unknown --release --features stylus-wasm` into **`33,340 B` raw WASM (`12,490 B` Brotli-compressed)** exporting Stylus `user_entrypoint` + `mark_used` (`vm_hooks::{read_args, write_result, pay_for_memory_grow}`), implementing RFC 8032 Ed25519 + FIPS-202 Keccak-256 with strict `[8]A != Identity` & `[8]R != Identity` small-subgroup rejection.
   - **Honest Deployment & Benchmark Scope**: In this environment, `stylus_verifier` is compiled to genuine `wasm32-unknown-unknown` `.wasm` and executed cross-VM inside `@ethereumjs/evm` via Node.js `WebAssembly` `vm_hooks` (`7/7` Rust unit tests + cross-VM Solidity tests PASS). Neither Arbitrum One nor Arbitrum Sepolia contracts have been broadcast on-chain yet (`deploy-arbitrum.mjs` dry-run & Sepolia `MockUSDC` + `AavePoolAdapter` preflights pass; live broadcast and `cargo stylus deploy` await a funded deployer key). Any `~24,800` gas figure cited for Stylus Ed25519 is an analytical WASM reference estimate vs. `~500,000+` pure-EVM Ed25519 gas, not a live Sepolia transaction receipt.

---

## Repository Structure

| Path | Description |
| :--- | :--- |
| `contracts/MandateVault.sol` | Core Zero-Idle Aave V3 + AP2 + x402 + Per-Mandate Isolated Sliding Window + Dispute Escrow vault (`15,883 B` runtime) |
| `contracts/ZeroDevMandateValidator.sol` | ERC-7579 Type `1` Validator (`9,715 B` runtime, `ERC-1271 0xffffffff` disabled, UserOp sig/cap/Merkle/ERC-8004 validation) |
| `contracts/ERC8004AgentRegistry.sol` | On-chain ERC-8004 identity, capability, two-step Ownable, anti-micro-farming reputation gate (`4,658 B` runtime) |
| `contracts/Eip712MandateVerifier.sol` | Mainnet `IMandateVerifier` with EIP-2 low-`s` malleability protection (`680 B` runtime) |
| `stylus_verifier/` | Pure-Rust Arbitrum Stylus Ed25519 (`8`-torsion hardened) + EIP-712 coprocessor (`33,340 B` `.wasm`, `12,490 B` Brotli) |
| `sdk/typescript/index.ts` | 3-line `createMandateAgent`, ZeroDev `buildSettleX402UserOp` & `encodeZeroDevSessionInit`, Merkle builder, live Arb1 RPC |
| `sdk/typescript/gateway.ts` | Live HTTP `402` gateway + real EIP-712/Stylus `bind-mandate` + 5-scenario EVM backend (including ZeroDev ERC-7579) |
| `sdk/python/client.py` | Zero-dependency Python Agent SDK (`MandateVaultAgent`, pure-Python Keccak-256, EIP-712 parity & live Arb1 RPC telemetry) |
| `ui/` | Deep Obsidian (`#121210`) & Warm Crimson-Gold (`#D97706`) Vault Terminal (zero mock fallback, connected to `/api/*` & `arb1.arbitrum.io/rpc`) |
| `scripts/deploy-arbitrum.mjs` | Arbitrum One & Sepolia deployer (`--sepolia` verifies Circle Sepolia USDC & auto-deploys `MockUSDC` + `AavePoolAdapter`; blocks Arb1 address leakage) |
| `test/` | `12/12` Contract/ZeroDev/Red-Team PoCs + `10,000/10,000` EVM Fuzz (`167` dispute refunds, `243` releases, `0` drift) + `7/7` Rust + `4/4` TS SDK + `3/3` Py SDK + `2/2` UI audits |

---

## Quick Start & Verification

```bash
# 1. Compile all Solidity contracts (solc 0.8.28, viaIR + optimizer)
npm run compile

# 2. Capture live Arbitrum One RPC snapshot (https://arb1.arbitrum.io/rpc)
npm run snapshot

# 3. Run full verification suite (Contracts + ZeroDev ERC-7579 + 10k Fuzz + Rust wasm32 Stylus + TS/Py SDK + UI Audit)
npm run test:all

# 4. Launch live HTTP 402 Gateway, EIP-712/Stylus Binder & Obsidian Vault Terminal
npm run serve:gateway

# 5. Preflight Arbitrum One & Arbitrum Sepolia (MockUSDC + AavePoolAdapter) deployments
npm run deploy:arbitrum -- --dry-run
npm run deploy:arbitrum -- --sepolia --dry-run
```
