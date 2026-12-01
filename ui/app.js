const ARBITRUM_ONE_RPC = "https://arb1.arbitrum.io/rpc";
const ARBITRUM_ONE_USDC = "0xaf88d065e77c8cC2239327C5EDb3A432268e5831";
const ARBITRUM_ONE_AAVE_V3_POOL = "0x794a61358D6845594F94dc1DB02A252b5b4814aD";
const ARBITRUM_ONE_AARB_USDCN = "0x724dc807b04555b71ed48a6896b6F41593b8C637";

const state = {
  gatewayConnected: false,
  principalUsdc: null,
  ownerYieldUsdc: null,
  escrowLockedUsdc: null,
  rollingSpendUsdc: 0.0,
  rollingTxCount: 0,
  maxPerTxUsdc: 10.0,
  maxRolling24hUsdc: 50.0,
  minRepBps: 8000,
  escrowThresholdUsdc: 5.0,
  verifierTrack: "eip712",
  verifierScheme: "EIP712-SECP256K1-V1",
  mandateDigest: null,
  mandateAuthorizer: null,
  zeroDev: null,
  stylusWasm: null,
  liveAprPercent: 0,
  liveBlockNumber: 0,
};

function el(id) {
  return document.getElementById(id);
}

function escapeHtml(raw) {
  return String(raw ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function formatNumber(n, decimals = 2) {
  return Number(n).toLocaleString("en-US", {
    minimumFractionDigits: decimals,
    maximumFractionDigits: decimals,
  });
}

function switchTab(tabName) {
  for (const btn of document.querySelectorAll(".tab-btn")) {
    btn.classList.toggle("active", btn.dataset.tab === tabName);
  }
  for (const sec of document.querySelectorAll(".view-section")) {
    sec.classList.toggle("active", sec.id === `view-${tabName}`);
  }
}

function renderVaultMetrics() {
  if (!state.gatewayConnected || state.principalUsdc === null) {
    el("vaultPrincipal").innerHTML = `-- <small>USDC (gateway offline)</small>`;
    el("ownerYield").innerHTML = `-- <small>aArbUSDCn</small>`;
    el("escrowLocked").innerHTML = `-- <small>USDC</small>`;
  } else {
    el("vaultPrincipal").innerHTML = `${formatNumber(state.principalUsdc, 6)} <small>USDC</small>`;
    el("ownerYield").innerHTML = `+${formatNumber(state.ownerYieldUsdc, 6)} <small>aArbUSDCn</small>`;
    el("escrowLocked").innerHTML = `${formatNumber(state.escrowLockedUsdc, 6)} <small>USDC</small>`;
  }

  el("rollingSpendVal").textContent = formatNumber(state.rollingSpendUsdc, 2);
  el("rollingCapVal").textContent = formatNumber(state.maxRolling24hUsdc, 2);
  el("activeWindowTxCount").textContent = `${state.rollingTxCount} active window tx(s)`;

  const pct = Math.min(100, (state.rollingSpendUsdc / Math.max(0.01, state.maxRolling24hUsdc)) * 100);
  const fill = el("rollingMeterFill");
  fill.style.width = `${pct.toFixed(1)}%`;
  fill.classList.toggle("danger", pct >= 85);

  if (state.zeroDev && el("zeroDevStatusReadout")) {
    el("zeroDevStatusReadout").textContent =
      `Kernel ${state.zeroDev.kernelAddress.slice(0, 10)}... · Epoch #${state.zeroDev.installEpoch} · Session ${state.zeroDev.sessionKeyAddress.slice(0, 10)}... · ERC-1271=0xffffffff`;
  } else if (el("zeroDevStatusReadout")) {
    el("zeroDevStatusReadout").textContent =
      "ZeroDev ERC-7579 Validator offline (run 'npm run serve:gateway' for live Kernel v3.1 UserOp execution)";
  }

  if (state.stylusWasm && el("stylusWasmSizeVal")) {
    el("stylusWasmSizeVal").innerHTML =
      `${Number(state.stylusWasm.rawBytes).toLocaleString("en-US")} B <small>(${Number(state.stylusWasm.brotliBytes).toLocaleString("en-US")} B Brotli)</small>`;
  }
}

function applyGatewayVaultTelemetry(tv) {
  if (!tv) return;
  state.gatewayConnected = true;
  state.principalUsdc = Number(tv.activePrincipalUsdc);
  state.ownerYieldUsdc = Number(tv.claimableOwnerYieldUsdc);
  state.escrowLockedUsdc = Number(tv.escrowedUsdc);
  state.rollingSpendUsdc = Number(tv.rolling24hSpendUsdc);
  state.rollingTxCount = Number(tv.rolling24hTxCount);
  if (tv.rolling24hCapUsdc !== undefined) state.maxRolling24hUsdc = Number(tv.rolling24hCapUsdc);
  if (tv.maxPerTxUsdc !== undefined) state.maxPerTxUsdc = Number(tv.maxPerTxUsdc);
  if (tv.minRepBps !== undefined) state.minRepBps = Number(tv.minRepBps);
  if (tv.escrowThresholdUsdc !== undefined) state.escrowThresholdUsdc = Number(tv.escrowThresholdUsdc);
  if (tv.verifierTrack) state.verifierTrack = tv.verifierTrack;
  if (tv.verifierScheme) state.verifierScheme = tv.verifierScheme;
  if (tv.mandateDigest) state.mandateDigest = tv.mandateDigest;
  if (tv.mandateAuthorizer) state.mandateAuthorizer = tv.mandateAuthorizer;
  if (tv.zeroDev) state.zeroDev = tv.zeroDev;
  if (tv.stylusWasm) state.stylusWasm = tv.stylusWasm;

  if (state.mandateDigest) {
    el("mandateDigestBox").textContent =
      `[${state.verifierScheme}] On-Chain Digest: ${state.mandateDigest.slice(0, 26)}... · Signer: ${String(state.mandateAuthorizer).slice(0, 14)}...`;
  }
  renderVaultMetrics();
}

function renderTrace({ badgeText, badgeClass, headline, steps }) {
  const badge = el("traceStatusBadge");
  badge.className = `badge ${badgeClass}`;
  badge.textContent = badgeText;
  el("traceHeadline").textContent = headline;

  const list = el("atomicTraceList");
  list.innerHTML = "";
  for (const s of steps) {
    const li = document.createElement("li");
    li.className = `trace-step ${s.revert ? "step-revert" : "step-pass"}`;
    li.innerHTML = `
      <span class="step-tag">${escapeHtml(s.tag)}</span>
      <div>
        <strong>${escapeHtml(s.title)}</strong>
        <p>${escapeHtml(s.detail)}</p>
      </div>
    `;
    list.appendChild(li);
  }
}

async function loadBundledArbitrumSnapshot() {
  try {
    const resp = await fetch("./live_arbitrum_snapshot.json");
    if (!resp.ok) return;
    const snap = await resp.json();
    applyLiveTelemetry(snap, "Verified Snapshot");
  } catch {
    // Browser live RPC below will populate Arbitrum One metrics
  }
}

function applyLiveTelemetry(data, sourceTag) {
  if (!data) return;
  state.liveBlockNumber = data.blockNumber;
  state.liveAprPercent = data.supplyAprPercent;
  el("liveBlockNumber").textContent = `#${Number(data.blockNumber).toLocaleString("en-US")}`;
  el("liveGasPrice").textContent = `${data.gasPriceGwei} gwei`;
  el("liveAaveApr").textContent = `${Number(data.supplyAprPercent).toFixed(4)}%`;
  el("livePoolTvl").innerHTML = `${formatNumber(data.aArbUsdcTotalSupplyUsdc, 0)} <small>USDC</small>`;
  el("snapshotTimestampBar").textContent =
    `${sourceTag} · Block #${data.blockNumber} · aArbUSDCn LiquidityIndex=${String(data.liquidityIndexRay).slice(0, 10)}...`;
}

async function syncGatewayAndArbitrumRpc() {
  const btn = el("refreshRpcBtn");
  btn.textContent = "Syncing arb1 + EVM...";

  try {
    const gwResp = await fetch("/api/arbitrum-live");
    if (gwResp.ok) {
      const gwData = await gwResp.json();
      if (gwData.localVault) {
        applyGatewayVaultTelemetry(gwData.localVault);
      }
      if (gwData.arbitrumOne) {
        applyLiveTelemetry(gwData.arbitrumOne, "LIVE RPC https://arb1.arbitrum.io/rpc");
        el("rpcStatusLabel").textContent = "LIVE RPC · arb1.arbitrum.io/rpc + LOCAL EVM CONNECTED";
        btn.textContent = "Sync Live Arbitrum RPC";
        return;
      }
    }
  } catch {
    // Gateway may not be running; still try direct Arbitrum One RPC below
  }

  try {
    const paddedUsdc = ARBITRUM_ONE_USDC.slice(2).toLowerCase().padStart(64, "0");
    const paddedAToken = ARBITRUM_ONE_AARB_USDCN.slice(2).toLowerCase().padStart(64, "0");

    const batch = [
      { jsonrpc: "2.0", id: 1, method: "eth_blockNumber", params: [] },
      { jsonrpc: "2.0", id: 2, method: "eth_gasPrice", params: [] },
      {
        jsonrpc: "2.0",
        id: 3,
        method: "eth_call",
        params: [{ to: ARBITRUM_ONE_AAVE_V3_POOL, data: `0x35ea6a75${paddedUsdc}` }, "latest"],
      },
      {
        jsonrpc: "2.0",
        id: 4,
        method: "eth_call",
        params: [{ to: ARBITRUM_ONE_AARB_USDCN, data: "0x18160ddd" }, "latest"],
      },
      {
        jsonrpc: "2.0",
        id: 5,
        method: "eth_call",
        params: [{ to: ARBITRUM_ONE_USDC, data: `0x70a08231${paddedAToken}` }, "latest"],
      },
    ];

    const resp = await fetch(ARBITRUM_ONE_RPC, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(batch),
    });

    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }

    const items = await resp.json();
    const map = new Map(items.map((i) => [i.id, i.result]));
    const blockNumber = Number(BigInt(map.get(1)));
    const gasPriceWei = BigInt(map.get(2));
    const rHex = map.get(3).slice(2);
    const liquidityIndex = BigInt("0x" + rHex.slice(64, 128));
    const currentLiquidityRate = BigInt("0x" + rHex.slice(128, 192));
    const totalSupplyRaw = BigInt(map.get(4));
    const cashRaw = BigInt(map.get(5));

    const aprPct = (Number(currentLiquidityRate) / 1e27) * 100;
    const liveData = {
      blockNumber,
      gasPriceGwei: (Number(gasPriceWei) / 1e9).toFixed(4),
      liquidityIndexRay: liquidityIndex.toString(),
      supplyAprPercent: Number(aprPct.toFixed(4)),
      aArbUsdcTotalSupplyUsdc: Number(totalSupplyRaw) / 1e6,
      poolAvailableCashUsdc: Number(cashRaw) / 1e6,
      fetchedAtIso: new Date().toISOString(),
    };

    applyLiveTelemetry(liveData, "LIVE RPC https://arb1.arbitrum.io/rpc");
    el("rpcStatusLabel").textContent = state.gatewayConnected
      ? "LIVE RPC · arb1.arbitrum.io/rpc + LOCAL EVM CONNECTED"
      : "LIVE RPC · arb1.arbitrum.io/rpc (LOCAL GATEWAY OFFLINE)";
  } catch {
    el("rpcStatusLabel").textContent = "SNAPSHOT FALLBACK · arb1.arbitrum.io/rpc";
  } finally {
    btn.textContent = "Sync Live Arbitrum RPC";
  }
}

async function bindMandateOnBackend(ev) {
  ev.preventDefault();
  const payload = {
    maxPerTxUsdc: Number(el("inputMaxPerTx").value),
    maxRolling24hUsdc: Number(el("inputMax24h").value),
    minRepBps: Number(el("inputMinRep").value),
    escrowThresholdUsdc: Number(el("inputEscrowThreshold").value),
    verifierTrack: el("selectVerifier").value,
  };

  try {
    const resp = await fetch("/api/vault/bind-mandate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await resp.json().catch(() => ({ ok: false, error: `HTTP ${resp.status}` }));

    if (!resp.ok || !data.ok) {
      el("mandateDigestBox").textContent = `BIND FAILED (HTTP ${resp.status}): ${data.error || "Unknown error"}`;
      renderTrace({
        badgeText: `BIND ERROR · HTTP ${resp.status}`,
        badgeClass: "badge-crimson",
        headline: data.error || `Mandate binding rejected with HTTP ${resp.status}`,
        steps: [
          {
            tag: "REJECT",
            title: "Backend EIP-712 / Stylus Mandate Binding Rejected",
            detail: data.error || `HTTP ${resp.status}`,
            revert: true,
          },
        ],
      });
      return;
    }

    if (data.telemetry) {
      applyGatewayVaultTelemetry(data.telemetry);
    }

    el("mandateDigestBox").textContent =
      `[${data.verifierScheme}] Digest: ${data.mandateDigest.slice(0, 26)}... · Sig: ${data.signature.slice(0, 18)}... · Auth: ${data.authorizer.slice(0, 12)}...`;

    renderTrace({
      badgeText: "MANDATE BOUND · SIGNED",
      badgeClass: "badge-gold",
      headline: `Real ${data.verifierScheme} Signature Verified & ZeroDev Session Rotated`,
      steps: [
        {
          tag: "EIP-712",
          title: `computeMandateDigest() = ${data.mandateDigest.slice(0, 22)}...`,
          detail: `Verified on ${data.verifierAddress.slice(0, 14)}... by authorizer ${data.authorizer}`,
        },
        {
          tag: "ZERODEV",
          title: `ZeroDevMandateValidator.registerSessionKey() (Epoch #${data.zeroDev.installEpoch})`,
          detail: `Bound mandateId=${data.zeroDev.boundMandateId.slice(0, 16)}... | SessionKey=${data.zeroDev.sessionKeyAddress.slice(0, 14)}... | ${data.zeroDev.erc1271Policy}`,
        },
      ],
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    el("mandateDigestBox").textContent = `GATEWAY OFFLINE — start 'npm run serve:gateway' (${msg})`;
    renderTrace({
      badgeText: "OFFLINE · NO MOCK",
      badgeClass: "badge-crimson",
      headline: "Gateway Disconnected: Real backend signing requires 'npm run serve:gateway'",
      steps: [
        {
          tag: "OFFLINE",
          title: "Cannot Reach POST /api/vault/bind-mandate",
          detail: `${msg}. Zero-mock policy prohibits fabricating client-side signatures or balances.`,
          revert: true,
        },
      ],
    });
  }
}

async function executeScenario(scenario) {
  for (const b of document.querySelectorAll(".scenario-btn")) {
    b.classList.toggle("active-scenario", b.dataset.scenario === scenario);
  }

  let apiResp;
  let data;
  try {
    apiResp = await fetch("/api/vault/simulate-action", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scenario }),
    });
    data = await apiResp.json().catch(() => ({ ok: false, error: `Invalid JSON (HTTP ${apiResp.status})` }));
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    renderTrace({
      badgeText: "GATEWAY OFFLINE",
      badgeClass: "badge-crimson",
      headline: "Local EVM Backend Unreachable (Zero-Mock Policy Active)",
      steps: [
        {
          tag: "OFFLINE",
          title: `POST /api/vault/simulate-action failed (${msg})`,
          detail: "Start the live EVM gateway with 'npm run serve:gateway' to execute compiled Solidity & wasm32 Stylus bytecode.",
          revert: true,
        },
      ],
    });
    return;
  }

  if (!apiResp.ok || !data.ok) {
    if (data && data.telemetry) {
      applyGatewayVaultTelemetry(data.telemetry);
    }
    renderTrace({
      badgeText: `ERROR · HTTP ${apiResp.status}`,
      badgeClass: "badge-crimson",
      headline: data?.error || `Execution failed with HTTP ${apiResp.status}`,
      steps: [
        {
          tag: `HTTP ${apiResp.status}`,
          title: "Backend EVM Execution Returned Failure",
          detail: data?.error || `HTTP ${apiResp.status}`,
          revert: true,
        },
      ],
    });
    return;
  }

  if (data.telemetry) {
    applyGatewayVaultTelemetry(data.telemetry);
  }

  let badgeText = String(data.status || "EXECUTED");
  let badgeClass = "badge-sage";
  let headline = `Executed ${scenario} (gas=${data.gasUsed ?? "0"})`;

  if (data.status === "SETTLED_ATOMIC") {
    badgeText = "SETTLED · 200 OK";
    badgeClass = "badge-sage";
    headline = `Atomic 0.25 USDC x402 Settled (gas=${Number(data.gasUsed).toLocaleString("en-US")} · tx=${String(data.txHash).slice(0, 14)}...)`;
  } else if (data.status === "DETERMINISTIC_REVERT") {
    badgeText = `REVERTED · ${data.revertedWith}`;
    badgeClass = "badge-crimson";
    headline = `Blocked On-Chain: ${data.revertedWith} (gas=${Number(data.gasUsed).toLocaleString("en-US")} · 0 USDC lost)`;
  } else if (data.status === "DISPUTE_REFUNDED_TO_AAVE") {
    badgeText = "REFUNDED TO AAVE";
    badgeClass = "badge-gold";
    headline = `Escrow #${data.escrowId} Frozen & Re-Supplied to Aave V3 (total gas=${Number(data.gasUsed).toLocaleString("en-US")} · rep ${data.providerRepBefore}->${data.providerRepAfter} bps)`;
  } else if (data.status === "ZERODEV_USEROP_SETTLED") {
    badgeText = "ZERODEV ERC-7579 · 200 OK";
    badgeClass = "badge-sage";
    headline = `Kernel UserOp Settled (gas=${Number(data.gasUsed).toLocaleString("en-US")} · ERC-1271=${data.erc1271Permit2Check})`;
  }

  renderTrace({
    badgeText,
    badgeClass,
    headline,
    steps: Array.isArray(data.steps) ? data.steps : [],
  });
}

// Event Wiring
for (const btn of document.querySelectorAll(".tab-btn")) {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab));
}

el("refreshRpcBtn").addEventListener("click", () => {
  syncGatewayAndArbitrumRpc();
});

el("mandateForm").addEventListener("submit", bindMandateOnBackend);

for (const btn of document.querySelectorAll(".scenario-btn")) {
  btn.addEventListener("click", () => {
    executeScenario(btn.dataset.scenario);
  });
}

// Support URL `?tab=` deep-linking
const urlTab = new URLSearchParams(window.location.search).get("tab");
if (urlTab && ["vault", "stylus", "proof", "sdk"].includes(urlTab)) {
  switchTab(urlTab);
}

renderVaultMetrics();
await loadBundledArbitrumSnapshot();
await syncGatewayAndArbitrumRpc();
