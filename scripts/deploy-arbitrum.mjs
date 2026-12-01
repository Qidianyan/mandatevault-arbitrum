import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createPublicClient, createWalletClient, formatUnits, getAddress, http, zeroAddress } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { arbitrum, arbitrumSepolia } from "viem/chains";
import { ArbitrumLocalEvm } from "../test/evm_harness.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ARTIFACTS_DIR = path.resolve(__dirname, "..", "artifacts");

export const ARBITRUM_ONE_USDC = "0xaf88d065e77c8cC2239327C5EDb3A432268e5831";
export const ARBITRUM_ONE_AAVE_V3_POOL = "0x794a61358D6845594F94dc1DB02A252b5b4814aD";
export const ARBITRUM_SEPOLIA_CIRCLE_USDC = "0x75faf114eafb1BDbe2F0316DF893fd58CE46AA4d";

function loadArtifact(name) {
  const filePath = path.join(ARTIFACTS_DIR, `${name}.json`);
  if (!fs.existsSync(filePath)) {
    throw new Error(`Missing artifact ${name}.json. Run 'npm run compile' first.`);
  }
  return JSON.parse(fs.readFileSync(filePath, "utf8"));
}

async function assertDeployedCode(publicClient, address, label) {
  const code = await publicClient.getCode({ address });
  if (!code || code === "0x") {
    throw new Error(`[deploy] ${label} at ${address} has NO bytecode (0x) on chainId=${publicClient.chain.id}.`);
  }
  return (code.length - 2) / 2;
}

export function assertNetworkAddressSafety(isSepolia, usdcAddress, aavePoolAddress) {
  if (!isSepolia) return;
  if (
    usdcAddress.toLowerCase() === ARBITRUM_ONE_USDC.toLowerCase() ||
    aavePoolAddress.toLowerCase() === ARBITRUM_ONE_AAVE_V3_POOL.toLowerCase()
  ) {
    throw new Error(
      `[deploy] FATAL GUARD: Refusing to pass Arbitrum One mainnet addresses (${usdcAddress} / ${aavePoolAddress}) into Arbitrum Sepolia MandateVault constructor.`,
    );
  }
}

async function simulatePreflightDeployment({ chainId }) {
  const sim = await ArbitrumLocalEvm.create({
    chainId: Number(chainId),
    enableStylusPrecompile: false,
  });
  const simOwner = privateKeyToAccount(generatePrivateKey()).address;

  // Simulate against compiled EVM bytecode using local ReferenceUSDC6 + ReferenceAaveV3Pool
  // (Live Arbitrum One uses canonical USDC + Aave V3 Pool; Live Sepolia deploys MockUSDC + AavePoolAdapter).
  const mockUsdc = await sim.deployContract({ from: simOwner, artifactName: "ReferenceUSDC6" });
  const poolAdapter = await sim.deployContract({
    from: simOwner,
    artifactName: "ReferenceAaveV3Pool",
    args: [mockUsdc.address, 1_000_000_000_000_000_000_000_000_000n, 45_000_000_000_000_000_000_000_000n],
  });
  const usdcAddr = mockUsdc.address;
  const aavePoolAddr = poolAdapter.address;

  const registry = await sim.deployContract({
    from: simOwner,
    artifactName: "ERC8004AgentRegistry",
    args: [simOwner],
  });
  const verifier = await sim.deployContract({
    from: simOwner,
    artifactName: "Eip712MandateVerifier",
  });
  const vault = await sim.deployContract({
    from: simOwner,
    artifactName: "MandateVault",
    args: [simOwner, usdcAddr, aavePoolAddr, registry.address, verifier.address, 5_000_000_000n],
  });
  await sim.writeContract({
    from: simOwner,
    to: registry.address,
    abi: registry.abi,
    functionName: "setAuthorizedVault",
    args: [vault.address, true],
  });
  const validator = await sim.deployContract({
    from: simOwner,
    artifactName: "ZeroDevMandateValidator",
  });

  return {
    preflightVerified: true,
    simulatedChainId: chainId,
    usdcAdapter: usdcAddr,
    aavePoolAdapter: aavePoolAddr,
    erc8004Registry: registry.address,
    eip712MandateVerifier: verifier.address,
    mandateVault: vault.address,
    zeroDevMandateValidator: validator.address,
  };
}

export async function runDeploy(argv = process.argv) {
  const isSepolia = argv.includes("--sepolia");
  const dryRun = argv.includes("--dry-run") || !process.env.DEPLOYER_PRIVATE_KEY;
  const chain = isSepolia ? arbitrumSepolia : arbitrum;
  const rpcUrl =
    process.env.ARBITRUM_RPC_URL ||
    (isSepolia ? "https://sepolia-rollup.arbitrum.io/rpc" : "https://arb1.arbitrum.io/rpc");

  const publicClient = createPublicClient({
    chain,
    transport: http(rpcUrl, {
      fetchOptions: { headers: { "User-Agent": "MandateVault-Deployer/1.0" } },
    }),
  });

  const blockNumber = await publicClient.getBlockNumber();
  const gasPrice = await publicClient.getGasPrice();
  console.log(
    `[deploy] Connected to ${chain.name} (chainId=${chain.id}) @ block #${blockNumber}, gasPrice=${formatUnits(gasPrice, 9)} gwei`,
  );

  const registryArt = loadArtifact("ERC8004AgentRegistry");
  const verifierArt = loadArtifact("Eip712MandateVerifier");
  const vaultArt = loadArtifact("MandateVault");
  const zeroDevValidatorArt = loadArtifact("ZeroDevMandateValidator");
  const mockUsdcArt = loadArtifact("ReferenceUSDC6");
  const aaveAdapterArt = loadArtifact("ReferenceAaveV3Pool");
  const poolArt = loadArtifact("IAaveV3Pool");

  let targetUsdc = ARBITRUM_ONE_USDC;
  let targetAavePool = ARBITRUM_ONE_AAVE_V3_POOL;
  let sepoliaReserveMode = "canonical-arbitrum-one";

  if (!isSepolia) {
    await assertDeployedCode(publicClient, ARBITRUM_ONE_USDC, "Arbitrum One Native USDC");
    await assertDeployedCode(publicClient, ARBITRUM_ONE_AAVE_V3_POOL, "Arbitrum One Aave V3 Pool");
    const reserve = await publicClient.readContract({
      address: ARBITRUM_ONE_AAVE_V3_POOL,
      abi: poolArt.abi,
      functionName: "getReserveData",
      args: [ARBITRUM_ONE_USDC],
    });
    const aprPct = (Number(reserve.currentLiquidityRate) / 1e25).toFixed(4);
    console.log(
      `[deploy] Verified Arbitrum One Aave V3 USDC Reserve -> aArbUSDCn=${reserve.aTokenAddress}, APR=${aprPct}%`,
    );
  } else {
    // Arbitrum Sepolia verification: check official Circle Testnet USDC bytecode & verify custom pool if supplied;
    // since Aave DAO maintains no canonical Aave V3 Pool on Arbitrum Sepolia, default to deploying MockUSDC + AavePoolAdapter.
    const circleBytes = await assertDeployedCode(
      publicClient,
      ARBITRUM_SEPOLIA_CIRCLE_USDC,
      "Circle Official Arbitrum Sepolia USDC",
    );
    console.log(
      `[deploy] Verified Circle Official Arbitrum Sepolia USDC (${ARBITRUM_SEPOLIA_CIRCLE_USDC}, runtime=${circleBytes} B).`,
    );

    const customUsdc = process.env.SEPOLIA_USDC_ADDRESS;
    const customPool = process.env.SEPOLIA_AAVE_POOL_ADDRESS;
    if (customUsdc && customPool) {
      targetUsdc = getAddress(customUsdc);
      targetAavePool = getAddress(customPool);
      assertNetworkAddressSafety(true, targetUsdc, targetAavePool);
      await assertDeployedCode(publicClient, targetUsdc, "SEPOLIA_USDC_ADDRESS");
      await assertDeployedCode(publicClient, targetAavePool, "SEPOLIA_AAVE_POOL_ADDRESS");
      const reserve = await publicClient.readContract({
        address: targetAavePool,
        abi: poolArt.abi,
        functionName: "getReserveData",
        args: [targetUsdc],
      });
      if (!reserve.aTokenAddress || reserve.aTokenAddress.toLowerCase() === zeroAddress) {
        throw new Error(`[deploy] Pool ${targetAavePool} returned zero aTokenAddress for ${targetUsdc}.`);
      }
      sepoliaReserveMode = "custom-verified-sepolia-reserve";
      console.log(`[deploy] Verified custom Sepolia reserve -> aToken=${reserve.aTokenAddress}`);
    } else {
      sepoliaReserveMode = "auto-deploy-mock-usdc-and-aave-pool-adapter";
      targetUsdc = zeroAddress;
      targetAavePool = zeroAddress;
      console.log(
        "[deploy] Aave V3 DAO has no canonical pool on Arbitrum Sepolia -> will auto-deploy Testnet MockUSDC (ReferenceUSDC6) + AavePoolAdapter (ReferenceAaveV3Pool).",
      );
    }
  }

  if (dryRun) {
    const preflight = await simulatePreflightDeployment({ chainId: chain.id });
    console.log(
      "[deploy] Dry-run & local EVM constructor preflight PASSED (set DEPLOYER_PRIVATE_KEY to broadcast live transactions).",
    );
    console.log(`  - Network Mode:                    ${chain.name} (${sepoliaReserveMode})`);
    console.log(`  - ERC8004AgentRegistry bytecode:   ${registryArt.bytecodeBytes} bytes`);
    console.log(`  - Eip712MandateVerifier bytecode:  ${verifierArt.bytecodeBytes} bytes`);
    console.log(`  - MandateVault bytecode:           ${vaultArt.bytecodeBytes} bytes`);
    console.log(`  - ZeroDevMandateValidator bytecode:${zeroDevValidatorArt.bytecodeBytes} bytes`);
    if (isSepolia && sepoliaReserveMode === "auto-deploy-mock-usdc-and-aave-pool-adapter") {
      console.log(`  - Testnet MockUSDC bytecode:       ${mockUsdcArt.bytecodeBytes} bytes`);
      console.log(`  - AavePoolAdapter bytecode:        ${aaveAdapterArt.bytecodeBytes} bytes`);
    }
    console.log(JSON.stringify({ dryRun: true, chainId: chain.id, sepoliaReserveMode, preflight }, null, 2));
    return;
  }

  const pk = process.env.DEPLOYER_PRIVATE_KEY;
  const account = privateKeyToAccount(pk.startsWith("0x") ? pk : `0x${pk}`);
  const walletClient = createWalletClient({
    account,
    chain,
    transport: http(rpcUrl, {
      fetchOptions: { headers: { "User-Agent": "MandateVault-Deployer/1.0" } },
    }),
  });

  console.log(`[deploy] Broadcasting to ${chain.name} from deployer ${account.address}...`);

  const txHashes = {};

  if (isSepolia && sepoliaReserveMode === "auto-deploy-mock-usdc-and-aave-pool-adapter") {
    const mockUsdcHash = await walletClient.deployContract({
      abi: mockUsdcArt.abi,
      bytecode: mockUsdcArt.bytecode,
      args: [],
    });
    const mockUsdcReceipt = await publicClient.waitForTransactionReceipt({ hash: mockUsdcHash });
    targetUsdc = getAddress(mockUsdcReceipt.contractAddress);
    txHashes.mockUsdc = mockUsdcHash;

    const aaveAdapterHash = await walletClient.deployContract({
      abi: aaveAdapterArt.abi,
      bytecode: aaveAdapterArt.bytecode,
      args: [targetUsdc, 1_000_000_000_000_000_000_000_000_000n, 45_000_000_000_000_000_000_000_000n],
    });
    const aaveAdapterReceipt = await publicClient.waitForTransactionReceipt({ hash: aaveAdapterHash });
    targetAavePool = getAddress(aaveAdapterReceipt.contractAddress);
    txHashes.aavePoolAdapter = aaveAdapterHash;

    const mintPoolHash = await walletClient.writeContract({
      address: targetUsdc,
      abi: mockUsdcArt.abi,
      functionName: "mint",
      args: [targetAavePool, 10_000_000_000n],
    });
    await publicClient.waitForTransactionReceipt({ hash: mintPoolHash });
    txHashes.seedPoolLiquidity = mintPoolHash;
  }

  assertNetworkAddressSafety(isSepolia, targetUsdc, targetAavePool);
  await assertDeployedCode(publicClient, targetUsdc, "Target USDC");
  await assertDeployedCode(publicClient, targetAavePool, "Target Aave V3 Pool");

  const regHash = await walletClient.deployContract({
    abi: registryArt.abi,
    bytecode: registryArt.bytecode,
    args: [account.address],
  });
  const regReceipt = await publicClient.waitForTransactionReceipt({ hash: regHash });
  txHashes.erc8004Registry = regHash;

  const verHash = await walletClient.deployContract({
    abi: verifierArt.abi,
    bytecode: verifierArt.bytecode,
    args: [],
  });
  const verReceipt = await publicClient.waitForTransactionReceipt({ hash: verHash });
  txHashes.eip712MandateVerifier = verHash;

  const globalDailyCap = 5_000_000_000n; // 5,000 USDC default vault-wide 24h rolling ceiling
  const vaultHash = await walletClient.deployContract({
    abi: vaultArt.abi,
    bytecode: vaultArt.bytecode,
    args: [
      account.address,
      targetUsdc,
      targetAavePool,
      regReceipt.contractAddress,
      verReceipt.contractAddress,
      globalDailyCap,
    ],
  });
  const vaultReceipt = await publicClient.waitForTransactionReceipt({ hash: vaultHash });
  txHashes.mandateVault = vaultHash;

  const authHash = await walletClient.writeContract({
    address: regReceipt.contractAddress,
    abi: registryArt.abi,
    functionName: "setAuthorizedVault",
    args: [vaultReceipt.contractAddress, true],
  });
  await publicClient.waitForTransactionReceipt({ hash: authHash });
  txHashes.authorizeVault = authHash;

  const zdHash = await walletClient.deployContract({
    abi: zeroDevValidatorArt.abi,
    bytecode: zeroDevValidatorArt.bytecode,
    args: [],
  });
  const zdReceipt = await publicClient.waitForTransactionReceipt({ hash: zdHash });
  txHashes.zeroDevMandateValidator = zdHash;

  const deploymentReport = {
    network: chain.name,
    chainId: chain.id,
    sepoliaReserveMode,
    usdc: targetUsdc,
    aavePool: targetAavePool,
    erc8004Registry: regReceipt.contractAddress,
    eip712MandateVerifier: verReceipt.contractAddress,
    mandateVault: vaultReceipt.contractAddress,
    zeroDevMandateValidator: zdReceipt.contractAddress,
    txHashes,
  };
  console.log(JSON.stringify(deploymentReport, null, 2));
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runDeploy().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
