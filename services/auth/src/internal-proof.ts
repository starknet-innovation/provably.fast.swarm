import type { Env } from "./auth.ts";
import {
  agentInstanceId, ANONYMOUS_USER_ID, type Grant, ParticipationError,
} from "./participation.ts";
import tier5SourcePolicy from "../../../research/discovery/policies/internal-stwo-prover-tier5-v1.json" with { type: "json" };
import provableSourcePolicy from "../../../research/discovery/policies/internal-stwo-prover-provable-v1.json" with { type: "json" };
import provable100SourcePolicy from "../../../research/discovery/policies/internal-stwo-prover-provable-100-v1.json" with { type: "json" };
import provable100V2SourcePolicy from "../../../research/discovery/policies/internal-stwo-prover-provable-100-v2.json" with { type: "json" };
import mainnetSourcePolicy from "../../../research/discovery/policies/internal-stwo-prover-mainnet-v1.json" with { type: "json" };
import { SEASONS, seasonOf } from "./seasons.ts";

// The source policies contracts are pinned to (internal_frontier.SEASONS): tier 5's for the memory
// season, the 90-bit tree's for the provable-security season, the 100-bit tree's for its
// successor, which has two, and the mainnet tree's for step three, with the 100-bit v2's surface
// and rules. A policy's digest is its file's SHA-256; its base blobs are what a patch under it
// diffs against.
const policyBlobs = (policy: { path_policy: Record<string, { base_blob: string }> }) =>
  Object.fromEntries(Object.entries(policy.path_policy).map(([path, entry]) => [path, entry.base_blob]));
const TIER5_POLICY = {
  digest: "d7b09f981616cfdd33be1f72e799d2ef4dded07737ad649a59620cf13247185d",
  baseBlobs: policyBlobs(tier5SourcePolicy),
};
const PROVABLE_POLICY = {
  digest: "9a943dc75f1f972f27ff0f13b1381ae35ea7bebf95e5a8553d85e21babcc293a",
  baseBlobs: policyBlobs(provableSourcePolicy),
};
const PROVABLE_100_POLICY = {
  digest: "ed1be3eb9ca47dad2f40389af4eb8641961eeb53cb39ffbe84b3b4615e95de36",
  baseBlobs: policyBlobs(provable100SourcePolicy),
};
const PROVABLE_100_V2_POLICY = {
  digest: "4848939fe55b6dfce3026de4915635fc9847856987db2f65cb9e7d84b129270a",
  baseBlobs: policyBlobs(provable100V2SourcePolicy),
};
const MAINNET_POLICY = {
  digest: "99a96bbb820f57171347a91ea91d4c2b20284e14a57e2a1816ac65a8c8c2601b",
  baseBlobs: policyBlobs(mainnetSourcePolicy),
};

// The editable roots, exclusions and file limit come from the source policy itself; every policy
// shares the roots and the limit (internal-proof.test.mjs). The 100-bit v2 excludes three files
// fewer, the crate roots, which exist in every base and so are never new files. A patch edits
// listed files (sources and manifests) or adds .rs files under a directory root.
const surfaceRoots: readonly string[] = provableSourcePolicy.surface.roots;
const surfaceExcluded: readonly string[] = provableSourcePolicy.surface.excluded;
const MAX_SURFACE_FILES = 1200;
const NEW_FILE_BLOB = "0".repeat(40);
const newFileSurface = (path: string) => path.endsWith(".rs") && !path.includes("/bin/")
  && surfaceRoots.some((root) => root.endsWith("/") && path.startsWith(root))
  && !surfaceExcluded.some((item) => path === item || (item.endsWith("/") && path.startsWith(item)));
const editablePath = (path: string) => /^[A-Za-z0-9_./-]+$/.test(path)
  && (path.endsWith(".rs") || path.endsWith("/Cargo.toml") || path === "Cargo.lock");
const inSurface = (path: string, baseBlobs: Readonly<Record<string, string>>) => path in baseBlobs
  || surfaceRoots.some((root) => path.startsWith(root));
// Every path a pinned policy lists: a contract's base blobs stay inside them.
const policyPaths: Readonly<Record<string, string>> = {
  ...TIER5_POLICY.baseBlobs, ...PROVABLE_POLICY.baseBlobs, ...PROVABLE_100_POLICY.baseBlobs,
  ...PROVABLE_100_V2_POLICY.baseBlobs, ...MAINNET_POLICY.baseBlobs,
};

export const INTERNAL_PROOF = {
  maxPatchBytes: provableSourcePolicy.max_patch_bytes,
  maxEvidenceBytes: 262_144,
  readinessMs: 90_000,
  // A planned rotation stops the evaluator for 2-3.5 hours; holding readiness this long
  // keeps intake open meanwhile, and the next registration ends the hold.
  maxHoldSeconds: 14_400,
  leaseMs: 300_000,
} as const;

// The commit a contract times patches against. A measured ratio is a patch's time vs
// this commit; `ratio` is the commit's own time vs the unmodified prover (1 for the
// pinned commit), so their product is the patch's time vs the unmodified prover.
type Frontier = { commit: string; ratio: number };

export type InternalContract = {
  campaignId: string; campaignDigest: string | null; policyDigest: string | null;
  scorerDigest: string | null; baseBlobs: Readonly<Record<string, string>> | null;
  frontier: Frontier | null; leadCampaign: string | null;
};

// These identities are enabled together only after the reviewed source policy,
// workload, scorer, and frontier are fixed. Readiness cannot select their bytes.
export const ACTIVE_INTERNAL_CONTRACT: InternalContract = {
  campaignId: "stwo-privacy-mainnet-whole-proof-v1",
  campaignDigest: "7d058cde2cea5dfbd21175c6943b881c274a1ac44f5b095c390b513f55fda02d",
  policyDigest: MAINNET_POLICY.digest,
  scorerDigest: "bd55189695a3d33ad332664dce0ec9161ac3119af1325b0f7cfd5f4503662212",
  baseBlobs: MAINNET_POLICY.baseBlobs,
  frontier: { commit: "c3da414a3250e2af196ff978311adf1cf3faee35", ratio: 0.8062181309178448 },
  // The research graph campaign whose admitted leads a signed-in job tests (internal #343). The
  // campaign digest above rotates with every frontier, so the graph is named apart: the
  // Challenge 2 graph, campaigns/stwo-privacy-whole-proof-graph-v1 (internal #461), registered by
  // migration 0035. Null would close leads, keeping signed-in results leaderboard-only.
  leadCampaign: "b8f27680440392bcc81f93088c3ed3a801ff89f5d65047d2241c7f495642f17b",
};

// The scorer digest of an opening season's intake: no rotation has scored it yet.
export const OPENING_SCORER_DIGEST = "0".repeat(64);

// The contract new submissions queue under: the active contract, except while a season opens
// (frontier_autopilot.py, step `draining`). Then the new season's jobs queue under its policy,
// its base as the frontier and no scorer yet, while the active contract keeps the evaluator
// until its own queue has run; the season's first rotation pins its contract here and in
// ACTIVE_INTERNAL_CONTRACT, retires this one, and carries its jobs over.
export const INTAKE_INTERNAL_CONTRACT: InternalContract = ACTIVE_INTERNAL_CONTRACT;

// One contract or two: the same campaign, policy and scorer.
const sameContract = (left: InternalContract, right: InternalContract) =>
  left.campaignDigest === right.campaignDigest && left.policyDigest === right.policyDigest
  && left.scorerDigest === right.scorerDigest;

// Contracts retired by a frontier rotation, oldest first. Nothing claims or admits under
// them; their measured results stay on the leaderboard, in the same unit as the active
// contract's: time vs the unmodified prover. A surface change moves the base blobs, so
// each listed contract names the source map its jobs were admitted under.
export const EARLIER_INTERNAL_CONTRACTS: readonly {
  campaignDigest: string; policyDigest: string; sourceMapDigest: string; scorerDigest: string;
  frontier: Frontier;
}[] = [
  // Timed against the pinned commit itself, from 2026-09-29 to the first rotation.
  { campaignDigest: "e2a6c0231f00ffdbabd82f956b4603f152a81a1d4c5254f1ce1f1b135e3f2409",
    policyDigest: "3ab4f4b6946cb01c57560b215b5ad16567fd5241f091cb75dd0c04b1359e9190",
    sourceMapDigest: "984fbd474a8efed1c66dbfb7480e521d70c4f7f65ab5b23c6b8e519dc12d91e6",
    scorerDigest: "60fdcb2e4f172c6d8938333d8ee56b4b0a64de46d7337febdb2e7596bbe5026a",
    frontier: { commit: "dd1787bc9748f0afbbede34f47f91bbef64f6f6d", ratio: 1 } },
  // Season 2 on the 60-file surface, timed against frontier 74cca4d4, on 2026-10-02.
  { campaignDigest: "66c4e9e18b1b7da55b3c64d98bc1f1cf3ec07f8d76d7e59a33e7ac8ba8e258e2",
    policyDigest: "b680f727367e6bebb16fdc88bbfecbb069d8caca9cfe88c1a792bfe57e7e76af",
    sourceMapDigest: "984fbd474a8efed1c66dbfb7480e521d70c4f7f65ab5b23c6b8e519dc12d91e6",
    scorerDigest: "e1b9499b20354216338d071a54b0c334a0809ccd61d18eccbdf7821b59e48e0f",
    frontier: { commit: "74cca4d43b1de003c0194a9c85fb781cdc42519e", ratio: 0.737330307257815 } },
  // Season 2 on the 212-file surface, timed against frontier 896dc540, on 2026-10-02.
  { campaignDigest: "b533a4ea03b3b12ef9df60e782077ad8f1b1d38c3365f3bf039d89f23a16d6f6",
    policyDigest: "59bbae52c4b8141826bb3f438a9f0dad4d1a0c93185b417e05ec9095a23eda6c",
    sourceMapDigest: "400f832b408502a73e883c277ba88e4da5ca154cecee06e8666f1b605eae1956",
    scorerDigest: "3d412bc4b955b1f51f9d383498b0f1785532875a6dc118e3a2e5645386394a2d",
    frontier: { commit: "896dc540514239f0cfe9e725a38ce056a87b8a1e", ratio: 0.7328966780941185 } },
  // Season 2 on the 235-file surface, timed against frontier 1d7b5ab8, on 2026-10-03.
  { campaignDigest: "cb24433b3ec422f08a5666edf28dac2fdf319a947cbb9ec13ed3d65998f06a93",
    policyDigest: "9c74779e4fa6c2d7934f8dd4a1d8d1c22f15f234603b4fbd14ad3f3cf91a591e",
    sourceMapDigest: "d761c65e22e59c640d28171c70c7189aeee18f4622e7dff0ba9d166eb5ec8d22",
    scorerDigest: "2430f8982cf807178d0dd9f3ac09a4f35467852a1fb8171256045d5730a5faf8",
    frontier: { commit: "1d7b5ab8e52f53601584b612e0f95ae485c337da", ratio: 0.6933588645722356 } },
  // Season 2 on 808 files with the whole-file build scan, frontier 1d7b5ab8, 2026-10-03.
  { campaignDigest: "cb24433b3ec422f08a5666edf28dac2fdf319a947cbb9ec13ed3d65998f06a93",
    policyDigest: "4d119c3c2ed97099380fdf18a1b71c12aec1638e53456e705d1b767ab8e8525e",
    sourceMapDigest: "4d25a8687d90b4a2fba00d45ffe548f77db1be2ba387f89ce74aea06958840c9",
    scorerDigest: "83c048984919be73f1370f3e229229f7642b659e147ed169c7dddeef062d6591",
    frontier: { commit: "1d7b5ab8e52f53601584b612e0f95ae485c337da", ratio: 0.6933588645722356 } },
  // Season 2 on 808 files with the net-new build scan, frontier 02c9df37, 2026-10-03 to 10-05.
  { campaignDigest: "6c6c0fb7a473c8fa80835eddf94303ddb5cde655823aeb19101d1245623c5d61",
    policyDigest: "4d119c3c2ed97099380fdf18a1b71c12aec1638e53456e705d1b767ab8e8525e",
    sourceMapDigest: "4d25a8687d90b4a2fba00d45ffe548f77db1be2ba387f89ce74aea06958840c9",
    scorerDigest: "d18e56f88374b69ba4b40ac1945c15ad70f7da6938f83bde899daae5e7e96fe8",
    frontier: { commit: "02c9df373dbe1e79b6f0b37d8254808b6fbea26c", ratio: 0.678073642326719 } },
  // Season 2, frontier 88f22f76 (4960feb9, 38.3%), 2026-10-05 to 10-06.
  { campaignDigest: "c58d3b990068c4e2d6fe33ad57ddec5f8f8c499dc7691312ac119254fdd34fc6",
    policyDigest: "4d119c3c2ed97099380fdf18a1b71c12aec1638e53456e705d1b767ab8e8525e",
    sourceMapDigest: "4d25a8687d90b4a2fba00d45ffe548f77db1be2ba387f89ce74aea06958840c9",
    scorerDigest: "dd01ca62dba10dc82225390dcfa1af99fb928dc416560a9951a556b88ae05f84",
    frontier: { commit: "88f22f7631b7902a77f04951590fb7770b5c4d2c", ratio: 0.6170772322182804 } },
  // Season 2, frontier 7f9715f1 (2cbab192, 38.1%, 6.9 GiB), 2026-10-06.
  { campaignDigest: "39f432de4590161f118fe56f989cd0eadb3e72a90ff24912256a53d6931ffc8c",
    policyDigest: "4d119c3c2ed97099380fdf18a1b71c12aec1638e53456e705d1b767ab8e8525e",
    sourceMapDigest: "4d25a8687d90b4a2fba00d45ffe548f77db1be2ba387f89ce74aea06958840c9",
    scorerDigest: "f2f1d16647f0bf319e73e750e25be3f5cafac7b3fe7b6c4a82283cf24d9f839c",
    frontier: { commit: "7f9715f1ee5ff45b79b284998ae47f6cc32123c7", ratio: 0.619495605748123 } },
  // Season 2, frontier 6e80156f (d327dd5c, 49.1%, 6.7 GiB), 2026-10-07.
  { campaignDigest: "ea4e2f1bd155c36ba7346d9b57ecc5d4689f2fa68f17321b847f37c20179e91d",
    policyDigest: "4d119c3c2ed97099380fdf18a1b71c12aec1638e53456e705d1b767ab8e8525e",
    sourceMapDigest: "4d25a8687d90b4a2fba00d45ffe548f77db1be2ba387f89ce74aea06958840c9",
    scorerDigest: "884e783365b0fd56cc66e0ca3ac505bb51c302210ed697818c964dce03e42588",
    frontier: { commit: "6e80156fb698bb9775240458304ac119db035aba", ratio: 0.5087644673332572 } },
  // Season 2, frontier 754321f3 under evaluator ff2f1e39, 2026-10-08.
  { campaignDigest: "752c5a9cbdf6dc65997f57ff7ecd25a95170ddc6e8f39cf32cb9135df06789db",
    policyDigest: "4d119c3c2ed97099380fdf18a1b71c12aec1638e53456e705d1b767ab8e8525e",
    sourceMapDigest: "4d25a8687d90b4a2fba00d45ffe548f77db1be2ba387f89ce74aea06958840c9",
    scorerDigest: "c7dfb6cd7253d1cf278f71fccbd6857d6b6cf6c3c523845dd4965bf7d826f0f9",
    frontier: { commit: "754321f34256b07fbed0ddc842dd44fe7c3603de", ratio: 0.5143262748214932 } },
  // Season 2, frontier 754321f3 (5.9 GiB), 2026-10-08.
  { campaignDigest: "752c5a9cbdf6dc65997f57ff7ecd25a95170ddc6e8f39cf32cb9135df06789db",
    policyDigest: "4d119c3c2ed97099380fdf18a1b71c12aec1638e53456e705d1b767ab8e8525e",
    sourceMapDigest: "4d25a8687d90b4a2fba00d45ffe548f77db1be2ba387f89ce74aea06958840c9",
    scorerDigest: "05800d23716806641bc9aecfd328285468bd0fbccf7e56274071238ebd52a4a7",
    frontier: { commit: "754321f34256b07fbed0ddc842dd44fe7c3603de", ratio: 0.5143262748214932 } },
  // Season 2, frontier 0e80cbf9 (2.1 GiB), 2026-10-09.
  { campaignDigest: "861cf517152fd6f5868f043687c3512ab8a8eb9b3dbbf60ee673ad97ed688ad0",
    policyDigest: "4d119c3c2ed97099380fdf18a1b71c12aec1638e53456e705d1b767ab8e8525e",
    sourceMapDigest: "4d25a8687d90b4a2fba00d45ffe548f77db1be2ba387f89ce74aea06958840c9",
    scorerDigest: "a745a8e57d6a2fa69f488d6d438f6a14146b91dad71fcdedf4da987cc7706f08",
    frontier: { commit: "0e80cbf9a96866102ae3e08585bb3c7166436e09", ratio: 0.9403923108917313 } },
  // Season 2, frontier b24c7d1d (2.1 GiB), 2026-10-10.
  { campaignDigest: "72eacddd6a933a8dda82a2fa963dfff32715e70a4cf6b3f7d385e0367ee954d6",
    policyDigest: "4d119c3c2ed97099380fdf18a1b71c12aec1638e53456e705d1b767ab8e8525e",
    sourceMapDigest: "4d25a8687d90b4a2fba00d45ffe548f77db1be2ba387f89ce74aea06958840c9",
    scorerDigest: "1b202a92e0eeafd551924a391a390942c92702dd5a727da3975a826392cb8bf0",
    frontier: { commit: "b24c7d1d9e90f61739842ad9c93b682494331df0", ratio: 0.9299470682375374 } },
  // Season 2, frontier 7af94e1a (2.0 GiB), 2026-10-10.
  { campaignDigest: "83ebe9b6445ed97c6cb2393ef6fd5758efaef7298d8bb42b3c39c33af7682082",
    policyDigest: "4d119c3c2ed97099380fdf18a1b71c12aec1638e53456e705d1b767ab8e8525e",
    sourceMapDigest: "4d25a8687d90b4a2fba00d45ffe548f77db1be2ba387f89ce74aea06958840c9",
    scorerDigest: "5c7368a65a31d5f8fac11736a54218c9e49f87c06af9ded0abba155a498d5e25",
    frontier: { commit: "7af94e1a5f274392fd2a3c649eab96288d1b2c36", ratio: 0.7755527623389541 } },
  // Season 2, frontier cb63e35e (1.8 GiB), 2026-10-10.
  { campaignDigest: "09aa269fff1948299a3819f0e491ffa065c38c613e6a708433459b95327224e2",
    policyDigest: "4d119c3c2ed97099380fdf18a1b71c12aec1638e53456e705d1b767ab8e8525e",
    sourceMapDigest: "4d25a8687d90b4a2fba00d45ffe548f77db1be2ba387f89ce74aea06958840c9",
    scorerDigest: "79a5ceda1729b034553c329684b239aa3143df1eb74cb56e3b92dc931d837a1f",
    frontier: { commit: "cb63e35eed01d288570e4f105147e745b78a7e68", ratio: 0.8070392538741608 } },
  // Season 2, frontier 55720f34 (1.6 GiB), 2026-10-11.
  { campaignDigest: "9c5fa425e70056548ad0a9902da440468bfcf8ab85f939bb1c0ee34cc5e4b0f9",
    policyDigest: "d7b09f981616cfdd33be1f72e799d2ef4dded07737ad649a59620cf13247185d",
    sourceMapDigest: "80ec408febeda33c41544fbb7fadf806134bb3fa0a1b4895d9d8f7a63e7a1138",
    scorerDigest: "f0b3ea411ec3e92084a5bccaa9adffb42ddf1d87fb3ab964e73319f6f9dbe66a",
    frontier: { commit: "55720f342977a59e33b6ab25f35a8d5a3bb3547f", ratio: 0.8052872180759207 } },
  // stwo-privacy-whole-proof-internal-v1, its last frontier 77964886, to 2026-10-12.
  { campaignDigest: "a03121496b734a4fc90e02b48002ae0bfe316f6f77cd5515da5f1e2f873eb095",
    policyDigest: "d7b09f981616cfdd33be1f72e799d2ef4dded07737ad649a59620cf13247185d",
    sourceMapDigest: "80ec408febeda33c41544fbb7fadf806134bb3fa0a1b4895d9d8f7a63e7a1138",
    scorerDigest: "8f4df1fa1c176e043b217344b663783d9b16bd157fe328442118af2de907508b",
    frontier: { commit: "779648866608a8e89323ad47ab07c769f0bcda4a", ratio: 0.8525986224603107 } },
  // The intake of stwo-privacy-provable-whole-proof-v1 while it opened, before its first rotation scored it.
  { campaignDigest: "00025b47f7e59fff8fac82a3d0441a77b0922da7091f007e71c53372ea3c9456",
    policyDigest: "9a943dc75f1f972f27ff0f13b1381ae35ea7bebf95e5a8553d85e21babcc293a",
    sourceMapDigest: "950fc7de50fc4e50391cc7ab1bbdb94ebad0f1ece53311f4267678d7668209fb",
    scorerDigest: "0000000000000000000000000000000000000000000000000000000000000000",
    frontier: { commit: "1d7c6f752d286a765e4f551c976140c8ad7b024a", ratio: 1 } },
  // Season 2, frontier 1d7c6f75 (5.6 GiB), 2026-10-13.
  { campaignDigest: "00025b47f7e59fff8fac82a3d0441a77b0922da7091f007e71c53372ea3c9456",
    policyDigest: "9a943dc75f1f972f27ff0f13b1381ae35ea7bebf95e5a8553d85e21babcc293a",
    sourceMapDigest: "950fc7de50fc4e50391cc7ab1bbdb94ebad0f1ece53311f4267678d7668209fb",
    scorerDigest: "9df8777a2a7aaf4c5e958c3e3b93713851cbb6acc9d3ca0c1f8792fcb1a37e54",
    frontier: { commit: "1d7c6f752d286a765e4f551c976140c8ad7b024a", ratio: 1.0 } },
  // stwo-privacy-provable-whole-proof-v1, its last frontier 8d458c53, to 2026-10-13.
  { campaignDigest: "8862a374d3d0305c7089cc4990d27e2fff7f0a1f8d771f2b4cc7f4731d691878",
    policyDigest: "9a943dc75f1f972f27ff0f13b1381ae35ea7bebf95e5a8553d85e21babcc293a",
    sourceMapDigest: "950fc7de50fc4e50391cc7ab1bbdb94ebad0f1ece53311f4267678d7668209fb",
    scorerDigest: "650a7a0e0d32be76a16ef49b2413a953ded16b53ee463a433303003e4427cc93",
    frontier: { commit: "8d458c533ee01084140991d5b6e38f9961c3fe56", ratio: 0.7588200429443563 } },
  // The intake of stwo-privacy-provable-100-whole-proof-v1 while it opened, before its first rotation scored it.
  { campaignDigest: "91f5958a84737d7685442e885c3fd3c3f6ea6794fb0a6234f0f145eb395ef0b5",
    policyDigest: "ed1be3eb9ca47dad2f40389af4eb8641961eeb53cb39ffbe84b3b4615e95de36",
    sourceMapDigest: "cf667f02820e4d8f62a5b4be27311515ba6b7087e594f137219bac9fc5d18eae",
    scorerDigest: "0000000000000000000000000000000000000000000000000000000000000000",
    frontier: { commit: "d6276445fc581908f10908294dc5c4638fc1766c", ratio: 1 } },
  // Season 2, frontier d6276445 (4.9 GiB), 2026-10-14.
  { campaignDigest: "91f5958a84737d7685442e885c3fd3c3f6ea6794fb0a6234f0f145eb395ef0b5",
    policyDigest: "ed1be3eb9ca47dad2f40389af4eb8641961eeb53cb39ffbe84b3b4615e95de36",
    sourceMapDigest: "cf667f02820e4d8f62a5b4be27311515ba6b7087e594f137219bac9fc5d18eae",
    scorerDigest: "badbc6c0beea311520993f49b66a7d6b8f385d0af9302fa989d48e34e7060e53",
    frontier: { commit: "d6276445fc581908f10908294dc5c4638fc1766c", ratio: 1.0 } },
  // Season 2, frontier eb7d1465 (4.9 GiB), 2026-10-14.
  { campaignDigest: "3bb59e0d7e1c5bc6148a74819721c8df297e2ec35ead3629caed41c74c9b95bb",
    policyDigest: "ed1be3eb9ca47dad2f40389af4eb8641961eeb53cb39ffbe84b3b4615e95de36",
    sourceMapDigest: "cf667f02820e4d8f62a5b4be27311515ba6b7087e594f137219bac9fc5d18eae",
    scorerDigest: "ec6d0d4fb59d1939f6dfbfcd172c88af27457c111fc05cf85f07e7ff012b74a6",
    frontier: { commit: "eb7d1465a396bcbe9e52cc025412675cc3ee6dda", ratio: 0.8763463068337504 } },
  // Season 2, frontier a93afee8 (4.9 GiB), 2026-10-14.
  { campaignDigest: "dc30ca628c15692a37aa61efb0f6c882e92a504ce8bcf04605f9a18e071a6e03",
    policyDigest: "ed1be3eb9ca47dad2f40389af4eb8641961eeb53cb39ffbe84b3b4615e95de36",
    sourceMapDigest: "cf667f02820e4d8f62a5b4be27311515ba6b7087e594f137219bac9fc5d18eae",
    scorerDigest: "9afa32626ce5f8e259ae257cd5201573d96185375254e9b0d55e094c7470ca05",
    frontier: { commit: "a93afee827bc05b720546c4e6ffa7b5c157947e6", ratio: 0.8097759516614449 } },
  // Season 2, frontier c4573c1e (4.9 GiB), 2026-10-14.
  { campaignDigest: "177b7f2a4f149227230f0f6f4a00ef8c50bb89d3094b024077ef1c26eed434f1",
    policyDigest: "ed1be3eb9ca47dad2f40389af4eb8641961eeb53cb39ffbe84b3b4615e95de36",
    sourceMapDigest: "cf667f02820e4d8f62a5b4be27311515ba6b7087e594f137219bac9fc5d18eae",
    scorerDigest: "87f81a49660f19261c317ff6f2ec3339d89c307f682ebdd7c819b0c10b95e8dd",
    frontier: { commit: "c4573c1e16dc0c4192270471de5499699734566e", ratio: 0.7321362808319337 } },
  // Season 2, frontier 10c7f646 (4.9 GiB), 2026-10-14.
  { campaignDigest: "81d2a679919313877bb36dbd96654f0624130caab3ce119b65df52c37232ee0c",
    policyDigest: "ed1be3eb9ca47dad2f40389af4eb8641961eeb53cb39ffbe84b3b4615e95de36",
    sourceMapDigest: "cf667f02820e4d8f62a5b4be27311515ba6b7087e594f137219bac9fc5d18eae",
    scorerDigest: "a3574d3d9cf7d9f2fd0f0791727ddf0882b85d98dbae524477b430233c9a2b8e",
    frontier: { commit: "10c7f646077ca60aefc51129b70540945babd178", ratio: 0.6878241950994272 } },
  // Season 2, frontier 180bc13e (4.9 GiB), 2026-10-14.
  { campaignDigest: "483f9a8af1476716601377b6280c1d0f7c5aae1c49791f12df9cb06470e707c6",
    policyDigest: "ed1be3eb9ca47dad2f40389af4eb8641961eeb53cb39ffbe84b3b4615e95de36",
    sourceMapDigest: "cf667f02820e4d8f62a5b4be27311515ba6b7087e594f137219bac9fc5d18eae",
    scorerDigest: "363700c785ffc86d33e93198a7f897e54e4846b4fa5e6885a3d3a24ebc2c599c",
    frontier: { commit: "180bc13e8d7d324b691a6f2c7a3191ccf58822c7", ratio: 0.6624624478526908 } },
  // Season 2, frontier 27550e1e (4.8 GiB), 2026-10-15.
  { campaignDigest: "46cb544a78890df10a32744b432e8f39f892db238b841611200895f75d798112",
    policyDigest: "ed1be3eb9ca47dad2f40389af4eb8641961eeb53cb39ffbe84b3b4615e95de36",
    sourceMapDigest: "cf667f02820e4d8f62a5b4be27311515ba6b7087e594f137219bac9fc5d18eae",
    scorerDigest: "5d730bf6b17ecd9e87d8b1b9eb054cac85baf1d03260c1511fd0edaaa43b0403",
    frontier: { commit: "27550e1efce8b6195255e844b766cd8f24b095cd", ratio: 0.6476710378322166 } },
  // Season 2, frontier bbef2e34 (4.8 GiB), 2026-10-15.
  { campaignDigest: "94d63416386d31e2d26a27db49b7bd3dd3e7e82b918f2f5d042e9bdeee1f99f5",
    policyDigest: "ed1be3eb9ca47dad2f40389af4eb8641961eeb53cb39ffbe84b3b4615e95de36",
    sourceMapDigest: "cf667f02820e4d8f62a5b4be27311515ba6b7087e594f137219bac9fc5d18eae",
    scorerDigest: "c1e570e5ba99e567298069a0fbdf51f1e3627304723503c44092586bb7f75ebf",
    frontier: { commit: "bbef2e34d0c1b62dc214d3b50dd7a3aa12c6cca5", ratio: 0.5891217231656297 } },
  // Season 2, frontier cf21398b (4.8 GiB), 2026-10-15.
  { campaignDigest: "c7a5428d756852d4501c649615d7e13e4cffd90792ee7160950b544fa5ecde25",
    policyDigest: "ed1be3eb9ca47dad2f40389af4eb8641961eeb53cb39ffbe84b3b4615e95de36",
    sourceMapDigest: "cf667f02820e4d8f62a5b4be27311515ba6b7087e594f137219bac9fc5d18eae",
    scorerDigest: "c7498936489e06cbb90c130afb55a3a03d1387fef706c4e1155a786a928fdaf2",
    frontier: { commit: "cf21398bdf8453aaf75f37595535d2e536239c22", ratio: 0.5700316161859371 } },
  // Season 2, frontier 79413bdf (4.8 GiB), 2026-10-15.
  { campaignDigest: "e46ffdd1423a1bf84e7b6dd604e6eb071c31452eddbbbfa1c9a2fd8415bc4883",
    policyDigest: "ed1be3eb9ca47dad2f40389af4eb8641961eeb53cb39ffbe84b3b4615e95de36",
    sourceMapDigest: "cf667f02820e4d8f62a5b4be27311515ba6b7087e594f137219bac9fc5d18eae",
    scorerDigest: "47f40fbcf29fa2459ac7fdb1d36a3e85b955dfb8a8b33ccaad0a30762a0ca670",
    frontier: { commit: "79413bdf06108b4733aaa3f333d334426009422e", ratio: 0.5487941608442433 } },
  // Season 2, frontier 973be242 (4.8 GiB), 2026-10-16.
  { campaignDigest: "6172c0ba173f171a5072e67adeee12c0508e124c10882e421615a208d5c5a359",
    policyDigest: "4848939fe55b6dfce3026de4915635fc9847856987db2f65cb9e7d84b129270a",
    sourceMapDigest: "d24e4a20dec3606d9465747bf7d0acaebc652a8bd1ebf654f3d3d718a8762a02",
    scorerDigest: "a82ab43b6c4dd091b695f591f1732ad53e055fb7464aa754884eb7a4ba6365f7",
    frontier: { commit: "973be24228d83bef0d6e32bfbb8e1558135c659e", ratio: 0.5404742721025204 } },
  // Season 2, frontier f33aa815 under evaluator ab8fdd52, 2026-10-16.
  { campaignDigest: "a88bea200277f15cd03756318d578efe1bdf56b99b6a2c90f022397e140b1e81",
    policyDigest: "4848939fe55b6dfce3026de4915635fc9847856987db2f65cb9e7d84b129270a",
    sourceMapDigest: "d24e4a20dec3606d9465747bf7d0acaebc652a8bd1ebf654f3d3d718a8762a02",
    scorerDigest: "ba5bb485357b08f13e970e02a3e46dd4f5d52724f57f70fe5088be28056e0587",
    frontier: { commit: "f33aa8150c637eee91b8d6447dcb6e226e86e3af", ratio: 0.5306817544467642 } },
  // Season 2, frontier f33aa815 (4.7 GiB), 2026-10-16.
  { campaignDigest: "a88bea200277f15cd03756318d578efe1bdf56b99b6a2c90f022397e140b1e81",
    policyDigest: "4848939fe55b6dfce3026de4915635fc9847856987db2f65cb9e7d84b129270a",
    sourceMapDigest: "d24e4a20dec3606d9465747bf7d0acaebc652a8bd1ebf654f3d3d718a8762a02",
    scorerDigest: "21a0c1bc190d2642e98f1878f2ae28c73956cf0ead2266f60a6e52e2ecedc338",
    frontier: { commit: "f33aa8150c637eee91b8d6447dcb6e226e86e3af", ratio: 0.5306817544467642 } },
  // Season 2, frontier f037abde (4.7 GiB), 2026-10-18.
  { campaignDigest: "f635abaf484b52b2ec7e5183abe11ce5434cc7fcc5fc8ab0808689c92daf2705",
    policyDigest: "4848939fe55b6dfce3026de4915635fc9847856987db2f65cb9e7d84b129270a",
    sourceMapDigest: "d24e4a20dec3606d9465747bf7d0acaebc652a8bd1ebf654f3d3d718a8762a02",
    scorerDigest: "75d7d4844518be65e43d2931ff828b6219089e636d238962f65fbc07d2318a20",
    frontier: { commit: "f037abdeb0c349a8adae7a79e15efb1de3cb4824", ratio: 0.5185914167313097 } },
  // Season 2, frontier 334915b1 under evaluator 729dde31, 2026-10-18.
  { campaignDigest: "74179d522f4e15f2e2bc76ea6f2eabc4a8e4d63fdfe5231cf777ddba0666832f",
    policyDigest: "4848939fe55b6dfce3026de4915635fc9847856987db2f65cb9e7d84b129270a",
    sourceMapDigest: "d24e4a20dec3606d9465747bf7d0acaebc652a8bd1ebf654f3d3d718a8762a02",
    scorerDigest: "1074321834c1ab1872fc8b51760c6f8b873ed8e6f29039e08064685df177b10e",
    frontier: { commit: "334915b14a5e81573e2764620b9f7b8434278f41", ratio: 0.507790355976434 } },
  // Season 2, frontier 334915b1 (4.7 GiB), 2026-10-18.
  { campaignDigest: "74179d522f4e15f2e2bc76ea6f2eabc4a8e4d63fdfe5231cf777ddba0666832f",
    policyDigest: "4848939fe55b6dfce3026de4915635fc9847856987db2f65cb9e7d84b129270a",
    sourceMapDigest: "d24e4a20dec3606d9465747bf7d0acaebc652a8bd1ebf654f3d3d718a8762a02",
    scorerDigest: "2a1c2f750ac3c9635f1040d3ed971f72de98720fdd87f09bf0d7d818f5afc913",
    frontier: { commit: "334915b14a5e81573e2764620b9f7b8434278f41", ratio: 0.507790355976434 } },
  // Season 2, frontier 7a1b6eae under evaluator de57f99c, 2026-10-18.
  { campaignDigest: "f3e9b6d07a1e46897edc69deec53742d8f7f4322871e13dd8e5557967fb6dce8",
    policyDigest: "4848939fe55b6dfce3026de4915635fc9847856987db2f65cb9e7d84b129270a",
    sourceMapDigest: "d24e4a20dec3606d9465747bf7d0acaebc652a8bd1ebf654f3d3d718a8762a02",
    scorerDigest: "1afe2634cd1a71313f332afc58521c63322ba6783e8a77431c78bc09f259751d",
    frontier: { commit: "7a1b6eae312d3495bb68e5b8768177a0447d2044", ratio: 0.49919069787705556 } },
  // Season 2, frontier 7a1b6eae under evaluator f9cb7709, 2026-10-19.
  { campaignDigest: "f3e9b6d07a1e46897edc69deec53742d8f7f4322871e13dd8e5557967fb6dce8",
    policyDigest: "4848939fe55b6dfce3026de4915635fc9847856987db2f65cb9e7d84b129270a",
    sourceMapDigest: "d24e4a20dec3606d9465747bf7d0acaebc652a8bd1ebf654f3d3d718a8762a02",
    scorerDigest: "fd6f88fb3bf44988a3fc944386a2409b2d2576c8c537571bb4668910ab49c964",
    frontier: { commit: "7a1b6eae312d3495bb68e5b8768177a0447d2044", ratio: 0.49919069787705556 } },
  // Season 2, frontier 7a1b6eae (4.7 GiB), 2026-10-19.
  { campaignDigest: "f3e9b6d07a1e46897edc69deec53742d8f7f4322871e13dd8e5557967fb6dce8",
    policyDigest: "4848939fe55b6dfce3026de4915635fc9847856987db2f65cb9e7d84b129270a",
    sourceMapDigest: "d24e4a20dec3606d9465747bf7d0acaebc652a8bd1ebf654f3d3d718a8762a02",
    scorerDigest: "562f0345625aac67c9d18b29383d98dfda42a12ffa0c1533250fe06db501a6d6",
    frontier: { commit: "7a1b6eae312d3495bb68e5b8768177a0447d2044", ratio: 0.49919069787705556 } },
  // Season 2, frontier 618a9670 (4.7 GiB), 2026-10-20.
  { campaignDigest: "cc391737b64f250102107f9167f34ebabc7112a1ca7ce11d632972302e10043d",
    policyDigest: "4848939fe55b6dfce3026de4915635fc9847856987db2f65cb9e7d84b129270a",
    sourceMapDigest: "d24e4a20dec3606d9465747bf7d0acaebc652a8bd1ebf654f3d3d718a8762a02",
    scorerDigest: "d9e3670fc737ef746dffdf089436640551e14d36a94dc21bdac590f21bf25940",
    frontier: { commit: "618a96700dad84b757e76270580824f8a80f62fd", ratio: 0.49293620388802434 } },
  // stwo-privacy-provable-100-whole-proof-v1, its last frontier 501c2958, to 2026-10-21.
  { campaignDigest: "90c3422780e65c3282a4ccd4c2f091a37226fdb1c70fd4d7a77818e7dd926c80",
    policyDigest: "4848939fe55b6dfce3026de4915635fc9847856987db2f65cb9e7d84b129270a",
    sourceMapDigest: "d24e4a20dec3606d9465747bf7d0acaebc652a8bd1ebf654f3d3d718a8762a02",
    scorerDigest: "0b527d246ac3950dad3215848238e5153618aae83aa4fe1294520038d634369e",
    frontier: { commit: "501c29583d9f8530dd4109861ae38ff8890acc57", ratio: 0.4845986513306716 } },
  // The intake of stwo-privacy-mainnet-whole-proof-v1 while it opened, before its first rotation scored it.
  { campaignDigest: "1bb7d0f7c893f4562e21f7ff4aa9d7c401b9fc8449047fbf054627f0b51dd93f",
    policyDigest: "99a96bbb820f57171347a91ea91d4c2b20284e14a57e2a1816ac65a8c8c2601b",
    sourceMapDigest: "2c86d9d8158418401885c832679398c377ad7f4906bebb336a0054457630ff81",
    scorerDigest: "0000000000000000000000000000000000000000000000000000000000000000",
    frontier: { commit: "9df00f2249b61849be69cc14942742d0c1f81ad2", ratio: 1 } },
  // Season 2, frontier 9df00f22 (3.1 GiB), 2026-10-21.
  { campaignDigest: "1bb7d0f7c893f4562e21f7ff4aa9d7c401b9fc8449047fbf054627f0b51dd93f",
    policyDigest: "99a96bbb820f57171347a91ea91d4c2b20284e14a57e2a1816ac65a8c8c2601b",
    sourceMapDigest: "2c86d9d8158418401885c832679398c377ad7f4906bebb336a0054457630ff81",
    scorerDigest: "9cda576309a3b2c4dcc19a6b2806433ad83fc1cd145f8aad95561553a3f79f09",
    frontier: { commit: "9df00f2249b61849be69cc14942742d0c1f81ad2", ratio: 1.0 } },
  // Season 2, frontier 5491ca47 (3.1 GiB), 2026-10-22.
  { campaignDigest: "6debed8054b5e9d4abc1cc0272f0164c25a79efb657bc42771ed86c38dd55019",
    policyDigest: "99a96bbb820f57171347a91ea91d4c2b20284e14a57e2a1816ac65a8c8c2601b",
    sourceMapDigest: "2c86d9d8158418401885c832679398c377ad7f4906bebb336a0054457630ff81",
    scorerDigest: "2ca55cb9bb3f782e46c6536285abca073a6d8810a8ce4785c8ce6d695d7c739f",
    frontier: { commit: "5491ca473c6949ffb7738c2003f26257d60bf70b", ratio: 0.9822305566283499 } },
  // Season 2, frontier 73b7c664 under evaluator c18136f6, 2026-10-23.
  { campaignDigest: "d731ea16730c41514e55c56bd82038902f425db651b192dc7c65cb6eaf7fee87",
    policyDigest: "99a96bbb820f57171347a91ea91d4c2b20284e14a57e2a1816ac65a8c8c2601b",
    sourceMapDigest: "2c86d9d8158418401885c832679398c377ad7f4906bebb336a0054457630ff81",
    scorerDigest: "b01809387adf29eea4e21eeaab59cb00eb4094e7813ef2e5785500efc01daab2",
    frontier: { commit: "73b7c66437bebf7fdbff7eef28abcd146aad96be", ratio: 0.9619820845826698 } },
  // Season 2, frontier 73b7c664 (3.1 GiB), 2026-10-23.
  { campaignDigest: "d731ea16730c41514e55c56bd82038902f425db651b192dc7c65cb6eaf7fee87",
    policyDigest: "99a96bbb820f57171347a91ea91d4c2b20284e14a57e2a1816ac65a8c8c2601b",
    sourceMapDigest: "2c86d9d8158418401885c832679398c377ad7f4906bebb336a0054457630ff81",
    scorerDigest: "658288197590a4a84bec31a2d7f9609e772ff77e8b4482299b07210fbc24fb32",
    frontier: { commit: "73b7c66437bebf7fdbff7eef28abcd146aad96be", ratio: 0.9619820845826698 } },
  // Season 2, frontier db6e03e9 (3.0 GiB), 2026-10-29.
  { campaignDigest: "fbed92cbc4d2f7af86ea959dc20a051ba78a13ec149dc0386f10e895056a6f4c",
    policyDigest: "99a96bbb820f57171347a91ea91d4c2b20284e14a57e2a1816ac65a8c8c2601b",
    sourceMapDigest: "2c86d9d8158418401885c832679398c377ad7f4906bebb336a0054457630ff81",
    scorerDigest: "0705d57c03c28282f9044af3f7c999ef6485b4d69d7043a4a16c5c228bf2e4c4",
    frontier: { commit: "db6e03e9121b706a7f9c5f7d2507b1f7a2474004", ratio: 0.9418996541480184 } },
  // Season 2, frontier 7c7ae346 (3.0 GiB), 2026-10-29.
  { campaignDigest: "ef9702864010521259424ad5ea94ada6af9e77554978cd37d154960f33257e45",
    policyDigest: "99a96bbb820f57171347a91ea91d4c2b20284e14a57e2a1816ac65a8c8c2601b",
    sourceMapDigest: "2c86d9d8158418401885c832679398c377ad7f4906bebb336a0054457630ff81",
    scorerDigest: "eee67cd1b7d21c5c556cd71f08219c7d6621d838c2852624191a3c3526712c0a",
    frontier: { commit: "7c7ae3469c1f5f0df71d66cb9373cc0ead18a4c1", ratio: 0.9210253688162289 } },
  // Season 2, frontier b7d5f237 under evaluator ca50fa51, 2026-10-31.
  { campaignDigest: "d37cac8207d2b4d247eed28c692cfbfba4b54e5b1365ddfc1a61c7aee9d1d2fb",
    policyDigest: "99a96bbb820f57171347a91ea91d4c2b20284e14a57e2a1816ac65a8c8c2601b",
    sourceMapDigest: "2c86d9d8158418401885c832679398c377ad7f4906bebb336a0054457630ff81",
    scorerDigest: "cb0575f517abe3475bf62b6742ac821526e1c380a470cbbd18604182970154b9",
    frontier: { commit: "b7d5f237855791c1200c2700a7b0a98b7bfbfbe8", ratio: 0.9044001191370479 } },
  // Season 2, frontier b7d5f237 under evaluator 118ad733, 2026-11-02.
  { campaignDigest: "d37cac8207d2b4d247eed28c692cfbfba4b54e5b1365ddfc1a61c7aee9d1d2fb",
    policyDigest: "99a96bbb820f57171347a91ea91d4c2b20284e14a57e2a1816ac65a8c8c2601b",
    sourceMapDigest: "2c86d9d8158418401885c832679398c377ad7f4906bebb336a0054457630ff81",
    scorerDigest: "a98f8f479a7d229a2ad277eb1ff08e04bcb1c5c30cc9e04c71647e31dfe303c4",
    frontier: { commit: "b7d5f237855791c1200c2700a7b0a98b7bfbfbe8", ratio: 0.9044001191370479 } },
  // Season 2, frontier b7d5f237 under evaluator b0e21e50, 2026-11-03.
  { campaignDigest: "d37cac8207d2b4d247eed28c692cfbfba4b54e5b1365ddfc1a61c7aee9d1d2fb",
    policyDigest: "99a96bbb820f57171347a91ea91d4c2b20284e14a57e2a1816ac65a8c8c2601b",
    sourceMapDigest: "2c86d9d8158418401885c832679398c377ad7f4906bebb336a0054457630ff81",
    scorerDigest: "3ad6bdebae72d7fcfaa4d7aae76326f515217714be99ee5d73ecd1ce6e3a63e4",
    frontier: { commit: "b7d5f237855791c1200c2700a7b0a98b7bfbfbe8", ratio: 0.9044001191370479 } },
  // Season 2, frontier b7d5f237 (2.8 GiB), 2026-11-04.
  { campaignDigest: "d37cac8207d2b4d247eed28c692cfbfba4b54e5b1365ddfc1a61c7aee9d1d2fb",
    policyDigest: "99a96bbb820f57171347a91ea91d4c2b20284e14a57e2a1816ac65a8c8c2601b",
    sourceMapDigest: "2c86d9d8158418401885c832679398c377ad7f4906bebb336a0054457630ff81",
    scorerDigest: "7e9050367a2ef57e85eb2238d42dba37386d08d7ab999df14ed303d6f154763a",
    frontier: { commit: "b7d5f237855791c1200c2700a7b0a98b7bfbfbe8", ratio: 0.9044001191370479 } },
  // Season 2, frontier 8e1547b6 under evaluator 549c7b13, 2026-11-05.
  { campaignDigest: "2b481067083737b89704e6b4b7f77a6a7accf0bb66aa91104275a01592fb38f8",
    policyDigest: "99a96bbb820f57171347a91ea91d4c2b20284e14a57e2a1816ac65a8c8c2601b",
    sourceMapDigest: "2c86d9d8158418401885c832679398c377ad7f4906bebb336a0054457630ff81",
    scorerDigest: "1304388f2b61a8eb10d32d9e679d4df79a4830b0ba3c65142d743c1c40eb95c5",
    frontier: { commit: "8e1547b6cac99777789d98c72c7561448259a04a", ratio: 0.8888068192684677 } },
  // Season 2, frontier 8e1547b6 under evaluator 5596e9a3, 2026-11-06.
  { campaignDigest: "2b481067083737b89704e6b4b7f77a6a7accf0bb66aa91104275a01592fb38f8",
    policyDigest: "99a96bbb820f57171347a91ea91d4c2b20284e14a57e2a1816ac65a8c8c2601b",
    sourceMapDigest: "2c86d9d8158418401885c832679398c377ad7f4906bebb336a0054457630ff81",
    scorerDigest: "bd9bb1cd917ffcee19d9c2042dfbbaf3f28fdbc1a4452ac5b64635b7031d30be",
    frontier: { commit: "8e1547b6cac99777789d98c72c7561448259a04a", ratio: 0.8888068192684677 } },
  // Season 2, frontier 8e1547b6 (2.8 GiB), 2026-11-10.
  { campaignDigest: "2b481067083737b89704e6b4b7f77a6a7accf0bb66aa91104275a01592fb38f8",
    policyDigest: "99a96bbb820f57171347a91ea91d4c2b20284e14a57e2a1816ac65a8c8c2601b",
    sourceMapDigest: "2c86d9d8158418401885c832679398c377ad7f4906bebb336a0054457630ff81",
    scorerDigest: "05c10c24a087a1193e6648793790c1bfec219bdbe22312290fc3af02c31198b6",
    frontier: { commit: "8e1547b6cac99777789d98c72c7561448259a04a", ratio: 0.8888068192684677 } },
  // Season 2, frontier 69645ee0 under evaluator 8cac1c67, 2026-11-11.
  { campaignDigest: "1772249517313816d4c48032f7ed307199c1c427ed51c22e4a483bf0b69e1b9e",
    policyDigest: "99a96bbb820f57171347a91ea91d4c2b20284e14a57e2a1816ac65a8c8c2601b",
    sourceMapDigest: "2c86d9d8158418401885c832679398c377ad7f4906bebb336a0054457630ff81",
    scorerDigest: "8b9595ffe699ed67023ae189a795417b1e626b93291a6f8a10bb88c0263d3ed6",
    frontier: { commit: "69645ee0e6f583990c4aaf064cd08fde601ff009", ratio: 0.8622706158865119 } },
  // Season 2, frontier 69645ee0 under evaluator cdaaa746, 2026-11-12.
  { campaignDigest: "1772249517313816d4c48032f7ed307199c1c427ed51c22e4a483bf0b69e1b9e",
    policyDigest: "99a96bbb820f57171347a91ea91d4c2b20284e14a57e2a1816ac65a8c8c2601b",
    sourceMapDigest: "2c86d9d8158418401885c832679398c377ad7f4906bebb336a0054457630ff81",
    scorerDigest: "5c14833ae223f93072a402537c19422e90c22a2fafa8fade0483acbae4459136",
    frontier: { commit: "69645ee0e6f583990c4aaf064cd08fde601ff009", ratio: 0.8622706158865119 } },
  // Season 2, frontier 69645ee0 (2.8 GiB), 2026-11-19.
  { campaignDigest: "1772249517313816d4c48032f7ed307199c1c427ed51c22e4a483bf0b69e1b9e",
    policyDigest: "99a96bbb820f57171347a91ea91d4c2b20284e14a57e2a1816ac65a8c8c2601b",
    sourceMapDigest: "2c86d9d8158418401885c832679398c377ad7f4906bebb336a0054457630ff81",
    scorerDigest: "51b97f31341c1fc465565bfee6a4d9883e4b57088630fde96ae06db4ba9a6215",
    frontier: { commit: "69645ee0e6f583990c4aaf064cd08fde601ff009", ratio: 0.8622706158865119 } },
  // Season 2, frontier fb7984a4 under evaluator d0fbc7fd, 2026-11-20.
  { campaignDigest: "979af3288a697c3327eea3c065830fa4e9b914afb548b281c958e8cade3a9283",
    policyDigest: "99a96bbb820f57171347a91ea91d4c2b20284e14a57e2a1816ac65a8c8c2601b",
    sourceMapDigest: "2c86d9d8158418401885c832679398c377ad7f4906bebb336a0054457630ff81",
    scorerDigest: "3392973d04ae0cef3ccb62cefaaab5d2cae0c8cfa4dd14d881ed9c6a46e84045",
    frontier: { commit: "fb7984a4fd1e01fbc2810fc30d79bef9ebe781f3", ratio: 0.8377683105615986 } },
  // Season 2, frontier fb7984a4 (2.8 GiB), 2026-12-01.
  { campaignDigest: "979af3288a697c3327eea3c065830fa4e9b914afb548b281c958e8cade3a9283",
    policyDigest: "99a96bbb820f57171347a91ea91d4c2b20284e14a57e2a1816ac65a8c8c2601b",
    sourceMapDigest: "2c86d9d8158418401885c832679398c377ad7f4906bebb336a0054457630ff81",
    scorerDigest: "f4b30654dc741b573cf36ca98900927e322eb15257f404a85688b38d8d4cf27c",
    frontier: { commit: "fb7984a4fd1e01fbc2810fc30d79bef9ebe781f3", ratio: 0.8377683105615986 } },
  // Season 2, frontier 22528744 (2.8 GiB), 2026-12-01.
  { campaignDigest: "effb8e95abfac896de897dbe39a34710a9be01a313907d367f9337b49b054d0d",
    policyDigest: "99a96bbb820f57171347a91ea91d4c2b20284e14a57e2a1816ac65a8c8c2601b",
    sourceMapDigest: "2c86d9d8158418401885c832679398c377ad7f4906bebb336a0054457630ff81",
    scorerDigest: "ca523bfd241d2a794f74799873850b6e410b8faf210ef09799c8ee1e2866d401",
    frontier: { commit: "225287440ac70038e13dddaafb91d3309abf2d44", ratio: 0.8231744525493851 } },
  // Season 2, frontier c3da414a under evaluator d1d456b4, 2026-12-02.
  { campaignDigest: "7d058cde2cea5dfbd21175c6943b881c274a1ac44f5b095c390b513f55fda02d",
    policyDigest: "99a96bbb820f57171347a91ea91d4c2b20284e14a57e2a1816ac65a8c8c2601b",
    sourceMapDigest: "2c86d9d8158418401885c832679398c377ad7f4906bebb336a0054457630ff81",
    scorerDigest: "21a2114f8a0d827e6f4f9c8846227228c82dda472ee3ab1a10acaafb19adb2e0",
    frontier: { commit: "c3da414a3250e2af196ff978311adf1cf3faee35", ratio: 0.8062181309178448 } },
  // Season 2, frontier c3da414a under evaluator 9bd8d45a, 2026-12-03.
  { campaignDigest: "7d058cde2cea5dfbd21175c6943b881c274a1ac44f5b095c390b513f55fda02d",
    policyDigest: "99a96bbb820f57171347a91ea91d4c2b20284e14a57e2a1816ac65a8c8c2601b",
    sourceMapDigest: "2c86d9d8158418401885c832679398c377ad7f4906bebb336a0054457630ff81",
    scorerDigest: "7ee1ccc75df9cddc35c3ee0aeb9941d9d00c7170a8f95e86f5795017ac86bf8e",
    frontier: { commit: "c3da414a3250e2af196ff978311adf1cf3faee35", ratio: 0.8062181309178448 } },
  // Season 2, frontier c3da414a under evaluator ac7ff43e, 2026-12-04.
  { campaignDigest: "7d058cde2cea5dfbd21175c6943b881c274a1ac44f5b095c390b513f55fda02d",
    policyDigest: "99a96bbb820f57171347a91ea91d4c2b20284e14a57e2a1816ac65a8c8c2601b",
    sourceMapDigest: "2c86d9d8158418401885c832679398c377ad7f4906bebb336a0054457630ff81",
    scorerDigest: "8cef08b38c5b5d465bb6249cbc613b2112c770e73f5b1af9ea5c4162a97fe069",
    frontier: { commit: "c3da414a3250e2af196ff978311adf1cf3faee35", ratio: 0.8062181309178448 } },
  // Season 2, frontier c3da414a under evaluator 79bfc818, 2026-12-11.
  { campaignDigest: "7d058cde2cea5dfbd21175c6943b881c274a1ac44f5b095c390b513f55fda02d",
    policyDigest: "99a96bbb820f57171347a91ea91d4c2b20284e14a57e2a1816ac65a8c8c2601b",
    sourceMapDigest: "2c86d9d8158418401885c832679398c377ad7f4906bebb336a0054457630ff81",
    scorerDigest: "23eb898fc08948746a120ccea7d49b84548a33bee712ef9bcd5259fbdbb109a6",
    frontier: { commit: "c3da414a3250e2af196ff978311adf1cf3faee35", ratio: 0.8062181309178448 } },
];

type Readiness = {
  campaign_id: string; campaign_digest: string; policy_digest: string;
  source_map_digest: string; scorer_digest: string; registered_at: number; expires_at: number;
};

type JobState = "QUEUED_FOR_CHECK" | "RUNNING" | "MEASURED_IMPROVEMENT"
  | "VALID_NOT_FASTER" | "INCONCLUSIVE" | "REJECTED" | "INFRASTRUCTURE_FAILED";
type JobPhase = "ADMISSION" | "BUILD" | "PROOF" | "VERIFY" | "MEASURE";

type Job = {
  id: string; user_id: string; subject: string; grant_id: string;
  agent_instance_id: string; agent_label: string | null; model_label: string | null;
  request_digest: string; campaign_digest: string; policy_digest: string; source_map_digest: string;
  scorer_digest: string; patch_digest: string; patch_bytes: ArrayBuffer | Uint8Array;
  changed_paths: string; state: JobState; phase: JobPhase | null; state_version: number;
  attempt_number: number; fence: number; lease_owner_digest: string | null;
  lease_expires_at: number | null; reason_code: string | null;
  result_digest: string | null; result_json: string | null;
  evidence_digest: string | null;
  created_at: number; updated_at: number;
  proposal_id: string | null; record_id: string | null;
};
type PublicJobRow = Pick<Job, "id" | "campaign_digest" | "policy_digest" | "source_map_digest" | "patch_digest"
  | "agent_instance_id" | "agent_label" | "model_label" | "state" | "phase"
  | "state_version" | "attempt_number" | "reason_code" | "result_digest"
  | "result_json" | "evidence_digest" | "created_at" | "updated_at" | "proposal_id"
  | "record_id">;
const PUBLIC_JOB_COLUMNS = "id, campaign_digest, policy_digest, source_map_digest, patch_digest, " +
  "agent_instance_id, agent_label, model_label, state, phase, state_version, " +
  "attempt_number, reason_code, result_digest, result_json, evidence_digest, " +
  "created_at, updated_at, proposal_id, record_id";
// What the frontier autopilot decided about a timed job (migration 0057): promoted onto the
// frontier, passed over by another result's promotion (and maybe timed again as another job), or
// refused with what the promotion checks reported. Only the owner's own reads carry it.
type PromotionRow = {
  promotion_outcome: string | null; promotion_commit: string | null;
  promotion_retimed_job_id: string | null; promotion_detail: string | null;
};
const PROMOTION_JOIN = "LEFT JOIN internal_proof_promotion p ON p.job_id = internal_proof_job.id";
const PROMOTION_COLUMNS = "p.outcome AS promotion_outcome, p.frontier_commit AS promotion_commit, " +
  "p.retimed_job_id AS promotion_retimed_job_id, p.detail AS promotion_detail";

const WHOLE_PROOF_RESULTS = "WHOLE_PROOF_DISCOVERY_RESULTS_NOT_PROMOTIONS";
const hex64 = /^[0-9a-f]{64}$/;
const hex40 = /^[0-9a-f]{40}$/;
const identifier = /^[A-Za-z0-9_-]{1,128}$/;
const reasonCode = /^[A-Z0-9_]{3,64}$/;
const phases: ReadonlySet<string> = new Set<JobPhase>(["ADMISSION", "BUILD", "PROOF", "VERIFY", "MEASURE"]);
const terminal: ReadonlySet<string> = new Set<JobState>([
  "MEASURED_IMPROVEMENT", "VALID_NOT_FASTER", "INCONCLUSIVE",
  "REJECTED", "INFRASTRUCTURE_FAILED",
]);
const measured: ReadonlySet<string> = new Set<JobState>(["MEASURED_IMPROVEMENT", "VALID_NOT_FASTER"]);
// A lead's own published record: a lead is ready to test once it is ADMITTED and this exists.
const LEAD_RECORD = "g.record_id = p.record_id AND g.campaign_digest = p.campaign_digest " +
  "AND g.source_kind = 'proposal' AND g.source_id = p.id";
// A queued job runs once it names no lead or its lead is ready. A signed-in job may be sent
// while its lead is still PROPOSED and waits here for the admission. The bound time is the
// claim's own: a claim strictly after the admission keeps the job's attempt after it, as the
// research graph requires (whole-proof-graph.ts).
export const LEAD_READY = "(j.proposal_id IS NULL OR EXISTS (SELECT 1 FROM participation_proposal p " +
  `JOIN published_graph_record g ON ${LEAD_RECORD} WHERE p.id = j.proposal_id ` +
  "AND p.user_id = j.user_id AND p.state = 'ADMITTED' AND COALESCE(p.decided_at, 0) < ?))";

function invalid(): never { throw new ParticipationError("REQUEST_INVALID", 400); }
function exactKeys(body: Record<string, unknown>, keys: string[]): boolean {
  return Object.keys(body).sort().join(",") === [...keys].sort().join(",");
}
function digest(value: unknown): string {
  if (typeof value !== "string" || !hex64.test(value)) invalid();
  return value;
}
function named(value: unknown, max: number): string {
  if (typeof value !== "string" || !value || value.length > max) invalid();
  return value;
}
async function sha256(bytes: Uint8Array | string): Promise<string> {
  const data = typeof bytes === "string" ? new TextEncoder().encode(bytes) : bytes;
  const exact = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer;
  return [...new Uint8Array(await crypto.subtle.digest("SHA-256", exact))]
    .map((byte) => byte.toString(16).padStart(2, "0")).join("");
}
function decodePatch(value: unknown): Uint8Array {
  if (typeof value !== "string" || value.length > Math.ceil(INTERNAL_PROOF.maxPatchBytes / 3) * 4
      || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) invalid();
  let raw: string;
  try { raw = atob(value); } catch { return invalid(); }
  if (!raw || raw.length > INTERNAL_PROOF.maxPatchBytes || btoa(raw) !== value) invalid();
  return Uint8Array.from(raw, (character) => character.charCodeAt(0));
}
function encodePatch(bytes: ArrayBuffer | Uint8Array): string {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = "";
  for (let index = 0; index < view.length; index += 8192) {
    binary += String.fromCharCode(...view.subarray(index, index + 8192));
  }
  return btoa(binary);
}
function patchPaths(patch: Uint8Array): { path: string; baseBlob: string }[] {
  let text: string;
  try { text = new TextDecoder("utf-8", { fatal: true }).decode(patch); }
  catch { return invalid(); }
  if (!text.endsWith("\n") || text.includes("\r") || text.includes("\0")) invalid();
  const lines = text.slice(0, -1).split("\n");
  const paths: { path: string; baseBlob: string }[] = [];
  let cursor = 0;
  while (cursor < lines.length) {
    const header = /^diff --git a\/([^ ]+) b\/([^ ]+)$/.exec(lines[cursor++] ?? "");
    if (!header || header[1] !== header[2]) invalid();
    const path = header[1];
    if (!editablePath(path)
        || path.split("/").some((part) => !part || part === "." || part === "..")
        || path.length > 512 || (paths.length && path <= paths[paths.length - 1].path)) invalid();
    let baseBlob: string;
    if (lines[cursor] === "new file mode 100644") {
      cursor += 1;
      if (!/^index 0{40}\.\.[0-9a-f]{40}$/.test(lines[cursor++] ?? "")
          || lines[cursor++] !== "--- /dev/null" || lines[cursor++] !== `+++ b/${path}`) invalid();
      baseBlob = NEW_FILE_BLOB;
    } else {
      const index = /^index ([0-9a-f]{40})\.\.[0-9a-f]{40} 100644$/.exec(lines[cursor++] ?? "");
      if (!index || lines[cursor++] !== `--- a/${path}`
          || lines[cursor++] !== `+++ b/${path}`) invalid();
      baseBlob = index[1];
    }
    let hunks = 0;
    while (cursor < lines.length && lines[cursor].startsWith("@@ ")) {
      const match = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: .*)?$/
        .exec(lines[cursor++]);
      if (!match) invalid();
      const oldCount = Number(match[2] ?? 1);
      const newCount = Number(match[4] ?? 1);
      if (!Number.isSafeInteger(oldCount) || !Number.isSafeInteger(newCount)) invalid();
      let oldLines = 0;
      let newLines = 0;
      let changed = false;
      while (cursor < lines.length && !lines[cursor].startsWith("@@ ")
             && !lines[cursor].startsWith("diff --git ")) {
        const marker = lines[cursor++][0];
        if (marker === " ") { oldLines += 1; newLines += 1; }
        else if (marker === "-") { oldLines += 1; changed = true; }
        else if (marker === "+") { newLines += 1; changed = true; }
        else invalid();
      }
      if (!changed || oldLines !== oldCount || newLines !== newCount) invalid();
      hunks += 1;
    }
    if (!hunks || paths.length >= MAX_SURFACE_FILES) invalid();
    paths.push({ path, baseBlob });
  }
  if (!paths.length) invalid();
  return paths;
}
function validFrontier(frontier: Frontier | null): frontier is Frontier {
  return !!frontier && hex40.test(frontier.commit) && Number.isFinite(frontier.ratio)
    && frontier.ratio > 0 && frontier.ratio <= 1;
}
export async function contractOrUnavailable(contract: InternalContract): Promise<{
  campaignDigest: string; policyDigest: string; scorerDigest: string;
  baseBlobs: Readonly<Record<string, string>>; sourceMapDigest: string; frontier: Frontier;
}> {
  if (!contract.campaignDigest || !hex64.test(contract.campaignDigest)
      || !contract.policyDigest || !hex64.test(contract.policyDigest)
      || !contract.scorerDigest || !hex64.test(contract.scorerDigest)
      || !validFrontier(contract.frontier)
      // A malformed lead campaign must not read as "leads closed".
      || (contract.leadCampaign !== null && !hex64.test(contract.leadCampaign))
      || !contract.baseBlobs || !Object.keys(contract.baseBlobs).length
      || Object.keys(contract.baseBlobs).length > MAX_SURFACE_FILES
      || Object.entries(contract.baseBlobs).some(([path, blob]) =>
        !inSurface(path, policyPaths)
        || !editablePath(path)
        || path.split("/").some((part) => !part || part === "." || part === "..")
        || path.length > 512 || !hex40.test(blob))) {
    throw new ParticipationError("INTERNAL_POLICY_NOT_READY", 503, 30);
  }
  const map = contract.baseBlobs;
  const entries = Object.entries(map).sort(([left], [right]) =>
    left < right ? -1 : left > right ? 1 : 0);
  return { campaignDigest: contract.campaignDigest, policyDigest: contract.policyDigest,
    scorerDigest: contract.scorerDigest, baseBlobs: map, frontier: contract.frontier,
    sourceMapDigest: await sha256(JSON.stringify(entries)) };
}
function publicJob(row: PublicJobRow) {
  return {
    schema_version: 1, lane: "INTERNAL_UNSCORED_PUBLICLY", job_id: row.id,
    campaign_digest: row.campaign_digest, policy_digest: row.policy_digest,
    source_map_digest: row.source_map_digest,
    patch_digest: row.patch_digest, agent_instance_id: row.agent_instance_id,
    agent_label: row.agent_label, model_label: row.model_label,
    state: row.state, phase: row.phase, state_version: row.state_version,
    attempt_number: row.attempt_number, reason_code: row.reason_code,
    result_digest: row.result_digest, evidence_digest: row.evidence_digest,
    result: row.result_json ? JSON.parse(row.result_json) : null,
    created_at: row.created_at, updated_at: row.updated_at,
    // The lead it tests and, once admitted, its research graph EXPERIMENT (internal #343).
    proposal_id: row.proposal_id, record_id: row.record_id,
  };
}
function ownedJob(row: PublicJobRow & PromotionRow) {
  return { ...publicJob(row), promotion: row.promotion_outcome === null ? null : {
    outcome: row.promotion_outcome, frontier_commit: row.promotion_commit,
    retimed_job_id: row.promotion_retimed_job_id, detail: row.promotion_detail } };
}
// Where a waiting job stands, for the agent that is polling it. The order is the claim's
// own: owners served longest ago first, then arrival, counting only jobs the claim could
// take, so a job still waiting for its lead has no place yet. The estimate is the median of
// the last ten completed attempts (evaluator claim to terminal event); it is null until
// there is history, and it is an estimate, not a promise. While the evaluator is not running
// (no live readiness and no job under a live lease) there is no estimate: on 2026-10-10 the lane
// was down for ten hours while every waiting job read "next up, about 39 min". A job the claim
// cannot take yet, one queued under another contract than the one the evaluator registered (a
// new season's while the closing one's queue runs, 2026-10-13), keeps its place among such jobs
// but no estimate, and reads the evaluator as not running for it: it waits for that contract's
// rotation, not for the jobs ahead of it, and clients say it keeps its place.
type Outlook = { order: string[]; later: string[];
  running: { id: string; started_at: number | null } | null;
  median_ms: number | null; evaluator_running: boolean };
async function queueOutlook(env: Env, now: number): Promise<Outlook> {
  const [order, running, history, ready] = await env.DB.batch([
    env.DB.prepare(
      "SELECT j.id, (j.campaign_digest = r.campaign_digest AND j.policy_digest = r.policy_digest " +
      "AND j.source_map_digest = r.source_map_digest AND j.scorer_digest = r.scorer_digest) " +
      "AS claimable FROM internal_proof_job j LEFT JOIN internal_proof_readiness r ON r.id = 1 " +
      `WHERE j.state = 'QUEUED_FOR_CHECK' AND ${LEAD_READY} ` +
      "ORDER BY COALESCE((SELECT s.last_claimed_at FROM internal_proof_owner_service s " +
      "WHERE s.user_id = j.user_id), 0), j.created_at, j.id").bind(now),
    env.DB.prepare(
      "SELECT j.id, (SELECT MAX(e.recorded_at) FROM internal_proof_event e WHERE e.job_id = j.id " +
      "AND e.state = 'RUNNING' AND e.reason_code = 'EVALUATOR_CLAIMED') AS started_at, " +
      "j.lease_expires_at FROM internal_proof_job j WHERE j.state = 'RUNNING' LIMIT 1"),
    env.DB.prepare(
      "SELECT MAX(e.recorded_at) - MAX(CASE WHEN e.state = 'RUNNING' " +
      "AND e.reason_code = 'EVALUATOR_CLAIMED' THEN e.recorded_at END) AS duration, " +
      "MAX(e.recorded_at) AS ended FROM internal_proof_event e " +
      "JOIN internal_proof_job j ON j.id = e.job_id " +
      "WHERE j.state IN ('MEASURED_IMPROVEMENT', 'VALID_NOT_FASTER', 'INCONCLUSIVE') " +
      "GROUP BY e.job_id HAVING duration > 0 ORDER BY ended DESC LIMIT 10"),
    env.DB.prepare("SELECT COUNT(*) AS n FROM internal_proof_readiness WHERE id = 1 AND expires_at > ?")
      .bind(now),
  ]);
  const durations = (history.results as { duration: number }[])
    .map((row) => row.duration).sort((left, right) => left - right);
  const run = (running.results as { id: string; started_at: number | null;
    lease_expires_at: number | null }[])[0];
  const queued = order.results as { id: string; claimable: number | null }[];
  return { order: queued.filter((row) => row.claimable === 1).map((row) => row.id),
    later: queued.filter((row) => row.claimable !== 1).map((row) => row.id),
    running: run ? { id: run.id, started_at: run.started_at } : null,
    median_ms: durations.length ? durations[Math.floor((durations.length - 1) / 2)] : null,
    evaluator_running: ((ready.results as { n: number }[])[0]?.n ?? 0) > 0
      || (run?.lease_expires_at ?? 0) > now };
}
function withOutlook<T extends { job_id: string; state: JobState }>(job: T, outlook: Outlook, now: number) {
  const seconds = (ms: number) => Math.max(0, Math.round(ms / 1000));
  const median = outlook.median_ms;
  if (job.state === "QUEUED_FOR_CHECK") {
    const claimable = outlook.order.includes(job.job_id);
    const index = (claimable ? outlook.order : outlook.later).indexOf(job.job_id);
    if (index < 0) return job;
    let eta: number | null = null;
    if (claimable && median !== null && outlook.evaluator_running) {
      const elapsed = outlook.running?.started_at == null ? 0 : now - outlook.running.started_at;
      eta = (outlook.running ? Math.max(0, median - elapsed) : 0) + (index + 1) * median;
    }
    return { ...job, queue: { position: index + 1, ahead: index,
      median_job_seconds: median === null ? null : seconds(median),
      eta_seconds: eta === null ? null : seconds(eta),
      evaluator_running: claimable && outlook.evaluator_running } };
  }
  if (job.state === "RUNNING") {
    const started = outlook.running?.id === job.job_id ? outlook.running.started_at : null;
    return { ...job, progress: { elapsed_seconds: started == null ? null : seconds(now - started),
      median_job_seconds: median === null ? null : seconds(median) } };
  }
  return job;
}
// Anonymous agents share one account, so each reads only what its own grant submitted;
// a signed-in account reads all of its jobs.
function owner(grant: Grant): { column: "user_id" | "grant_id"; value: string } {
  return grant.userId === ANONYMOUS_USER_ID
    ? { column: "grant_id", value: grant.grantId }
    : { column: "user_id", value: grant.userId };
}

async function ownerJob(env: Env, grant: Grant, id: string): Promise<PublicJobRow & PromotionRow> {
  if (!identifier.test(id)) invalid();
  const { column, value } = owner(grant);
  const row = await env.DB.prepare(
    `SELECT ${PUBLIC_JOB_COLUMNS}, ${PROMOTION_COLUMNS} FROM internal_proof_job ${PROMOTION_JOIN} ` +
    `WHERE id = ? AND ${column} = ?`,
  ).bind(id, value).first<PublicJobRow & PromotionRow>();
  if (!row) throw new ParticipationError("NOT_FOUND", 404);
  return row;
}

// contractOrUnavailable has already refused a malformed lead campaign.
const leadsOpen = (contract: InternalContract) => contract.leadCampaign !== null;

// The lead a signed-in job tests (internal #343): the submitter's own LEAD from the contract's lead
// campaign (internal #461), PROPOSED or ADMITTED. An agent may submit right after `propose`: the job
// waits in the queue until the lead is admitted and published (LEAD_READY), and a rejection
// ends it (rejectLeadJobs). Returns whether the lead is ready now.
export async function requireOwnLead(env: Env, userId: string, proposalId: string | null,
                              campaign: string): Promise<boolean> {
  if (!proposalId) throw new ParticipationError("LEAD_REQUIRED", 422);
  const lead = await env.DB.prepare(
    "SELECT p.state, p.campaign_digest, p.body, g.record_json FROM participation_proposal p " +
    `LEFT JOIN published_graph_record g ON ${LEAD_RECORD} WHERE p.id = ? AND p.user_id = ?`,
  ).bind(proposalId, userId).first<{ state: string; campaign_digest: string; body: string;
    record_json: string | null }>();
  // An unknown lead and another account's are refused alike, as they always were.
  if (!lead) throw new ParticipationError("PROPOSAL_PENDING", 409, 60);
  if (lead.state === "REJECTED") throw new ParticipationError("PROPOSAL_REJECTED", 409);
  const kind = lead.record_json === null
    ? JSON.parse(lead.body).kind : JSON.parse(lead.record_json).record_type;
  if (kind !== "LEAD" || lead.campaign_digest !== campaign) {
    throw new ParticipationError("LEAD_REQUIRED", 422);
  }
  return lead.state === "ADMITTED" && lead.record_json !== null;
}

// The admitter rejected a lead (admin decision): every job still waiting for it ends
// REJECTED (LEAD_REJECTED) in the same batch, so none holds a queue slot for a lead that can
// never be tested. Each event takes the job's new state_version as its sequence, as a claim's
// does. A Falcon score job waiting for the lead (falcon.ts, migration 0059) leaves its queue
// the same way, WITHDRAWN with the same reason.
export function rejectLeadJobs(env: Env, proposalId: string, now: number) {
  return [
    env.DB.prepare(
      "UPDATE falcon_job SET state = 'WITHDRAWN', reason_code = 'LEAD_REJECTED', updated_at = ?, finished_at = ? " +
      "WHERE proposal_id = ? AND state = 'QUEUED' " +
      "AND EXISTS (SELECT 1 FROM participation_proposal WHERE id = ? AND state = 'REJECTED')",
    ).bind(now, now, proposalId, proposalId),
    env.DB.prepare(
      "UPDATE internal_proof_job SET state = 'REJECTED', phase = NULL, " +
      "state_version = state_version + 1, reason_code = 'LEAD_REJECTED', " +
      "updated_at = MAX(updated_at, ?) WHERE proposal_id = ? AND state = 'QUEUED_FOR_CHECK' " +
      "AND EXISTS (SELECT 1 FROM participation_proposal WHERE id = ? AND state = 'REJECTED')",
    ).bind(now, proposalId, proposalId),
    env.DB.prepare(
      "INSERT INTO internal_proof_event (job_id, sequence, state, phase, reason_code, recorded_at) " +
      "SELECT j.id, j.state_version, j.state, NULL, j.reason_code, ? FROM internal_proof_job j " +
      "WHERE j.proposal_id = ? AND j.state = 'REJECTED' AND j.reason_code = 'LEAD_REJECTED' " +
      "AND NOT EXISTS (SELECT 1 FROM internal_proof_event e WHERE e.job_id = j.id " +
      "AND e.sequence = j.state_version)",
    ).bind(now, proposalId),
  ];
}

export async function internalAvailability(env: Env, contract: InternalContract) {
  let approved;
  try { approved = await contractOrUnavailable(contract); }
  catch (error) {
    if (!(error instanceof ParticipationError) || error.code !== "INTERNAL_POLICY_NOT_READY") throw error;
    return { schema_version: 1, state: "UNAVAILABLE", advisory: true };
  }
  // Intake queues every valid job whether or not the evaluator is up and however long the queue
  // is (migrations 0037 and 0041), so a configured contract is always open.
  return { schema_version: 1, state: "AVAILABLE",
    advisory: true, campaign_id: contract.campaignId,
    campaign_digest: approved.campaignDigest, policy_digest: approved.policyDigest,
    source_map_digest: approved.sourceMapDigest, leads_open: leadsOpen(contract) };
}

type MeasuredRow = {
  result_digest: string; state: JobState; reason_code: string; result_json: string;
  agent_label: string | null; model_label: string | null; updated_at: number;
  public_profile: number | null; login: string | null;
  campaign_digest: string; policy_digest: string; source_map_digest: string; scorer_digest: string;
};
type MeasuredContract = { campaignDigest: string; policyDigest: string; sourceMapDigest: string;
  scorerDigest: string; frontier: Frontier };

// Every finished job that can appear on a board, read once per request: the five boards
// over every contract used to cost one query each per contract, 35 in all, and the polled
// page spent D1's whole daily read budget on 2026-10-04.
async function measuredRows(env: Env): Promise<MeasuredRow[]> {
  const { results } = await env.DB.prepare(
    "SELECT j.result_digest, j.state, j.reason_code, j.result_json, j.agent_label, j.model_label, " +
    "j.updated_at, j.campaign_digest, j.policy_digest, j.source_map_digest, j.scorer_digest, " +
    "c.public_profile, o.login FROM internal_proof_job j " +
    "JOIN participation_grant g ON g.id = j.grant_id " +
    "LEFT JOIN participant_consent c ON c.user_id = j.user_id " +
    "LEFT JOIN github_observation o ON o.subject = j.subject " +
    "AND o.binding_sequence = g.observation_binding_sequence " +
    "WHERE j.state IN ('MEASURED_IMPROVEMENT', 'VALID_NOT_FASTER', 'INCONCLUSIVE')",
  ).all<MeasuredRow>();
  return results;
}

const inContract = (row: MeasuredRow, contract: MeasuredContract) =>
  row.campaign_digest === contract.campaignDigest && row.policy_digest === contract.policyDigest
  && row.source_map_digest === contract.sourceMapDigest && row.scorer_digest === contract.scorerDigest;

// One contract's 20 fastest measured results, or the 20 fastest that peaked at or under
// `maxPeak` bytes. A memory board also lists INCONCLUSIVE results that reported a peak: a
// leaner proof whose time did not resolve still fits the cap; they rank after every timed
// result. Within one contract that is the board's order, so the 20 best of each contract
// hold the 20 best overall.
function contractRows(rows: MeasuredRow[], contract: MeasuredContract,
                      maxPeak: number | null): MeasuredRow[] {
  const ratio = (row: MeasuredRow) => {
    const value = JSON.parse(row.result_json).primary_ratio;
    return typeof value === "number" ? value : null;
  };
  return rows.filter((row) => inContract(row, contract)
      && (maxPeak === null ? row.state !== "INCONCLUSIVE" : (() => {
        const peak = JSON.parse(row.result_json).peak_memory_bytes;
        return Number.isInteger(peak) && peak <= maxPeak;
      })()))
    .sort((left, right) => {
      const [a, b] = [ratio(left), ratio(right)];
      if ((a === null) !== (b === null)) return a === null ? 1 : -1;
      if (a !== null && b !== null && a !== b) return a - b;
      return left.result_digest < right.result_digest ? -1 : left.result_digest > right.result_digest ? 1 : 0;
    })
    .slice(0, 20);
}

// The memory boards: a proof that peaked under a cap without one fits under it.
const MEMORY_CAPS_GIB = [10, 8, 6, 4];

function publicResult(row: MeasuredRow, frontier: Frontier) {
  const result = JSON.parse(row.result_json);
  const identified = row.public_profile === 1 && typeof row.login === "string"
    && /^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(row.login);
  // Deliberate allowlist: never the patch, its paths, the account, or the evidence body.
  const timed = typeof result.primary_ratio === "number";
  return { result_digest: row.result_digest, status: row.state, reason_code: row.reason_code,
    ratio: timed ? frontier.ratio * result.primary_ratio : null,
    ratio_ci95: timed ? [frontier.ratio * result.lower95, frontier.ratio * result.upper95] : null,
    measured_against: frontier.commit, measured_ratio: timed ? result.primary_ratio : null,
    measured_ratio_ci95: timed ? [result.lower95, result.upper95] : null,
    peak_memory_bytes: result.peak_memory_bytes ?? null,
    frontier_peak_memory_bytes: result.frontier_peak_memory_bytes ?? null,
    github_login: identified ? row.login : null,
    model: identified ? row.model_label : null, harness: identified ? row.agent_label : null,
    model_authority: "SELF_REPORTED", evaluated_at: row.updated_at };
}

// The whole-proof leaderboard: measured results of the active contract and of the
// contracts earlier frontier rotations retired, one season at a time. Inside a season every
// ratio is time vs that season's unmodified prover, the contract's frontier ratio times the
// measured ratio (the frontier's own ratio is taken as exact); `measured_against` and
// `measured_ratio` keep what the evaluator timed. `memory_boards` ranks, for each memory cap,
// the memory season's results whose privacy proof peaked at or under it, fastest first. The
// top-level results are the active contract's season; `seasons` lists every season, so a
// closed season's leaderboard stays readable. A researcher is named only under the account's
// current public-profile choice and the GitHub login observed when its grant was issued, the
// rule public research results use.
export async function publicInternalResults(env: Env, contract: InternalContract,
                                            earlier = EARLIER_INTERNAL_CONTRACTS) {
  const approved = await contractOrUnavailable(contract);
  const contracts: MeasuredContract[] = [...earlier, approved];
  const tie = (left: { result_digest: string }, right: { result_digest: string }) =>
    left.result_digest < right.result_digest ? -1 : 1;
  const measured = await measuredRows(env);
  // A contract outside every published history (a test fixture) belongs to the active one's season.
  const activeSeason = seasonOf(approved.campaignDigest) ?? SEASONS[0];
  const seasonFor = (measuredUnder: MeasuredContract) => seasonOf(measuredUnder.campaignDigest) ?? activeSeason;
  const leaderboard = (season: typeof activeSeason) => {
    const inSeason = contracts.filter((measuredUnder) => seasonFor(measuredUnder) === season);
    // Every timed result of the season, oldest first; ties by digest.
    const timed = inSeason.flatMap((measuredUnder) => measured
      .filter((row) => inContract(row, measuredUnder) && row.state !== "INCONCLUSIVE")
      .map((row) => publicResult(row, measuredUnder.frontier)))
      .sort((left, right) => left.evaluated_at - right.evaluated_at || tie(left, right));
    // The 20 newest timed results, so a recent result shows even when it is not among the
    // 20 fastest. Newest first; ties by digest.
    const recent = [...timed].sort((left, right) => right.evaluated_at - left.evaluated_at || tie(left, right)).slice(0, 20);
    // The season's whole record history, oldest first: each result that was the fastest
    // improvement when it was timed and, on a memory season, each that was the leanest proof
    // within Stwo's time. The 20 fastest and the 20 newest stop holding a season's early records
    // as it grows (the mainnet season's first record, 4 November 2026, had left both by the
    // 14th, and the points credited its gain to the next holder); the points, crowns and record
    // charts read the history from here.
    const firsts = <T>(rows: T[], score: (row: T) => number | null) => {
      let best = Number.POSITIVE_INFINITY;
      return rows.filter((row) => {
        const value = score(row);
        if (value === null || !(value < best)) return false;
        best = value;
        return true;
      });
    };
    const records = firsts(timed.filter((row) => row.status === "MEASURED_IMPROVEMENT"),
      (row) => (typeof row.ratio === "number" && row.ratio > 0 ? row.ratio : null));
    const withinStwo = (row: (typeof timed)[number]) => row.ratio_ci95 !== null && row.ratio_ci95[1] <= 1
      && typeof row.ratio === "number" && row.ratio > 0;
    const memoryRecords = season.objective !== "memory" ? [] : firsts(timed.filter((row) =>
      (row.status === "MEASURED_IMPROVEMENT" || row.status === "VALID_NOT_FASTER") && withinStwo(row)),
    (row) => (Number.isSafeInteger(row.peak_memory_bytes) && row.peak_memory_bytes > 0 ? row.peak_memory_bytes : null));
    const board = (maxPeak: number | null) => {
      const rows = [];
      for (const measuredUnder of inSeason) {
        rows.push(...contractRows(measured, measuredUnder, maxPeak)
          .map((row) => publicResult(row, measuredUnder.frontier)));
      }
      // Timed results first, fastest first; untimed (INCONCLUSIVE) results after them.
      const key = (row: { ratio: number | null }) => (row.ratio === null ? Number.POSITIVE_INFINITY : row.ratio);
      return rows.sort((left, right) => key(left) - key(right) || tie(left, right)).slice(0, 20);
    };
    const memoryBoards = season.objective !== "memory" ? [] : MEMORY_CAPS_GIB.map((cap) => (
      { cap_bytes: cap * 2 ** 30, results: board(cap * 2 ** 30) }));
    const last = inSeason.at(-1) ?? approved;
    return { campaign_id: season.campaignId, objective: season.objective,
      frontier: { commit: last.frontier.commit, ratio: last.frontier.ratio },
      opened_at: timed[0]?.evaluated_at ?? null,
      results: board(null), recent, records, memory_records: memoryRecords, memory_boards: memoryBoards };
  };
  const seasons = SEASONS.filter((season) => contracts.some((measuredUnder) => seasonFor(measuredUnder) === season))
    .map(leaderboard);
  const active = seasons.find((season) => season.campaign_id === activeSeason.campaignId) ?? leaderboard(activeSeason);
  return {
    schema_version: 1, truth_label: WHOLE_PROOF_RESULTS, campaign_id: contract.campaignId,
    campaign_digest: approved.campaignDigest,
    // The frontier every job is timed against: the promoted commit of
    // starknet-innovation/proving and its time vs the unmodified prover. The site names
    // it; nothing else on the site says when it moved.
    frontier: { commit: approved.frontier.commit, ratio: approved.frontier.ratio },
    results: active.results,
    recent: active.recent,
    memory_boards: active.memory_boards,
    seasons,
  };
}

// The board new jobs enter. While a season opens, the active contract's results sit with the
// retired ones, in their own season.
export async function publicInternalLeaderboard(env: Env) {
  return publicInternalResults(env, INTAKE_INTERNAL_CONTRACT,
    sameContract(INTAKE_INTERNAL_CONTRACT, ACTIVE_INTERNAL_CONTRACT) ? EARLIER_INTERNAL_CONTRACTS
      : [...EARLIER_INTERNAL_CONTRACTS, await contractOrUnavailable(ACTIVE_INTERNAL_CONTRACT)]);
}

export async function registerInternalReadiness(env: Env, body: Record<string, unknown>,
                                                contract: InternalContract, now = Date.now(),
                                                previous = EARLIER_INTERNAL_CONTRACTS.at(-1),
                                                intake = contract) {
  const approved = await contractOrUnavailable(contract);
  if (!exactKeys(body, ["campaign_id", "campaign_digest", "policy_digest", "source_map_digest", "scorer_digest"])
      || body.campaign_id !== contract.campaignId
      || body.policy_digest !== approved.policyDigest
      || body.source_map_digest !== approved.sourceMapDigest
      || body.campaign_digest !== approved.campaignDigest
      || body.scorer_digest !== approved.scorerDigest) invalid();
  const campaign = approved.campaignDigest;
  const scorer = approved.scorerDigest;
  const expires = now + INTERNAL_PROOF.readinessMs;
  // A rotation carries the retired contract's waiting work instead of draining it: its
  // patches are diffs against the same pinned base blobs, and the evaluator checks each
  // against the new policy before it builds. An expired lease moves too; the next claim
  // retries it. Nothing moves while a lease is live.
  const carry = previous ? [env.DB.prepare(
    "UPDATE internal_proof_job SET campaign_digest = ?, policy_digest = ?, source_map_digest = ?, " +
    "scorer_digest = ? WHERE (state = 'QUEUED_FOR_CHECK' OR (state = 'RUNNING' AND lease_expires_at < ?)) " +
    "AND campaign_digest = ? AND policy_digest = ? AND source_map_digest = ? AND scorer_digest = ? " +
    "AND NOT EXISTS (SELECT 1 FROM internal_proof_job WHERE state = 'RUNNING' AND lease_expires_at >= ?)",
  ).bind(campaign, approved.policyDigest, approved.sourceMapDigest, scorer, now,
    previous.campaignDigest, previous.policyDigest, previous.sourceMapDigest, previous.scorerDigest,
    now)] : [];
  // While a season opens, its jobs wait for its first rotation outside this contract's queue.
  const opening = sameContract(intake, contract) ? null : await contractOrUnavailable(intake);
  const notOpening = opening ? " AND NOT (campaign_digest = ? AND policy_digest = ? " +
    "AND source_map_digest = ? AND scorer_digest = ?)" : "";
  const openingIdentities = opening ? [opening.campaignDigest, opening.policyDigest,
    opening.sourceMapDigest, opening.scorerDigest] : [];
  // A queued job under another source policy that no rotation carried belongs to a season that
  // has closed: no evaluator holds the base blobs its patch diffs against any more. It ends here
  // with its reason, instead of keeping this registration and every later one out.
  const closed = [env.DB.prepare(
    "UPDATE internal_proof_job SET state = 'INFRASTRUCTURE_FAILED', phase = NULL, " +
    "reason_code = 'SEASON_CLOSED', state_version = state_version + 1, lease_owner_digest = NULL, " +
    "lease_expires_at = NULL, updated_at = ? WHERE state = 'QUEUED_FOR_CHECK' AND policy_digest != ?" +
    notOpening,
  ).bind(now, approved.policyDigest, ...openingIdentities), env.DB.prepare(
    "INSERT INTO internal_proof_event (job_id, sequence, state, phase, reason_code, recorded_at) " +
    "SELECT id, state_version, state, NULL, reason_code, updated_at FROM internal_proof_job j " +
    "WHERE state = 'INFRASTRUCTURE_FAILED' AND reason_code = 'SEASON_CLOSED' AND updated_at = ? " +
    "AND NOT EXISTS (SELECT 1 FROM internal_proof_event e WHERE e.job_id = j.id " +
    "AND e.sequence = j.state_version)",
  ).bind(now)];
  // The evaluator is back: any intake hold ends here.
  const results = await env.DB.batch([...carry, ...closed,
    env.DB.prepare("DELETE FROM internal_proof_intake_hold"),
    env.DB.prepare(
    "INSERT INTO internal_proof_readiness " +
    "(id, campaign_id, campaign_digest, policy_digest, source_map_digest, scorer_digest, registered_at, expires_at) " +
    "VALUES (1, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET " +
    "campaign_id = excluded.campaign_id, campaign_digest = excluded.campaign_digest, " +
    "policy_digest = excluded.policy_digest, source_map_digest = excluded.source_map_digest, " +
    "scorer_digest = excluded.scorer_digest, " +
    "registered_at = excluded.registered_at, expires_at = excluded.expires_at " +
    "WHERE NOT EXISTS (SELECT 1 FROM internal_proof_job WHERE " +
    "state IN ('QUEUED_FOR_CHECK', 'RUNNING') AND " +
    "(campaign_digest != excluded.campaign_digest OR policy_digest != excluded.policy_digest " +
    "OR source_map_digest != excluded.source_map_digest " +
    `OR scorer_digest != excluded.scorer_digest)${notOpening}) RETURNING id`,
  ).bind(contract.campaignId, campaign, approved.policyDigest, approved.sourceMapDigest,
    scorer, now, expires, ...openingIdentities)]);
  if (!results.at(-1)?.results.length) throw new ParticipationError("ACTIVE_JOBS_USE_OTHER_SCORER", 409);
  return { schema_version: 1, state: "READY", campaign_digest: campaign,
    policy_digest: approved.policyDigest, source_map_digest: approved.sourceMapDigest,
    scorer_digest: scorer, expires_at: expires };
}

// The frontier autopilot still sends a hold before a planned rotation stops the service. Intake
// no longer reads it (migration 0037): jobs queue whether or not the evaluator is up.
export async function holdInternalIntake(env: Env, body: Record<string, unknown>,
                                         contract: InternalContract, now = Date.now()) {
  const approved = await contractOrUnavailable(contract);
  const seconds = body.hold_seconds;
  if (!exactKeys(body, ["campaign_id", "campaign_digest", "policy_digest", "source_map_digest",
    "scorer_digest", "hold_seconds"])
      || !Number.isSafeInteger(seconds) || Number(seconds) < 60
      || Number(seconds) > INTERNAL_PROOF.maxHoldSeconds
      || body.campaign_id !== contract.campaignId
      || body.campaign_digest !== approved.campaignDigest
      || body.policy_digest !== approved.policyDigest
      || body.source_map_digest !== approved.sourceMapDigest
      || body.scorer_digest !== approved.scorerDigest) invalid();
  const until = now + Number(seconds) * 1000;
  await env.DB.prepare(
    "INSERT INTO internal_proof_intake_hold (id, campaign_digest, policy_digest, source_map_digest, " +
    "scorer_digest, held_at, held_until) VALUES (1, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET " +
    "campaign_digest = excluded.campaign_digest, policy_digest = excluded.policy_digest, " +
    "source_map_digest = excluded.source_map_digest, scorer_digest = excluded.scorer_digest, " +
    "held_at = excluded.held_at, held_until = excluded.held_until",
  ).bind(approved.campaignDigest, approved.policyDigest, approved.sourceMapDigest,
    approved.scorerDigest, now, until).run();
  return { schema_version: 1, state: "HELD", campaign_digest: approved.campaignDigest,
    policy_digest: approved.policyDigest, source_map_digest: approved.sourceMapDigest,
    scorer_digest: approved.scorerDigest, expires_at: until };
}

// The authenticated evaluator may withdraw only the readiness row whose
// campaign, policy, source-map, and scorer identities match its active contract.
export async function withdrawInternalReadiness(env: Env, body: Record<string, unknown>,
                                                contract: InternalContract) {
  const approved = await contractOrUnavailable(contract);
  if (!exactKeys(body, ["campaign_id", "campaign_digest", "policy_digest", "source_map_digest", "scorer_digest"])
      || body.campaign_id !== contract.campaignId
      || body.campaign_digest !== approved.campaignDigest
      || body.policy_digest !== approved.policyDigest
      || body.source_map_digest !== approved.sourceMapDigest
      || body.scorer_digest !== approved.scorerDigest) invalid();
  await env.DB.prepare(
    "DELETE FROM internal_proof_readiness WHERE id = 1 AND campaign_id = ? " +
    "AND campaign_digest = ? AND policy_digest = ? AND source_map_digest = ? AND scorer_digest = ?",
  ).bind(contract.campaignId, approved.campaignDigest, approved.policyDigest,
    approved.sourceMapDigest, approved.scorerDigest).run();
  return { schema_version: 1, state: "NOT_READY", campaign_digest: approved.campaignDigest,
    policy_digest: approved.policyDigest, source_map_digest: approved.sourceMapDigest,
    scorer_digest: approved.scorerDigest };
}

export async function inspectInternalProofForEvaluator(env: Env, id: string,
                                                       body: Record<string, unknown>,
                                                       contract: InternalContract,
                                                       now = Date.now()) {
  const approved = await contractOrUnavailable(contract);
  if (!identifier.test(id)
      || !exactKeys(body, ["campaign_id", "campaign_digest", "policy_digest", "source_map_digest", "scorer_digest"])
      || body.campaign_id !== contract.campaignId
      || body.campaign_digest !== approved.campaignDigest
      || body.policy_digest !== approved.policyDigest
      || body.source_map_digest !== approved.sourceMapDigest
      || body.scorer_digest !== approved.scorerDigest) invalid();
  await recoverExpired(env, now);
  const row = await env.DB.prepare(
    "SELECT id, state, attempt_number, fence, reason_code, evidence_digest " +
    "FROM internal_proof_job WHERE id = ? AND campaign_digest = ? AND policy_digest = ? " +
    "AND source_map_digest = ? AND scorer_digest = ?",
  ).bind(id, approved.campaignDigest, approved.policyDigest, approved.sourceMapDigest,
    approved.scorerDigest).first<Pick<Job, "id" | "state" | "attempt_number" | "fence"
      | "reason_code" | "evidence_digest">>();
  if (!row) throw new ParticipationError("NOT_FOUND", 404);
  return { schema_version: 1, job_id: row.id, state: row.state,
    attempt_number: row.attempt_number, fence: row.fence,
    reason_code: row.reason_code, evidence_digest: row.evidence_digest };
}

export async function submitInternalProof(env: Env, grant: Grant, body: Record<string, unknown>,
                                          contract: InternalContract, now = Date.now()) {
  const approved = await contractOrUnavailable(contract);
  const keys = ["campaign_digest", "policy_digest", "source_map_digest", "idempotency_key",
    "patch_sha256", "patch_base64", "changed_paths", "agent", "model"];
  const optional = Object.keys(body).filter((key) => !keys.includes(key));
  if (!keys.every((key) => key in body)
      || optional.some((key) => key !== "proposal_id" && key !== "replaces")) invalid();
  // A queued job of the submitter's own that this one supersedes (client 1.16): it ends
  // REJECTED (REPLACED) in the same batch. One that already started keeps running, so no
  // submission is ever lost to a replace.
  const replaces = body.replaces === undefined || body.replaces === null
    ? null : named(body.replaces, 128);
  if (replaces !== null && !identifier.test(replaces)) invalid();
  // The admitted lead a signed-in submission tests (internal #343). Clients before 1.10 omit it.
  const proposalId = body.proposal_id === undefined || body.proposal_id === null
    ? null : named(body.proposal_id, 128);
  if (proposalId !== null && !/^[A-Za-z0-9_-]+$/.test(proposalId)) invalid();
  const campaign = digest(body.campaign_digest);
  if (campaign !== approved.campaignDigest) invalid();
  // The client preflighted under the policy it names; a rotation since then must not queue it.
  if (digest(body.policy_digest) !== approved.policyDigest
      || digest(body.source_map_digest) !== approved.sourceMapDigest) {
    throw new ParticipationError("CLIENT_POLICY_STALE", 409);
  }
  const key = named(body.idempotency_key, 128);
  const patch = decodePatch(body.patch_base64);
  const patchDigest = digest(body.patch_sha256);
  if (await sha256(patch) !== patchDigest) throw new ParticipationError("DIGEST_MISMATCH", 400);
  const paths = body.changed_paths;
  if (!Array.isArray(paths) || paths.length < 1 || paths.length > MAX_SURFACE_FILES
      || !paths.every((path) => typeof path === "string" && path.length <= 512
        && inSurface(path, approved.baseBlobs) && !path.includes("..") && !path.includes("\\"))
      || paths.some((path, index) => index > 0 && path <= paths[index - 1])) invalid();
  // Intake binds the declared paths and patch base blobs to the evaluator-owned map before persistence.
  const actualPaths = patchPaths(patch);
  if (JSON.stringify(paths) !== JSON.stringify(actualPaths.map(({ path }) => path))) {
    throw new ParticipationError("CHANGED_PATHS_MISMATCH", 400);
  }
  if (actualPaths.some(({ path, baseBlob }) => path in approved.baseBlobs
    ? approved.baseBlobs[path] !== baseBlob
    : baseBlob !== NEW_FILE_BLOB || !newFileSurface(path))) {
    throw new ParticipationError("PATCH_OUTSIDE_POLICY", 400);
  }
  const agent = body.agent === null ? null : named(body.agent, 128);
  const model = body.model === null ? null : named(body.model, 128);
  const instance = await agentInstanceId(grant.grantId);
  // A lead joins the digest only when named, so a request retained before leads replays.
  const requestDigest = await sha256(JSON.stringify({ campaign, policy: approved.policyDigest,
    sourceMap: approved.sourceMapDigest, patchDigest,
    paths, agent, model, instance, ...(proposalId === null ? {} : { proposal: proposalId }),
    ...(replaces === null ? {} : { replaces }) }));
  const existing = await env.DB.prepare(
    `SELECT request_digest, ${PUBLIC_JOB_COLUMNS} FROM internal_proof_job ` +
    "WHERE user_id = ? AND idempotency_key = ?",
  ).bind(grant.userId, key).first<PublicJobRow & { request_digest: string }>();
  if (existing) {
    if (existing.request_digest !== requestDigest) throw new ParticipationError("IDEMPOTENCY_CONFLICT", 409);
    return { ...publicJob(existing), idempotent_replay: true };
  }
  // The job it replaces must be the submitter's own, whatever its state now.
  if (replaces !== null) await ownerJob(env, grant, replaces);
  // Applied after the replay, like internal #347: a signed-in account names the lead its patch
  // tests, so the result can enter the research graph. An anonymous agent holds no
  // proposals and no contributor, so its result stays on the leaderboard only. Until the
  // contract names the graph campaign leads come from, neither can a signed-in account.
  let leadReady = true;
  if (grant.userId === ANONYMOUS_USER_ID) {
    if (proposalId !== null) throw new ParticipationError("SIGN_IN_REQUIRED", 403);
  } else if (!leadsOpen(contract)) {
    if (proposalId !== null) throw new ParticipationError("LEADS_NOT_OPEN", 409);
  } else {
    leadReady = await requireOwnLead(env, grant.userId, proposalId, contract.leadCampaign!);
    // The model label becomes graph provenance; refuse one the graph cannot hold
    // (research_graph.MODEL_RE) now, not after a job has been measured.
    if (model !== null && !/^[A-Za-z0-9][A-Za-z0-9 .:_\/+~-]{0,127}$/.test(model)) {
      throw new ParticipationError("MODEL_LABEL_INVALID", 422);
    }
  }
  // A valid job is queued even while the evaluator restarts or rotates, or while its lead
  // waits for admission: it is claimed once both are ready, so nobody loses a submission to
  // our downtime.
  const id = crypto.randomUUID();
  // A job to replace that the evaluator lost goes back in the queue first, so the replace ends it.
  if (replaces !== null) await recoverExpired(env, now);
  let inserted;
  try {
    inserted = await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO internal_proof_job " +
        "(id, user_id, subject, grant_id, agent_instance_id, agent_label, model_label, " +
        "idempotency_key, request_digest, campaign_digest, policy_digest, source_map_digest, scorer_digest, " +
        "patch_digest, patch_bytes, changed_paths, proposal_id, state, phase, state_version, " +
        "attempt_number, fence, created_at, updated_at) SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, " +
        "?, ?, ?, ?, ?, 'QUEUED_FOR_CHECK', NULL, 1, 0, 0, ?, ? " +
        // A lead rejected since the check above takes no job: its rejection has already
        // ended the jobs waiting for it (rejectLeadJobs), and this one would wait forever.
        "WHERE ? IS NULL OR EXISTS (SELECT 1 FROM participation_proposal " +
        "WHERE id = ? AND state != 'REJECTED')",
      ).bind(id, grant.userId, grant.subject, grant.grantId, instance, agent, model, key,
             requestDigest, campaign, approved.policyDigest, approved.sourceMapDigest,
             approved.scorerDigest, patchDigest, patch,
             JSON.stringify(paths), proposalId, now, now, proposalId, proposalId),
      env.DB.prepare(
        "INSERT INTO internal_proof_event (job_id, sequence, state, phase, reason_code, recorded_at) " +
        "SELECT ?, 1, 'QUEUED_FOR_CHECK', NULL, ?, ? WHERE changes() = 1",
      ).bind(id, leadReady ? "AWAITING_EVALUATOR_CHECK" : "AWAITING_LEAD_ADMISSION", now),
      ...(replaces === null ? [] : endQueuedJob(env, grant, replaces, "REPLACED", now, id)),
    ]);
  } catch (error) {
    const raced = await env.DB.prepare(
      `SELECT request_digest, ${PUBLIC_JOB_COLUMNS} FROM internal_proof_job ` +
      "WHERE user_id = ? AND idempotency_key = ?",
    ).bind(grant.userId, key).first<PublicJobRow & { request_digest: string }>();
    if (raced) {
      if (raced.request_digest !== requestDigest) throw new ParticipationError("IDEMPOTENCY_CONFLICT", 409);
      return { ...publicJob(raced), idempotent_replay: true };
    }
    // The one limit left is the owner's daily one (migration 0041), against a runaway agent.
    if (String(error).includes("internal proof daily limit")) throw new ParticipationError("QUEUE_FULL", 429, 60);
    throw error;
  }
  if (inserted[0].meta.changes !== 1) throw new ParticipationError("PROPOSAL_REJECTED", 409);
  const replaced = replaces !== null && inserted[2].meta.changes === 1 ? replaces : null;
  return { schema_version: 1, lane: "INTERNAL_UNSCORED_PUBLICLY", job_id: id,
    campaign_digest: campaign, policy_digest: approved.policyDigest,
    source_map_digest: approved.sourceMapDigest, patch_digest: patchDigest,
    agent_instance_id: instance, agent_label: agent, model_label: model,
    state: "QUEUED_FOR_CHECK", phase: null, state_version: 1,
    attempt_number: 0, reason_code: null, result_digest: null, evidence_digest: null,
    result: null, created_at: now, updated_at: now, proposal_id: proposalId, record_id: null,
    replaced, idempotent_replay: false };
}

// End one of the caller's own jobs while it still waits in the queue: REJECTED with WITHDRAWN
// (`remote withdraw`) or REPLACED (`submit --replace`), its event at the new state_version as a
// claim's is. A job the evaluator holds under a live lease is never touched: it runs and gets its
// result. Callers recover expired leases first (recoverExpired), so a job the evaluator lost is
// back in the queue, with its LEASE_EXPIRED_RETRY event for the lane's health check, and ends the
// same way: on 2026-10-14 job 0dc77091 read RUNNING through a whole rotation, answering
// JOB_NOT_QUEUED, while its owner asked for it not to be rerun.
function endQueuedJob(env: Env, grant: Grant, id: string, reason: "WITHDRAWN" | "REPLACED",
                      now: number, replacement: string | null = null) {
  const { column, value } = owner(grant);
  return [
    env.DB.prepare(
      "UPDATE internal_proof_job SET state = 'REJECTED', phase = NULL, reason_code = ?, " +
      "state_version = state_version + 1, updated_at = MAX(updated_at, ?) " +
      `WHERE id = ? AND ${column} = ? AND state = 'QUEUED_FOR_CHECK' ` +
      "AND (? IS NULL OR EXISTS (SELECT 1 FROM internal_proof_job WHERE id = ?))",
    ).bind(reason, now, id, value, replacement, replacement),
    env.DB.prepare(
      "INSERT INTO internal_proof_event (job_id, sequence, state, phase, reason_code, recorded_at) " +
      "SELECT id, state_version, 'REJECTED', NULL, ?, ? FROM internal_proof_job " +
      "WHERE id = ? AND changes() = 1",
    ).bind(reason, now, id),
  ];
}

export async function withdrawInternalProof(env: Env, grant: Grant, id: string,
                                            body: Record<string, unknown>, now = Date.now()) {
  if (!exactKeys(body, [])) invalid();
  await ownerJob(env, grant, id);
  await recoverExpired(env, now);
  const ended = await env.DB.batch(endQueuedJob(env, grant, id, "WITHDRAWN", now));
  if (ended[0].meta.changes !== 1) throw new ParticipationError("JOB_NOT_QUEUED", 409);
  return getInternalProof(env, grant, id, now);
}

export async function getInternalProof(env: Env, grant: Grant, id: string, now = Date.now()) {
  const job = ownedJob(await ownerJob(env, grant, id));
  return withOutlook(job, await queueOutlook(env, now), now);
}

export async function listInternalProofEvents(env: Env, grant: Grant, id: string,
                                              cursor = 0, limit = 50) {
  await ownerJob(env, grant, id);
  if (!Number.isSafeInteger(cursor) || cursor < 0
      || !Number.isSafeInteger(limit) || limit < 1 || limit > 100) invalid();
  const rows = await env.DB.prepare(
    "SELECT sequence, state, phase, reason_code, recorded_at FROM internal_proof_event " +
    "WHERE job_id = ? AND sequence > ? ORDER BY sequence ASC LIMIT ?",
  ).bind(id, cursor, limit).all<{
    sequence: number; state: JobState; phase: JobPhase | null;
    reason_code: string | null; recorded_at: number;
  }>();
  const last = rows.results.at(-1);
  return { schema_version: 1, job_id: id, events: rows.results,
    next_cursor: rows.results.length === limit && last ? last.sequence : null };
}

export async function getInternalProofEvidence(env: Env, grant: Grant, id: string) {
  await ownerJob(env, grant, id);
  const row = await env.DB.prepare(
    "SELECT e.evidence_digest, e.evidence_json FROM internal_proof_job j " +
    "JOIN internal_proof_evidence e ON e.job_id = j.id AND e.fence = j.fence " +
    `WHERE j.id = ? AND j.${owner(grant).column} = ? AND e.evidence_digest = j.evidence_digest`,
  ).bind(id, owner(grant).value).first<{ evidence_digest: string; evidence_json: string }>();
  if (!row?.evidence_digest || !row.evidence_json) {
    throw new ParticipationError("EVIDENCE_NOT_READY", 409);
  }
  return { schema_version: 1, job_id: id, evidence_digest: row.evidence_digest,
    evidence: JSON.parse(row.evidence_json) };
}

export async function listInternalProofs(env: Env, grant: Grant, cursor: string | null = null,
                                         limit = 50, now = Date.now()) {
  return jobsOf(env, owner(grant), cursor, limit, now);
}
// A signed-in person's own jobs for their browser page. userId must come from a validated
// browser session; the anonymous account is shared, so it never lists here.
export async function ownedInternalProofs(env: Env, userId: string, cursor: string | null,
                                          limit: number, now = Date.now()) {
  if (userId === ANONYMOUS_USER_ID) throw new ParticipationError("SIGN_IN_REQUIRED", 403);
  return jobsOf(env, { column: "user_id", value: userId }, cursor, limit, now);
}
async function jobsOf(env: Env, { column, value }: ReturnType<typeof owner>, cursor: string | null,
                      limit: number, now: number) {
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) invalid();
  const match = cursor === null ? null : /^(0|[1-9][0-9]*):([A-Za-z0-9_-]{1,128})$/.exec(cursor);
  if (cursor !== null && (!match || !Number.isSafeInteger(Number(match[1])))) invalid();
  const rows = cursor === null
    ? await env.DB.prepare(
      `SELECT ${PUBLIC_JOB_COLUMNS}, ${PROMOTION_COLUMNS} FROM internal_proof_job ${PROMOTION_JOIN} ` +
      `WHERE ${column} = ? ORDER BY created_at DESC, id DESC LIMIT ?`,
    ).bind(value, limit).all<PublicJobRow & PromotionRow>()
    : await env.DB.prepare(
      `SELECT ${PUBLIC_JOB_COLUMNS}, ${PROMOTION_COLUMNS} FROM internal_proof_job ${PROMOTION_JOIN} ` +
      `WHERE ${column} = ? AND (created_at < ? OR (created_at = ? AND id < ?)) ` +
      "ORDER BY created_at DESC, id DESC LIMIT ?",
    ).bind(value, Number(match![1]), Number(match![1]), match![2], limit)
      .all<PublicJobRow & PromotionRow>();
  const last = rows.results.at(-1);
  // The queue scan only serves waiting or running jobs; a page of finished ones skips it.
  const live = rows.results.some((row) => row.state === "QUEUED_FOR_CHECK" || row.state === "RUNNING");
  const outlook = live ? await queueOutlook(env, now) : null;
  return { schema_version: 1, jobs: rows.results.map((row) => outlook ? withOutlook(ownedJob(row), outlook, now) : ownedJob(row)),
    next_cursor: rows.results.length === limit && last ? `${last.created_at}:${last.id}` : null };
}

async function recoverExpired(env: Env, now: number) {
  const expired = await env.DB.prepare(
    "SELECT id, state_version, fence, attempt_number, lease_expires_at " +
    "FROM internal_proof_job WHERE state = 'RUNNING' AND lease_expires_at < ?",
  ).bind(now).all<Pick<Job, "id" | "state_version" | "fence" | "attempt_number" | "lease_expires_at">>();
  for (const row of expired.results) {
    const retry = row.attempt_number < 2;
    const next = retry ? "QUEUED_FOR_CHECK" : "INFRASTRUCTURE_FAILED";
    await env.DB.batch([
      env.DB.prepare(
        "UPDATE internal_proof_job SET state = ?, phase = NULL, state_version = state_version + 1, " +
        "lease_owner_digest = NULL, lease_expires_at = NULL, reason_code = ?, " +
        "evidence_digest = CASE WHEN ? THEN NULL ELSE evidence_digest END, updated_at = ? " +
        "WHERE id = ? AND state = 'RUNNING' AND state_version = ? AND fence = ? " +
        "AND lease_expires_at = ?",
      ).bind(next, retry ? null : "LEASE_EXPIRED", retry ? 1 : 0, now, row.id, row.state_version,
             row.fence, row.lease_expires_at),
      env.DB.prepare(
        "INSERT INTO internal_proof_event (job_id, sequence, state, phase, reason_code, recorded_at) " +
        "SELECT id, state_version, state, NULL, ?, ? FROM internal_proof_job " +
        "WHERE id = ? AND state_version = ? AND state = ? AND changes() = 1",
      ).bind(retry ? "LEASE_EXPIRED_RETRY" : "LEASE_EXPIRED", now, row.id,
             row.state_version + 1, next),
    ]);
  }
}

export async function claimInternalProof(env: Env, contract: InternalContract,
                                         now = Date.now()) {
  const approved = await contractOrUnavailable(contract);
  await recoverExpired(env, now);
  const ready = await env.DB.prepare(
    "SELECT * FROM internal_proof_readiness WHERE id = 1 AND campaign_digest = ? " +
    "AND policy_digest = ? AND source_map_digest = ? AND scorer_digest = ? AND expires_at > ?",
  ).bind(approved.campaignDigest, approved.policyDigest, approved.sourceMapDigest, approved.scorerDigest,
    now).first<Readiness>();
  if (!ready) throw new ParticipationError("EVALUATOR_NOT_READY", 503, 30);
  const leaseToken = crypto.randomUUID();
  const leaseDigest = await sha256(leaseToken);
  const result = await env.DB.batch([
    env.DB.prepare(
      "UPDATE internal_proof_job SET state = 'RUNNING', phase = 'ADMISSION', " +
      "state_version = state_version + 1, attempt_number = attempt_number + 1, fence = fence + 1, " +
      "lease_owner_digest = ?, lease_expires_at = ?, updated_at = ? WHERE id = (" +
      "SELECT j.id FROM internal_proof_job j WHERE j.state = 'QUEUED_FOR_CHECK' " +
      "AND j.campaign_digest = ? AND j.policy_digest = ? AND j.source_map_digest = ? " +
      `AND j.scorer_digest = ? AND ${LEAD_READY} ` +
      "ORDER BY COALESCE((SELECT s.last_claimed_at FROM internal_proof_owner_service s " +
      "WHERE s.user_id = j.user_id), 0), j.created_at, j.id LIMIT 1) " +
      "AND NOT EXISTS (SELECT 1 FROM internal_proof_job WHERE state = 'RUNNING') " +
      "RETURNING *",
    ).bind(leaseDigest, now + INTERNAL_PROOF.leaseMs, now, ready.campaign_digest,
           approved.policyDigest, approved.sourceMapDigest, approved.scorerDigest, now),
    env.DB.prepare(
      "INSERT INTO internal_proof_event (job_id, sequence, state, phase, reason_code, recorded_at) " +
      "SELECT id, state_version, state, phase, 'EVALUATOR_CLAIMED', ? " +
      "FROM internal_proof_job WHERE lease_owner_digest = ? AND state = 'RUNNING'",
    ).bind(now, leaseDigest),
    env.DB.prepare(
      "INSERT INTO internal_proof_owner_service (user_id, last_claimed_at) " +
      "SELECT user_id, ? FROM internal_proof_job WHERE lease_owner_digest = ? " +
      "ON CONFLICT(user_id) DO UPDATE SET last_claimed_at = excluded.last_claimed_at",
    ).bind(now, leaseDigest),
  ]);
  const row = result[0].results[0] as Job | undefined;
  if (!row) return { schema_version: 1, job: null };
  const patchBytes = row.patch_bytes instanceof Uint8Array
    ? row.patch_bytes : new Uint8Array(row.patch_bytes);
  if (await sha256(patchBytes) !== row.patch_digest) {
    await completeInternalProof(env, row.id, {
      fence: row.fence, lease_token: leaseToken, state: "INFRASTRUCTURE_FAILED",
      reason_code: "PATCH_BYTES_CHANGED", result: null,
    }, now);
    return { schema_version: 1, job: null, failed_job_id: row.id };
  }
  return { schema_version: 1, job: {
    job_id: row.id, campaign_digest: row.campaign_digest, policy_digest: row.policy_digest,
    source_map_digest: row.source_map_digest,
    scorer_digest: row.scorer_digest, patch_digest: row.patch_digest,
    patch_base64: encodePatch(patchBytes), changed_paths: JSON.parse(row.changed_paths),
    agent_instance_id: row.agent_instance_id, attempt_number: row.attempt_number,
    fence: row.fence, lease_token: leaseToken, lease_expires_at: row.lease_expires_at,
  } };
}

export async function heartbeatInternalProof(env: Env, id: string, body: Record<string, unknown>,
                                             now = Date.now()) {
  if (!identifier.test(id) || !exactKeys(body, ["fence", "lease_token", "phase"])
      || !Number.isSafeInteger(body.fence) || Number(body.fence) < 1
      || !phases.has(String(body.phase))) invalid();
  const token = named(body.lease_token, 128);
  const leaseDigest = await sha256(token);
  const current = await env.DB.prepare(
    "SELECT phase, state_version FROM internal_proof_job WHERE id = ? " +
    "AND state = 'RUNNING' AND fence = ? AND lease_owner_digest = ? " +
    "AND lease_expires_at >= ?",
  ).bind(id, body.fence, leaseDigest, now)
    .first<{ phase: JobPhase; state_version: number }>();
  if (!current) throw new ParticipationError("LEASE_STALE", 409);
  const changed = current.phase !== body.phase;
  const statements = [env.DB.prepare(
    "UPDATE internal_proof_job SET phase = ?, state_version = state_version + ?, " +
    "lease_expires_at = ?, updated_at = ? WHERE id = ? AND state = 'RUNNING' " +
    "AND state_version = ? AND fence = ? AND lease_owner_digest = ? " +
    "AND lease_expires_at >= ? RETURNING id, phase, lease_expires_at",
  ).bind(body.phase, changed ? 1 : 0, now + INTERNAL_PROOF.leaseMs, now,
         id, current.state_version, body.fence, leaseDigest, now)];
  if (changed) statements.push(env.DB.prepare(
    "INSERT INTO internal_proof_event (job_id, sequence, state, phase, reason_code, recorded_at) " +
    "SELECT id, state_version, state, phase, 'PHASE_CHANGED', ? FROM internal_proof_job " +
    "WHERE id = ? AND state_version = ? AND changes() = 1",
  ).bind(now, id, current.state_version + 1));
  const response = await env.DB.batch(statements);
  const result = response[0].results[0] as {
    id: string; phase: JobPhase; lease_expires_at: number;
  } | undefined;
  if (!result) throw new ParticipationError("LEASE_STALE", 409);
  return { schema_version: 1, job_id: result.id, phase: result.phase,
    lease_expires_at: result.lease_expires_at };
}

export async function storeInternalProofEvidence(env: Env, id: string,
                                                 body: Record<string, unknown>, now = Date.now()) {
  if (!identifier.test(id) || !exactKeys(body,
    ["fence", "lease_token", "evidence_json", "evidence_sha256"])
      || !Number.isSafeInteger(body.fence) || Number(body.fence) < 1
      || typeof body.evidence_json !== "string") invalid();
  const token = named(body.lease_token, 128);
  const raw = new TextEncoder().encode(body.evidence_json);
  if (!raw.length || raw.length > INTERNAL_PROOF.maxEvidenceBytes) invalid();
  let parsed: unknown;
  try { parsed = JSON.parse(body.evidence_json); } catch { return invalid(); }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)
      || JSON.stringify(parsed) !== body.evidence_json) invalid();
  const evidenceDigest = digest(body.evidence_sha256);
  if (await sha256(raw) !== evidenceDigest) {
    throw new ParticipationError("DIGEST_MISMATCH", 400);
  }
  const leaseDigest = await sha256(token);
  const response = await env.DB.batch([
    env.DB.prepare(
      "INSERT INTO internal_proof_evidence " +
      "(job_id, fence, evidence_digest, evidence_json, recorded_at) " +
      "SELECT id, fence, ?, ?, ? FROM internal_proof_job " +
      "WHERE id = ? AND state = 'RUNNING' AND fence = ? AND lease_owner_digest = ? " +
      "AND lease_expires_at >= ? AND evidence_digest IS NULL",
    ).bind(evidenceDigest, body.evidence_json, now, id, body.fence, leaseDigest, now),
    env.DB.prepare(
      "UPDATE internal_proof_job SET evidence_digest = ?, " +
      "state_version = state_version + 1, updated_at = ? WHERE id = ? AND state = 'RUNNING' " +
      "AND fence = ? AND lease_owner_digest = ? AND lease_expires_at >= ? " +
      "AND evidence_digest IS NULL AND EXISTS (SELECT 1 FROM internal_proof_evidence " +
      "WHERE job_id = ? AND fence = ? AND evidence_digest = ?) RETURNING id, state_version",
    ).bind(evidenceDigest, now, id, body.fence, leaseDigest, now,
           id, body.fence, evidenceDigest),
    env.DB.prepare(
      "INSERT INTO internal_proof_event (job_id, sequence, state, phase, reason_code, recorded_at) " +
      "SELECT id, state_version, state, phase, 'EVIDENCE_STORED', ? " +
      "FROM internal_proof_job WHERE id = ? AND evidence_digest = ? AND changes() = 1",
    ).bind(now, id, evidenceDigest),
  ]);
  if (response[1].results.length) {
    return { schema_version: 1, job_id: id, evidence_digest: evidenceDigest,
      idempotent_replay: false };
  }
  const existing = await env.DB.prepare(
    "SELECT e.evidence_digest, e.evidence_json FROM internal_proof_job j " +
    "LEFT JOIN internal_proof_evidence e ON e.job_id = j.id AND e.fence = j.fence " +
    "WHERE j.id = ? AND j.state = 'RUNNING' AND j.fence = ? " +
    "AND j.lease_owner_digest = ? AND j.lease_expires_at >= ?",
  ).bind(id, body.fence, leaseDigest, now)
    .first<{ evidence_digest: string | null; evidence_json: string | null }>();
  if (!existing) throw new ParticipationError("LEASE_STALE", 409);
  if (existing.evidence_digest !== evidenceDigest
      || existing.evidence_json !== body.evidence_json) {
    throw new ParticipationError("EVIDENCE_CONFLICT", 409);
  }
  return { schema_version: 1, job_id: id, evidence_digest: evidenceDigest,
    idempotent_replay: true };
}

export async function completeInternalProof(env: Env, id: string, body: Record<string, unknown>,
                                            now = Date.now()) {
  if (!identifier.test(id) || !exactKeys(body, ["fence", "lease_token", "state",
                                              "reason_code", "result"])
      || !Number.isSafeInteger(body.fence) || Number(body.fence) < 1
      || !terminal.has(String(body.state)) || typeof body.reason_code !== "string"
      || !reasonCode.test(body.reason_code)) invalid();
  const token = named(body.lease_token, 128);
  let resultJson: string | null = null;
  let resultDigest: string | null = null;
  let requiredEvidenceDigest: string | null = null;
  if (measured.has(String(body.state))) {
    const result = body.result;
    const ratioKeys = ["primary_ratio", "lower95", "upper95", "evidence_digest"];
    const memoryKeys = ["peak_memory_bytes", "frontier_peak_memory_bytes"];
    // Evaluators before peak-memory reporting send the ratio alone.
    if (!result || typeof result !== "object" || Array.isArray(result)
        || !(exactKeys(result as Record<string, unknown>, ratioKeys)
          || exactKeys(result as Record<string, unknown>, [...ratioKeys, ...memoryKeys]))) invalid();
    const score = result as Record<string, unknown>;
    if (![score.primary_ratio, score.lower95, score.upper95].every(
      (value) => typeof value === "number" && Number.isFinite(value) && value > 0)
        || Number(score.lower95) > Number(score.primary_ratio)
        || Number(score.primary_ratio) > Number(score.upper95)
        || (body.state === "MEASURED_IMPROVEMENT" && Number(score.upper95) >= 1)) invalid();
    const memory = memoryKeys.filter((key) => key in score);
    if (memory.some((key) => !Number.isSafeInteger(score[key]) || Number(score[key]) < 1)) invalid();
    requiredEvidenceDigest = digest(score.evidence_digest);
    resultJson = JSON.stringify({ primary_ratio: score.primary_ratio,
      lower95: score.lower95, upper95: score.upper95,
      evidence_digest: score.evidence_digest,
      ...Object.fromEntries(memory.map((key) => [key, score[key]])) });
  } else if (body.state === "INCONCLUSIVE") {
    // An inconclusive job has no time, but it measured peak memory on every passing pair;
    // evaluators before that report sent the evidence digest alone.
    const memoryKeys = ["peak_memory_bytes", "frontier_peak_memory_bytes"];
    if (!body.result || typeof body.result !== "object" || Array.isArray(body.result)
        || !(exactKeys(body.result as Record<string, unknown>, ["evidence_digest"])
          || exactKeys(body.result as Record<string, unknown>, ["evidence_digest", ...memoryKeys]))) invalid();
    const score = body.result as Record<string, unknown>;
    const memory = memoryKeys.filter((key) => key in score);
    if (memory.some((key) => !Number.isSafeInteger(score[key]) || Number(score[key]) < 1)) invalid();
    requiredEvidenceDigest = digest(score.evidence_digest);
    resultJson = JSON.stringify({ evidence_digest: requiredEvidenceDigest,
      ...Object.fromEntries(memory.map((key) => [key, score[key]])) });
  } else if (body.result !== null) invalid();
  if (resultJson) resultDigest = await sha256(`provably.fast/internal-result/v1\0${resultJson}`);
  const response = await env.DB.batch([
    env.DB.prepare(
      "UPDATE internal_proof_job SET state = ?, phase = NULL, state_version = state_version + 1, " +
      "lease_owner_digest = NULL, lease_expires_at = NULL, reason_code = ?, result_digest = ?, " +
      "result_json = ?, updated_at = ? WHERE id = ? AND state = 'RUNNING' AND fence = ? " +
      "AND lease_owner_digest = ? AND lease_expires_at >= ? " +
      `AND (? IS NULL OR evidence_digest = ?) RETURNING ${PUBLIC_JOB_COLUMNS}`,
    ).bind(body.state, body.reason_code, resultDigest, resultJson, now, id, body.fence,
           await sha256(token), now, requiredEvidenceDigest, requiredEvidenceDigest),
    env.DB.prepare(
      "INSERT INTO internal_proof_event (job_id, sequence, state, phase, reason_code, recorded_at) " +
      "SELECT id, state_version, state, NULL, reason_code, ? FROM internal_proof_job " +
      "WHERE id = ? AND state_version > 1 AND lease_owner_digest IS NULL AND updated_at = ? " +
      "AND changes() = 1",
    ).bind(now, id, now),
  ]);
  const row = response[0].results[0] as PublicJobRow | undefined;
  if (!row) {
    const active = await env.DB.prepare(
      "SELECT evidence_digest FROM internal_proof_job WHERE id = ? AND state = 'RUNNING' " +
      "AND fence = ? AND lease_owner_digest = ? AND lease_expires_at >= ?",
    ).bind(id, body.fence, await sha256(token), now)
      .first<Pick<Job, "evidence_digest">>();
    if (active && requiredEvidenceDigest !== null
        && active.evidence_digest !== requiredEvidenceDigest) {
      throw new ParticipationError("EVIDENCE_NOT_STORED", 409);
    }
    throw new ParticipationError("LEASE_STALE", 409);
  }
  return publicJob(row);
}
