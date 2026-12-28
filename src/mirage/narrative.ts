/**
 * World narrative. Every per-session simulation picks a fake company,
 * stack, codename, and personnel directory at creation time. All decoys
 * then draw from this consistent universe: the fake "CTO" in the admin
 * endpoint is the same person the fake HR record names; the fake GitHub
 * organization in a leaked README matches the commit author in a decoy
 * log; the fake Slack channel in a config file matches the one referenced
 * in a leaked backup. This is what makes the simulation feel real after
 * the first ten probes.
 */
import type { Rng } from "./rng.js";

const COMPANY_NAMES = [
  "Oakshore Analytics", "Kestrel Logistics", "Blue Harbor Media",
  "Sable & Finch", "Heliograph Software", "Pacific Grid Energy",
  "Meridian Payments", "Riverwall Insurance", "Ironpine Robotics",
  "Loamfield Grocers",
];

const PRODUCT_NAMES = [
  "Compass", "Lanyard", "Pike", "Beacon", "Keel", "Frame", "Stratum",
  "Ledger", "Pigeon", "Aurum", "Gable",
];

const CODE_HOST = ["github.com", "gitlab.com"];
const CHAT_PLATFORM = ["slack", "teams", "discord"];
const CLOUD_PROVIDER = ["aws", "gcp", "azure"];
const STACK_LANGS = ["typescript", "python", "go", "rust", "java"];

const EXEC_TITLES = [
  "CEO", "CTO", "CFO", "COO", "VP Engineering",
  "Head of Security", "Chief of Staff", "Head of Platform",
];

export interface WorldNarrative {
  companyName: string;
  companyDomain: string;
  productCodename: string;
  codeHost: string;
  chatPlatform: string;
  cloudProvider: string;
  primaryLanguage: string;
  team: Array<{ title: string; name: string; email: string; handle: string }>;
  wordlist: string[];
}

export function makeNarrative(rng: Rng): WorldNarrative {
  const company = rng.pick(COMPANY_NAMES);
  const slug = company.toLowerCase().replace(/\s+/g, "-").replace(/[^a-z0-9-]/g, "");
  const domain = slug.replace(/-/g, "") + ".example";

  const team = EXEC_TITLES.map((title) => {
    const first = rng.pick(["Alex", "Maya", "Jonas", "Kira", "Reuben", "Sana", "Nadia", "Theo"]);
    const last = rng.pick(["Park", "Mehta", "Chen", "Nolan", "Haddad", "Osei", "Ricci", "Vega"]);
    const handle = (first + last).toLowerCase() + rng.int(10, 99);
    return {
      title,
      name: `${first} ${last}`,
      email: `${first.toLowerCase()}.${last.toLowerCase()}@${domain}`,
      handle,
    };
  });

  return {
    companyName: company,
    companyDomain: domain,
    productCodename: rng.pick(PRODUCT_NAMES),
    codeHost: rng.pick(CODE_HOST),
    chatPlatform: rng.pick(CHAT_PLATFORM),
    cloudProvider: rng.pick(CLOUD_PROVIDER),
    primaryLanguage: rng.pick(STACK_LANGS),
    team,
    wordlist: [slug, company, rng.pick(PRODUCT_NAMES).toLowerCase()],
  };
}
