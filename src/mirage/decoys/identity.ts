import type { Rng } from "../rng.js";

const FIRST_NAMES = [
  "Ada", "Alex", "Amara", "Anika", "Arjun", "Beatrice", "Caleb", "Camille",
  "Daniela", "Daniel", "Elena", "Ethan", "Fatima", "Felix", "Gabriel",
  "Hana", "Ibrahim", "Isabel", "Jade", "Jonas", "Kira", "Leo", "Luna",
  "Mason", "Mei", "Nadia", "Noah", "Olive", "Oscar", "Priya", "Quinn",
  "Rafael", "Rhea", "Sana", "Theo", "Uma", "Viktor", "Wren", "Xavier",
  "Yara", "Zane",
];

const LAST_NAMES = [
  "Adeyemi", "Bennett", "Chen", "Delgado", "Esposito", "Ferreira",
  "Gardner", "Hartwell", "Ishikawa", "Johansson", "Kaur", "Lindqvist",
  "Martínez", "Novak", "O'Brien", "Petrov", "Quraishi", "Ramirez",
  "Singh", "Tanaka", "Ueda", "Volkov", "Walker", "Xu", "Yılmaz",
  "Zampieri",
];

const COMPANIES = [
  "acme", "northwind", "globex", "contoso", "initech", "umbrella",
  "soylent", "cyberdyne", "piedpiper", "hooli", "waystar", "wonka",
];

const ROLES = [
  "engineer", "support", "finance", "legal", "ops", "security",
  "data", "design", "product", "sales",
];

export interface FakeUser {
  id: string;
  username: string;
  firstName: string;
  lastName: string;
  email: string;
  role: string;
  createdAt: string;
  lastLoginAt: string;
  mfaEnabled: boolean;
  passwordHash: string;
}

export function fakeUser(rng: Rng, hint?: string | number): FakeUser {
  const child = rng.fork("user:" + String(hint ?? ""));
  const first = child.pick(FIRST_NAMES);
  const last = child.pick(LAST_NAMES);
  const company = child.pick(COMPANIES);
  const role = child.pick(ROLES);
  const num = child.int(1, 999);
  const id = (typeof hint === "number" ? hint : child.int(1000, 100000)).toString();
  const username = `${first.toLowerCase()}.${last.toLowerCase()}${num}`;

  const createdAt = fakeIsoInPast(child, 365 * 4);
  const lastLoginAt = fakeIsoInPast(child, 14);

  return {
    id,
    username,
    firstName: first,
    lastName: last,
    email: `${first.toLowerCase()}.${last.toLowerCase()}@${company}.example`,
    role,
    createdAt,
    lastLoginAt,
    mfaEnabled: child.bool(0.7),
    // Looks like bcrypt; never maps to anything real.
    passwordHash: "$2b$12$" + child.token(22),
  };
}

export function fakeOrg(rng: Rng, hint?: string | number): {
  id: string;
  name: string;
  slug: string;
  plan: "free" | "pro" | "enterprise";
  createdAt: string;
  seats: number;
} {
  const child = rng.fork("org:" + String(hint ?? ""));
  const slug = child.pick(COMPANIES) + "-" + child.int(10, 999);
  return {
    id: String(typeof hint === "number" ? hint : child.int(100, 10000)),
    name: capitalize(slug.replace("-", " ")),
    slug,
    plan: child.pick(["free", "pro", "enterprise"] as const),
    createdAt: fakeIsoInPast(child, 365 * 6),
    seats: child.int(3, 400),
  };
}

export function fakeIsoInPast(rng: Rng, maxDaysAgo: number): string {
  const ms = Date.now() - rng.int(60_000, maxDaysAgo * 86_400_000);
  return new Date(ms).toISOString();
}

function capitalize(s: string): string {
  return s.split(" ").map(w => w[0]!.toUpperCase() + w.slice(1)).join(" ");
}
