// Rules for the stacks AI app builders use most (Supabase, Next.js, Vite): open databases and secrets
// shipped to the browser, two of the most damaging mistakes in apps built quickly.
// Pattern-based and single-file like the rest, so each rule says when it may be wrong. Beta.
import type { Control, Rule } from "../types.js";

const CODE = [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"];
const DRAFT = { mappedBy: "beta", reviewedAt: "pending" };
const GDPR32: Control = { framework: "gdpr", id: "Art. 32", title: "Security of processing" };
const OW = (n: string, title: string): Control => ({ framework: "owasp-top10", id: `A${n}:2025`, title });
const A01 = OW("01", "Broken Access Control"), A02 = OW("02", "Security Misconfiguration"), A04 = OW("04", "Cryptographic Failures"), A07 = OW("07", "Authentication Failures");
const rule = (r: Omit<Rule, "mappedBy" | "reviewedAt">): Rule => ({ ...r, ...DRAFT });

// Tables in schemas Supabase manages itself; RLS on these is not the app's job.
const SYSTEM_SCHEMA = /^(auth|storage|realtime|extensions|supabase_\w+|pg_\w+|graphql\w*|vault)\./i;
/** Tables created in this SQL file with no "enable row level security" for them in the same file. Pure. */
export function tablesWithoutRls(lines: string[], shared?: string): number[] {
  const text = (shared ?? lines.join("\n")).toLowerCase();
  // A loop that builds the statement for every table covers them all: format('alter table %I enable row level security', t).
  if (/format\(\s*'[^']*alter\s+table\s+[^']*%[is][^']*enable\s+row\s+level\s+security/.test(text)) return [];
  const out: number[] = [];
  lines.forEach((l, i) => {
    const m = /^\s*create\s+table\s+(if\s+not\s+exists\s+)?([\w."]+)/i.exec(l);
    if (!m) return;
    const full = m[2].replace(/"/g, "");
    if (SYSTEM_SCHEMA.test(full)) return;
    const name = full.split(".").pop()!.toLowerCase();
    const rls = new RegExp(`alter\\s+table\\s+(only\\s+)?(if\\s+exists\\s+)?("?\\w+"?\\.)?"?${name}"?\\s+enable\\s+row\\s+level\\s+security`);
    if (!rls.test(text)) out.push(i + 1);
  });
  return out;
}

// Signs that a function checks its caller: a user session, a JWT, a webhook signature or a shared secret.
const CALLER_CHECK = /auth\.getUser\(|auth\.getClaims\(|getClaims\(|jwtVerify\(|verify(Jwt|JWT|Token|Signature|Webhook|Request)\w*\(|constructEvent(Async)?\(|createHmac\(|timingSafeEqual|crypto\.subtle\.(verify|importKey)|Deno\.env\.get\(\s*["'][A-Z_]*(WEBHOOK|CRON|SHARED|SIGNING|CALLBACK|FUNCTION)[A-Z_]*SECRET["']/i;
// Reading a header is not checking it: the header must be compared, or a request must be turned away with 401/403
// (review P11: reading Authorization and passing it on, unchecked, is the stock template).
const HEADER_COMPARED = /headers\.get\([^)]*\)[^;\n]*(!==?|===?)|(!==?|===?)[^;\n]*headers\.get\(/;
const DENIES = /status\s*:\s*40[13]\b|\b40[13]\s*\)/;
/** Code with comments removed, so "// TODO: call verifyToken()" doesn't count as a check. Pure. */
const stripComments = (t: string) => t.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'`\\])\/\/.*$/gm, "$1");
const HIGH_IMPACT = /SERVICE_ROLE|service_role|sb_secret_|api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis|OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY/;
/** In supabase/config.toml: functions with verify_jwt = false whose code shows no caller check of its own. Pure. */
export function functionsWithoutAuth(lines: string[], _shared?: string, files: Record<string, string> = {}): Array<{ line: number; status: "gap" | "partial" }> {
  const out: Array<{ line: number; status: "gap" | "partial" }> = [];
  let fn = "";
  lines.forEach((l, i) => {
    const head = /^\s*\[functions\.([\w-]+)\]/.exec(l);
    if (head) { fn = head[1]; return; }
    if (/^\s*\[/.test(l)) { fn = ""; return; }
    if (!fn || !/^\s*verify_jwt\s*=\s*false\b/.test(l)) return;
    const own = Object.entries(files).filter(([p]) => p.includes(`supabase/functions/${fn}/`));
    if (!own.length) return; // the code isn't in this repo: nothing to judge
    // Follow imports of shared helpers (../_shared/auth.ts), so a check kept in a helper counts.
    const imported = Object.entries(files).filter(([p]) => /\/_shared\//.test(p) && own.some(([, t]) => t.includes(p.split("/").pop()!.replace(/\.(ts|js|mjs)$/, ""))));
    const text = [...own, ...imported].map(([, t]) => stripComments(t)).join("\n");
    if (CALLER_CHECK.test(text) || HEADER_COMPARED.test(text) || (DENIES.test(text) && /headers\.get\(/.test(text))) return;
    out.push({ line: i + 1, status: HIGH_IMPACT.test(own.map(([, t]) => t).join("\n")) ? "gap" : "partial" });
  });
  return out;
}

// Browser-exposed env prefixes: Next.js, Vite, Expo, Create React App, Nuxt, SvelteKit/Astro (PUBLIC_).
// No bare PUBLIC_: it matches ordinary constants like PUBLIC_WITH_PRIVATE_AGENT.
const PUBLIC_ENV = /\b(NEXT_PUBLIC|VITE|EXPO_PUBLIC|REACT_APP|NUXT_PUBLIC)_[A-Z0-9_]*/g;
// Services whose API keys are always server-side secrets (widget and analytics keys are often public, so not these).
const SECRET_SERVICE = /OPENAI|ANTHROPIC|CLAUDE|GEMINI|GOOGLE_AI|GROQ|MISTRAL|DEEPSEEK|COHERE|REPLICATE|ELEVENLABS|RESEND|SENDGRID|MAILGUN|POSTMARK|TWILIO|AWS|DATABASE|PINECONE|GITHUB_TOKEN|AI_GATEWAY|V0_|XAI|OPENROUTER|FIREWORKS|TOGETHER|PERPLEXITY/;
// Supabase projects keep their SQL in supabase/. Prisma or Drizzle migrations elsewhere talk to a database the
// browser can't reach, so row level security isn't the point there (found in the field test: 263 false alarms).
const SUPABASE_DIR = /(^|\/)supabase\//;
// Keys that are public by design and fine in the browser.
const PUBLIC_BY_DESIGN = /ANON|PUBLISHABLE|_PK_|PUBLIC_KEY|FIREBASE|MAPS|MAPBOX|POSTHOG|SENTRY_DSN|ALGOLIA_SEARCH|SITE_KEY|MEASUREMENT_ID|URL$|_URL_/;
// Words that make a name secret whatever service it belongs to. They win over the public list above:
// NEXT_PUBLIC_FIREBASE_ADMIN_PRIVATE_KEY and VITE_POSTHOG_PERSONAL_API_KEY are secrets (review P14).
// Also Vercel's: a Blob read-write token, a Vercel API token, and an Edge Config connection string (its URL carries the
// read token), studied in vercel/storage.
const SECRET_WORD = /SECRET|PRIVATE|SERVICE_ROLE|SB_SECRET|PASSWORD|PERSONAL_(API_KEY|ACCESS_TOKEN|TOKEN)|(DATABASE|POSTGRES|DB|MONGO(DB)?|REDIS)_URL|CONNECTION_STRING|READ_WRITE|VERCEL_(API_)?TOKEN|(EDGE|GLOBAL)_CONFIG$/;
/** A browser-exposed env name that holds a secret. Pure. */
export function publicSecretName(n: string): boolean {
  if (/FIREBASE\w*DATABASE_URL/.test(n)) return false; // Firebase's Realtime Database URL is public config
  if (SECRET_WORD.test(n)) return true;
  if (PUBLIC_BY_DESIGN.test(n)) return false;
  return SECRET_SERVICE.test(n) && /KEY|TOKEN/.test(n);
}

// Route files for sign-in, sign-up, one-time codes and password resets (Next.js, SvelteKit, Remix, Express-style folders).
const AUTH_ROUTE = /(^|\/)(api\/|app\/|routes\/|pages\/api\/|server\/|functions\/)(.*\/)?[^/]*((?<![\w-])auth(?![\w-])|login|log-in|signin|sign-in|signup|sign-up|(?<![\w-])register(?![\w-])|otp|one-time|magic-link|reset-password|forgot-password|password-reset|verify-code|2fa|mfa)[^/]*(\/[^/]+)?\.[cm]?[jt]s$/i;
const LIMITER = /rate.?limit|ratelimiter|throttl|slowDown|slow-down|@upstash\/ratelimit|rate-limiter-flexible|@arcjet|limiter\b|express-brute|bottleneck/i;
// Auth providers that limit sign-in attempts on their own servers: the route only hands the request over.
const PROVIDER_AUTH = /\bauth\.signInWith\w*\(|\bauth\.signUp\(|\bauth\.resetPasswordForEmail\(|@clerk\/|\bclerkClient\b|auth0|firebase\/auth|signInWithEmailAndPassword|cognito|@aws-amplify\/auth|stytch|workos/i;
const HANDLES_POST = /export\s+(async\s+)?(function|const)\s+POST\b|\b(app|router)\.post\s*\(|\bexport\s+const\s+actions\s*[:=]|method\s*===?\s*["']POST["']|export\s+(const|async function)\s+action\b|export\s*\{[^}]*\bPOST\b/;

export const stackRules: Rule[] = [
  rule({ id: "supabase.rls-disabled", title: "Database table without row level security", status: "partial", severity: "high", controls: [GDPR32, A01],
    fix: "Add `alter table <name> enable row level security;` and a policy that limits each row to its owner, for example `using (auth.uid() = user_id)`.",
    note: "In Supabase, a table without row level security can be read and changed by anyone with your public anon key, which ships in every browser. Lintsure looks across every SQL file in supabase/. Marked Partial: it may be switched on outside these files, for example in the dashboard.", extensions: [".sql"],
    pathMatch: SUPABASE_DIR,
    sharedContext: true, // RLS is often switched on in a later migration (field test, 50 repos)
    fileTest: tablesWithoutRls,
    seenIn: [{ title: "CVE-2025-48757: missing row level security let anyone read or write the tables of apps generated with Lovable", url: "https://www.cve.org/CVERecord?id=CVE-2025-48757", check: "https://cveawg.mitre.org/api/cve/CVE-2025-48757", expect: ["Lovable", "Row-Level Security"] }] }),
  rule({ id: "supabase.policy-allows-all", title: "Database policy that lets everyone in", status: "partial", severity: "high", controls: [GDPR32, A01],
    fix: "Limit the policy to the right people, for example `using (auth.uid() = user_id)`. Keep `using (true)` only for data that is meant to be public, such as published posts.",
    note: "`using (true)` or `with check (true)` turns row level security on but lets every request through, so the table is as open as having no security at all. Marked Partial: public read access can be intended.", extensions: [".sql"],
    pathMatch: SUPABASE_DIR,
    // A read-only policy (for select) that is open on purpose, such as published posts, is common and fine;
    // open insert, update, delete or "all" policies are the risk (field test, 139 repos).
    fileTest: (lines) => lines.flatMap((l, i) => {
      if (!/\b(using|with\s+check)\s*\(\s*true\s*\)/i.test(l)) return [];
      const start = lines.slice(Math.max(0, i - 8), i + 1).join(" ");
      // A policy for service_role alone changes nothing: that role skips row level security anyway (0.3.14 review).
      return /\bfor\s+select\b|\bto\s+service_role\s*(using|with|;|$)/i.test(start.slice(start.toLowerCase().lastIndexOf("create policy"))) ? [] : [i + 1];
    }) }),
  rule({ id: "supabase.function-no-auth", title: "Supabase Edge Function anyone can call", status: "partial", severity: "high", controls: [GDPR32, A01],
    fix: "Keep verify_jwt on for this function, or check the caller yourself at the top of the handler: supabase.auth.getUser() for users, or the provider's signature for a webhook.",
    note: "verify_jwt = false switches off Supabase's check that the caller is logged in, so anyone who knows the URL can call the function. Webhooks do this on purpose and verify a signature instead. Lintsure flags it only when the function's own code shows no check of its own. Marked Gap when the function also uses the service-role key or a paid AI API, because then anyone can read or change data, or spend your credits.",
    extensions: [".toml"], fileName: /^config\.toml$/, pathMatch: SUPABASE_DIR,
    sharedFiles: /(^|\/)supabase\/functions\/.+\.(ts|js|mjs)$/,
    fileTest: functionsWithoutAuth }),
  rule({ id: "secret.public-env", title: "Secret in a variable the browser can see", status: "gap", severity: "high", controls: [GDPR32, A04],
    fix: "Rename the variable without the public prefix (NEXT_PUBLIC_, VITE_ and so on), use it only in server code, and rotate the key, since it has already been shipped to browsers.",
    note: "Variables starting with NEXT_PUBLIC_, VITE_, EXPO_PUBLIC_ or REACT_APP_ are copied into the JavaScript every visitor downloads. Anyone can read a secret, service-role or private key put there. Keys that are public by design (Supabase anon, Stripe publishable, Firebase) are not flagged.",
    extensions: [...CODE, ".env"],
    unlessPath: /\.d\.ts$/, // type declarations (env.d.ts) name variables, they don't ship values (field test)
    test: (l) => {
      if (/^\s*(readonly\s+)?[A-Z0-9_]+\??\s*:\s*string\b/.test(l)) return false; // a typed field, not a value
      if (/^\s*databaseURL\s*:/.test(l)) return false; // a Firebase web config key: public by design (field-test review)
      return (l.match(PUBLIC_ENV) ?? []).some(publicSecretName);
    } }),
  rule({ id: "supabase.service-key-in-client", title: "Supabase service-role key used in browser code", status: "gap", severity: "high", controls: [GDPR32, A01],
    fix: "Use the service-role key only in server code (API routes, server actions, edge functions). In browser code, use the anon key with row level security, and rotate the service-role key if it was ever shipped.",
    note: "The service-role key skips every row level security rule. In a file marked \"use client\", or in browser-exposed env vars, it reaches every visitor, who can then read and change your whole database.", extensions: CODE,
    fileTest: (lines) => lines.some((l) => /^\s*["']use client["']/.test(l))
      ? lines.flatMap((l, i) => (/SERVICE_ROLE|service_role|sb_secret_/.test(l) ? [i + 1] : [])) : [] }),
  rule({ id: "build.sourcemaps-public", title: "Source maps published in production", status: "partial", severity: "low", controls: [A02],
    fix: "Turn off browser source maps for production, or upload them privately to your error tracker instead of serving them.",
    note: "Public source maps let anyone read your original front-end code, comments and file structure, which makes other weaknesses easier to find. Marked Partial: some teams publish them on purpose.", extensions: CODE,
    // Only Next.js's browser source maps: Vite's sourcemap: true is normal in libraries and CLIs (field test: 5 false alarms).
    fileName: /^next\.config\./,
    test: (l) => /productionBrowserSourceMaps\s*:\s*true/.test(l),
    patch: (l) => l.replace(/productionBrowserSourceMaps\s*:\s*true/, "productionBrowserSourceMaps: false") }),
  rule({ id: "release.env-not-ignored", title: "Env files not kept out of git", status: "partial", severity: "medium", controls: [GDPR32, A02],
    fix: "Add .env and .env.* to .gitignore (keep !.env.example if you share one), then check `git ls-files` for env files already committed and rotate any secret keys they held.",
    note: "The project keeps settings in .env files, but .gitignore has no line for them, so the next `git add .` can publish them. Marked Gap when a file holds a secret-looking value (a key, token or password without a public prefix such as VITE_ or NEXT_PUBLIC_). Partial when only public settings are in it. Example and template files (.env.example) don't count.",
    unseen: "Lintsure reads files, not git, so it can't tell whether the env file is already committed. Check with git ls-files.",
    extensions: [""], fileName: /^\.gitignore$/, pathMatch: /^\.gitignore$/,
    sharedFiles: /(^|\/)\.env(\.[\w.-]+)?$/,
    insert: "# Local settings and keys (suggested by Lintsure)\n.env\n.env.*\n!.env.example\n",
    fileTest: envNotIgnored }),
  rule({ id: "auth.no-rate-limit", title: "Login or password reset with no rate limit in sight", status: "partial", severity: "medium", controls: [A07],
    fix: "Limit how often one IP or account can try: a middleware limiter (for example @upstash/ratelimit, express-rate-limit or rate-limiter-flexible), or a firewall rule for this path. Lock or slow down after repeated failures.",
    note: "Without a limit, anyone can try passwords, one-time codes or reset links as fast as they like (CWE-307). Partial: a firewall, an API gateway or your auth provider may already limit this outside the code.",
    unseen: "Lintsure looked for a rate limiter in this file, middleware and package.json. It can't see limits set in a firewall, gateway or hosting dashboard.",
    confidence: "medium",
    extensions: CODE, pathMatch: AUTH_ROUTE, unlessPath: /\.(test|spec)\.[cm]?[jt]sx?$/,
    sharedFiles: /(^|\/)(package\.json|middleware\.[cm]?[jt]s|vercel\.json)$/,
    fileTest: authWithoutRateLimit }),
];

/** Auth route file: Partial on the line that handles POST, when neither this file, middleware nor package.json shows a
 *  rate limiter and the route doesn't hand sign-in to a provider that limits it. Pure. */
export function authWithoutRateLimit(lines: string[], _shared?: string, files: Record<string, string> = {}): Array<{ line: number; status: "partial" }> {
  const text = lines.join("\n");
  if (LIMITER.test(text) || PROVIDER_AUTH.test(text) || Object.values(files).some((t) => LIMITER.test(t))) return [];
  const i = lines.findIndex((l) => HANDLES_POST.test(l));
  return i < 0 ? [] : [{ line: i + 1, status: "partial" }];
}

// A secret-looking setting: the name says key, secret, token or password and it has no browser-public prefix.
const ENV_SECRET = /^\s*(?:export\s+)?(?!(?:VITE|NEXT_PUBLIC|REACT_APP|EXPO_PUBLIC|PUBLIC|NUXT_PUBLIC|GATSBY)_)(?![A-Z0-9_]*(?:PUBLISHABLE|ANON|PUBLIC))[A-Z0-9_]*(KEY|SECRET|TOKEN|PASSWORD|PRIVATE)[A-Z0-9_]*\s*=\s*["']?[^\s"'#]{8,}/m;

/** Root .gitignore: line 1 when the repo has a real .env file (not an example) and no ignore line mentions .env.
 *  Gap when one of those files holds a secret-looking value, Partial otherwise. Pure. */
export function envNotIgnored(lines: string[], _shared?: string, files: Record<string, string> = {}): { line: number; status: "gap" | "partial" }[] {
  const real = Object.entries(files).filter(([f]) => !/\.env\.(example|sample|template|dist|defaults?|schema)$/i.test(f) && !/(^|\/)(tests?|fixtures?|examples?|docs?)\//i.test(f));
  if (!real.length) return [];
  // Lenient on purpose: any non-negated pattern naming .env counts (.env, .env*, *.env, **/.env.local, /.env).
  if (lines.some((l) => { const t = l.trim(); return t && !t.startsWith("#") && !t.startsWith("!") && /\.env/.test(t); })) return [];
  return [{ line: 1, status: real.some(([, text]) => ENV_SECRET.test(text)) ? "gap" : "partial" }];
}
