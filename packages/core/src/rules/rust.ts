// Rust. The same rule ids as the other languages, read the Rust way: a rule keeps its title, fix and framework
// mappings, and `variants` swaps in the check below for .rs files and Cargo.toml. Our own reading of the public
// guidance for secure Rust; pattern checks on text, so anything that depends on where a value comes from is Partial.
import type { Rule, Status } from "../types.js";

type Hit = number | { line: number; status: Status };
export type Variant = NonNullable<Rule["variants"]>[string];
const DRAFT = { mappedBy: "beta", reviewedAt: "pending" };

// Names that usually hold what a caller sent. Rust handlers take extractors (Path, Query, Json, Form) and name the
// value after them.
const INPUT = /\b(req|request|params?|query|body|input|args|form|payload|user_input|search|term)\b/;
// Table and column names, placeholder lists and CONSTANTS are the program's own text, not values.
const OWN_TEXT = { test: (p: string) => /^\s*&?(self\.)?[A-Z][A-Z0-9_]*\s*$/.test(p) || /^\s*&?(self\.)?[\w.]*(table|column|cols|columns|fields|placeholders?|schema|alias|order_by|sort_field|direction|marks|binds)\w*(\(\))?\s*$/i.test(p) };
// A whole statement, or a piece of one with a value written inside quotes (" AND name = '{}'"), as query builders add.
// The piece is matched in upper case only: "no session or archive matching '{}'" is a sentence (field test).
const SQL_SHAPE = { test: (t: string) => /(?<![.\w])(SELECT\b[^"]*\bFROM\b|INSERT\s+INTO\b|UPDATE\s+[\w."{}]+\s+SET\b|DELETE\s+FROM\b)/i.test(t) || /\b(WHERE|AND|OR|SET)\b[^"']*(=|<>|!=|\bLIKE\b)\s*'%?\{[^}]*\}%?'/.test(t) };
// A format! handed straight to an error or a log line is a message that quotes SQL, not a query.
const MESSAGE_BEFORE = /\b(Err|anyhow|bail|panic|expect|context|with_context|msg|error|warn|info|debug|trace|println|eprintln|assert\w*|unreachable|todo)!?\s*\(\s*&?\s*$/;

/** Text with string and char literals emptied, so braces and words inside them don't count. Lifetimes ('a) are kept. Pure. */
export const rustCode = (l: string) => l.replace(/b?r(#*)"[\s\S]*?"\1/g, '""').replace(/b?"(?:\\.|[^"\\])*"/g, '""').replace(/b?'(?:\\.|[^'\\])'/g, "''").replace(/\/\/.*$/, "");

/** Marks lines inside test code: a `#[cfg(test)]` item, or a function under `#[test]`, `#[tokio::test]`, `#[rstest]`
 *  or `#[bench]`. Rust keeps its unit tests in the source file, so a folder name can't tell them apart. Pure. */
export function rustTestLines(lines: string[]): boolean[] {
  const out = new Array<boolean>(lines.length).fill(false);
  for (let i = 0; i < lines.length; i++) {
    if (out[i] || !/^\s*#\[\s*(cfg\(\s*(all\([^)]*\b)?test\b|test\b|bench\b|rstest\b|[\w:]+::test\b|test_case\b|proptest\b|quickcheck\b)/.test(lines[i])) continue;
    let depth = 0, opened = false, j = i;
    for (; j < lines.length && j - i < 4000; j++) {
      const code = rustCode(lines[j]);
      if (!opened && j > i + 8) break; // an attribute with no item under it
      for (const c of code) { if (c === "{") { depth++; opened = true; } else if (c === "}") depth--; }
      out[j] = true;
      if (opened ? depth <= 0 : /;\s*$/.test(code) && !/^\s*#\[/.test(code)) break; // `mod tests;` and `use` end at the ;
    }
  }
  return out;
}

/** Lines i.. joined until the brackets opened on line i are closed (at most `max` lines). Pure. */
function joined(lines: string[], i: number, max = 10): string {
  let depth = 0, out = "";
  for (let j = i; j < lines.length && j - i < max; j++) {
    out += (j > i ? " " : "") + lines[j].trim();
    for (const c of rustCode(lines[j])) { if (c === "(" || c === "[" || c === "{") depth++; else if (c === ")" || c === "]" || c === "}") depth--; }
    if (depth <= 0 && /[;,)}]\s*$/.test(rustCode(lines[j]).trim())) break;
  }
  return out;
}
/** Names the enclosing function takes from the request: handler arguments typed or unpacked as Path, Query, Json or
 *  Form (axum, actix-web, rocket). Looks up to 60 lines back for the signature. Pure. */
export function handlerInputs(lines: string[], i: number): Set<string> {
  let start = i; for (; start >= 0 && i - start < 60 && !/\bfn\s+\w+/.test(lines[start]); start--);
  if (start < 0 || !/\bfn\s+\w+/.test(lines[start])) return new Set();
  let sig = ""; for (let j = start; j < lines.length && j - start < 12; j++) { sig += " " + lines[j]; if (/\{\s*$/.test(rustCode(lines[j]))) break; }
  const names = [...sig.matchAll(/\b(?:Path|Query|Json|Form)\(\s*\(?([\w\s,]{1,200}?)\)?\s*\)\s*:/g)].flatMap((m) => m[1].split(",").map((x) => x.replace(/\bmut\b/, "").trim()));
  if (/\b(Res|ResMut|Commands|EventReader|EventWriter)\b/.test(sig)) return new Set(); // a game-engine system, not a request handler
  for (const m of sig.matchAll(/\b(\w+)\s*:\s*(?:[\w:]+::)?(?:Path|Query|Json|Form)\s*<(?!\s*[(&])/g)) names.push(m[1]);
  return new Set(names.filter(Boolean));
}
// Gap when a value is named like request data or is one of the handler's request arguments; Partial otherwise.
const byName = (parts: string[], inputs?: Set<string>): boolean | "partial" =>
  (parts.some((p) => INPUT.test(p) || inputs?.has(/^&?\s*(\w+)/.exec(p)?.[1] ?? "")) ? true : "partial");
const hit = (line: number, v: boolean | "partial"): Hit[] => (v === true ? [line] : v === "partial" ? [{ line, status: "partial" }] : []);

/** SQL text built with format! or + from a value. Gap when the value is named like request data or is a request
 *  argument of the handler; Partial when it may be the program's own text. sqlx::query! and bind() are the safe forms. Pure. */
export function rustSql(lines: string[]): Hit[] {
  return lines.flatMap((l, i): Hit[] => {
    const at = l.indexOf("format!(");
    if (at >= 0 && !MESSAGE_BEFORE.test(l.slice(0, at)) && !/\bAssertSqlSafe\(\s*$/.test(l.slice(0, at))) {
      const text = joined(lines, i).slice(joined(lines, i).indexOf("format!("));
      const m = /^format!\(\s*(?:r#*)?"((?:\\.|[^"\\])*)"/.exec(text);
      if (!m || !SQL_SHAPE.test(m[1])) return [];
      const holes = [...m[1].replace(/\{\{|\}\}/g, "").matchAll(/\{([^}:]*)(:[^}]*)?\}/g)];
      if (!holes.length) return [];
      const args = text.slice(m[0].length).replace(/\)\s*[;,)?.\w\s]*$/, "").split(",").map((s) => s.trim()).filter(Boolean);
      const parts = [...holes.map((h) => h[1]).filter(Boolean), ...args];
      if (parts.length && parts.every((p) => OWN_TEXT.test(p))) return [];
      return hit(i + 1, byName(parts, handlerInputs(lines, i)));
    }
    const plus = /"((?:\\.|[^"\\])*)"\s*(?:\.(?:to_string|to_owned|into)\(\))?\s*\)?\s*\+\s*&?\s*([\w.]+)/.exec(l);
    return plus && SQL_SHAPE.test(plus[1]) && !OWN_TEXT.test(plus[2]) ? hit(i + 1, byName([plus[2]], handlerInputs(lines, i))) : [];
  });
}

const SHELLS = /^(sh|bash|zsh|dash|ksh|fish|cmd|cmd\.exe|powershell|powershell\.exe|pwsh)$/;
/** A shell started with -c (or /C) and a command that is built, not fixed text. Command::new(program).arg(value)
 *  runs no shell, so it is never reported. Pure. */
export function rustShell(lines: string[]): Hit[] {
  return lines.flatMap((l, i): Hit[] => {
    const m = /\bCommand::new\(\s*"([^"]+)"\s*\)/.exec(l);
    if (!m || !SHELLS.test(m[1].split(/[\\/]/).pop() ?? "")) return [];
    let chain = "";
    for (let j = i; j < lines.length && j - i < 12; j++) { chain += " " + lines[j].trim(); if (/;\s*$/.test(rustCode(lines[j]))) break; }
    const flag = /"(-c|-lc|-ic|\/C|\/c|-Command|-command)"/.exec(chain);
    if (!flag) return [];
    const arg = /^\s*[\])]*\s*(?:\.args?\(\s*\[?|,)\s*([^;]*)/.exec(chain.slice(flag.index + flag[0].length))?.[1] ?? "";
    if (!arg || /^&?\s*b?"(?:\\.|[^"\\])*"\s*[\])]/.test(arg)) return []; // fixed text
    const built = /^&?\s*format!\(\s*"((?:\\.|[^"\\])*)"/.exec(arg);
    if (built && !/\{[^}]*\}/.test(built[1].replace(/\{\{|\}\}/g, ""))) return [];
    return hit(i + 1, byName([arg], handlerInputs(lines, i)));
  });
}

/** Certificate or host-name checks switched off in reqwest, native-tls, openssl or rustls. Pure. */
export function rustTlsOff(l: string): boolean | "partial" {
  if (/\bdanger_accept_invalid_(certs|hostnames)\s*(\(\s*true\s*\)|[:=]\s*true\b)|\bSslVerifyMode::NONE\b/.test(l)) return true;
  // Switched by a setting, or a verifier of the team's own (it may pin a certificate, or accept everything).
  if (/\bfn\s+danger_accept_invalid_/.test(l)) return false; // the HTTP client's own builder method
  return /\.\s*danger_accept_invalid_(certs|hostnames)\(\s*(?!false\b)[^)\s]|\.dangerous\(\)\s*\.\s*(set_certificate_verifier|with_custom_certificate_verifier)\(|\bimpl\s+(\w+::)*ServerCertVerifier\s+for\b/.test(l) ? "partial" : false;
}

const OPEN_ORIGIN = /\.allow_any_origin\(\)|\bAllowOrigin::(mirror_request|any)\(\)|\bAllowOrigin::predicate\(\s*\|[^|]*\|\s*true\s*\)|\.allow_origin\(\s*(\w+::)*Any\s*\)|\bAllowedOrigins::all\(\)|\.allowed_origin_fn\(\s*\|[^|]*\|\s*true\s*\)/;
const WITH_CREDENTIALS = /\.allow_credentials\(\s*true\s*\)|\.supports_credentials\(\)|\ballow_credentials\s*:\s*true/;
/** Any origin together with credentials: the two presets that pair them (actix-cors Cors::permissive, tower-http
 *  CorsLayer::very_permissive), or an open or mirrored origin with credentials switched on nearby. Pure. */
export function rustCors(lines: string[]): Hit[] {
  return lines.flatMap((l, i): Hit[] => {
    if (/\bCors::permissive\(\)|\bCorsLayer::very_permissive\(\)/.test(l)) return [i + 1];
    if (!OPEN_ORIGIN.test(l)) return [];
    const near = lines.slice(Math.max(0, i - 12), i + 13).join("\n");
    return WITH_CREDENTIALS.test(near) && !/\.send_wildcard\(\)/.test(near) ? [i + 1] : [];
  });
}

const FAST_HASH = /\bmd5::compute\(|\b(Md5|Sha1|Sha224|Sha256|Sha384|Sha512)::(new|digest|new_with_prefix)\(|\bsha1::Sha1::from\(|\bdigest::(MD5|SHA1_FOR_LEGACY_USE_ONLY|SHA256|SHA512)\b|\bMessageDigest::(md5|sha1|sha256|sha512)\(\)/;
/** A fast hash (MD5, SHA-1, plain SHA-2) used on a password. The same hash on a file or a cache key is fine and is
 *  not reported, so a password must be named on the line or right next to it. Pure. */
export function rustPasswordHash(lines: string[]): Hit[] {
  const PASSWORD = /\bpass(word|wd|phrase)\w*|\bpwd\b/i;
  return lines.flatMap((l, i): Hit[] => {
    // The password is hashed on this line, or fed in on the next two (hasher.update(password)).
    if (!FAST_HASH.test(l) || !(PASSWORD.test(rustCode(l)) || lines.slice(i + 1, i + 3).some((x) => /\.(update|chain_update|input)\(/.test(x) && PASSWORD.test(rustCode(x))))) return [];
    const near = lines.slice(Math.max(0, i - 6), i + 7).join(" ");
    // A key-stretching step around it, or a login handshake the server dictates (MySQL, Postgres, HTTP digest), is not storage.
    if (/\b(pbkdf2|hkdf|hmac|argon2|scrypt|bcrypt)\b|scramble|challenge|handshake|nonce|\bsalt\b/i.test(near)) return [];
    // MD5 and SHA-1 are broken for this; plain SHA-2 is only too fast, and is also used to fingerprint a value.
    return /md5|sha1/i.test(l) ? [i + 1] : [{ line: i + 1, status: "partial" }];
  });
}

const SECRET_ENV = /\benv::var\(\s*"[A-Z0-9_]*(SECRET|JWT|SIGNING_KEY|ENCRYPTION_KEY|SESSION_KEY|COOKIE_KEY|PRIVATE_KEY)[A-Z0-9_]*"\s*\)/;
const PASSWORD_ENV = /\benv::var\(\s*"[A-Z0-9_]*(PASSWORD|PASSWD)[A-Z0-9_]*"\s*\)/;
const FALLBACK_TEXT = /\.unwrap_or(_else)?\(\s*(\|[^|]*\|\s*)?(String::from\(\s*)?"[^"\s]{4,}"/;
const fallback = (env: RegExp) => (lines: string[]): Hit[] => lines.flatMap((l, i) => (env.test(l) && FALLBACK_TEXT.test(lines.slice(i, i + 3).join(" ")) ? [i + 1] : []));
/** A signing secret that is text in the code: a fallback used when the variable is unset, or a const. Pure. */
export function rustDefaultSecret(lines: string[]): Hit[] {
  return [...fallback(SECRET_ENV)(lines), ...lines.flatMap((l, i) =>
    {
      // The name must end with the word (JWT_SECRET, not SECRET_PREFIX or SECRET_ENV_VAR), and the value must be a key,
      // not the name of a variable or a file (field test: 9 of 9 such constants held a name).
      const m = /\b(?:const|static)\s+(\w*(?:SECRET|SECRET_KEY|JWT_KEY|SIGNING_KEY|HMAC_KEY))\s*:\s*&\s*(?:'static\s+)?(?:str|\[u8(?:;\s*\d+)?\])\s*=\s*b?"([^"]{4,})"/.exec(l);
      return m && !/DUMMY|TEST|EXAMPLE|FAKE|MOCK|PLACEHOLDER/i.test(m[1]) && !/^[A-Z][A-Z0-9_]*$|^[\w-]+\.\w{2,5}$|^secret$/i.test(m[2]) ? [i + 1] : [];
    }),
    // An encryption key that is bytes written in the code. Partial: it may be a published test vector.
    ...lines.flatMap((l, i): Hit[] => (FIXED_KEY.test(l) && !/\blet\s+mut\b/.test(l) ? [{ line: i + 1, status: "partial" }] : []))];
}
// Bytes written out: b"..." or [0, 1, 2, ...] or [3; 32].
const BYTES = String.raw`(?:b"[^"]+"|\[\s*(?:0x)?[0-9a-fA-F]+(?:u8)?\s*[,;][^\]]*\])`;
const FIXED_KEY = new RegExp(String.raw`\b(?:Secret)?Key(?:::<[^>]*>)?::(?:from_slice|new_from_slice|clone_from_slice|from)\(\s*&?\s*${BYTES}|\b(?:Aes\d+\w*|ChaCha20Poly1305|XChaCha20Poly1305|Hmac(?:::<[^>]*>)?|LessSafeKey|UnboundKey)::(?:new|new_from_slice)\(\s*(?:&?\s*\w+\s*,\s*)?&?\s*${BYTES}|\blet\s+\w*key(?:_bytes)?\s*(?::[^=]+)?=\s*(?:&?\s*${BYTES}|GenericArray::from(?:_slice)?\(\s*&?\s*${BYTES})`);
// A nonce or IV that is the same bytes for every message.
const FIXED_NONCE = new RegExp(String.raw`\b(?:X?Nonce|Iv)(?:::<[^>]*>)?::(?:from_slice|clone_from_slice|from|assume_unique_for_key)\(\s*&?\s*${BYTES}|\blet\s+(?:nonce|iv)\s*(?::[^=]+)?=\s*&?\s*${BYTES}`);

const LOG_MACRO = /\b(println|eprintln|print|eprint|dbg|info|warn|error|debug|trace)!\s*\(/;
const SECRET_NAME = /\b(secret|authorization|api_?key|bearer|access_token|refresh_token|private_?key|client_secret|password|passwd)\b/i;
/** A secret, token or password among the values of a print or log macro. Whether it is set, or how long it is, is
 *  safe to log. In a lexer or a model client "token" means a word, so there only the other names count. Pure. */
export function rustLogSecret(lines: string[]): Hit[] {
  const text = lines.join("\n");
  const wordTokens = /\b(Token(Kind|Type|Stream|Tree)?|Lexer|Tokenizer|tokenize|max_tokens|num_tokens|token_count|input_tokens|output_tokens)\b/.test(text)
    || (/\.tokens\(\)/.test(text) && /\b(parser|parsed|lexer|syntax|ast)\b/i.test(text)); // a token list in a file about parsing
  return lines.flatMap((l, i): Hit[] => {
    const m = LOG_MACRO.exec(l);
    if (!m || /\$\w+|\$\(/.test(l)) return []; // a macro definition passes its arguments on, whatever they are named
    const args = joined(lines, i, 6).slice(joined(lines, i, 6).indexOf(m[0]) + m[0].length);
    // Values named inside the text ({token}, {password:?}) plus everything outside the quotes.
    const named = [...args.matchAll(/"((?:\\.|[^"\\])*)"/g)].flatMap((s) => [...s[1].matchAll(/\{(\w+)[:}]/g)].map((x) => x[1]));
    const values = (named.join(" ") + " " + rustCode(args)).replace(/[\w.]+\.(len|is_some|is_none|is_empty|is_ok|is_err)\(\)/g, "")
      .replace(/\b\w*(mask|redact|safe|hash|obfuscat|scrub|truncat|preview|fingerprint|censor|hide|sanitiz)\w*\([^()]*\)/gi, ""); // a helper that hides the value
    return SECRET_NAME.test(values) || (!wordTokens && /\btoken\b/i.test(values)) ? [i + 1] : [];
  });
}

const UNSAFE_REASON = /\b(safety|sound|invariant|alive|outlives?|lifetime|owns|owned|transfers?|valid|initiali[sz]ed|aligned|non-?null|null|in bounds|within bounds|bounds[- ]checked|checked|guarantee[sd]?|never|always|depends only|exclusive|unique|pinned|intended)\b/i;
const UNSAFE_TRAIT = /\b(Send|Sync)\b/; // the trait names, not the verbs
/** `unsafe` with nothing written down about why it is sound: no SAFETY comment on the lines above it or on its own
 *  line. The first one in a file is reported, so a file full of FFI calls is one finding, not a wall of them. Pure. */
export function rustUnsafe(lines: string[]): Hit[] {
  const marked: Hit[] = [];
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i];
    if (/^\s*(\/\/|\/\*)/.test(l) || !/\bunsafe\s*\{|\bunsafe\s+impl\b/.test(rustCode(l))) continue;
    // Setting an environment variable is unsafe since the 2024 edition because of threads, not memory.
    if (/\benv::(set_var|remove_var)\b|\bdotenv\w*\b/.test(lines.slice(i, i + 3).join(" "))) continue;
    if (/safety|sound|invariant/i.test(lines.slice(Math.max(0, i - 6), i + 1).filter((x) => /\/\/|\/\*|^\s*\*/.test(x)).join(" "))) continue;
    // The note may also be the block's first lines, or a plain comment right above it (past any attribute) that
    // gives the reason without the word. A doc comment describes the item, so it does not count.
    if (/safety|sound|invariant/i.test(lines.slice(i + 1, i + 3).filter((x) => /^\s*\/\//.test(x)).join(" "))) continue;
    // Generated by a macro (`unsafe impl #trait for #name`): the safety note belongs to the trait, not to each use.
    if (/\bunsafe\s+impl\s+#/.test(rustCode(l))) continue;
    // When the block sits on a later line of one statement (`let x =` above it), the comment is above that statement.
    let j = i - 1; while (j >= 0 && lines[j].trim() && !/^\s*(\/\/|#!?\[)/.test(lines[j]) && !/[;{}]\s*$/.test(rustCode(lines[j]))) j--;
    while (j >= 0 && /^\s*#!?\[/.test(lines[j])) j--;
    // Field count: 21 files had such a comment and 13 of them said what the code does, not why it is sound. So the
    // comment has to give a reason: something that stays alive, is owned, is checked, or holds always or never.
    let note = ""; for (let k = j; k >= 0 && /^\s*\/\/(?!\/)/.test(lines[k]); k--) note += " " + lines[k];
    if (UNSAFE_REASON.test(note) || UNSAFE_TRAIT.test(note)) continue;
    marked.push(i + 1);
    if (!/lintsure-ignore\b/.test(l)) break; // a marked line is dropped by the scan as reviewed, so the search goes on
  }
  return marked;
}

const DEP_TABLE = /^\[(workspace\.)?(build-)?dependencies(\.[\w-]+)?\]|^\[target\..+\.(build-)?dependencies(\.[\w-]+)?\]/;
/** Cargo.toml: a dependency that takes any version ("*"). Pure. */
export function cargoAnyVersion(lines: string[]): Hit[] {
  let inDeps = false;
  return lines.flatMap((l, i): Hit[] => {
    if (/^\s*\[/.test(l)) inDeps = DEP_TABLE.test(l.trim());
    return inDeps && /^\s*[\w-]+\s*=\s*"\*"|\bversion\s*=\s*"\*"/.test(l) ? [i + 1] : [];
  });
}
/** Cargo.toml: a dependency taken from a git branch or tag, which can move, with no commit (`rev`) named. Plain http
 *  is a Gap. Partial otherwise: a committed Cargo.lock holds the commit until the next `cargo update`. Pure. */
export function cargoGitSource(lines: string[]): Hit[] {
  let inDeps = false;
  return lines.flatMap((l, i): Hit[] => {
    if (/^\s*\[/.test(l)) inDeps = DEP_TABLE.test(l.trim());
    if (!inDeps || !/\bgit\s*=\s*"/.test(l)) return [];
    if (/\bgit\s*=\s*"(http|git):\/\//.test(l)) return [i + 1];
    // A [dependencies.name] table spreads its keys over the following lines.
    let table = l; for (let j = i + 1; j < lines.length && !/^\s*\[/.test(lines[j]) && /^\s*[\w-]+\s*=/.test(lines[j]) && !/\{/.test(l); j++) table += " " + lines[j];
    return /\brev\s*=\s*"/.test(table) ? [] : [{ line: i + 1, status: "partial" as const }];
  });
}

/** A call that hands out memory in a state safe Rust never allows. Memory read before it is set is undefined
 *  behaviour whatever the comment says; a reinterpreted or zero-filled value is sound for some types only. Pure. */
export function rustMemory(l: string): boolean | "partial" {
  const c = rustCode(l);
  if (/\bfn\s+(transmute|zeroed|uninitialized)\b/.test(c)) return false;
  if (/\bmem::uninitialized\s*(::<[^>(]*>)?\(\)|\buninit\(\)\s*\.\s*assume_init\(\)/.test(c)) return true;
  if (/\btransmute(_copy)?\s*(::<[^(]*>)?\(/.test(c)) return "partial";
  // A zero-filled C struct handed to the operating system to fill in is how those calls are made (field test: 50 of
  // 55 zeroed calls in one project). The type is named in capitals or comes from a system crate.
  return /\bmem::zeroed\s*(::<[^>(]*>)?\(\)/.test(c) && !/:\s*(\w+::)*[A-Z][A-Z0-9_]{2,}\b|zeroed::<(\w+::)*[A-Z][A-Z0-9_]{2,}>|\b(libc|winapi|windows(_sys)?|nix)::|\bsockaddr|\bsigaction|\btermios|\bstat\b/.test(c) ? "partial" : false;
}

/** A public `unsafe fn` whose doc comment has no Safety section: callers are told nothing about what they must
 *  guarantee. The first one in a file is reported. Pure. */
export function rustUnsafeFn(lines: string[]): Hit[] {
  const marked: Hit[] = [];
  for (let i = 0; i < lines.length; i++) {
    if (!/^\s*pub\s+(const\s+)?unsafe\s+(extern\s+""\s+)?fn\s+\w+/.test(rustCode(lines[i]))) continue;
    let j = i - 1, doc = "";
    for (; j >= 0 && /^\s*(\/\/|#!?\[|\/\*|\*)/.test(lines[j]); j--) doc += lines[j];
    if (/safety|sound|invariant|must\b/i.test(doc)) continue;
    marked.push(i + 1);
    if (!/lintsure-ignore\b/.test(lines[i])) break;
  }
  return marked;
}

/** Code left unfinished: todo!, unimplemented! and dbg! outside tests. The first two stop the program when reached. Pure. */
// unimplemented! with a message is a branch the author chose not to support, so only the bare form counts.
export const rustUnfinished = (l: string): boolean => /\b(todo|dbg)!\s*[(\[{]|\bunimplemented!\s*\(\s*\)/.test(rustCode(l)) && !/^\s*(macro_rules!|\/\/)/.test(l);

/** unwrap or expect inside a request handler: bad input or a failed lookup stops the request with a panic. A lock's
 *  unwrap is the usual way to pass on a poisoned lock and is not reported. Pure. */
export function rustPanicInHandler(lines: string[]): Hit[] {
  return lines.flatMap((l, i): Hit[] => {
    const c = rustCode(l);
    if (!/\.(unwrap\(\)|expect\()/.test(c) || /\.(lock|read|write|try_lock)\(\)\s*\.(unwrap\(\)|expect\()/.test(c)) return [];
    return handlerInputs(lines, i).size ? [i + 1] : [];
  });
}

const PATH_CALL = /\.join\(|\b(File::(open|create)|NamedFile::open\w*|(std::)?fs::\w+|Path::new|PathBuf::from|OpenOptions::new\(\)[\w.()\s]*\.open)\(/;
/** A file path built from a request argument with nothing nearby that keeps it inside a folder. Pure. */
export function rustPath(lines: string[]): Hit[] {
  return lines.flatMap((l, i): Hit[] => {
    const m = PATH_CALL.exec(rustCode(l));
    if (!m) return [];
    const inputs = handlerInputs(lines, i);
    if (!inputs.size) return [];
    const args = rustCode(l).slice(m.index);
    if (![...inputs].some((n) => new RegExp(`\\b${n}\\b`).test(args))) return [];
    // A check that the result stays under the base folder, or that the name has no folders in it.
    return /canonicalize|starts_with\(|file_name\(\)|sanitiz|components\(\)|strip_prefix\(|contains\(\s*""\s*\)|is_absolute\(\)|\bUuid\b/i.test(lines.slice(Math.max(0, i - 25), i + 9).map(rustCode).join(" ")) ? [] : [i + 1];
  });
}

/** File modes anyone on the machine can write to, a mode written as a decimal number (644 is not 0o644), or a
 *  read-only flag cleared, which on Unix makes the file writable by everyone. Pure. */
export function rustFileMode(l: string): boolean | "partial" {
  const c = rustCode(l);
  if (/\b(from_mode|set_mode|mode)\(\s*0o[0-7]*[2367]\s*\)|\b(from_mode|set_mode)\(\s*[1-9]\d{2,3}\s*\)/.test(c)) return true;
  return /\.set_readonly\(\s*false\s*\)/.test(c) ? "partial" : false;
}

/** A std lock guard kept in a variable while the function awaits: other tasks that need the lock wait on a thread
 *  that is parked, which can stop the whole server. Ends at drop(guard) or the end of the block. Pure. */
export function rustLockAwait(lines: string[]): Hit[] {
  return lines.flatMap((l, i): Hit[] => {
    const m = /\blet\s+(?:mut\s+)?(\w+)\s*(?::[^=]*)?=(?!\s*\*)[^;]*\.(lock|read|write)\(\)\s*\.(unwrap\(\)|expect\(""\))\s*;\s*$/.exec(rustCode(l));
    if (!m || m[1] === "_") return [];
    let depth = 0;
    for (let j = i + 1; j < lines.length && j - i < 80; j++) {
      const c = rustCode(lines[j]);
      if (new RegExp(`\\bdrop\\(\\s*${m[1]}\\s*\\)`).test(c)) return [];
      // An await inside a spawned or nested async block runs elsewhere; one at this level holds the guard.
      if (depth === 0 && /\.await\b/.test(c) && !/\b(spawn|async\s+move|async\s*\{)/.test(c)) return [{ line: i + 1, status: "partial" }];
      for (const ch of c) { if (ch === "{") depth++; else if (ch === "}") depth--; }
      if (depth < 0) return [];
    }
    return [];
  });
}

/** Checks that stand in for an existing rule's own on .rs files and Cargo.toml. Merged by id in rules/index.ts. */
export const rustVariants: Record<string, Record<string, Variant>> = {
  "sql.string-built": { ".rs": { fileTest: rustSql } },
  "cmd.shell-built": { ".rs": { fileTest: rustShell } },
  "transport.tls-verify-off": { ".rs": { test: rustTlsOff } },
  "cors.any-origin": { ".rs": { fileTest: rustCors } },
  "crypto.weak-password-hash": { ".rs": { fileTest: rustPasswordHash } },
  "crypto.weak-cipher": { ".rs": { test: (l) => /\b(des::(Des|TdesEde[23]|TdesEee[23])|(Des|TdesEde[23]|TdesEee[23]|Rc4|Rc2|Blowfish)(::<[^>]*>)?::(new|new_from_slice)\(|rc4::Rc4\b|ecb::(Encryptor|Decryptor)\b|block_modes::Ecb\b|\bEcb\s*<|Cipher::(des_\w+|rc4\w*|bf_\w+|aes_\d+_ecb)\(\))/.test(l) } },
  "crypto.weak-random-token": { ".rs": { test: (l) => /\b(fastrand::\w+|SmallRng\b|XorShiftRng\b|Pcg(32|64)\w*\b|oorandom::|nanorand::|WyRand\b|StepRng\b)/.test(l) && /(token|secret|password|passwd|otp|nonce|session|api_?key|reset|invite|verification)/i.test(l) } },
  "config.default-secret-key": { ".rs": { fileTest: rustDefaultSecret } },
  "crypto.static-iv": { ".rs": { test: (l) => FIXED_NONCE.test(l) && !/\blet\s+mut\b/.test(l) } },
  "auth.hardcoded-password": { ".rs": { fileTest: (lines) => fallback(PASSWORD_ENV)(lines).map((n) => ({ line: n as number, status: "partial" as const })) } },
  "jwt.weak-secret": { ".rs": { test: (l) => /\b(En|De)codingKey::from_secret\(\s*&?\s*(b"[^"]*"|"[^"]*"\s*\.\s*(as_ref|as_bytes)\(\))/.test(l) } },
  "log.secret": { ".rs": { fileTest: rustLogSecret } },
  "path.user-input": { ".rs": { fileTest: rustPath } },
  "fs.world-writable": { ".rs": { test: rustFileMode } },
  "deps.unpinned-version": { "Cargo.toml": { fileName: /^Cargo\.toml$/, fileTest: cargoAnyVersion } },
  "deps.unsafe-source": { "Cargo.toml": { fileName: /^Cargo\.toml$/, fileTest: cargoGitSource } },
};
/** Rules whose own check already reads Rust as it is (key formats and connection strings look the same everywhere). */
export const RUST_AS_IS = ["secret.in-source"];

export const rustRules: Rule[] = [
  { id: "rust.unsafe-unexplained", title: "Unsafe block with no note on why it is safe", status: "partial", severity: "low",
    controls: [{ framework: "cwe-top25", id: "CWE-787", title: "Out-of-bounds Write" }],
    fix: "Write a // SAFETY: comment above the block that names what makes it sound, keep the block to the one operation that needs it, and wrap it in a safe function. If the crate needs no unsafe, add #![forbid(unsafe_code)].",
    note: "Inside unsafe the compiler stops checking memory use, so a wrong assumption becomes a memory bug that safe Rust would have refused. Marked Partial: the block may be sound, and only a reviewer can tell. Reported once per file, at the first such block.",
    unseen: "whether the pointers, lengths and lifetimes used inside the block are what the code assumes",
    extensions: [".rs"], fileTest: rustUnsafe, ...DRAFT },
  // The rules below take their framework mappings from the rule named for them in rules/extra.ts (LIKE).
  { id: "rust.memory-unchecked", title: "Memory reinterpreted or used before it is set", status: "gap", severity: "medium", controls: [],
    fix: "For uninitialised memory, keep the MaybeUninit and call assume_init only after every byte is written. For transmute, use a safe conversion (from_bits, to_ne_bytes, a cast, or a crate that checks layouts). For zeroed, build the value with its fields.",
    note: "Reading memory that was never written is undefined behaviour for every type, so the compiler may produce anything. A transmute or a zero-filled value is sound for some types only. Marked Partial for those two: it depends on the types involved (CWE-908, CWE-843).",
    unseen: "whether the two types have the same layout, and whether all-zero bytes are a valid value of the type",
    extensions: [".rs"], test: rustMemory, ...DRAFT },
  { id: "rust.unsafe-fn-undocumented", title: "Public unsafe function with no safety section", status: "partial", severity: "low", controls: [],
    fix: "Add a `# Safety` section to the function's doc comment that says what the caller has to make sure of, or make the function safe by checking those things inside it.",
    note: "An unsafe function passes its proof duty to every caller. With nothing written down, callers guess, and a wrong guess is a memory bug. Marked Partial: the requirements may be obvious from the name. Reported once per file.",
    unseen: "what the function assumes about its arguments",
    extensions: [".rs"], fileTest: rustUnsafeFn, ...DRAFT },
  { id: "rust.unfinished-code", title: "Unfinished code left in: todo!, unimplemented! or dbg!", status: "partial", severity: "low", controls: [],
    fix: "Write the missing branch or return an error for it, and remove dbg! calls before the code ships.",
    note: "todo! and unimplemented! stop the program when that line is reached, and dbg! prints values to the error stream, which may include private data. They are placeholders an author or an agent meant to come back to. Marked Partial: the branch may be unreachable today.",
    unseen: "whether the line can be reached in production",
    // In a course's starter or exercise folder the placeholder is the exercise (0.3.22 review: 2 of 2 judged wrong).
    unlessPath: /(^|\/)(starters?|exercises?|skeleton)\//i,
    extensions: [".rs"], test: rustUnfinished, ...DRAFT },
  { id: "rust.panic-in-handler", title: "Request handler that panics on a failed value", status: "partial", severity: "low", controls: [],
    fix: "Return the error: use ? with an error type your framework turns into a response, or match on the result and answer 400 or 500 yourself.",
    note: "unwrap and expect panic when the value is missing or an error. In a handler, a caller can trigger that with bad input: the request dies with no clear answer, and a lock held at the time is left poisoned for every later request. Marked Partial: the value may be one that cannot fail.",
    unseen: "whether the value can be missing or an error for some request",
    extensions: [".rs"], fileTest: rustPanicInHandler, ...DRAFT },
  { id: "rust.lock-held-across-await", title: "Lock held while waiting on an await", status: "partial", severity: "medium", controls: [],
    fix: "Drop the guard before the await (a smaller block, or drop(guard)), copy out what you need first, or use an async lock such as tokio::sync::Mutex.",
    note: "A std lock blocks its thread. Held over an await, the task can be parked while other tasks on the same threads wait for the lock, and the server stops answering. Marked Partial: the guard may be released earlier in a way a text check cannot see.",
    unseen: "whether the guard is still alive when the await runs",
    extensions: [".rs"], fileTest: rustLockAwait, ...DRAFT },
];
