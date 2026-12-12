use std::collections::HashSet;
use std::path::Path;

/// Wordlist bawaan, ditanam langsung ke binary.
pub const DEFAULT_WORDLIST: &str = include_str!("wordlist.txt");

const NEXTJS_WORDS: &[&str] = &[
    "_next",
    "_next/static",
    "_next/image",
    "_next/data",
    "api",
    "api/health",
    "api/status",
    "api/auth",
    "api/auth/session",
    "api/auth/providers",
    "api/auth/csrf",
    "api/auth/signin",
    "api/auth/signout",
    "api/trpc",
    "api/graphql",
    "api/user",
    "api/users",
    "api/me",
    "api/profile",
    "api/account",
    "api/orders",
    "api/order",
    "api/products",
    "api/product",
    "api/cart",
    "api/checkout",
    "api/payment",
    "api/webhook",
    "api/webhooks",
    "api/upload",
    "api/config",
    "api/settings",
    "api/admin",
    "manifest.json",
    "sitemap-0.xml",
    "robots.txt",
];

const API_WORDS: &[&str] = &[
    "api",
    "api/v1",
    "api/v2",
    "api/v3",
    "v1",
    "v2",
    "graphql",
    "graphiql",
    "playground",
    "swagger",
    "swagger.json",
    "swagger.yaml",
    "swagger-ui",
    "openapi.json",
    "openapi.yaml",
    "api-docs",
    "docs",
    "redoc",
    "health",
    "healthz",
    "ready",
    "readyz",
    "metrics",
    "status",
    "version",
    "info",
    "actuator",
    "actuator/health",
    "actuator/env",
    "api/health",
    "api/version",
    "api/docs",
    "api/users",
    "api/auth",
    "api/login",
    "api/token",
    "oauth/token",
    ".well-known/openid-configuration",
    ".well-known/jwks.json",
];

const PHP_WORDS: &[&str] = &[
    "index.php",
    "config.php",
    "configuration.php",
    "db.php",
    "database.php",
    "conn.php",
    "connect.php",
    "info.php",
    "phpinfo.php",
    "test.php",
    "admin.php",
    "login.php",
    "upload.php",
    "composer.json",
    "composer.lock",
    "artisan",
    ".env",
    "storage/logs/laravel.log",
    "vendor",
    "public",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WordlistProfile {
    Default,
    Nextjs,
    Api,
    Php,
    All,
}

pub fn parse_profiles(spec: Option<&str>) -> Result<Vec<WordlistProfile>, String> {
    let Some(raw) = spec else {
        return Ok(vec![WordlistProfile::Default]);
    };
    let mut out = Vec::new();
    for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let p = match part.to_ascii_lowercase().as_str() {
            "default" | "def" => WordlistProfile::Default,
            "nextjs" | "next" => WordlistProfile::Nextjs,
            "api" | "rest" => WordlistProfile::Api,
            "php" | "laravel" => WordlistProfile::Php,
            "all" | "semua" => WordlistProfile::All,
            other => {
                return Err(format!(
                    "profil tidak dikenal: {other} (pilih: default, nextjs, api, php, all)"
                ))
            }
        };
        if !out.contains(&p) {
            out.push(p);
        }
    }
    if out.is_empty() {
        out.push(WordlistProfile::Default);
    }
    Ok(out)
}

pub fn build_candidates(
    custom_wordlist: Option<&Path>,
    profiles: &[WordlistProfile],
    extensions: &[String],
) -> Result<Vec<String>, std::io::Error> {
    let mut raw_words: Vec<String> = Vec::new();

    if let Some(path) = custom_wordlist {
        let content = std::fs::read_to_string(path)?;
        raw_words.extend(content.lines().map(str::to_string));
    } else {
        for profile in profiles {
            match profile {
                WordlistProfile::Default => {
                    raw_words.extend(DEFAULT_WORDLIST.lines().map(str::to_string));
                }
                WordlistProfile::Nextjs => {
                    raw_words.extend(NEXTJS_WORDS.iter().map(|s| (*s).to_string()));
                }
                WordlistProfile::Api => {
                    raw_words.extend(API_WORDS.iter().map(|s| (*s).to_string()));
                }
                WordlistProfile::Php => {
                    raw_words.extend(PHP_WORDS.iter().map(|s| (*s).to_string()));
                }
                WordlistProfile::All => {
                    raw_words.extend(DEFAULT_WORDLIST.lines().map(str::to_string));
                    raw_words.extend(NEXTJS_WORDS.iter().map(|s| (*s).to_string()));
                    raw_words.extend(API_WORDS.iter().map(|s| (*s).to_string()));
                    raw_words.extend(PHP_WORDS.iter().map(|s| (*s).to_string()));
                }
            }
        }
    }

    let mut candidates: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for line in raw_words {
        let word = line.trim().trim_matches('/');
        if word.is_empty() || word.starts_with('#') {
            continue;
        }
        if seen.insert(word.to_string()) {
            candidates.push(word.to_string());
        }
        if !word.contains('.') {
            for ext in extensions {
                let with_ext = format!("{word}.{ext}");
                if seen.insert(with_ext.clone()) {
                    candidates.push(with_ext);
                }
            }
        }
    }
    Ok(candidates)
}
