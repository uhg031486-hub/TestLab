use crate::models::{ResearchItem, ResearchResult};
use crate::storage::{append_research_notes, lab_exists, load_research_cache, save_research_cache};
use regex::Regex;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

/// Built-in Hybrid Search Engine (Agent-Agnostic):
/// 1. Local cache `.testlab/research_cache.json`
/// 2. Optional configured providers: TESTLAB_SEARXNG_URL, TAVILY_API_KEY, BRAVE_API_KEY
/// 3. Zero-key built-in fallback: DuckDuckGo Lite + GitHub Search API
pub fn search_web_hybrid(
    project_root: Option<&Path>,
    query: &str,
    max_results: usize,
    use_cache: bool,
) -> ResearchResult {
    let cap = max_results.clamp(1, 10);
    let key = format!("{}|{}", query.trim().to_lowercase(), cap);

    if use_cache {
        if let Some(root) = project_root {
            if lab_exists(root) {
                let cache = load_research_cache(root);
                if let Some(mut hit) = cache.get(&key).cloned() {
                    hit.cached = true;
                    return hit;
                }
            }
        }
    }

    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(10))
        .build();

    let mut items = Vec::new();
    let mut providers_used = Vec::new();
    let mut warnings = Vec::new();

    // 1. Optional SearXNG (self-hosted, zero API key)
    if let Ok(base) = std::env::var("TESTLAB_SEARXNG_URL") {
        let url = format!("{}/search?q={}&format=json", base.trim_end_matches('/'), url_encode(query));
        match fetch_searxng(&agent, &url, cap) {
            Ok(mut res) => {
                providers_used.push("searxng".into());
                items.append(&mut res);
            }
            Err(e) => warnings.push(format!("searxng: {e}")),
        }
    }

    // 2. Optional Tavily
    if items.is_empty() {
        if let Ok(api_key) = std::env::var("TAVILY_API_KEY") {
            match fetch_tavily(&agent, &api_key, query, cap) {
                Ok(mut res) => {
                    providers_used.push("tavily".into());
                    items.append(&mut res);
                }
                Err(e) => warnings.push(format!("tavily: {e}")),
            }
        }
    }

    // 3. Optional Brave Search
    if items.is_empty() {
        if let Ok(api_key) = std::env::var("BRAVE_API_KEY") {
            match fetch_brave(&agent, &api_key, query, cap) {
                Ok(mut res) => {
                    providers_used.push("brave".into());
                    items.append(&mut res);
                }
                Err(e) => warnings.push(format!("brave: {e}")),
            }
        }
    }

    // 4. Zero-key built-in: DuckDuckGo Lite HTML
    if items.len() < cap {
        match fetch_ddg_lite(&agent, query, cap.saturating_sub(items.len())) {
            Ok(mut res) => {
                if !res.is_empty() {
                    providers_used.push("ddg-lite".into());
                    items.append(&mut res);
                }
            }
            Err(e) => warnings.push(format!("ddg-lite: {e}")),
        }
    }

    // 5. Zero-key built-in: GitHub Repository Search API
    if items.len() < cap {
        match fetch_github_repos(&agent, query, cap.saturating_sub(items.len()).min(5)) {
            Ok(mut res) => {
                if !res.is_empty() {
                    providers_used.push("github-api".into());
                    items.append(&mut res);
                }
            }
            Err(e) => warnings.push(format!("github-api: {e}")),
        }
    }

    items.truncate(cap);
    let result = ResearchResult {
        query: query.to_string(),
        cached: false,
        providers_used,
        items,
        warnings,
    };

    if let Some(root) = project_root {
        if lab_exists(root) && !result.items.is_empty() {
            let mut cache = load_research_cache(root);
            cache.insert(key, result.clone());
            let _ = save_research_cache(root, &cache);
            let mut md = format!("## Research: {query}\n");
            for it in &result.items {
                md.push_str(&format!("- [{}]({}) ({}): {}\n", it.title, it.url, it.provider, it.snippet));
            }
            let _ = append_research_notes(root, &md);
        }
    }

    result
}

fn fetch_searxng(agent: &ureq::Agent, url: &str, cap: usize) -> anyhow::Result<Vec<ResearchItem>> {
    let val: serde_json::Value = agent.get(url).set("User-Agent", "TestLab/1.0").call()?.into_json()?;
    let mut out = Vec::new();
    if let Some(arr) = val.get("results").and_then(|v| v.as_array()) {
        for r in arr.iter().take(cap) {
            out.push(ResearchItem {
                title: r.get("title").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                url: r.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                snippet: clean_snippet(r.get("content").and_then(|v| v.as_str()).unwrap_or(""), 300),
                provider: "searxng".into(),
            });
        }
    }
    Ok(out)
}

fn fetch_tavily(agent: &ureq::Agent, key: &str, query: &str, cap: usize) -> anyhow::Result<Vec<ResearchItem>> {
    let body = serde_json::json!({
        "api_key": key,
        "query": query,
        "max_results": cap,
        "search_depth": "basic"
    });
    let val: serde_json::Value = agent
        .post("https://api.tavily.com/search")
        .send_json(body)?
        .into_json()?;
    let mut out = Vec::new();
    if let Some(arr) = val.get("results").and_then(|v| v.as_array()) {
        for r in arr.iter().take(cap) {
            out.push(ResearchItem {
                title: r.get("title").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                url: r.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                snippet: clean_snippet(r.get("content").and_then(|v| v.as_str()).unwrap_or(""), 300),
                provider: "tavily".into(),
            });
        }
    }
    Ok(out)
}

fn fetch_brave(agent: &ureq::Agent, key: &str, query: &str, cap: usize) -> anyhow::Result<Vec<ResearchItem>> {
    let url = format!("https://api.search.brave.com/res/v1/web/search?q={}&count={cap}", url_encode(query));
    let val: serde_json::Value = agent
        .get(&url)
        .set("X-Subscription-Token", key)
        .set("Accept", "application/json")
        .call()?
        .into_json()?;
    let mut out = Vec::new();
    if let Some(arr) = val.pointer("/web/results").and_then(|v| v.as_array()) {
        for r in arr.iter().take(cap) {
            out.push(ResearchItem {
                title: r.get("title").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                url: r.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                snippet: clean_snippet(r.get("description").and_then(|v| v.as_str()).unwrap_or(""), 300),
                provider: "brave".into(),
            });
        }
    }
    Ok(out)
}

fn fetch_ddg_lite(agent: &ureq::Agent, query: &str, cap: usize) -> anyhow::Result<Vec<ResearchItem>> {
    let url = format!("https://lite.duckduckgo.com/lite/?q={}", url_encode(query));
    let html = agent
        .get(&url)
        .set("User-Agent", "Mozilla/5.0 (compatible; TestLab/1.0)")
        .call()?
        .into_string()?;
    Ok(parse_ddg_lite_html(&html, cap))
}

pub fn parse_ddg_lite_html(html: &str, cap: usize) -> Vec<ResearchItem> {
    static LINK_RE: OnceLock<Regex> = OnceLock::new();
    let re = LINK_RE.get_or_init(|| {
        Regex::new(r#"(?is)<a[^>]*class=['"]result-link['"][^>]*href=['"]([^'"]+)['"][^>]*>(.*?)</a>"#).unwrap()
    });
    let mut out = Vec::new();
    for m in re.captures_iter(html).take(cap) {
        let url = html_unescape(&m[1]);
        let title = clean_snippet(&strip_html_tags(&m[2]), 140);
        if !url.is_empty() && !title.is_empty() {
            out.push(ResearchItem {
                title,
                url,
                snippet: String::new(),
                provider: "ddg-lite".into(),
            });
        }
    }
    out
}

fn fetch_github_repos(agent: &ureq::Agent, query: &str, cap: usize) -> anyhow::Result<Vec<ResearchItem>> {
    let url = format!(
        "https://api.github.com/search/repositories?q={}&sort=stars&per_page={cap}",
        url_encode(query)
    );
    let val: serde_json::Value = agent
        .get(&url)
        .set("User-Agent", "TestLab/1.0")
        .set("Accept", "application/vnd.github+json")
        .call()?
        .into_json()?;
    let mut out = Vec::new();
    if let Some(arr) = val.get("items").and_then(|v| v.as_array()) {
        for r in arr.iter().take(cap) {
            let stars = r.get("stargazers_count").and_then(|v| v.as_u64()).unwrap_or(0);
            let desc = r.get("description").and_then(|v| v.as_str()).unwrap_or("");
            out.push(ResearchItem {
                title: format!(
                    "{} ({}★)",
                    r.get("full_name").and_then(|v| v.as_str()).unwrap_or(""),
                    stars
                ),
                url: r.get("html_url").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                snippet: clean_snippet(desc, 260),
                provider: "github-api".into(),
            });
        }
    }
    Ok(out)
}

pub fn strip_html_tags(input: &str) -> String {
    static SCRIPT_RE: OnceLock<Regex> = OnceLock::new();
    static TAG_RE: OnceLock<Regex> = OnceLock::new();
    let s_re = SCRIPT_RE.get_or_init(|| Regex::new(r"(?is)<(?:script|style)[^>]*>.*?</(?:script|style)>").unwrap());
    let t_re = TAG_RE.get_or_init(|| Regex::new(r"(?s)<[^>]+>").unwrap());
    let no_script = s_re.replace_all(input, " ");
    let no_tags = t_re.replace_all(&no_script, " ");
    html_unescape(&no_tags)
}

pub fn clean_snippet(input: &str, max_chars: usize) -> String {
    let collapsed = input.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.chars().take(max_chars).collect()
}

fn html_unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
}

pub fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_cleaner_and_ddg_parser_strip_noise() {
        let html = r#"<html><script>bad()</script><a class="result-link" href="https://example.com?a=1&amp;b=2">Test <b>Title</b></a></html>"#;
        let items = parse_ddg_lite_html(html, 5);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].url, "https://example.com?a=1&b=2");
        assert_eq!(items[0].title, "Test Title");
        assert!(!strip_html_tags(html).contains("bad()"));
        assert_eq!(url_encode("rust fuzz test"), "rust+fuzz+test");
    }
}
