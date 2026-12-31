//! Services this app knows: where their keys go, how to recognize them and how to check they still work
//! with a request that changes nothing and costs nothing.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::json;

use crate::{
    http,
    model::{Entry, Field, FieldKind, Icon, Renew, Sign, Verdict, WebRequest},
    oauth::{self, ACCESS_TOKEN},
    proto::{Auth, HttpAnswer},
};

/// `KEY` in a test stands for the field with the key. `LOGIN` and `PASSWORD` stand for the fields with a user, or an
/// app's ID, and its password.
struct Test {
    method: &'static str,
    url: &'static str,
    headers: &'static [(&'static str, &'static str)],
    body: &'static str,
    /// What a good answer contains, for services that answer 200 to everything.
    works: &'static str,
    /// What a refusal contains if the key is fine but can't do this one thing.
    limited: &'static str,
}

#[derive(Serialize)]
pub struct Service {
    pub name: &'static str,
    pub color: &'static str,
    pub hosts: &'static [&'static str],
    pub docs: &'static str,
    /// Words that give it away in the name of a variable, a file or a folder.
    #[serde(skip)]
    words: &'static [&'static str],
    /// How its keys start.
    #[serde(skip)]
    starts: &'static [&'static str],
    #[serde(skip)]
    test: Option<Test>,
}

const BEARER: &[(&str, &str)] = &[("Authorization", "Bearer {{KEY}}")];

const SIGNED: &[(&str, &str)] = &[("Authorization", "Bearer {{jwt}}")];
const ACCESS: &[(&str, &str)] = &[("Authorization", "Bearer {{ACCESS_TOKEN}}")];

const fn get(url: &'static str, headers: &'static [(&'static str, &'static str)]) -> Option<Test> {
    Some(Test { method: "GET", url, headers, body: "", works: "", limited: "" })
}

macro_rules! services {
    ($($name:literal $color:literal [$($word:literal)*] [$($start:literal)*] [$($host:literal)*] $docs:literal $test:expr;)*) => {
        pub static SERVICES: &[Service] = &[$(Service {
            name: $name, color: $color, hosts: &[$($host),*], docs: $docs, words: &[$($word),*], starts: &[$($start),*], test: $test,
        }),*];
    };
}

services! {
    "Anthropic" "#b5613c" ["anthropic" "claude"] ["sk-ant-"] ["api.anthropic.com"] "https://docs.anthropic.com/en/api"
        get("https://api.anthropic.com/v1/models", &[("x-api-key", "{{KEY}}"), ("anthropic-version", "2023-06-01")]);
    "OpenRouter" "#5d6664" ["openrouter"] ["sk-or-"] ["openrouter.ai"] "https://openrouter.ai/docs"
        get("https://openrouter.ai/api/v1/key", BEARER);
    "OpenAI" "#2f6f4f" ["openai"] ["sk-proj-" "sk-svcacct-" "sk-admin-"] ["api.openai.com"] "https://platform.openai.com/docs/api-reference"
        Some(Test { limited: "insufficient permissions", ..const_get("https://api.openai.com/v1/models", BEARER) });
    "ElevenLabs" "#17211f" ["elevenlabs" "eleven_labs"] [] ["api.elevenlabs.io"] "https://elevenlabs.io/docs/api-reference"
        Some(Test { limited: "missing_permissions", ..const_get("https://api.elevenlabs.io/v1/user", &[("xi-api-key", "{{KEY}}")]) });
    "Stripe" "#5b4a9c" ["stripe"] ["sk_live_" "sk_test_" "rk_live_" "rk_test_"] ["api.stripe.com" "files.stripe.com"] "https://docs.stripe.com/api"
        get("https://api.stripe.com/v1/balance", BEARER);
    "GitHub" "#24292f" ["github" "gh_token"] ["ghp_" "gho_" "ghs_" "ghu_" "github_pat_"] ["api.github.com" "uploads.github.com" "github.com"] "https://docs.github.com/rest"
        get("https://api.github.com/user", BEARER);
    "GitLab" "#a8661f" ["gitlab"] ["glpat-"] ["gitlab.com"] "https://docs.gitlab.com/api/rest/"
        get("https://gitlab.com/api/v4/user", &[("PRIVATE-TOKEN", "{{KEY}}")]);
    "Cloudflare" "#a8661f" ["cloudflare" "cf_api"] ["cfut_"] ["api.cloudflare.com"] "https://developers.cloudflare.com/api/"
        get("https://api.cloudflare.com/client/v4/user/tokens/verify", BEARER);
    "Google Gemini" "#2d5d8a" ["gemini" "google_api" "google_generative"] ["AIza"] ["generativelanguage.googleapis.com"] "https://ai.google.dev/gemini-api/docs"
        Some(Test { limited: "SERVICE_DISABLED", ..const_get("https://generativelanguage.googleapis.com/v1beta/models", &[("x-goog-api-key", "{{KEY}}")]) });
    "Groq" "#b0483a" ["groq"] ["gsk_"] ["api.groq.com"] "https://console.groq.com/docs"
        get("https://api.groq.com/openai/v1/models", BEARER);
    "Mistral" "#a8661f" ["mistral"] [] ["api.mistral.ai"] "https://docs.mistral.ai/api/"
        get("https://api.mistral.ai/v1/models", BEARER);
    "DeepSeek" "#2d5d8a" ["deepseek"] [] ["api.deepseek.com"] "https://api-docs.deepseek.com"
        get("https://api.deepseek.com/models", BEARER);
    "xAI" "#17211f" ["xai_" "grok"] ["xai-"] ["api.x.ai"] "https://docs.x.ai"
        get("https://api.x.ai/v1/models", BEARER);
    "Cohere" "#2f6f4f" ["cohere" "co_api_key"] [] ["api.cohere.com"] "https://docs.cohere.com"
        get("https://api.cohere.com/v1/models", BEARER);
    "Together" "#2d5d8a" ["together"] [] ["api.together.xyz"] "https://docs.together.ai"
        get("https://api.together.xyz/v1/models", BEARER);
    "Perplexity" "#174540" ["perplexity" "pplx"] ["pplx-"] ["api.perplexity.ai"] "https://docs.perplexity.ai" None;
    "Replicate" "#17211f" ["replicate"] ["r8_"] ["api.replicate.com"] "https://replicate.com/docs/reference/http"
        get("https://api.replicate.com/v1/account", BEARER);
    "fal" "#5b4a9c" ["fal_key" "fal_ai"] [] ["fal.run" "queue.fal.run" "rest.fal.ai"] "https://docs.fal.ai" None;
    "Hugging Face" "#a8661f" ["huggingface" "hugging_face" "hf_token"] ["hf_"] ["huggingface.co" "*.huggingface.co"] "https://huggingface.co/docs/hub/api"
        get("https://huggingface.co/api/whoami-v2", BEARER);
    "Deepgram" "#2f6f4f" ["deepgram"] [] ["api.deepgram.com"] "https://developers.deepgram.com/reference"
        get("https://api.deepgram.com/v1/projects", &[("Authorization", "Token {{KEY}}")]);
    "AssemblyAI" "#2d5d8a" ["assemblyai"] [] ["api.assemblyai.com"] "https://www.assemblyai.com/docs"
        get("https://api.assemblyai.com/v2/transcript?limit=1", &[("Authorization", "{{KEY}}")]);
    "Pinecone" "#2d5d8a" ["pinecone"] ["pcsk_"] ["api.pinecone.io" "*.pinecone.io"] "https://docs.pinecone.io/reference/api"
        get("https://api.pinecone.io/indexes", &[("Api-Key", "{{KEY}}")]);
    "Tavily" "#2d5d8a" ["tavily"] ["tvly-"] ["api.tavily.com"] "https://docs.tavily.com"
        get("https://api.tavily.com/usage", BEARER);
    "Exa" "#2d5d8a" ["exa_api"] [] ["api.exa.ai"] "https://docs.exa.ai" None;
    "Brave Search" "#b0483a" ["brave"] [] ["api.search.brave.com"] "https://api-dashboard.search.brave.com/app/documentation" None;
    "RevenueCat" "#b0483a" ["revenuecat" "revenue_cat"] [] ["api.revenuecat.com"] "https://www.revenuecat.com/docs/api-v2"
        Some(Test { limited: "authorization_error", ..const_get("https://api.revenuecat.com/v2/projects", BEARER) });
    "Resend" "#17211f" ["resend"] ["re_"] ["api.resend.com"] "https://resend.com/docs/api-reference"
        Some(Test { limited: "restricted_api_key", ..const_get("https://api.resend.com/domains", BEARER) });
    "SendGrid" "#2d5d8a" ["sendgrid"] ["SG."] ["api.sendgrid.com"] "https://www.twilio.com/docs/sendgrid/api-reference"
        get("https://api.sendgrid.com/v3/scopes", BEARER);
    "Slack" "#5b4a9c" ["slack"] ["xoxb-" "xoxp-" "xapp-"] ["slack.com" "files.slack.com"] "https://docs.slack.dev"
        Some(Test { method: "POST", works: "\"ok\":true", ..const_get("https://slack.com/api/auth.test", BEARER) });
    "Notion" "#17211f" ["notion"] ["ntn_"] ["api.notion.com"] "https://developers.notion.com/reference"
        get("https://api.notion.com/v1/users/me", &[("Authorization", "Bearer {{KEY}}"), ("Notion-Version", "2022-06-28")]);
    "Linear" "#5b4a9c" ["linear"] ["lin_api_"] ["api.linear.app"] "https://linear.app/developers"
        Some(Test { method: "POST", body: "{\"query\":\"{viewer{id}}\"}", works: "\"viewer\"",
            ..const_get("https://api.linear.app/graphql", &[("Authorization", "{{KEY}}"), ("Content-Type", "application/json")]) });
    "Figma" "#9c3f6e" ["figma"] ["figd_"] ["api.figma.com"] "https://developers.figma.com/docs/rest-api/"
        Some(Test { limited: "scope", ..const_get("https://api.figma.com/v1/me", &[("X-Figma-Token", "{{KEY}}")]) });
    "Airtable" "#a8661f" ["airtable"] [] ["api.airtable.com" "content.airtable.com"] "https://airtable.com/developers/web/api"
        get("https://api.airtable.com/v0/meta/whoami", BEARER);
    "Vercel" "#17211f" ["vercel"] ["vcp_"] ["api.vercel.com"] "https://vercel.com/docs/rest-api"
        get("https://api.vercel.com/v2/user", BEARER);
    "Netlify" "#174540" ["netlify"] ["nfp_"] ["api.netlify.com"] "https://docs.netlify.com/api/get-started/"
        get("https://api.netlify.com/api/v1/user", BEARER);
    "Supabase" "#2f6f4f" ["supabase"] ["sbp_"] ["api.supabase.com" "*.supabase.co"] "https://supabase.com/docs/reference/api" None;
    "DigitalOcean" "#2d5d8a" ["digitalocean" "digital_ocean"] ["dop_v1_"] ["api.digitalocean.com"] "https://docs.digitalocean.com/reference/api/"
        get("https://api.digitalocean.com/v2/account", BEARER);
    "npm" "#b0483a" ["npm_token" "npmjs"] ["npm_"] ["registry.npmjs.org"] "https://github.com/npm/registry/blob/main/docs/REGISTRY-API.md"
        get("https://registry.npmjs.org/-/whoami", BEARER);
    "Telegram" "#2d5d8a" ["telegram"] [] ["api.telegram.org"] "https://core.telegram.org/bots/api"
        get("https://api.telegram.org/bot{{KEY}}/getMe", &[]);
    "Discord" "#5b4a9c" ["discord"] [] ["discord.com"] "https://discord.com/developers/docs"
        get("https://discord.com/api/v10/users/@me", &[("Authorization", "Bot {{KEY}}")]);
    "DataForSEO" "#2d5d8a" ["dataforseo"] [] ["api.dataforseo.com"] "https://docs.dataforseo.com/v3/"
        get("https://api.dataforseo.com/v3/appendix/user_data", &[("Authorization", "Basic {{basic LOGIN:PASSWORD}}")]);
    "App Store Connect" "#2d5d8a" ["appstoreconnect" "app_store_connect" "asc_"] [] ["api.appstoreconnect.apple.com"] "https://developer.apple.com/documentation/appstoreconnectapi"
        get("https://api.appstoreconnect.apple.com/v1/apps?limit=1", SIGNED);
    "Apple In-App Purchase" "#2d5d8a" ["in_app_purchase" "inapppurchase" "storekit"] [] ["api.storekit.itunes.apple.com" "api.storekit-sandbox.itunes.apple.com"] "https://developer.apple.com/documentation/appstoreserverapi"
        // Nobody has bought this, and it only says so to a good key.
        get("https://api.storekit.itunes.apple.com/inApps/v1/transactions/1", SIGNED);
    "Apple Ads" "#2d5d8a" ["apple_ads" "search_ads" "searchads"] [] ["appleid.apple.com" "api.searchads.apple.com"] "https://developer.apple.com/documentation/apple_ads"
        get("https://api.searchads.apple.com/api/v5/acls", ACCESS);
    "Meta app" "#2d5d8a" ["meta_app" "facebook_app" "fb_app"] [] ["graph.facebook.com"] "https://developers.facebook.com/docs/graph-api"
        get("https://graph.facebook.com/v23.0/{{LOGIN}}?fields=name&access_token={{LOGIN}}%7C{{PASSWORD}}", &[]);
    "Meta" "#2d5d8a" ["meta_access" "meta_token" "meta_ads" "facebook" "fb_access"] ["EAA"] ["graph.facebook.com"] "https://developers.facebook.com/docs/graph-api"
        get("https://graph.facebook.com/v23.0/me", BEARER);
    "TikTok Ads" "#17211f" ["tiktok"] [] ["business-api.tiktok.com"] "https://business-api.tiktok.com/portal/docs"
        Some(Test { works: "\"code\":0,", ..const_get("https://business-api.tiktok.com/open_api/v1.3/user/info/", &[("Access-Token", "{{KEY}}")]) });
    "Reddit" "#b0483a" ["reddit"] [] ["www.reddit.com" "oauth.reddit.com" "ads-api.reddit.com"] "https://ads-api.reddit.com/docs/v3/" None;
    "AppsFlyer" "#2f6f4f" ["appsflyer_api" "appsflyer_token" "appsflyer/token"] [] ["hq1.appsflyer.com"] "https://dev.appsflyer.com/hc/reference"
        get("https://hq1.appsflyer.com/api/mng/apps", BEARER);
    "Google OAuth" "#2d5d8a" ["search_console" "google_oauth" "google_client"] ["GOCSPX-"] ["oauth2.googleapis.com" "www.googleapis.com" "searchconsole.googleapis.com"] "https://developers.google.com/identity/protocols/oauth2" None;
    "Bing Webmaster" "#174540" ["bing_webmaster" "bing_api"] [] ["ssl.bing.com"] "https://learn.microsoft.com/en-us/bingwebmaster/"
        get("https://ssl.bing.com/webmaster/api.svc/json/GetUserSites?apikey={{KEY}}", &[]);
    "Paddle sandbox" "#a8661f" ["paddle_sandbox"] ["pdl_sdbx_"] ["sandbox-api.paddle.com"] "https://developer.paddle.com/api-reference/overview"
        Some(Test { limited: "\"forbidden\"", ..const_get("https://sandbox-api.paddle.com/event-types", BEARER) });
    "Paddle" "#a8661f" ["paddle"] ["pdl_live_"] ["api.paddle.com"] "https://developer.paddle.com/api-reference/overview"
        Some(Test { limited: "\"forbidden\"", ..const_get("https://api.paddle.com/event-types", BEARER) });
    "z.ai" "#17211f" ["zai_" "z_ai" "z.ai"] [] ["api.z.ai"] "https://docs.z.ai"
        get("https://api.z.ai/api/paas/v4/models", BEARER);
    "Meshy" "#2f6f4f" ["meshy"] ["msy_"] ["api.meshy.ai"] "https://docs.meshy.ai"
        get("https://api.meshy.ai/openapi/v1/balance", BEARER);
    "Higgsfield" "#17211f" ["higgsfield"] [] ["platform.higgsfield.ai"] "https://docs.higgsfield.ai"
        get("https://platform.higgsfield.ai/requests/00000000-0000-0000-0000-000000000000/status", &[("Authorization", "Key {{KEY}}")]);
    "Runware" "#5b4a9c" ["runware"] [] ["api.runware.ai"] "https://runware.ai/docs"
        Some(Test { method: "POST", body: "[{\"taskType\":\"accountManagement\",\"taskUUID\":\"00000000-0000-4000-8000-000000000000\",\"operation\":\"getDetails\"}]", works: "\"data\"",
            ..const_get("https://api.runware.ai/v1", &[("Authorization", "Bearer {{KEY}}"), ("Content-Type", "application/json")]) });
    "AWS" "#a8661f" ["aws_"] ["AKIA" "ASIA"] ["*.amazonaws.com"] "https://docs.aws.amazon.com" None;
}

const fn const_get(url: &'static str, headers: &'static [(&'static str, &'static str)]) -> Test {
    Test { method: "GET", url, headers, body: "", works: "", limited: "" }
}

impl Test {
    fn takes(&self, what: &str) -> bool {
        self.url.contains(what) || self.headers.iter().any(|(_, value)| value.contains(what))
    }
}

const FAL: &[(&str, &str)] = &[("Authorization", "Key {{KEY}}")];

/// How the services without a test take their key, by where they live.
const WAYS: &[(&str, &[(&str, &str)])] = &[
    ("api.perplexity.ai", BEARER),
    ("fal.run", FAL),
    ("queue.fal.run", FAL),
    ("rest.fal.ai", FAL),
    ("api.exa.ai", &[("x-api-key", "{{KEY}}")]),
    ("api.search.brave.com", &[("X-Subscription-Token", "{{KEY}}")]),
    ("api.supabase.com", BEARER),
    ("*.supabase.co", &[("apikey", "{{KEY}}"), ("Authorization", "Bearer {{KEY}}")]),
];

/// Where the person makes a key and revokes it, for the services where it's always the same page.
const KEYS_PAGES: &[(&str, &str)] = &[
    ("Anthropic", "https://console.anthropic.com/settings/keys"),
    ("OpenRouter", "https://openrouter.ai/settings/keys"),
    ("OpenAI", "https://platform.openai.com/api-keys"),
    ("ElevenLabs", "https://elevenlabs.io/app/settings/api-keys"),
    ("Stripe", "https://dashboard.stripe.com/apikeys"),
    ("GitHub", "https://github.com/settings/tokens"),
    ("GitLab", "https://gitlab.com/-/user_settings/personal_access_tokens"),
    ("Cloudflare", "https://dash.cloudflare.com/profile/api-tokens"),
    ("Google Gemini", "https://aistudio.google.com/apikey"),
    ("Groq", "https://console.groq.com/keys"),
    ("Mistral", "https://console.mistral.ai/api-keys"),
    ("DeepSeek", "https://platform.deepseek.com/api_keys"),
    ("xAI", "https://console.x.ai"),
    ("Cohere", "https://dashboard.cohere.com/api-keys"),
    ("Together", "https://api.together.ai/settings/api-keys"),
    ("Perplexity", "https://www.perplexity.ai/settings/api"),
    ("Replicate", "https://replicate.com/account/api-tokens"),
    ("fal", "https://fal.ai/dashboard/keys"),
    ("Hugging Face", "https://huggingface.co/settings/tokens"),
    ("Deepgram", "https://console.deepgram.com"),
    ("AssemblyAI", "https://www.assemblyai.com/app/api-keys"),
    ("Pinecone", "https://app.pinecone.io"),
    ("Tavily", "https://app.tavily.com"),
    ("Exa", "https://dashboard.exa.ai/api-keys"),
    ("Brave Search", "https://api-dashboard.search.brave.com/app/keys"),
    ("RevenueCat", "https://app.revenuecat.com"),
    ("Resend", "https://resend.com/api-keys"),
    ("SendGrid", "https://app.sendgrid.com/settings/api_keys"),
    ("Slack", "https://api.slack.com/apps"),
    ("Notion", "https://www.notion.so/profile/integrations"),
    ("Linear", "https://linear.app/settings/account/security"),
    ("Figma", "https://www.figma.com/settings"),
    ("Airtable", "https://airtable.com/create/tokens"),
    ("Vercel", "https://vercel.com/account/settings/tokens"),
    ("Netlify", "https://app.netlify.com/user/applications"),
    ("Supabase", "https://supabase.com/dashboard/account/tokens"),
    ("DigitalOcean", "https://cloud.digitalocean.com/account/api/tokens"),
    ("npm", "https://www.npmjs.com/settings/~/tokens"),
    ("Telegram", "https://t.me/BotFather"),
    ("Discord", "https://discord.com/developers/applications"),
    ("DataForSEO", "https://app.dataforseo.com/api-access"),
    ("App Store Connect", "https://appstoreconnect.apple.com/access/integrations/api"),
    ("Apple In-App Purchase", "https://appstoreconnect.apple.com/access/integrations/api"),
    ("Meta app", "https://developers.facebook.com/apps"),
    ("Meta", "https://business.facebook.com/settings/system-users"),
    ("TikTok Ads", "https://business-api.tiktok.com/portal/apps"),
    ("Reddit", "https://www.reddit.com/prefs/apps"),
    ("Google OAuth", "https://console.cloud.google.com/apis/credentials"),
    ("Paddle sandbox", "https://sandbox-vendors.paddle.com/authentication-v2"),
    ("Paddle", "https://vendors.paddle.com/authentication-v2"),
    ("AWS", "https://console.aws.amazon.com/iam/home#/security_credentials"),
];

/// The one with a host.
pub fn at(host: &str) -> Option<&'static Service> {
    SERVICES.iter().find(|service| service.hosts.contains(&host))
}

impl Service {
    /// The page with its keys, or its documentation.
    pub fn keys_page(&self) -> &'static str {
        KEYS_PAGES.iter().find(|(name, _)| *name == self.name).map_or(self.docs, |(_, page)| page)
    }

    pub fn icon(&self) -> Icon {
        Icon { symbol: String::new(), color: self.color.into(), image: None }
    }

    /// The field that holds the key, or the ones that look most like it.
    fn keys<'a>(&self, fields: &'a [Field]) -> Vec<&'a str> {
        // A private key isn't for sending, and the password of one or of a certificate even less. What checks a webhook's
        // signature or gets new tokens isn't a key to the service either.
        let has_private = fields.iter().any(|f| f.is_private_key() || f.kind == FieldKind::File);
        let is_other = |f: &Field| {
            let name = f.name.to_uppercase();
            f.is_private_key() || has_private && name.contains("PASS") || name.contains("WEBHOOK") || name.contains("REFRESH")
        };
        let secrets: Vec<_> = fields.iter().filter(|f| f.kind == FieldKind::Secret && !is_other(f)).collect();
        let those = |is_it: &dyn Fn(&Field) -> bool| -> Vec<&'a str> { secrets.iter().filter(|f| is_it(f)).map(|f| f.name.as_str()).collect() };
        let known = those(&|f| self.starts.iter().any(|start| f.value.starts_with(start)));
        let named = ["API_KEY", "TOKEN", "KEY", ""].iter().map(|word| those(&|f| f.name.to_uppercase().contains(word)));
        std::iter::once(known).chain(named).find(|names| !names.is_empty()).unwrap_or_default()
    }

    fn key<'a>(&self, fields: &'a [Field]) -> Option<&'a str> {
        self.keys(fields).first().copied()
    }

    /// Its test, with the entry's own field names.
    pub fn test_for(&self, fields: &[Field]) -> Option<WebRequest> {
        self.filled(self.test.as_ref()?, fields)
    }

    /// How it takes its key in one of its hosts.
    fn auth(&self, entry: &Entry, host: &str) -> Option<Auth> {
        let way = WAYS.iter().find(|(rule, _)| http::allows(rule, host)).map(|(_, headers)| const_get("", headers));
        let test = way.as_ref().or(self.test.as_ref())?;
        // The key to an account in Supabase isn't the one to a project.
        let is_other = |f: &&Field| host.ends_with(".supabase.co") && f.value.starts_with("sbp_");
        let fields: Vec<_> = entry.fields.iter().filter(|f| !is_other(f)).cloned().collect();
        let mut auth = auth_in(&self.filled(test, &fields)?, entry, host)?;
        let keys = if test.takes("{{KEY}}") { self.keys(&fields) } else { vec![] };
        if keys.len() > 1 {
            (auth.automatic, auth.keys) = (false, keys.into_iter().map(String::from).collect());
        }
        Some(auth)
    }

    fn filled(&self, test: &Test, fields: &[Field]) -> Option<WebRequest> {
        let is_signed = test.takes("{{jwt}}") || test.takes("{{ACCESS_TOKEN}}");
        let has = |name: &str| fields.iter().any(|f| f.name == name);
        // Without its app, a good key for purchases looks like a bad one.
        if is_signed && !(has("KEY_ID") && (has("BUNDLE_ID") || !test.url.contains("storekit"))) {
            return None;
        }
        let named = |words: &[&str]| fields.iter().find(|f| words.iter().any(|w| f.name.to_uppercase().contains(w))).map(|f| f.name.clone());
        let (login, password) =
            if test.takes("LOGIN") { (named(&["LOGIN", "USER", "APP_ID"])?, named(&["PASSWORD", "APP_SECRET"])?) } else { Default::default() };
        let key = if test.takes("{{KEY}}") { self.key(fields)? } else { Default::default() };
        let named = |text: &str| text.replace("{{KEY}}", &format!("{{{{{key}}}}}")).replace("LOGIN", &login).replace("PASSWORD", &password);
        Some(WebRequest {
            method: test.method.into(),
            url: named(test.url),
            headers: test.headers.iter().map(|(name, value)| (name.to_string(), named(value))).collect(),
            body: test.body.into(),
        })
    }

    pub fn judge(&self, answer: &HttpAnswer) -> (Verdict, String) {
        let text = String::from_utf8_lossy(&answer.body).replace("\": ", "\":");
        let Some(test) = &self.test else { return judge(answer.status) };
        if !test.limited.is_empty() && answer.status >= 400 && text.contains(test.limited) {
            return (Verdict::Works, "Works, with limited permissions".into());
        }
        if answer.status < 300 && !test.works.is_empty() && !text.contains(test.works) {
            return (Verdict::Fails, "The service refused it".into());
        }
        if ["invalidToken\":true", "API key is invalid", "\"invalid_api_key\""].iter().any(|refusal| text.contains(refusal)) {
            return judge(401);
        }
        // Its test asks about something that doesn't exist, which it only says to a good key.
        if self.name == "Higgsfield" && answer.status == 404 {
            return judge(200);
        }
        if self.name == "Apple In-App Purchase" && [400, 404].contains(&answer.status) {
            return judge(200);
        }
        // Google says 400 to a wrong key, and Telegram 404 to a wrong address with the key in it.
        let refusals: &[u16] = match self.name {
            "Google Gemini" | "Cloudflare" | "Linear" | "xAI" | "Meta app" | "Bing Webmaster" => &[400],
            "Paddle" | "Paddle sandbox" => &[403],
            "Telegram" => &[404],
            _ => &[],
        };
        if refusals.contains(&answer.status) { judge(401) } else { judge(answer.status) }
    }
}

pub fn judge(status: u16) -> (Verdict, String) {
    match status {
        200..=299 => (Verdict::Works, "Works".into()),
        401 => (Verdict::Fails, "The service refused it".into()),
        403 => (Verdict::Unsure, "The service knows it, but didn't allow the test (403)".into()),
        429 => (Verdict::Unsure, "The service is receiving too many requests (429)".into()),
        other => (Verdict::Unsure, format!("The service answered {other}")),
    }
}

pub fn named(name: &str) -> Option<&'static Service> {
    SERVICES.iter().find(|s| s.name.eq_ignore_ascii_case(name.trim()))
}

/// Which service a value belongs to. How it starts says more than what it's called.
pub fn recognize(value: &str, words: &str) -> Option<&'static Service> {
    let words = words.to_lowercase().replace('-', "_");
    let by_start = |s: &&Service| s.starts.iter().any(|start| value.starts_with(start) && value.len() > start.len() + 12);
    SERVICES.iter().find(by_start).or_else(|| SERVICES.iter().find(|s| s.words.iter().any(|word| words.contains(word))))
}

/// How keys like this one start, such as `sk-ant-`. It's the same for everyone, so it gives nothing away.
pub fn start_of(value: &str) -> &'static str {
    let starts = SERVICES.iter().flat_map(|s| s.starts).filter(|start| value.starts_with(*start) && value.len() > start.len() + 12);
    starts.max_by_key(|start| start.len()).copied().unwrap_or_default()
}

/// The line with the key or the token that an entry sends.
pub fn key_of(entry: &Entry) -> Option<String> {
    if entry.oauth.is_some() {
        return token_of(entry);
    }
    let renewed = entry.renew.as_ref().filter(|_| entry.is_completed).and_then(|r| r.save.keys().next().cloned());
    renewed.or_else(|| of_entry(entry).or_else(|| named("GitHub")).and_then(|s| s.key(&entry.fields)).map(String::from))
}

/// How to say who's asking to whoever is at `host`, if the app knows: the entry's own test says it, it gets or signs its
/// tokens, or it's a service that everybody uses.
pub fn auth_of(entry: &Entry, host: &str) -> Option<Auth> {
    let own = entry.test.as_ref().filter(|test| http::host_of(&test.url).as_deref() == Some(host));
    if let Some(auth) = own.and_then(|test| auth_in(test, entry, host)) {
        return Some(auth);
    }
    // Its pages don't take tokens.
    if host == "github.com" {
        return None;
    }
    let lives = |s: &&'static Service| s.hosts.iter().any(|rule| http::allows(rule, host));
    let known = of_entry(entry).filter(lives).into_iter().chain(SERVICES.iter().filter(lives)).find_map(|s| s.auth(entry, host));
    let Some(token) = token_of(entry).or_else(|| sign_of(entry, host).map(|_| "jwt".into())) else { return known };
    let headers = with_token(known.map(|auth| auth.headers).unwrap_or_default(), &token, entry);
    Some(Auth { host: host.into(), automatic: true, headers, ..Default::default() })
}

/// A service can take tokens and keys in different ways, but all of them take tokens like this.
fn with_token(mut headers: BTreeMap<String, String>, token: &str, entry: &Entry) -> BTreeMap<String, String> {
    headers.retain(|_, value| !http::has_proof(value, entry));
    headers.insert("Authorization".into(), format!("Bearer {{{{{token}}}}}"));
    headers
}

/// How to check an entry: its own way, or the one of the service it's for.
pub fn test_of(entry: &Entry) -> Option<WebRequest> {
    if entry.test.is_some() || entry.oauth.is_some() && !oauth::is_signed_in(entry) {
        return entry.test.clone();
    }
    let mut test = of_entry(entry)?.test_for(&entry.fields)?;
    if let Some(token) = token_of(entry) {
        test.headers = with_token(test.headers, &token, entry);
    }
    Some(test)
}

/// What to tell an agent about an entry: the first of its hosts where the app does it, or where it knows how. If there's
/// none, what most services want.
pub fn auth_for(entry: &Entry) -> Option<Auth> {
    let mut all: Vec<_> = entry.hosts.iter().filter_map(|host| auth_of(entry, host)).collect();
    let at = all.iter().position(|auth| auth.automatic).unwrap_or(0);
    if all.is_empty() { guess(entry) } else { Some(all.swap_remove(at)) }
}

/// Nothing if the entry has nothing to send.
pub fn guess(entry: &Entry) -> Option<Auth> {
    let key = key_of(entry)?;
    let is_user = |f: &&Field| f.kind == FieldKind::Text && ["USER", "LOGIN", "EMAIL"].iter().any(|word| f.name.contains(word));
    let value = match entry.fields.iter().find(is_user).filter(|_| key.contains("PASS")) {
        Some(user) => format!("Basic {{{{basic {}:{key}}}}}", user.name),
        None => format!("Bearer {{{{{key}}}}}"),
    };
    let host = entry.hosts.first().cloned().unwrap_or_default();
    Some(Auth { host, guess: true, headers: [("Authorization".to_string(), value)].into(), ..Default::default() })
}

/// What a request that's right says about how its service takes the key.
fn auth_in(request: &WebRequest, entry: &Entry, host: &str) -> Option<Auth> {
    let has_proof = |text: &str| http::has_proof(text, entry);
    let (address, query) = request.url.split_once('?').unwrap_or((&request.url, ""));
    let query = query.split('&').filter(|pair| has_proof(pair)).collect::<Vec<_>>().join("&");
    let url = if has_proof(address) { request.url.clone() } else { String::new() };
    if query.is_empty() && url.is_empty() && !request.headers.values().any(|value| has_proof(value)) {
        return None;
    }
    // These are about that request, and not about who asks.
    let others = ["content-", "accept", "if-", "range", "x-http-method", "x-method-override", "idempotency-"];
    let is_other = |name: &str| others.iter().any(|start| name.to_lowercase().starts_with(start));
    let headers = request.headers.iter().filter(|(name, _)| !is_other(name)).map(|(name, value)| (name.clone(), value.clone())).collect();
    Some(Auth { host: host.into(), automatic: url.is_empty(), headers, query, url, ..Default::default() })
}

/// The token an entry gets by itself, which is what its service wants.
fn token_of(entry: &Entry) -> Option<String> {
    if entry.oauth.is_some() {
        return Some(oauth::line(entry, ACCESS_TOKEN)).filter(|name| has(entry, name));
    }
    let names: Vec<_> = entry.renew.as_ref()?.save.keys().filter(|name| !name.contains("REFRESH") && has(entry, name)).collect();
    let name = if let [one] = names[..] { Some(one) } else { names.into_iter().find(|name| name.contains("ACCESS")) };
    name.cloned()
}

/// How an entry signs the tokens it sends to `host`: its own way, or the one its service needs.
pub fn sign_of(entry: &Entry, host: &str) -> Option<Sign> {
    if entry.sign.is_some() {
        return entry.sign.clone();
    }
    let sign = |key: &str, header: &[(&str, &str)], claims: &[(&str, &str)]| {
        let filled = |pairs: &[(&str, &str)]| pairs.iter().map(|(name, value)| (name.to_string(), json!(value))).collect();
        Some(Sign { key: key.into(), header: filled(header), claims: filled(claims), ..Default::default() })
    };
    match signer(entry)? {
        Signer::Apple { key } => {
            let mut claims = vec![("iss", "{{ISSUER_ID}}"), ("aud", "appstoreconnect-v1")];
            if host.contains("storekit") && has(entry, "BUNDLE_ID") {
                claims.push(("bid", "{{BUNDLE_ID}}"));
            }
            sign(key, &[("kid", "{{KEY_ID}}")], &claims)
        }
        Signer::AppleAds { key } => {
            sign(key, &[("kid", "{{KEY_ID}}")], &[("sub", "{{CLIENT_ID}}"), ("iss", "{{TEAM_ID}}"), ("aud", "https://appleid.apple.com")])
        }
        Signer::Google { file } => {
            let [key, email, id] = ["private_key", "client_email", "private_key_id"].map(|name| format!("{file}.{name}"));
            let (email, id) = (format!("{{{{{email}}}}}"), format!("{{{{{id}}}}}"));
            let scope = "https://www.googleapis.com/auth/cloud-platform";
            sign(&key, &[("kid", &id)], &[("iss", &email), ("scope", scope), ("aud", "https://oauth2.googleapis.com/token")])
        }
        Signer::GitHub { key } => sign(key, &[], &[("iss", "{{APP_ID}}")]),
    }
}

/// How an entry gets a temporary token with one it signs. Its own way, if it has one, is the one that counts.
fn renew_of(entry: &Entry) -> Option<Renew> {
    let form = |url: &str, body: &str| WebRequest {
        method: "POST".into(),
        url: url.into(),
        headers: [("Content-Type".into(), "application/x-www-form-urlencoded".into())].into(),
        body: body.into(),
    };
    let (request, name, path, lasts) = match signer(entry)? {
        Signer::Apple { .. } => return None,
        Signer::AppleAds { .. } => {
            let body = "grant_type=client_credentials&client_id={{CLIENT_ID}}&client_secret={{jwt}}&scope=searchadsorg";
            (form("https://appleid.apple.com/auth/oauth2/token", body), "ACCESS_TOKEN", "access_token", "expires_in")
        }
        Signer::Google { .. } => {
            let body = "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={{jwt}}";
            (form("https://oauth2.googleapis.com/token", body), "ACCESS_TOKEN", "access_token", "expires_in")
        }
        Signer::GitHub { .. } => {
            let headers = [("Authorization", "Bearer {{jwt}}"), ("Accept", "application/vnd.github+json")];
            let request = WebRequest {
                method: "POST".into(),
                url: "https://api.github.com/app/installations/{{INSTALLATION_ID}}/access_tokens".into(),
                headers: headers.map(|(name, value)| (name.to_string(), value.to_string())).into(),
                body: String::new(),
            };
            (request, "TOKEN", "token", "expires_at")
        }
    };
    Some(Renew { request, save: [(name.to_string(), path.to_string())].into(), lasts: lasts.into() })
}

/// Fills in what the app knows about an entry and nobody has written, such as how it gets a token. It's never saved.
pub fn complete(entry: &mut Entry) {
    let token = oauth::line(entry, ACCESS_TOKEN);
    if entry.oauth.is_some() && !has(entry, &token) {
        entry.fields.push(Field::new(&token, "", FieldKind::Secret));
    }
    if entry.renew.is_some() {
        return;
    }
    let Some(renew) = renew_of(entry) else { return };
    for name in renew.save.keys().filter(|name| !entry.fields.iter().any(|f| f.name == **name)).collect::<Vec<_>>() {
        entry.fields.push(Field::new(name, "", FieldKind::Secret));
    }
    entry.renew = Some(renew);
    entry.is_completed = true;
}

/// The services whose keys sign instead of being sent, by what the entry has.
enum Signer<'a> {
    /// App Store Connect and in-app purchases.
    Apple {
        key: &'a str,
    },
    AppleAds {
        key: &'a str,
    },
    Google {
        file: &'a str,
    },
    GitHub {
        key: &'a str,
    },
}

fn has(entry: &Entry, name: &str) -> bool {
    entry.fields.iter().any(|f| f.name == name)
}

fn signer(entry: &Entry) -> Option<Signer<'_>> {
    let hidden = || entry.fields.iter().filter(|f| matches!(f.kind, FieldKind::Secret | FieldKind::File));
    if let Some(field) = hidden().find(|f| f.text().contains("\"service_account\"") && f.text().contains("\"private_key\"")) {
        return Some(Signer::Google { file: &field.name });
    }
    let key = hidden().find(|f| f.text().contains("PRIVATE KEY-----")).or_else(|| hidden().find(|f| f.name == "PRIVATE_KEY"))?.name.as_str();
    let all = |names: &[&str]| names.iter().all(|name| has(entry, name));
    if all(&["KEY_ID", "ISSUER_ID"]) {
        Some(Signer::Apple { key })
    } else if all(&["KEY_ID", "TEAM_ID", "CLIENT_ID"]) {
        Some(Signer::AppleAds { key })
    } else if all(&["APP_ID", "INSTALLATION_ID"]) {
        Some(Signer::GitHub { key })
    } else {
        None
    }
}

/// The service an entry is for, if its values go where that service lives.
pub fn of_entry(entry: &Entry) -> Option<&'static Service> {
    let goes_to = |s: &&Service| s.hosts.iter().any(|h| entry.hosts.iter().any(|e| e == h));
    let start = |s: &&Service| entry.fields.iter().any(|f| f.kind == FieldKind::Secret && s.starts.iter().any(|start| f.value.starts_with(start)));
    SERVICES.iter().filter(goes_to).find(start).or_else(|| SERVICES.iter().find(goes_to)).or_else(|| named_after(entry))
}

/// Services that move money or run up bills, by name and by where they live. A sandbox is always somewhere else, except in
/// Stripe, where the key tells.
const COSTLY: &[(&str, &str)] = &[
    ("stripe", "api.stripe.com"),
    ("paddle", "api.paddle.com"),
    ("mercury", "mercury.com"),
    ("wise", "wise.com"),
    ("transferwise", "transferwise.com"),
    ("paypal", "paypal.com"),
    ("braintree", "braintreegateway.com"),
    ("revolut", "revolut.com"),
    ("square", "squareup.com"),
    ("adyen", "adyen.com"),
    ("adyen", "adyenpayments.com"),
    ("gocardless", "gocardless.com"),
    ("mollie", "mollie.com"),
    ("klarna", "klarna.com"),
    ("sumup", "sumup.com"),
    ("redsys", "redsys.es"),
    ("qonto", "qonto.com"),
    ("brex", "brex.com"),
    ("airwallex", "airwallex.com"),
    ("payoneer", "payoneer.com"),
    ("coinbase", "coinbase.com"),
    ("binance", "binance.com"),
    ("kraken", "kraken.com"),
    ("aws", "amazonaws.com"),
];
const COSTLY_STARTS: &[&str] = &["sk_live_", "rk_live_", "pdl_live_", "AKIA", "ASIA"];
const TEST_STARTS: &[&str] = &["sk_test_", "rk_test_", "pdl_sdbx_"];
const TEST_WORDS: &[&str] = &["test", "tests", "testing", "sandbox", "playground", "demo", "dev", "development", "staging"];

/// Whether a mistake with it can cost money, so it's better to handle it with care.
pub fn is_costly(entry: &Entry) -> bool {
    let starts = |starts: &[&str]| entry.fields.iter().any(|f| starts.iter().any(|start| f.value.starts_with(start)));
    let words = |text: &str| -> Vec<String> { text.split(|c: char| !c.is_alphanumeric()).map(str::to_lowercase).collect() };
    let is_test = |text: &str| words(text).iter().any(|word| TEST_WORDS.contains(&word.as_str()));
    let is_at = |host: &String, home: &str| host.strip_suffix(home).is_some_and(|rest| rest.is_empty() || rest.ends_with('.'));
    if starts(COSTLY_STARTS) {
        return true;
    }
    if starts(TEST_STARTS) || is_test(&entry.name) || entry.fields.iter().all(|f| f.kind == FieldKind::Text) {
        return false;
    }
    if entry.hosts.is_empty() {
        let name = words(&entry.name);
        return COSTLY.iter().any(|(word, _)| name.iter().any(|w| w == word));
    }
    entry.hosts.iter().any(|host| !is_test(host) && COSTLY.iter().any(|(_, home)| is_at(host, home)))
}

/// The keys that only sign are often saved without saying where they go. Those of Apple are easy to tell by their lines.
fn named_after(entry: &Entry) -> Option<&'static Service> {
    let words = entry.name.to_lowercase().replace([' ', '-'], "_");
    let is_called = |name: &str| named(name).is_some_and(|s| s.words.iter().any(|word| words.contains(word)));
    match signer(entry).filter(|_| entry.hosts.is_empty())? {
        Signer::AppleAds { .. } => named("Apple Ads"),
        Signer::Apple { .. } if is_called("App Store Connect") => named("App Store Connect"),
        Signer::Apple { .. } if is_called("Apple In-App Purchase") || has(entry, "BUNDLE_ID") => named("Apple In-App Purchase"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http;

    #[test]
    fn knows_what_can_cost_money() {
        for (name, host, value, is_known) in [
            ("Stripe", "api.stripe.com", "sk_live_0123", true),
            ("Stripe", "api.stripe.com", "sk_test_0123", false),
            ("Stripe", "", "whsec_0123", true),
            ("Stripe test", "", "0123", false),
            ("Shop", "", "rk_live_0123", true),
            ("Shop", "", "AKIA0123456789", true),
            ("Mercury", "", "0123", true),
            ("Mercury", "api-sandbox.mercury.com", "0123", false),
            ("Bank", "api.mercury.com", "0123", true),
            ("PayPal", "api-m.paypal.com", "0123", true),
            ("PayPal", "api-m.sandbox.paypal.com", "0123", false),
            ("Paddle", "sandbox-api.paddle.com", "0123", false),
            ("Mail", "*.amazonaws.com", "0123", true),
            ("Likewise", "", "0123", false),
            ("Wise", "otherwise.com", "0123", false),
            ("GitHub", "api.github.com", "0123", false),
        ] {
            let mut entry = Entry::new(name);
            entry.fields = vec![Field::new("KEY", value, FieldKind::Secret)];
            entry.hosts = Some(host).filter(|h| !h.is_empty()).map(String::from).into_iter().collect();
            assert_eq!(is_costly(&entry), is_known, "{name} {host} {value}");
        }
        assert!(!is_costly(&Entry::new("Stripe")), "it has no key yet");
    }

    fn entry(service: &Service) -> Entry {
        let mut entry = Entry::new(service.name);
        let start = service.starts.first().unwrap_or(&"");
        entry.fields = vec![
            Field::new("LOGIN", "someone@example.com", FieldKind::Text),
            Field::new("PASSWORD", "0123456789abcdef0123", FieldKind::Secret),
            Field::new("API_KEY", &format!("{start}0123456789abcdef0123456789abcdef"), FieldKind::Secret),
        ];
        entry.hosts = service.hosts.iter().map(|h| h.to_string()).collect();
        if service.name.starts_with("App") && service.docs.contains("developer.apple.com") {
            let more = if service.name == "Apple Ads" { ["TEAM_ID", "CLIENT_ID"] } else { ["ISSUER_ID", "BUNDLE_ID"] };
            entry.fields.extend(["KEY_ID"].iter().chain(&more).map(|name| Field::new(name, "ABC", FieldKind::Text)));
            entry.fields.push(Field::new("PRIVATE_KEY", &crate::sign::key_for_tests(), FieldKind::Secret));
        }
        complete(&mut entry);
        entry
    }

    #[test]
    fn knows_who_signs() {
        let text = |name: &str| Field::new(name, "ABC", FieldKind::Text);
        let entry = |fields: Vec<Field>| {
            let mut entry = Entry::new("E");
            entry.fields = fields;
            complete(&mut entry);
            entry
        };
        let key = || Field::new("PRIVATE_KEY", &crate::sign::key_for_tests(), FieldKind::Secret);
        let apple = entry(vec![key(), text("KEY_ID"), text("ISSUER_ID"), text("BUNDLE_ID")]);
        assert!(apple.renew.is_none());
        // Each one needs something different from the same key.
        assert!(!sign_of(&apple, "api.appstoreconnect.apple.com").unwrap().claims.contains_key("bid"));
        assert_eq!(sign_of(&apple, "api.storekit.itunes.apple.com").unwrap().claims["bid"], "{{BUNDLE_ID}}");

        let account =
            json!({ "type": "service_account", "private_key": crate::sign::key_for_tests(), "client_email": "me@x.iam", "private_key_id": "1" }).to_string();
        let ads = entry(vec![key(), text("KEY_ID"), text("TEAM_ID"), text("CLIENT_ID")]);
        let google = entry(vec![Field::file("ACCOUNT", "account.json", account.as_bytes())]);
        let github = entry(vec![key(), text("APP_ID"), text("INSTALLATION_ID")]);
        for (entry, name) in [(ads, "ACCESS_TOKEN"), (google, "ACCESS_TOKEN"), (github, "TOKEN")] {
            assert!(entry.is_completed && entry.fields.iter().any(|f| f.name == name && f.value.is_empty()));
            let ready = http::prepare(&entry.renew.as_ref().unwrap().request.http(), &entry, true).unwrap();
            assert!(!ready.url.as_str().contains("%7B"));
        }
        assert!(sign_of(&entry(vec![key(), text("OTHER")]), "x.com").is_none());
    }

    #[test]
    fn every_service_is_consistent() {
        for service in SERVICES {
            let entry = entry(service);
            assert!(entry.clone().clean().is_ok(), "{}", service.name);
            assert!([service.docs, service.keys_page()].iter().all(|page| url::Url::parse(page).is_ok_and(|u| u.scheme() == "https")));
            if service.test.is_some() {
                let request = service.test_for(&entry.fields).unwrap();
                let ready = http::prepare(&request.http(), &entry, false).unwrap();
                assert!(ready.host_allowed, "{} is tested outside its own hosts", service.name);
                // Without its key, the app puts it back.
                let mut bare = request.http();
                bare.headers.retain(|_, value| !http::has_proof(value, &entry));
                bare.url = bare.url.split('?').next().unwrap().into();
                if service.name != "Telegram" {
                    http::sign_in(&mut bare, &entry).unwrap();
                    assert!(http::is_signed_in(&bare, &entry) && bare.headers == request.headers, "{}: {bare:?}", service.name);
                }
            }
            let value = &entry.fields[2].value;
            assert_eq!(recognize(value, &format!("{}_KEY", service.words[0])).unwrap().name, service.name);
            assert_eq!(of_entry(&entry).unwrap().name, service.name);
        }
        assert!(KEYS_PAGES.iter().all(|(name, _)| named(name).is_some()));
        assert!(recognize("0123456789abcdef", "SOMETHING_ELSE").is_none());
        let webhook = [Field::new("PADDLE_WEBHOOK_SECRET", "0123456789abcdef0123", FieldKind::Secret)];
        assert!(named("Paddle").unwrap().test_for(&webhook).is_none());
    }

    /// What the app adds to a request, or what it says if it can't.
    fn added(entry: &Entry, host: &str) -> String {
        let Some(auth) = auth_of(entry, host) else { return String::new() };
        let mark = if auth.automatic { "" } else { "? " };
        format!("{mark}{}{}{}", auth.parts().join(", "), auth.url, auth.keys.iter().map(|key| format!(" {key}")).collect::<String>())
    }

    #[test]
    fn knows_where_each_key_goes() {
        for (name, host, expected) in [
            ("Stripe", "files.stripe.com", "Authorization: Bearer {{API_KEY}}"),
            ("Stripe", "example.com", ""),
            ("Anthropic", "api.anthropic.com", "anthropic-version: 2023-06-01, x-api-key: {{API_KEY}}"),
            ("Notion", "api.notion.com", "Authorization: Bearer {{API_KEY}}, Notion-Version: 2022-06-28"),
            ("Linear", "api.linear.app", "Authorization: {{API_KEY}}"),
            ("Discord", "discord.com", "Authorization: Bot {{API_KEY}}"),
            ("DataForSEO", "api.dataforseo.com", "Authorization: Basic {{basic LOGIN:PASSWORD}}"),
            ("fal", "queue.fal.run", "Authorization: Key {{API_KEY}}"),
            ("Exa", "api.exa.ai", "x-api-key: {{API_KEY}}"),
            ("Brave Search", "api.search.brave.com", "X-Subscription-Token: {{API_KEY}}"),
            ("Supabase", "api.supabase.com", "Authorization: Bearer {{API_KEY}}"),
            ("Pinecone", "index-1.svc.us-east1.pinecone.io", "Api-Key: {{API_KEY}}"),
            ("Bing Webmaster", "ssl.bing.com", "apikey={{API_KEY}}"),
            ("Meta app", "graph.facebook.com", "access_token={{LOGIN}}%7C{{PASSWORD}}"),
            ("Meta", "graph.facebook.com", "Authorization: Bearer {{API_KEY}}"),
            ("Telegram", "api.telegram.org", "? https://api.telegram.org/bot{{API_KEY}}/getMe"),
            ("App Store Connect", "api.appstoreconnect.apple.com", "Authorization: Bearer {{jwt}}"),
            ("Apple Ads", "api.searchads.apple.com", "Authorization: Bearer {{ACCESS_TOKEN}}"),
            ("GitHub", "uploads.github.com", "Authorization: Bearer {{API_KEY}}"),
            ("GitHub", "github.com", ""),
            ("AWS", "s3.amazonaws.com", ""),
            ("Google OAuth", "www.googleapis.com", ""),
        ] {
            assert_eq!(added(&entry(named(name).unwrap()), host), expected, "{name} {host}");
        }

        let made = |hosts: &[&str], fields: &[(&str, &str)]| {
            let mut entry = Entry::new("E");
            entry.hosts = hosts.iter().map(|host| host.to_string()).collect();
            entry.fields = fields.iter().map(|(name, value)| Field::new(name, value, FieldKind::Secret)).collect();
            entry
        };
        // Nobody can tell which one it is.
        let both = made(&["api.stripe.com"], &[("LIVE_KEY", "sk_live_0123"), ("TEST_KEY", "sk_test_0123"), ("WEBHOOK_SECRET", "whsec_0123")]);
        assert_eq!(added(&both, "api.stripe.com"), "? Authorization: Bearer {{LIVE_KEY}} LIVE_KEY TEST_KEY");
        // Each host of Supabase has its own.
        let base = made(&["api.supabase.com", "*.supabase.co"], &[("ACCOUNT_KEY", "sbp_0123"), ("SERVICE_KEY", "eyJ0123")]);
        assert_eq!(added(&base, "api.supabase.com"), "Authorization: Bearer {{ACCOUNT_KEY}}");
        assert_eq!(added(&base, "abc.supabase.co"), "Authorization: Bearer {{SERVICE_KEY}}, apikey: {{SERVICE_KEY}}");

        // A token it gets by itself goes in the way of all tokens, along with the rest of what the service wants.
        let mut renewed = made(&["api.notion.com", "api.example.com"], &[("CLIENT_SECRET", "0123"), ("ACCESS_TOKEN", "0123"), ("REFRESH_TOKEN", "0123")]);
        let save = ["ACCESS_TOKEN", "REFRESH_TOKEN"].map(|name| (name.to_string(), name.to_lowercase()));
        renewed.renew = Some(Renew { save: save.into(), ..Default::default() });
        assert_eq!(added(&renewed, "api.notion.com"), "Authorization: Bearer {{ACCESS_TOKEN}}, Notion-Version: 2022-06-28");
        assert_eq!(added(&renewed, "api.example.com"), "Authorization: Bearer {{ACCESS_TOKEN}}");
        assert_eq!(added(&renewed, "gitlab.com"), "Authorization: Bearer {{ACCESS_TOKEN}}", "its other header is only for keys");

        // The entry's own test is worth more than anything else, but only for the same host.
        let mut own = made(&["api.example.com", "cdn.example.com", "api.stripe.com"], &[("KEY", "0123"), ("OTHER", "0123")]);
        own.fields.push(Field::new("ACCOUNT", "12", FieldKind::Text));
        let headers = [("X-Key", "{{OTHER}}"), ("X-Account", "{{ACCOUNT}}"), ("Accept", "text/csv"), ("Content-Type", "text/plain")];
        let headers = headers.map(|(name, value)| (name.to_string(), value.to_string()));
        own.test = Some(WebRequest { url: "https://api.example.com/{{ACCOUNT}}/me".into(), headers: headers.into(), ..Default::default() });
        assert_eq!(added(&own, "api.example.com"), "X-Account: {{ACCOUNT}}, X-Key: {{OTHER}}");
        assert_eq!(added(&own, "cdn.example.com"), "");
        assert_eq!(auth_for(&own).unwrap().host, "api.example.com");

        // What the app says when it doesn't know.
        let guess = |hosts: &[&str], texts: &[&str], fields: &[(&str, &str)]| {
            let mut entry = made(hosts, fields);
            entry.fields.extend(texts.iter().map(|name| Field::new(name, "me", FieldKind::Text)));
            auth_for(&entry).map(|auth| (auth.guess, auth.automatic, auth.host.clone(), auth.parts().join(", ")))
        };
        let guessed = |host: &str, header: &str| Some((true, false, host.to_string(), format!("Authorization: {header}")));
        assert_eq!(guess(&["x.com"], &["USER"], &[("API_KEY", "0123")]), guessed("x.com", "Bearer {{API_KEY}}"));
        assert_eq!(guess(&[], &["USER"], &[("PASSWORD", "0123")]), guessed("", "Basic {{basic USER:PASSWORD}}"));
        assert_eq!(guess(&["x.com"], &["USER"], &[("SSH_KEY", &crate::sign::new_ssh_key("me")), ("PASSPHRASE", "0123")]), None);
        own.test = Some(WebRequest { url: "https://api.stripe.com/open".into(), ..Default::default() });
        assert_eq!(added(&own, "api.stripe.com"), "Authorization: Bearer {{KEY}}");
    }

    #[test]
    fn a_private_key_is_never_sent() {
        let github = named("GitHub").unwrap();
        let mut fields =
            vec![Field::new("SSH_KEY", &crate::sign::new_ssh_key("me"), FieldKind::Secret), Field::new("SSH_KEY_PASSPHRASE", "0123456789", FieldKind::Secret)];
        assert!(github.test_for(&fields).is_none());
        fields.push(Field::new("API_TOKEN", "0123456789", FieldKind::Secret));
        assert_eq!(github.test_for(&fields).unwrap().headers["Authorization"], "Bearer {{API_TOKEN}}");
        // The ones that sign don't need any other.
        let apple = ["KEY_ID", "ISSUER_ID"].map(|name| Field::new(name, "ABC", FieldKind::Text));
        let apple = [&apple[..], &[Field::new("PRIVATE_KEY", &crate::sign::key_for_tests(), FieldKind::Secret)]].concat();
        assert_eq!(named("App Store Connect").unwrap().test_for(&apple).unwrap().headers["Authorization"], "Bearer {{jwt}}");
    }

    /// Needs the network: `cargo test -p akv-core fake_key -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn every_service_refuses_a_fake_key() {
        let threads: Vec<_> = SERVICES
            .iter()
            .filter(|s| s.test.is_some())
            .map(|service| {
                std::thread::spawn(move || {
                    let entry = entry(service);
                    let request = service.test_for(&entry.fields).unwrap();
                    let answer = http::prepare(&request.http(), &entry, false).and_then(|r| http::send(&r));
                    match answer {
                        Ok(answer) => {
                            let body: String = String::from_utf8_lossy(&answer.body).chars().take(140).collect();
                            (service.name, service.judge(&answer).0, format!("{} {body}", answer.status))
                        }
                        Err(error) => (service.name, Verdict::Unsure, error.0),
                    }
                })
            })
            .collect();
        let wrong: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).filter(|(_, verdict, _)| *verdict != Verdict::Fails).collect();
        assert!(wrong.is_empty(), "{wrong:#?}");
    }
}
