package project

import (
	"maps"
	"slices"

	"github.com/Abhishek-Punhani/onceenv/internal/team"
)

// Template is a named group of keys for a common service, with a sensible
// broker policy for its secret.
type Template struct {
	Title  string
	Env    map[string]Need
	Policy map[string]*team.Policy
}

func str(s string) *string { return &s }

func bearer(host, placeholder, baseEnv, basePath string, paths ...string) *team.Policy {
	return &team.Policy{Kind: "http", Hosts: []string{host}, Header: "Authorization", Format: "Bearer {}",
		Placeholder: placeholder, BaseURLEnv: baseEnv, BasePath: basePath, Paths: paths}
}

func header(host, name, placeholder string, paths ...string) *team.Policy {
	return &team.Policy{Kind: "http", Hosts: []string{host}, Header: name, Format: "{}", Placeholder: placeholder, Paths: paths}
}

// Templates is the built-in catalogue. Broker paths leave out endpoints that
// create or return credentials.
var Templates = map[string]Template{
	"openai": {"OpenAI", map[string]Need{"OPENAI_API_KEY": {Description: "OpenAI API key"}},
		map[string]*team.Policy{"OPENAI_API_KEY": bearer("api.openai.com", "sk-", "OPENAI_BASE_URL", "/v1",
			"/v1/responses", "/v1/chat/completions", "/v1/embeddings", "/v1/models", "/v1/images/**", "/v1/audio/**", "/v1/moderations")}},
	"anthropic": {"Anthropic", map[string]Need{"ANTHROPIC_API_KEY": {Description: "Anthropic API key"}},
		map[string]*team.Policy{"ANTHROPIC_API_KEY": func() *team.Policy {
			p := header("api.anthropic.com", "x-api-key", "sk-ant-", "/v1/messages", "/v1/messages/count_tokens", "/v1/models")
			p.BaseURLEnv = "ANTHROPIC_BASE_URL"
			return p
		}()}},
	"stripe": {"Stripe", map[string]Need{
		"STRIPE_SECRET_KEY":      {Description: "Stripe secret key (use a test key locally)"},
		"STRIPE_PUBLISHABLE_KEY": {Description: "Stripe publishable key", Optional: true},
		"STRIPE_WEBHOOK_SECRET":  {Description: "Stripe webhook signing secret", Optional: true}},
		map[string]*team.Policy{"STRIPE_SECRET_KEY": bearer("api.stripe.com", "sk_test_", "", "",
			"/v1/customers", "/v1/customers/*", "/v1/payment_intents", "/v1/payment_intents/**", "/v1/checkout/sessions", "/v1/checkout/sessions/*",
			"/v1/products", "/v1/products/*", "/v1/prices", "/v1/prices/*", "/v1/subscriptions", "/v1/subscriptions/*", "/v1/invoices", "/v1/invoices/**")}},
	"github": {"GitHub", map[string]Need{"GITHUB_TOKEN": {Description: "GitHub token"}},
		map[string]*team.Policy{"GITHUB_TOKEN": bearer("api.github.com", "ghp_", "", "", "/user", "/repos/*/*", "/repos/*/*/issues", "/repos/*/*/issues/*",
			"/repos/*/*/pulls", "/repos/*/*/pulls/*", "/repos/*/*/commits", "/repos/*/*/contents/**")}},
	"resend": {"Resend", map[string]Need{"RESEND_API_KEY": {Description: "Resend API key"}},
		map[string]*team.Policy{"RESEND_API_KEY": bearer("api.resend.com", "re_", "", "", "/emails", "/emails/*")}},
	"sendgrid": {"SendGrid", map[string]Need{"SENDGRID_API_KEY": {Description: "SendGrid API key"}},
		map[string]*team.Policy{"SENDGRID_API_KEY": bearer("api.sendgrid.com", "SG.", "", "", "/v3/mail/send")}},
	"gemini": {"Google Gemini", map[string]Need{"GEMINI_API_KEY": {Description: "Gemini API key"}},
		map[string]*team.Policy{"GEMINI_API_KEY": header("generativelanguage.googleapis.com", "x-goog-api-key", "", "/v1beta/models", "/v1beta/models/*")}},
	"supabase": {"Supabase", map[string]Need{
		"SUPABASE_URL":              {Description: "Supabase project URL"},
		"SUPABASE_ANON_KEY":         {Description: "Supabase anon key"},
		"SUPABASE_SERVICE_ROLE_KEY": {Description: "Supabase service role key: bypasses row security", Optional: true}}, nil},
	"aws": {"AWS", map[string]Need{
		"AWS_ACCESS_KEY_ID":     {Description: "AWS access key ID"},
		"AWS_SECRET_ACCESS_KEY": {Description: "AWS secret access key"},
		"AWS_REGION":            {Default: str("us-east-1")}}, nil},
	"postgres": {"Postgres (one URL)", map[string]Need{"DATABASE_URL": {Description: "Postgres connection URL"}}, nil},
	"postgres-parts": {"Postgres (built from parts)", map[string]Need{
		"DB_USER": {Description: "Database user"}, "DB_PASSWORD": {Description: "Database password"},
		"DB_HOST": {Default: str("localhost:5432")}, "DB_NAME": {Default: str("app")},
		"DATABASE_URL": {Template: "postgres://${DB_USER}:${DB_PASSWORD|url}@${DB_HOST}/${DB_NAME}"}}, nil},
	"redis": {"Redis", map[string]Need{"REDIS_URL": {Description: "Redis connection URL"}}, nil},
}

// pages is apart from Templates to keep that table readable.
var pages = map[string]string{
	"openai":    "https://platform.openai.com/api-keys",
	"anthropic": "https://platform.claude.com/settings/keys",
	"stripe":    "https://dashboard.stripe.com/apikeys",
	"github":    "https://github.com/settings/tokens",
	"resend":    "https://resend.com/api-keys",
	"sendgrid":  "https://app.sendgrid.com/settings/api_keys",
	"gemini":    "https://aistudio.google.com/apikey",
	"supabase":  "https://supabase.com/dashboard/project/_/settings/api-keys",
	"aws":       "https://console.aws.amazon.com/iam/home#/security_credentials",
}

// Page is where the provider makes a new key, or "".
func Page(template string) string { return pages[template] }

// Provider returns the title and the page of the provider that makes a key, if
// the catalogue knows it.
func Provider(key string) (title, page string) {
	for _, n := range TemplateNames() {
		if _, ok := Templates[n].Env[key]; ok && pages[n] != "" {
			return Templates[n].Title, pages[n]
		}
	}
	return "", ""
}

// TemplateNames lists the catalogue.
func TemplateNames() []string { return slices.Sorted(maps.Keys(Templates)) }

// SuggestPolicy returns the catalogue's broker policy for a key, if any.
func SuggestPolicy(key string) *team.Policy {
	for _, t := range Templates {
		if p := t.Policy[key]; p != nil {
			c := *p
			return &c
		}
	}
	return nil
}
