package originpolicy

// ForceRelaySuffixes are exact DNS labels and their subdomains. In particular,
// openai.com also covers auth0.openai.com and api.openai.com.
func ForceRelaySuffixes() []string {
	return []string{
		"chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com",
		"claude.ai", "anthropic.com", "gemini.google.com", "aistudio.google.com",
		"copilot.microsoft.com", "cursor.sh", "cursor.com", "spotify.com", "scdn.co",
		"instagram.com", "cdninstagram.com", "fbcdn.net", "facebook.com", "fb.com",
		"x.com", "twitter.com", "twimg.com",
		"accounts.youtube.com", "accounts.google.com", "oauth2.googleapis.com",
		"discord.com", "discord.gg", "discordapp.com", "discordapp.net",
	}
}
func ForceRelay(host string) bool {
	for _, suffix := range ForceRelaySuffixes() {
		if Match(host, suffix) {
			return true
		}
	}
	return false
}
