# cmd-oauth-mod

Log in to an OAuth-protected MCP server when you cannot reach a browser on the machine running Command Code.

Open the login link on your phone, approve it, and either let the callback land automatically or paste the redirect URL back into the chat. The mod handles OAuth discovery, dynamic client registration, PKCE, and token storage, writing the token in the exact shape Command Code's own MCP vault reads so `cmd mcp auth <server> --status` and automatic refresh keep working.

## Install

```bash
cmd mods add ./path/to/cmd-oauth-mod
```

Or, once published, from npm or GitHub:

```bash
cmd mods add cmd-oauth-mod              # npm
cmd mods add matthew-eth724/cmd-oauth-mod   # GitHub
```

Add `-g` to install for your user instead of the current project.

Restart the session (or run `/reload`) so the mod loads.

## Use

```text
/mcp-login notion
```

1. It prints a URL. Open it on any device that can sign in.
2. Approve. The browser lands on a `http://127.0.0.1:.../callback?code=...` address.
   - If the browser is on the same machine, the local listener catches it and the login finishes on its own.
   - Otherwise the page will not load — copy that full address from the address bar and paste it into Command Code. The mod notices it and finishes the login.
3. Start a new session or run `/reload` so the MCP server reconnects with the token.

More options:

```text
/mcp-login notion --port=9000 --timeout=1800   # custom callback port and window
/mcp-login notion --restart                    # discard a pending login and get a fresh URL
/mcp-login status                              # who is authenticated, and when each token expires
```

The model can also drive it with three tools: `mcp_oauth_login`, `mcp_oauth_complete`, and `mcp_oauth_status`.

## How it works

- Reads the server's `url` (and any static `oauth` block) from `~/.commandcode/mcp.json`, `.mcp.json`, `.commandcode/.mcp.json`, or a project's local `mcp.json`.
- When a server has no static OAuth config, discovers it from `.well-known/oauth-protected-resource` and `.well-known/oauth-authorization-server`, and registers a client dynamically if the server advertises a registration endpoint.
- Uses PKCE S256, a random `state`, and the MCP resource indicator.
- Stores the token and any discovered client in `~/.commandcode/mcp-tokens.json` with `0600` permissions, so refresh works across sessions.

The default callback is `127.0.0.1:8085`, which matches Notion's registered client. If the port is busy it falls back to a free one; that works for servers using discovery-based registration, but a server pinned to a specific redirect URI needs its port.

## Security

A mod runs with your permissions and there is no sandbox — read the source before installing, and run `cmd mods inspect <path>` to see what it reaches. This one makes network calls to the MCP server and its OAuth endpoints, listens on a loopback port while a login is pending, and reads and writes `~/.commandcode/mcp-tokens.json`.

## License

MIT
