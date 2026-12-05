import type {ModApi} from '@commandcode/harness';
import {chmodSync, mkdirSync, readFileSync, readdirSync, renameSync, writeFileSync} from 'node:fs';
import {createHash, randomBytes} from 'node:crypto';
import {createServer, type IncomingMessage, type Server, type ServerResponse} from 'node:http';
import {homedir} from 'node:os';
import {dirname, join} from 'node:path';

const HOME = homedir();
const VAULT_PATH = join(HOME, '.commandcode', 'mcp-tokens.json');
const CALLBACK_HOST = '127.0.0.1';
const CALLBACK_PATH = '/callback';
const DEFAULT_PORT = 8085;
const DEFAULT_TIMEOUT_SECONDS = 900;
const CLIENT_NAME = 'Command Code';

type OAuthConfig = {
	authorizationUrl: string;
	tokenUrl: string;
	clientId: string;
	clientSecret?: string;
	scopes?: string[];
	resource?: string;
};

type ServerConfig = {
	name: string;
	url: string;
	oauth?: OAuthConfig;
};

type Result = {ok: boolean; message: string};

type Pending = {
	server: string;
	serverUrl: string;
	redirectUri: string;
	authUrl: string;
	authorizationUrl: string;
	tokenUrl: string;
	clientId: string;
	clientSecret?: string;
	scopes?: string[];
	resource?: string;
	verifier: string;
	state: string;
	discovered: boolean;
	listener?: Server;
	timer?: ReturnType<typeof setTimeout>;
	wait?: Promise<Result>;
	resolve?: (result: Result) => void;
	settled?: boolean;
};

const pending = new Map<string, Pending>();
let api: ModApi | undefined;

function message(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

function escapeHtml(value: string): string {
	return value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function readJson(path: string): any {
	try {
		return JSON.parse(readFileSync(path, 'utf8'));
	} catch {
		return undefined;
	}
}

function configPaths(cwd: string): string[] {
	const paths = [
		join(HOME, '.commandcode', 'mcp.json'),
		join(cwd, '.mcp.json'),
		join(cwd, '.commandcode', '.mcp.json'),
	];
	const projectsDir = join(HOME, '.commandcode', 'projects');
	try {
		for (const entry of readdirSync(projectsDir)) paths.push(join(projectsDir, entry, 'mcp.json'));
	} catch {}
	return paths;
}

function findServer(cwd: string, name: string): ServerConfig | undefined {
	let found: any;
	for (const path of configPaths(cwd)) {
		const entry = readJson(path)?.mcpServers?.[name];
		if (entry && typeof entry === 'object') found = entry;
	}
	if (!found || found.enabled === false || typeof found.url !== 'string') return undefined;
	return {name, url: found.url, oauth: found.oauth};
}

function listServers(cwd: string): string[] {
	const names = new Set<string>();
	for (const path of configPaths(cwd)) {
		const servers = readJson(path)?.mcpServers;
		if (!servers || typeof servers !== 'object') continue;
		for (const [name, entry] of Object.entries<any>(servers)) {
			if (entry?.enabled !== false && typeof entry?.url === 'string') names.add(name);
		}
	}
	return [...names].sort();
}

function readVault(): any {
	const parsed = readJson(VAULT_PATH);
	if (parsed && typeof parsed === 'object' && parsed.version === 1 && parsed.tokens && typeof parsed.tokens === 'object') {
		return parsed;
	}
	return {version: 1, tokens: {}};
}

function saveVault(vault: any): void {
	mkdirSync(dirname(VAULT_PATH), {recursive: true});
	const temp = `${VAULT_PATH}.${process.pid}.tmp`;
	writeFileSync(temp, JSON.stringify(vault, null, 2), {mode: 0o600});
	try {
		chmodSync(temp, 0o600);
	} catch {}
	renameSync(temp, VAULT_PATH);
}

function resourceFor(serverUrl: string): string {
	const hash = serverUrl.indexOf('#');
	return hash === -1 ? serverUrl : serverUrl.slice(0, hash);
}

function pkce(): {verifier: string; challenge: string} {
	const verifier = randomBytes(32).toString('base64url');
	return {verifier, challenge: createHash('sha256').update(verifier).digest('base64url')};
}

async function fetchJson(url: string): Promise<any> {
	try {
		const response = await fetch(url, {headers: {accept: 'application/json'}});
		if (!response.ok) return undefined;
		return await response.json();
	} catch {
		return undefined;
	}
}

async function discoverMetadata(serverUrl: string) {
	const url = new URL(serverUrl);
	const suffix = url.pathname.replace(/\/$/, '');
	const probes = [
		`${url.origin}/.well-known/oauth-protected-resource${suffix}`,
		`${url.origin}/.well-known/oauth-protected-resource`,
	];
	let protectedResource: any;
	for (const probe of probes) {
		const found = await fetchJson(probe);
		if (found?.authorization_servers?.length) {
			protectedResource = found;
			break;
		}
	}
	const issuer = protectedResource?.authorization_servers?.[0] ?? url.origin;
	const metadata = await fetchJson(`${String(issuer).replace(/\/$/, '')}/.well-known/oauth-authorization-server`);
	if (!metadata?.authorization_endpoint || !metadata?.token_endpoint) return undefined;
	return {
		authorizationUrl: String(metadata.authorization_endpoint),
		tokenUrl: String(metadata.token_endpoint),
		registrationUrl: typeof metadata.registration_endpoint === 'string' ? metadata.registration_endpoint : undefined,
		scopes: Array.isArray(metadata.scopes_supported) ? (metadata.scopes_supported as string[]) : undefined,
		resource: typeof protectedResource?.resource === 'string' ? protectedResource.resource : undefined,
	};
}

async function registerClient(registrationUrl: string, redirectUri: string) {
	const response = await fetch(registrationUrl, {
		method: 'POST',
		headers: {'content-type': 'application/json', accept: 'application/json'},
		body: JSON.stringify({
			client_name: CLIENT_NAME,
			redirect_uris: [redirectUri],
			token_endpoint_auth_method: 'none',
			grant_types: ['authorization_code', 'refresh_token'],
			response_types: ['code'],
		}),
	});
	if (!response.ok) {
		const body = (await response.text()).slice(0, 300);
		throw new Error(`client registration failed (${response.status}): ${body}`);
	}
	const created = await response.json();
	if (typeof created?.client_id !== 'string') throw new Error('client registration returned no client_id');
	return {clientId: created.client_id as string, clientSecret: typeof created.client_secret === 'string' ? created.client_secret : undefined};
}

function buildAuthUrl(entry: Pending, challenge: string): string {
	const url = new URL(entry.authorizationUrl);
	url.searchParams.set('response_type', 'code');
	url.searchParams.set('client_id', entry.clientId);
	url.searchParams.set('redirect_uri', entry.redirectUri);
	url.searchParams.set('code_challenge', challenge);
	url.searchParams.set('code_challenge_method', 'S256');
	url.searchParams.set('state', entry.state);
	if (entry.scopes?.length) url.searchParams.set('scope', entry.scopes.join(' '));
	if (entry.resource) url.searchParams.set('resource', entry.resource);
	return url.toString();
}

async function exchangeCode(entry: Pending, code: string): Promise<any> {
	const body = new URLSearchParams({
		grant_type: 'authorization_code',
		code,
		code_verifier: entry.verifier,
		client_id: entry.clientId,
		redirect_uri: entry.redirectUri,
	});
	if (entry.clientSecret) body.set('client_secret', entry.clientSecret);
	if (entry.resource) body.set('resource', entry.resource);
	const response = await fetch(entry.tokenUrl, {
		method: 'POST',
		headers: {'content-type': 'application/x-www-form-urlencoded', accept: 'application/json'},
		body,
	});
	if (!response.ok) {
		const detail = (await response.text()).slice(0, 400);
		throw new Error(`token endpoint returned ${response.status}: ${detail}`);
	}
	return await response.json();
}

function storeToken(entry: Pending, raw: any): void {
	if (typeof raw?.access_token !== 'string') throw new Error('token response had no access_token');
	const vault = readVault();
	const token: any = {accessToken: raw.access_token, issuerUrl: entry.serverUrl};
	if (typeof raw.refresh_token === 'string') token.refreshToken = raw.refresh_token;
	if (typeof raw.token_type === 'string') token.tokenType = raw.token_type;
	if (typeof raw.scope === 'string') token.scope = raw.scope;
	if (typeof raw.expires_in === 'number') token.expiresAt = Date.now() + raw.expires_in * 1000;
	vault.tokens[entry.server] = token;
	if (entry.discovered) {
		vault.discoveredClients ??= {};
		vault.discoveredClients[entry.server] = {
			authorizationUrl: entry.authorizationUrl,
			tokenUrl: entry.tokenUrl,
			clientId: entry.clientId,
			...(entry.scopes ? {scopes: entry.scopes} : {}),
			...(entry.resource ? {resource: entry.resource} : {}),
		};
		if (entry.clientSecret) {
			vault.clientSecrets ??= {};
			vault.clientSecrets[entry.server] = entry.clientSecret;
		}
	}
	saveVault(vault);
}

function closePending(entry: Pending): void {
	if (entry.timer) clearTimeout(entry.timer);
	entry.timer = undefined;
	try {
		entry.listener?.close();
		entry.listener?.closeAllConnections?.();
	} catch {}
	entry.listener = undefined;
	if (pending.get(entry.server) === entry) pending.delete(entry.server);
}

function settle(entry: Pending, result: Result): Result {
	if (entry.settled) return result;
	entry.settled = true;
	closePending(entry);
	try {
		entry.resolve?.(result);
	} catch {}
	if (result.ok) {
		api?.ui.toast(`${entry.server} authenticated`, {level: 'success'});
		api?.ui.notify(`MCP server "${entry.server}" authenticated. Start a new session or run /reload so it reconnects with the token.`, 'info');
	} else {
		api?.ui.notify(`Login for "${entry.server}" failed: ${result.message}`, 'error');
	}
	return result;
}

async function complete(entry: Pending, code: string): Promise<Result> {
	if (entry.settled) return {ok: false, message: 'This login already finished.'};
	try {
		const raw = await exchangeCode(entry, code);
		storeToken(entry, raw);
		return settle(entry, {ok: true, message: `Authenticated "${entry.server}". Start a new session or run /reload so the MCP server reconnects with the token.`});
	} catch (error) {
		return settle(entry, {ok: false, message: `Token exchange failed: ${message(error)}`});
	}
}

function handleCallback(defaultEntry: Pending, request: IncomingMessage, response: ServerResponse): void {
	const url = new URL(request.url ?? '/', `http://${CALLBACK_HOST}`);
	if (url.pathname !== CALLBACK_PATH) {
		response.writeHead(404, {'content-type': 'text/plain'});
		response.end('Not found');
		return;
	}
	const state = url.searchParams.get('state') ?? '';
	const entry = [...pending.values()].find(candidate => candidate.state === state) ?? defaultEntry;
	const error = url.searchParams.get('error');
	const code = url.searchParams.get('code');
	const page = (title: string, body: string) => {
		response.writeHead(200, {'content-type': 'text/html; charset=utf-8'});
		response.end(`<!doctype html><meta charset="utf-8"><title>${escapeHtml(title)}</title><body style="font-family:system-ui;padding:40px;text-align:center"><h1>${escapeHtml(title)}</h1><p>${escapeHtml(body)}</p></body>`);
	};
	if (error) {
		page('Authorization failed', error);
		settle(entry, {ok: false, message: `authorization failed: ${error}`});
		return;
	}
	if (!code) {
		page('No authorization code', 'Nothing to complete.');
		settle(entry, {ok: false, message: 'callback had no authorization code'});
		return;
	}
	page('Signed in', 'You can close this tab and return to Command Code.');
	void complete(entry, code);
}

async function listen(entry: Pending, port: number): Promise<number> {
	const server = createServer((request, response) => handleCallback(entry, request, response));
	await new Promise<void>((resolve, reject) => {
		const onError = (error: Error) => reject(error);
		server.once('error', onError);
		server.listen(port, CALLBACK_HOST, () => {
			server.removeListener('error', onError);
			resolve();
		});
	});
	entry.listener = server;
	const address = server.address();
	return typeof address === 'object' && address ? address.port : port;
}

async function beginLogin(cwd: string, name: string, options: {port?: number; timeoutSeconds?: number; restart?: boolean}) {
	const server = findServer(cwd, name);
	if (!server) {
		const known = listServers(cwd);
		throw new Error(`no MCP server "${name}" with a url in mcp.json${known.length ? ` (configured: ${known.join(', ')})` : ''}`);
	}
	const previous = pending.get(name);
	if (previous && !previous.settled && !options.restart) {
		return {entry: previous, authUrl: previous.authUrl, redirectUri: previous.redirectUri, port: Number(new URL(previous.redirectUri).port), timeoutSeconds: DEFAULT_TIMEOUT_SECONDS};
	}
	if (previous) closePending(previous);

	const entry: Pending = {server: name, serverUrl: server.url} as Pending;
	let port = options.port && options.port > 0 ? options.port : DEFAULT_PORT;
	try {
		port = await listen(entry, port);
	} catch (error) {
		if ((error as NodeJS.ErrnoException).code === 'EADDRINUSE') {
			port = await listen(entry, 0);
		} else {
			closePending(entry);
			throw error;
		}
	}
	entry.redirectUri = `http://${CALLBACK_HOST}:${port}${CALLBACK_PATH}`;

	try {
		return await prepareLogin(entry, server, options.timeoutSeconds);
	} catch (error) {
		closePending(entry);
		throw error;
	}
}

async function prepareLogin(entry: Pending, server: ServerConfig, requestedTimeout?: number) {
	let oauth = server.oauth;
	let discovered = false;
	let registrationUrl: string | undefined;
	if (!oauth?.authorizationUrl || !oauth?.tokenUrl) {
		const metadata = await discoverMetadata(server.url);
		if (!metadata) throw new Error(`could not discover OAuth metadata for ${server.url}`);
		discovered = true;
		registrationUrl = metadata.registrationUrl;
		oauth = {
			authorizationUrl: metadata.authorizationUrl,
			tokenUrl: metadata.tokenUrl,
			clientId: oauth?.clientId ?? '',
			scopes: oauth?.scopes ?? metadata.scopes,
			resource: oauth?.resource ?? metadata.resource,
		};
		if (!oauth.authorizationUrl || !oauth.tokenUrl) throw new Error('OAuth metadata was incomplete');
	}

	if (!oauth.clientId) {
		if (!registrationUrl) throw new Error('server needs a client id but advertises no registration endpoint');
		const registered = await registerClient(registrationUrl, entry.redirectUri);
		oauth = {...oauth, clientId: registered.clientId, clientSecret: registered.clientSecret};
	}

	const {verifier, challenge} = pkce();
	entry.state = randomBytes(32).toString('base64url');
	entry.verifier = verifier;
	entry.authorizationUrl = oauth.authorizationUrl;
	entry.tokenUrl = oauth.tokenUrl;
	entry.clientId = oauth.clientId;
	entry.clientSecret = oauth.clientSecret;
	entry.scopes = oauth.scopes;
	entry.resource = oauth.resource ?? resourceFor(server.url);
	entry.discovered = discovered;
	entry.authUrl = buildAuthUrl(entry, challenge);
	entry.wait = new Promise<Result>(resolve => {
		entry.resolve = resolve;
	});
	pending.set(entry.server, entry);

	const timeoutSeconds = requestedTimeout && requestedTimeout > 0 ? requestedTimeout : DEFAULT_TIMEOUT_SECONDS;
	entry.timer = setTimeout(() => settle(entry, {ok: false, message: `login timed out after ${timeoutSeconds}s`}), timeoutSeconds * 1000);
	entry.timer.unref?.();

	return {entry, authUrl: entry.authUrl, redirectUri: entry.redirectUri, port: Number(new URL(entry.redirectUri).port), timeoutSeconds};
}

function redirectEntry(text: string): Pending | undefined {
	if (!/^https?:\/\/\S+/i.test(text)) return undefined;
	let state = '';
	try {
		state = new URL(text).searchParams.get('state') ?? '';
	} catch {
		return undefined;
	}
	const byState = [...pending.values()].find(candidate => state && candidate.state === state);
	if (byState) return byState;
	return pending.size === 1 ? [...pending.values()][0] : undefined;
}

function isRedirect(text: string): boolean {
	return /^https?:\/\/\S+/i.test(text) && /[?&](code|error)=/.test(text);
}

function codeFrom(text: string): string | undefined {
	try {
		const url = new URL(text);
		const error = url.searchParams.get('error');
		if (error) throw new Error(`authorization failed: ${error}`);
		return url.searchParams.get('code') ?? undefined;
	} catch (error) {
		if (error instanceof TypeError) return undefined;
		throw error;
	}
}

function parseArgs(text: string) {
	const parts = text.split(/\s+/).filter(Boolean);
	const options: {port?: number; timeoutSeconds?: number; restart?: boolean} = {};
	for (const part of parts.slice(1)) {
		if (part === '--restart') {
			options.restart = true;
			continue;
		}
		const match = /^--(port|timeout)=(\d+)$/.exec(part);
		if (!match) continue;
		const value = Number(match[2]);
		if (match[1] === 'port') options.port = value;
		else options.timeoutSeconds = value;
	}
	return {name: parts[0], options};
}

function describe(name: string): string {
	const token = readVault().tokens?.[name];
	const entry = pending.get(name);
	const waiting = entry && !entry.settled ? ` (login in progress, callback on port ${new URL(entry.redirectUri).port})` : '';
	if (!token) return `${name}: not authenticated${waiting}`;
	const parts = ['token stored'];
	if (typeof token.expiresAt === 'number') {
		const minutes = Math.round((token.expiresAt - Date.now()) / 60000);
		parts.push(minutes > 0 ? `expires in ${minutes}m` : 'expired (refreshes on next use)');
	} else {
		parts.push('no expiry');
	}
	if (token.refreshToken) parts.push('refreshable');
	if (typeof token.scope === 'string') parts.push(`scope ${token.scope}`);
	return `${name}: ${parts.join(', ')}${waiting}`;
}

function statusReport(cwd: string): string {
	const configured = listServers(cwd);
	const lines = configured.map(describe);
	for (const name of pending.keys()) if (!configured.includes(name)) lines.push(describe(name));
	return lines.length ? lines.join('\n') : 'No MCP servers with a url configured.';
}

function instructions(started: {authUrl: string; port: number; timeoutSeconds: number; entry: Pending}): string {
	return [
		`Open this URL on any device that can sign in to "${started.entry.server}":`,
		'',
		started.authUrl,
		'',
		'After approving, the browser lands on a 127.0.0.1 address that will not load. Copy that full URL and paste it back here (or simply type it into the prompt) to finish.',
		`The callback is listening on http://${CALLBACK_HOST}:${started.port}${CALLBACK_PATH} for ${Math.round(started.timeoutSeconds / 60)} minutes; a browser on this machine completes it automatically.`,
	].join('\n');
}

async function completeFromPaste(text: string): Promise<Result> {
	const entry = redirectEntry(text.trim());
	if (!entry) return {ok: false, message: 'No login is in progress for that redirect. Start one with /mcp-login <server>.'};
	if (entry.settled) return {ok: false, message: 'This login already finished.'};
	let code: string | undefined;
	try {
		code = codeFrom(text.trim());
	} catch (error) {
		return settle(entry, {ok: false, message: message(error)});
	}
	if (!code) return {ok: false, message: 'That URL has no authorization code.'};
	return await complete(entry, code);
}

export default function (cmd: ModApi): void {
	api = cmd;

	cmd.addCommand({
		name: 'mcp-login',
		description: 'Authenticate an MCP server over OAuth and finish without a browser on this machine',
		argumentHint: '<server> | <redirect-url> | status',
		handler: async ({args, ui, cwd}) => {
			const text = args.trim();
			if (!text || text === 'status') return {message: statusReport(cwd)};
			if (isRedirect(text)) return {message: (await completeFromPaste(text)).message};
			const {name, options} = parseArgs(text);
			try {
				const started = await beginLogin(cwd, name, options);
				const copied = await ui.copy(started.authUrl);
				return {message: `${instructions(started)}${copied.isCopied ? '\n\n(The URL is on your clipboard.)' : ''}`};
			} catch (error) {
				return {message: `Could not start login: ${message(error)}`};
			}
		},
	});

	cmd.addTool({
		schema: {
			name: 'mcp_oauth_login',
			description: 'Start OAuth login for a configured MCP server that has no stored token. Returns a URL the user opens on any device (a phone is fine). If the user cannot reach the local callback, they paste the redirect URL back and mcp_oauth_complete finishes it.',
			input_schema: {
				type: 'object',
				properties: {
					server: {type: 'string', description: 'MCP server name from mcp.json.'},
					port: {type: 'number', description: 'Callback port (default 8085, falls back to a free port if busy).'},
					timeout_seconds: {type: 'number', description: 'How long to keep the callback listening (default 900).'},
					wait_seconds: {type: 'number', description: 'Block up to this long for the callback to arrive; 0 returns the URL immediately.'},
					restart: {type: 'boolean', description: 'Discard any pending login and issue a fresh URL (default reuses the pending one).'},
				},
				required: ['server'],
			},
		},
		readOnly: false,
		run: async ({input}) => {
			const server = typeof input.server === 'string' ? input.server.trim() : '';
			if (!server) return {ok: false, error: 'server is required'};
			try {
				const started = await beginLogin(cmd.cwd, server, {
					port: typeof input.port === 'number' ? input.port : undefined,
					timeoutSeconds: typeof input.timeout_seconds === 'number' ? input.timeout_seconds : undefined,
					restart: input.restart === true,
				});
				const waitSeconds = typeof input.wait_seconds === 'number' ? input.wait_seconds : 0;
				if (waitSeconds > 0) {
					const result = await Promise.race([
						started.entry.wait!,
						new Promise<Result>(resolve => setTimeout(() => resolve({ok: false, message: 'still waiting for the callback'}), Math.min(waitSeconds, 600) * 1000)),
					]);
					return {ok: true, content: [{type: 'text', text: `${result.message}\n\n${instructions(started)}`}]};
				}
				return {ok: true, content: [{type: 'text', text: instructions(started)}]};
			} catch (error) {
				return {ok: false, error: message(error)};
			}
		},
	});

	cmd.addTool({
		schema: {
			name: 'mcp_oauth_complete',
			description: 'Finish an MCP OAuth login from the redirect URL the browser landed on (http://127.0.0.1:.../callback?code=...). Use after mcp_oauth_login when the callback could not reach this machine.',
			input_schema: {
				type: 'object',
				properties: {redirect_url: {type: 'string', description: 'The full localhost redirect URL, or just the authorization code.'}},
				required: ['redirect_url'],
			},
		},
		readOnly: false,
		run: async ({input}) => {
			const text = typeof input.redirect_url === 'string' ? input.redirect_url.trim() : '';
			if (!text) return {ok: false, error: 'redirect_url is required'};
			if (isRedirect(text)) {
				const result = await completeFromPaste(text);
				return result.ok ? {ok: true, content: [{type: 'text', text: result.message}]} : {ok: false, error: result.message};
			}
			const entries = [...pending.values()].filter(entry => !entry.settled);
			if (entries.length !== 1) {
				return {ok: false, error: entries.length ? 'several logins are pending; paste the full redirect URL so it can be matched' : 'No login in progress. Call mcp_oauth_login first.'};
			}
			const result = await complete(entries[0], text);
			return result.ok ? {ok: true, content: [{type: 'text', text: result.message}]} : {ok: false, error: result.message};
		},
	});

	cmd.addTool({
		schema: {
			name: 'mcp_oauth_status',
			description: 'Show which configured MCP servers have a stored OAuth token, when each expires, and whether a login is pending.',
			input_schema: {
				type: 'object',
				properties: {server: {type: 'string', description: 'Limit the report to one server.'}},
				required: [],
			},
		},
		readOnly: true,
		run: async ({input}) => {
			const server = typeof input.server === 'string' ? input.server.trim() : '';
			const text = server ? describe(server) : statusReport(cmd.cwd);
			return {ok: true, content: [{type: 'text', text}]};
		},
	});

	cmd.hooks({
		transformInput: ({text}) => {
			const trimmed = text.trim();
			if (!isRedirect(trimmed)) return undefined;
			const entry = redirectEntry(trimmed);
			if (!entry || entry.settled) return undefined;
			void completeFromPaste(trimmed);
			return {action: 'handled', message: `Completing OAuth login for "${entry.server}"…`};
		},
	});

	cmd.hooks({
		onSessionEnd: () => {
			for (const entry of [...pending.values()]) closePending(entry);
		},
	});
}
