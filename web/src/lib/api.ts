// Thin client for the LibreDS REST API (see /api/openapi.yaml).
import type { Organization } from './org';

export class ApiError extends Error {
	constructor(
		public status: number,
		public code: string,
		message: string,
		public details?: Record<string, unknown>
	) {
		super(message);
	}
}

// Called when the API answers that the session is gone (401
// unauthorized), before the error is thrown: the console goes back to its
// sign-in page.
let onUnauthorized: (() => void) | null = null;
export function setUnauthorizedHandler(fn: (() => void) | null): void {
	onUnauthorized = fn;
}

// Time of the last answer of the API (it keeps the session alive). The
// administrator's calls are shared with the other tabs of the console
// (activityKey), whose session is the same; those of directory users
// (/account, /sign-in) are not.
const activityKey = 'libreds:activity';
let lastAnswer = Date.now();
export function lastApiAnswer(): number {
	let shared = 0;
	try {
		shared = Number(localStorage.getItem(activityKey)) || 0;
	} catch {
		// Storage unavailable: this tab only.
	}
	return Math.max(lastAnswer, shared);
}

function noteAnswer(path: string): void {
	lastAnswer = Date.now();
	if (path.startsWith('/account') || path.startsWith('/sign-in')) return;
	try {
		localStorage.setItem(activityKey, String(lastAnswer));
	} catch {
		// Storage unavailable: this tab only.
	}
}

export async function api<T = unknown>(method: string, path: string, body?: unknown): Promise<T> {
	const init: RequestInit = { method, credentials: 'same-origin', headers: {} };
	if (body !== undefined) {
		init.headers = { 'Content-Type': 'application/json' };
		init.body = JSON.stringify(body);
	}
	let res: Response;
	try {
		res = await fetch('/api/v1' + path, init);
	} catch {
		throw new ApiError(0, 'network', 'network error');
	}
	if (res.status !== 401) noteAnswer(path);
	if (res.status === 204) return undefined as T;
	const data = await res.json().catch(() => ({}));
	if (!res.ok) {
		const e = (data as { error?: { code?: string; message?: string; details?: Record<string, unknown> } }).error ?? {};
		if (res.status === 401 && e.code === 'unauthorized') onUnauthorized?.();
		throw new ApiError(res.status, e.code ?? 'internal', e.message ?? res.statusText, e.details);
	}
	return data as T;
}

export type Stage = 'mfa' | 'enroll' | 'password' | 'setup' | 'full';

export interface Account {
	id: string;
	username: string;
	display_name: string;
	given_name: string;
	family_name: string;
	email: string;
	source: string;
	totp_enabled: boolean;
	must_change_password: boolean;
	disabled: boolean;
	locked_until?: string;
	last_login_at?: string;
	created_at: string;
	roles: string[];
}

export interface Session {
	stage: Stage;
	expires_at: string;
	idle_timeout_seconds: number;
	session_ttl_seconds: number;
	account: Account;
	permissions: string[];
	recovery_codes_remaining?: number;
	organization?: Organization;
}

export interface Role {
	id: string;
	name: string;
	description: string;
	builtin: boolean;
	permissions: string[];
}

export interface AuditEvent {
	id: number;
	occurred_at: string;
	actor_id?: string;
	actor_name: string;
	actor_ip?: string;
	user_agent?: string;
	request_id?: string;
	action: string;
	target_type?: string;
	target_id?: string;
	target_name?: string;
	outcome: 'success' | 'failure';
	before?: unknown;
	after?: unknown;
	details?: Record<string, unknown>;
}

export type SignInSource = 'console' | 'sso' | 'app';

export interface SignIn {
	id: number;
	occurred_at: string;
	source: SignInSource;
	account: string;
	account_id?: string;
	ip?: string;
	user_agent?: string;
	outcome: 'success' | 'failure';
	reason?: string;
	methods?: string[];
	app_id?: string;
	app_name?: string;
	session_ended?: boolean;
	conditional_access?: SignInRule[];
}

/** What a conditional access rule did at a sign-in. */
export interface SignInRule {
	rule: string;
	name: string;
	action: CAAction;
	report?: boolean;
	outcome: 'satisfied' | 'required' | 'blocked';
}

export type CAState = 'on' | 'report' | 'off';
export type CACondition = 'always' | 'outside_networks' | 'inside_networks' | 'new_ip' | 'not_domain_device';
export type CAAction = 'mfa' | 'smartcard' | 'block';
/** Target name of Mon espace in a rule's applications. */
export const appAccount = 'libreds:account';

export interface CARule {
	id: string;
	name: string;
	description: string;
	state: CAState;
	include_groups: string[];
	exclude_groups: string[];
	apps: string[];
	condition: CACondition;
	networks: string[];
	action: CAAction;
	created_at: string;
	updated_at: string;
}

export interface CANetwork {
	id: string;
	name: string;
	description: string;
	cidrs: string[];
	created_at: string;
	updated_at: string;
}

export interface SignInSummary {
	since: string;
	success: number;
	failure: number;
	repeated: { account: string; ip: string; failures: number; last_at: string }[];
}

export interface UserMFA {
	id: string;
	login: string;
	display_name: string;
	enabled: boolean;
	builtin: boolean;
	service: boolean;
	totp: boolean;
	console?: boolean;
	recovery_codes: number;
	enabled_at?: string;
	locked_until?: string;
	/** Passkeys of the current SSO address. */
	passkeys?: number;
	cards: Record<string, number>;
	last_sign_in_at?: string;
}

export interface AccountMFA {
	id: string;
	username: string;
	display_name: string;
	disabled: boolean;
	totp: boolean;
	recovery_codes: number;
	locked_until?: string;
	last_login_at?: string;
	directory_id?: string;
}

export interface MFAOverview {
	sso_enabled: boolean;
	require_mfa: boolean;
	console_require_totp: boolean;
	users: UserMFA[];
	admins?: AccountMFA[];
}

export interface Task {
	id: number;
	kind: string;
	status: 'pending' | 'running' | 'done' | 'failed';
	attempts: number;
	max_attempts: number;
	run_at: string;
	last_error?: string;
	created_at: string;
	finished_at?: string;
	acknowledged_at?: string;
	acknowledged_by?: string;
}

/** Newer LibreDS version published in the APT repository. */
export interface UpdateStatus {
	current?: string;
	latest?: string;
	available: boolean;
	checked_at?: string;
	error?: string;
	disabled?: boolean;
}

export interface SystemInfo {
	version: string;
	started_at: string;
	database: { server_version: string; applied_migrations: number; pending_migrations: number[] };
	/** Tasks per status; acknowledged failures are not counted. */
	tasks: Record<string, number>;
	update?: UpdateStatus;
	/** Authorities built into LibreDS: internal, ssh, smartcard. */
	authorities?: Record<string, { active: boolean; not_after?: string }>;
}

export interface ControllerJob {
	id: number;
	kind: 'provision' | 'join' | 'sysvol_source' | 'sysvol_target' | 'bind_address' | string;
	status: 'pending' | 'running' | 'done' | 'failed';
	output: string;
	error?: string;
	created_at: string;
	started_at?: string;
	finished_at?: string;
}

export interface ReplLink {
	partner: string;
	naming_context: string;
	ok: boolean;
	last_success?: string;
	failures: number;
	error?: string;
	pending?: boolean;
}

export interface ControllerHealth {
	checked_at?: string;
	samba_running?: boolean;
	samba_version?: string;
	fsmo?: string[];
	replication?: ReplLink[];
	sysvol?: { role: 'source' | 'target'; last_sync?: string; ok: boolean; error?: string };
	errors?: string[];
}

export interface Controller {
	id: string;
	role: 'primary' | 'replica';
	hostname: string;
	address: string;
	status: 'planned' | 'enrolled' | 'installing' | 'active' | 'failed';
	error?: string;
	enrolled_at?: string;
	last_seen_at?: string;
	enroll_expires_at?: string;
	facts: { os?: string; kernel?: string; arch?: string; samba_version?: string; addresses?: string[]; companion_version?: string; console_version?: string; provisioned?: string };
	health: ControllerHealth;
	has_ca_cert: boolean;
	seen_address?: string;
	/** Packages of the host against the console version; absent when unknown. */
	version_state?: 'current' | 'outdated' | 'ahead';
	jobs: ControllerJob[];
}

/** Active Directory sites (GET /sites). */
export interface Site {
	id: string;
	name: string;
	description: string;
	servers: { name: string; dns_host_name: string }[];
}
export interface Subnet {
	id: string;
	prefix: string;
	site_id: string;
	description?: string;
	location?: string;
}
export interface SiteLink {
	id: string;
	name: string;
	site_ids: string[];
	cost: number;
	repl_interval: number;
	description?: string;
}
export interface Topology {
	sites: Site[];
	subnets: Subnet[];
	links: SiteLink[];
}

/** One stored attribute of a directory object (GET /users/{id}/attributes). */
export interface DirAttribute {
	name: string;
	kind: 'text' | 'guid' | 'sid' | 'time' | 'flags' | 'binary';
	values: string[];
	/** Readable form per value; time: RFC 3339 or "" for never; binary: size in bytes. */
	decoded?: string[];
}

export interface DirUser {
	id: string;
	dn: string;
	login: string;
	upn: string;
	given_name: string;
	family_name: string;
	display_name: string;
	mail: string;
	aliases?: string[];
	title: string;
	department: string;
	company?: string;
	office?: string;
	city?: string;
	country?: string;
	employee_type?: string;
	phone: string;
	mobile: string;
	description: string;
	manager?: string;
	ou: string;
	member_of: string[] | null;
	enabled: boolean;
	locked: boolean;
	must_change_password: boolean;
	password_last_set?: string;
	last_logon?: string;
	expires?: string;
	password_never_expires: boolean;
	password_expires?: string;
	created: string;
	changed: string;
	builtin: boolean;
	service_account?: boolean;
	shared_mailbox?: boolean;
}

export type MailboxAccess = 'none' | 'read' | 'full';

export interface MailboxGrant {
	principal_id: string;
	kind: 'user' | 'group';
	name: string;
	display_name?: string;
	access: MailboxAccess;
	send_as: boolean;
	missing?: boolean;
}

export interface SharedMailbox {
	id: string;
	dn: string;
	login: string;
	upn: string;
	name: string;
	mail: string;
	aliases: string[];
	created: string;
	grants: MailboxGrant[];
	members: number;
}

export interface DirGroup {
	id: string;
	dn: string;
	name: string;
	description: string;
	mail: string;
	aliases?: string[];
	type: 'security' | 'distribution';
	scope: 'global' | 'domain_local' | 'universal';
	ou: string;
	managed_by?: string;
	members: string[] | null;
	member_of: string[] | null;
	created: string;
	changed: string;
	builtin: boolean;
	/** Members are set by an automatic membership rule. */
	auto_membership?: boolean;
}

export type AutoGroupAttribute = 'department' | 'title' | 'company' | 'office' | 'city' | 'country' | 'employee_type' | 'mail_domain' | 'ou' | 'state';
export type AutoGroupOperator = 'equals' | 'not_equals' | 'starts_with' | 'contains' | 'in' | 'not_in' | 'empty' | 'not_empty' | 'under' | 'not_under';

export interface AutoGroupCondition {
	attribute: AutoGroupAttribute;
	operator: AutoGroupOperator;
	values: string[];
}

export interface AutoGroupRule {
	group_id: string;
	group_name: string;
	description: string;
	enabled: boolean;
	match: 'all' | 'any';
	conditions: AutoGroupCondition[];
	/** Current members; -1 when the group no longer exists. */
	members: number;
	last_run_at?: string;
	last_added: number;
	last_removed: number;
	last_error: string;
	created_at: string;
	updated_at: string;
}

export interface AutoGroupMember {
	id?: string;
	dn: string;
	name: string;
	kind: 'user' | 'other';
}

export interface AutoGroupResult {
	group_id: string;
	group_name: string;
	matching: number;
	added_count: number;
	removed_count: number;
	added: AutoGroupMember[] | null;
	removed: AutoGroupMember[] | null;
	error?: string;
}

export interface DirOU {
	id: string;
	dn: string;
	name: string;
	description: string;
	parent: string;
	created: string;
	container: boolean;
	builtin: boolean;
}

export type DeletedKind = 'user' | 'group' | 'ou';

// An entry of the recycle bin (GET /recycle-bin).
export interface DeletedObject {
	id: string;
	kind: DeletedKind;
	name: string;
	login?: string;
	sid?: string;
	last_known_parent: string;
	parent_id?: string;
	parent_name?: string;
	enabled: boolean;
	deleted_at: string;
	restorable_until: string;
	display_name?: string;
	mail?: string;
	description?: string;
	kept: boolean;
	deleted_by?: string;
	groups: number;
	members: number;
	shared_mailbox?: boolean;
	privileged?: boolean;
}

export interface RecycleBin {
	lifetime_days: number;
	objects: DeletedObject[] | null;
}

export interface RestoreWarning {
	code: 'address_taken' | 'upn_taken' | 'manager_missing' | 'group_missing' | 'group_managed' | 'member_missing';
	value?: string;
}

export interface RestoreResult {
	kind: DeletedKind;
	user?: DirUser;
	group?: DirGroup;
	ou?: DirOU;
	password?: string;
	must_change_password?: boolean;
	kept: boolean;
	warnings: RestoreWarning[] | null;
}

export interface UserTemplate {
	id: number;
	name: string;
	description: string;
	ou: string;
	groups: string[];
	title: string;
	department: string;
}

export interface ImportResult {
	line: number;
	name: string;
	login?: string;
	mail?: string;
	password?: string;
	error?: string;
}

export interface Endpoint {
	id: string;
	hostname: string;
	service: 'console' | 'sso' | 'enroll' | 'api' | 'custom';
	issuer: 'acme' | 'internal' | 'self';
	status: 'pending' | 'issuing' | 'valid' | 'failed';
	last_error?: string;
	staging: boolean;
	issued_at?: string;
	not_after?: string;
	created_at: string;
}

export interface ACMESettings {
	email: string;
	staging: boolean;
	directory_url: string;
	generation: number;
}

export interface DNSProvider {
	id: string;
	name: string;
	kind: string;
	config: Record<string, string>;
	zones: string[];
	secrets_set: string[];
	created_at: string;
	updated_at: string;
}

export interface DNSProviderKind {
	id: string;
	name: string;
	zones_required?: boolean;
	fields: { name: string; secret?: boolean; optional?: boolean; default?: string; options?: string[] }[];
}

// Where a host name's challenge record is published.
export interface DNSRoute {
	challenge: string;
	target: string;
	provider_id: string;
	provider: string;
	zone: string;
}

export interface EndpointsState {
	endpoints: Endpoint[];
	settings: ACMESettings;
	providers: DNSProvider[];
	kinds: DNSProviderKind[];
	controllers: { id: string; hostname: string; role: string; status: string; up_to_date: boolean }[];
	internal_ca: boolean;
}

export interface DNSZone {
	name: string;
	dn: string;
}

export interface DNSRecord {
	id: string;
	name: string;
	type: string;
	value: string;
	ttl: number;
	dynamic: boolean;
	origin: 'manual' | 'samba' | 'dynamic';
}

export type AppUsage = 'imap' | 'pop3' | 'smtp' | 'dav';

export interface AppPassword {
	id: string;
	user_id: string;
	user_login: string;
	name: string;
	usages: AppUsage[];
	allowed_networks: string[] | null;
	expires_at?: string;
	created_at: string;
	created_by: string;
	last_used_at?: string;
	last_used_ip?: string;
	last_used_service?: string;
}

export interface AuthClient {
	id: string;
	name: string;
	usages: AppUsage[];
	directory_password: boolean;
	created_at: string;
	created_by: string;
	last_used_at?: string;
	last_used_ip?: string;
}

export interface DeviceFacts {
	platform?: 'linux' | 'windows';
	hostname: string;
	fqdn: string;
	os: string;
	os_id: string;
	os_version: string;
	kernel: string;
	arch: string;
	agent_version: string;
	addresses: string[] | null;
	features?: string[];
	// The server's OpenSSH accepts passwords (absent: unknown).
	ssh_password?: 'allowed' | 'refused';
}

/** Local administrator password of a computer (never the password). */
export interface LAPSStatus {
	enabled: boolean;
	supported: boolean;
	account?: string;
	set_at?: string;
	has_previous: boolean;
	pending: boolean;
	pending_reason?: 'initial' | 'age' | 'read' | 'manual';
	requested_at?: string;
	revealed_at?: string;
	revealed_by?: string;
	next_change?: string;
	error?: string;
}

export interface LAPSSecret {
	account: string;
	password: string;
	set_at: string;
	previous?: { password: string; set_at: string };
	changes_at?: string;
}

export interface Device {
	id: string;
	name: string;
	dns_host_name: string;
	computer_dn: string;
	facts: DeviceFacts;
	enrolled_at: string;
	last_seen_at?: string;
	last_seen_ip?: string;
	joined: boolean;
	up_to_date: boolean;
	last_error?: string;
	laps: LAPSStatus;
	update?: DeviceUpdate;
}

/** Where the agent's self-update stands (0.23.0). */
export interface DeviceUpdate {
	pilot: boolean;
	state: '' | 'sent' | 'running' | 'ok' | 'failed';
	version?: string;
	from?: string;
	error?: string;
	output?: string;
	at?: string;
	failures: number;
	supported: boolean;
	version_state?: '' | 'current' | 'outdated' | 'ahead';
}

export interface AgentUpdateSettings {
	mode: 'off' | 'pilot' | 'all';
	windows: boolean;
	linux: boolean;
	window_start: number | null;
	window_end: number | null;
	max_parallel: number;
}

export interface AgentUpdates {
	settings: AgentUpdateSettings;
	version: string;
	updatable: boolean;
	installer: boolean;
	counts: Record<string, number>;
	/** The installer served by the console, to update an agent by hand. */
	windows?: { msi_url: string; msi_sha256: string };
}

export interface DeviceToken {
	id: string;
	name: string;
	ou: string;
	expires_at: string;
	uses_left: number;
	used: number;
	created_at: string;
	created_by: string;
	/** Address told when a computer enrolled with the token is ready or fails; empty: none. */
	notify_email: string;
}

export interface DeviceSettings {
	short_names: boolean;
	laps_windows: boolean;
	laps_linux: boolean;
	laps_controllers: boolean;
	laps_max_age_days: number;
	laps_after_read_hours: number;
}

export interface AccessRule {
	id: string;
	name: string;
	description: string;
	groups: string[];
	all_hosts: boolean;
	hosts: string[];
	no_password: boolean;
	enabled: boolean;
	created_at: string;
	updated_at: string;
}

export interface ElevationRule extends AccessRule {
	max_hours: number;
}

export type ElevationStatus = 'pending' | 'active' | 'denied' | 'expired' | 'revoked' | 'cancelled';

export interface Elevation {
	id: string;
	rule_id: string;
	rule_name: string;
	all_hosts: boolean;
	hosts: string[];
	no_password: boolean;
	user_id: string;
	user_login: string;
	user_name: string;
	reason: string;
	hours: number;
	status: ElevationStatus;
	created_at: string;
	answer_by?: string;
	decided_by: string;
	decided_at?: string;
	note: string;
	expires_at?: string;
	ended_at?: string;
	ended_by: string;
}

// An elevation rule as Mon espace sees it.
export interface EligibleRule {
	id: string;
	name: string;
	description: string;
	all_hosts: boolean;
	hosts: number;
	max_hours: number;
}

// ------------------------------------------------------------ single sign-on

export type ClientKind = 'web' | 'spa' | 'service' | 'saml';

/** SAML settings of an application (kind saml). */
export interface SAMLConfig {
	entity_id: string;
	slo_url: string;
	slo_binding: 'redirect' | 'post';
	certificate: string;
	certificate_subject?: string;
	certificate_expires?: string;
	name_id: 'email' | 'persistent' | 'login' | 'upn';
	attributes: 'basic' | 'oid' | 'claims';
	signing: 'both' | 'assertion' | 'response';
	encrypt: boolean;
	signed_requests: boolean;
}

/** The SAML identity provider of LibreDS. */
export interface SAMLIdentityProvider {
	entity_id: string;
	metadata_url: string;
	sso_url: string;
	slo_url: string;
	certificate: string;
	sha256: string;
	expires: string;
}

export interface SSOSettings {
	enabled: boolean;
	issuer: string;
	require_mfa: boolean;
	session_hours: number;
	/** Users may register passkeys and sign in with them. */
	passkeys: boolean;
	/** GUIDs of the OUs of service accounts: no SSO sign-in, no second factor. */
	service_ous: string[];
	updated_at: string;
	installed: boolean;
	running: boolean;
}

/** Kerberos sign-in to the SSO (computers of the domain). */
export interface SSOKerberos {
	enabled: boolean;
	configured: boolean;
	account?: string;
	realm?: string;
	spns: string[];
	kvno?: number;
	created_at?: string;
	rotated_at?: string;
	expected?: string;
	stale: boolean;
	/** Principals of the SSO's names not on the account yet. */
	missing?: string[];
	/** Principals another account of the directory holds. */
	taken?: { principal: string; holder: string }[];
}

/** Groups sent in the "groups" claim of an application's tokens. */
export type GroupsClaim = 'requested' | 'always' | 'allowed';

/** How an application sends its secret to the token endpoint. */
export type TokenAuth = 'client_secret_basic' | 'client_secret_post';

/** ID token claims an application would receive for a user. */
export interface SSOTokenPreview {
	allowed: boolean;
	scopes: string[];
	claims: Record<string, unknown>;
}

export interface SSOClient {
	id: string;
	name: string;
	kind: ClientKind;
	saml?: SAMLConfig;
	redirect_uris: string[];
	post_logout_uris: string[];
	backchannel_logout_uri: string;
	home_url: string;
	allowed_groups: string[];
	groups_claim: GroupsClaim;
	token_auth: TokenAuth;
	client_credentials: boolean;
	scopes: string[];
	enabled: boolean;
	secret_hint: string;
	secret_lost: boolean;
	created_at: string;
	created_by: string;
	updated_at: string;
	last_used_at?: string;
	sync_error?: string;
}

/** Look of the sign-in pages, Mon espace and the console. */
export interface BrandingLink {
	label: string;
	url: string;
}
export interface Branding {
	display_name: string;
	primary_color: string;
	background_color: string;
	welcome_text: string;
	help_text: string;
	footer: string;
	links: BrandingLink[];
	logo_url?: string;
	background_url?: string;
	updated_at?: string;
	updated_by?: string;
}

export interface SSOStatus {
	enabled: boolean;
	/** Sign-in with the Kerberos ticket of a domain computer. */
	kerberos?: boolean;
	/** Port of the smart card sign-in listener (same host name). */
	certificate_port?: number;
	/** Passkeys are on; they work only at passkey_origin. */
	passkeys?: boolean;
	passkey_origin?: string;
	organization?: string;
	domain?: string;
}

export interface UserStage {
	stage: Stage;
	expires_at: string;
}

export interface UserSignIn extends UserStage {
	login: string;
	display_name?: string;
	given_name?: string;
	family_name?: string;
	must_change_password?: boolean;
	/** At stages mfa and setup: the second factors of the account. */
	factors?: { totp: boolean; passkeys: number; console?: boolean };
}

export interface UserMFA {
	totp: boolean;
	recovery_codes: number;
	enabled_at?: string;
	/** Second factor of the linked console administrator account. */
	console?: boolean;
	/** Passkeys of the current SSO address. */
	passkeys?: number;
}

/** A passkey (WebAuthn credential) of a directory user. */
export interface Passkey {
	id: string;
	name: string;
	aaguid: string;
	/** May be copied between devices (password manager, phone account). */
	synced: boolean;
	rp_id: string;
	/** Belongs to the current SSO address. */
	usable: boolean;
	created_at: string;
	last_used_at?: string;
}

/** Options of a WebAuthn ceremony, and its id to send back. */
export interface PasskeyOptions {
	ceremony: string;
	options: { publicKey: Record<string, unknown> };
}

/** Temporary access pass of a user (its code only at creation). */
export interface TemporaryAccessPass {
	user_id: string;
	login: string;
	created_by: string;
	created_at: string;
	starts_at: string;
	expires_at: string;
	active: boolean;
	code?: string;
}

export interface UserSession {
	id: string;
	user_id: string;
	login: string;
	stage: Stage;
	methods: string[];
	apps: string[];
	app_names: string[];
	created_at: string;
	last_seen_at: string;
	expires_at: string;
	ip: string;
	user_agent: string;
	current: boolean;
}

export interface MyAccount {
	user: {
		id: string;
		login: string;
		upn: string;
		mail: string;
		dn: string;
		ou: string;
		given_name: string;
		family_name: string;
		display_name: string;
		title: string;
		department: string;
		must_change_password: boolean;
		password_last_set?: string;
	};
	groups: string[];
	mfa: UserMFA;
	app_passwords: number;
}

export interface MyApp {
	id: string;
	name: string;
	url: string;
}

/** Root password status of a domain controller's host (LAPS). */
export interface ControllerLAPS {
	id: string;
	hostname: string;
	role: 'primary' | 'replica';
	laps: LAPSStatus;
}

/** What user certificates allow besides a session (OpenSSH extensions). */
export interface SSHPermit {
	pty: boolean;
	agent_forwarding: boolean;
	port_forwarding: boolean;
	x11_forwarding: boolean;
	user_rc: boolean;
}

/** SSH certificate authority (administrators). */
export interface SMTPSettings {
	host: string;
	port: number;
	security: 'starttls' | 'tls' | 'none';
	username: string;
	password_set: boolean;
	from: string;
	from_name: string;
	configured: boolean;
	status: 'unverified' | 'ok' | 'failed';
	last_error?: string;
	checked_at?: string;
	updated_at: string;
	updated_by?: string;
}

/** Export of the events to a GELF server (Graylog). */
export type GELFStream = 'audit' | 'sign_ins' | 'attempts' | 'tokens' | 'health' | 'network';
export interface GELFSettings {
	enabled: boolean;
	host: string;
	port: number;
	transport: 'udp' | 'tcp' | 'tls';
	ca_certificate: string;
	source: string;
	streams: GELFStream[];
	updated_at: string;
	updated_by: string;
	status: {
		state: 'off' | 'waiting' | 'ok' | 'failing';
		pending: number;
		last_sent_at: string | null;
		last_error: string;
		last_error_at: string | null;
		dropped: number;
		dropped_at: string | null;
	};
}

/** A health alert. */
export interface HealthAlert {
	key: string;
	kind: string;
	subject?: string;
	severity: 'critical' | 'warning' | 'info';
	domain: string;
	message: string;
	details?: Record<string, unknown>;
	raised_at: string;
	seen_at: string;
	resolved_at?: string;
}

/** Backups: settings, destinations and runs. */
export interface BackupSettings {
	enabled: boolean;
	schedule_time: string;
	keep_daily: number;
	keep_monthly: number;
	keep_local: number;
	recipients: string[];
	include_directory: boolean;
	configured: boolean;
	next_run?: string;
	updated_at: string;
	updated_by?: string;
}

export type BackupKind = 'folder' | 'sftp' | 's3' | 'smb' | 'webdav';

export interface BackupDestinationConfig {
	path?: string;
	host?: string;
	port?: number;
	username?: string;
	auth?: 'key' | 'password';
	public_key?: string;
	host_key?: string;
	share?: string;
	domain?: string;
	endpoint?: string;
	region?: string;
	bucket?: string;
	prefix?: string;
	access_key?: string;
	path_style?: boolean;
	url?: string;
}

export interface BackupDestination {
	id: string;
	name: string;
	kind: BackupKind;
	config: BackupDestinationConfig;
	enabled: boolean;
	secret_set: boolean;
	status: 'unverified' | 'ok' | 'failed';
	last_error?: string;
	checked_at?: string;
	created_at: string;
	updated_at: string;
}

export interface BackupRun {
	id: number;
	trigger: 'schedule' | 'manual' | 'update';
	requested_by?: string;
	status: 'queued' | 'running' | 'ok' | 'partial' | 'failed';
	step?: string;
	created_at: string;
	started_at?: string;
	finished_at?: string;
	file_name?: string;
	size: number;
	sha256?: string;
	contents: { database_size?: number; files?: number; directory?: string; directory_size?: number; schema_version?: number };
	checks: { name: string; ok: boolean; detail?: string }[];
	destinations: { id: string; name: string; kind: string; status: string; error?: string; removed?: number }[];
	error?: string;
	warnings: string[];
	local_present: boolean;
	directory_controller?: string;
	directory_state?: string;
	directory_error?: string;
	restore_tested_at?: string;
	restore_tested_by?: string;
}

export interface BackupOverview {
	settings: BackupSettings;
	destinations: BackupDestination[];
	runs: BackupRun[];
	controllers: string[];
	folder_roots: string[];
	disk_free?: number;
	data_dir: string;
}

export interface SSHSettings {
	enabled: boolean;
	user_validity_hours: number;
	user_ca?: string;
	host_ca?: string;
	updated_at: string;
	updated_by?: string;
	permit: SSHPermit;
}

/** Public keys of the SSH authorities. */
export interface SSHCA {
	user_ca: string;
	host_ca: string;
	known_hosts: string;
	domain: string;
	user_validity_hours: number;
	principals?: string[];
}

/** SSH access in Mon espace. */
export interface AccountSSH {
	enabled: boolean;
	ca?: SSHCA;
	/** libreds-cli for Windows served by the console (absent: not installed). */
	cli_windows?: { sha256: string; size: number; version: string };
}

/** A user certificate. */
export interface SSHUserCert {
	certificate: string;
	principals: string[];
	valid_before: string;
	serial: string;
	fingerprint: string;
}

/** A libreds-cli sign-in waiting for approval. */
export interface SSHDeviceRequest {
	user_code: string;
	client_name: string;
	client_ip: string;
	key_type: string;
	fingerprint: string;
	created_at: string;
	expires_at: string;
}

/** State of FreeRADIUS on a domain controller. */
export interface RadiusController {
	controller_id: string;
	hostname: string;
	installed: boolean;
	running: boolean;
	version: string;
	revision: string;
	error?: string;
	cert_not_after?: string;
	cert_sha256: string;
	self_signed: boolean;
	reported_at: string;
}

/** RADIUS settings and what the RADIUS page shows on top. */
export interface RadiusOverview {
	enabled: boolean;
	/** EAP-TLS with the smart card certificates. */
	eap_tls: boolean;
	/** The smart card authority is on (EAP-TLS needs it). */
	smartcards: boolean;
	updated_at: string;
	updated_by?: string;
	controllers: RadiusController[];
	server_name: string;
	ca_sha256?: string;
}

/** A RADIUS client: access point, switch or VPN gateway. */
export interface RadiusClient {
	id: string;
	name: string;
	address: string;
	description: string;
	enabled: boolean;
	require_message_authenticator: boolean;
	secret_hint: string;
	created_at: string;
	created_by?: string;
	updated_at: string;
	last_seen_at?: string;
}

/** A RADIUS rule: groups allowed through some clients, with a VLAN. */
export interface RadiusRule {
	id: string;
	name: string;
	position: number;
	groups: string[];
	clients: string[];
	vlan: string;
	enabled: boolean;
	created_at: string;
	updated_at: string;
}

/** An authentication reported by a controller. */
export interface RadiusEvent {
	id: number;
	at: string;
	controller_id?: string;
	controller: string;
	client_id?: string;
	client: string;
	username: string;
	mac: string;
	method: string;
	result: 'accept' | 'reject';
	reason: string;
	rule: string;
	vlan: string;
}

/** State of the TACACS+ server on a domain controller. */
export interface TacacsController {
	controller_id: string;
	hostname: string;
	running: boolean;
	revision: string;
	error?: string;
	reported_at: string;
}

/** TACACS+ settings and the controllers' state. */
export interface TacacsOverview {
	enabled: boolean;
	updated_at: string;
	updated_by?: string;
	controllers: TacacsController[];
	port: number;
}

/** A network device whose administrators sign in through TACACS+. */
export interface TacacsDevice {
	id: string;
	name: string;
	address: string;
	description: string;
	enabled: boolean;
	secret_hint: string;
	created_at: string;
	created_by?: string;
	updated_at: string;
	last_seen_at?: string;
}

/** A TACACS+ rule: groups given a privilege level and commands on some devices. */
export interface TacacsRule {
	id: string;
	name: string;
	position: number;
	groups: string[];
	devices: string[];
	privilege: number;
	allow_commands: string[];
	deny_commands: string[];
	enabled: boolean;
	created_at: string;
	updated_at: string;
}

/** A sign-in, command or accounting record reported by a controller. */
export interface TacacsEvent {
	id: number;
	at: string;
	controller_id?: string;
	controller: string;
	device_id?: string;
	device: string;
	username: string;
	remote: string;
	kind: 'login' | 'command' | 'accounting';
	result: 'accept' | 'reject' | 'start' | 'stop' | 'update';
	reason: string;
	rule: string;
	privilege: number;
	command: string;
}

/** Smart card logon (PIV): the integrated authority and its settings. */
export interface SmartcardSettings {
	enabled: boolean;
	validity_days: number;
	self_enroll: boolean;
	self_unblock: boolean;
	allow_files: boolean;
	ca?: string;
	ca_sha256?: string;
	ca_not_after?: string;
	crl_number: number;
	crl_updated_at?: string;
	updated_at: string;
	updated_by?: string;
}

/** A user's smart card or PIV key. */
// An SSH public key of a directory account, written on the Linux servers.
export interface SSHKey {
	id: string;
	user_id: string;
	user_login: string;
	public_key: string;
	type: string;
	bits: number;
	fingerprint: string;
	comment: string;
	from: string[] | null;
	suspended: boolean;
	created_at: string;
	created_by: string;
	updated_at: string;
}

export interface Smartcard {
	id: string;
	user_id: string;
	login: string;
	upn: string;
	status: 'pending' | 'active' | 'suspended' | 'revoked';
	card_kind: 'piv' | 'token' | 'file';
	card_serial: string;
	card_model: string;
	card_version: string;
	cert_serial: string;
	not_before?: string;
	not_after?: string;
	reason?: string;
	enrolled_by: string;
	created_at: string;
	updated_at: string;
}

/** KDC certificate of a domain controller (PKINIT). */
export interface SmartcardKDC {
	controller_id: string;
	hostname: string;
	not_after: string;
	revision: string;
	error?: string;
	reported_at?: string;
	updated_at: string;
	current: boolean;
}

/** One-time code typed in libreds-cli smartcard enroll. */
export interface SmartcardEnrollment {
	id: string;
	code: string;
	login: string;
	renewal: boolean;
	expires_at: string;
}

/** One-time code typed in libreds-cli smartcard unblock (forgotten or blocked PIN). */
export interface SmartcardUnblockCode {
	id: string;
	code: string;
	login: string;
	card: string;
	expires_at: string;
}

/** Smart cards in Mon espace. */
export interface AccountSmartcards {
	enabled: boolean;
	self_enroll?: boolean;
	self_unblock?: boolean;
	allow_files?: boolean;
	mfa?: boolean;
	cards?: Smartcard[];
}

export interface PasswordPolicy {
	id?: string;
	name?: string;
	precedence?: number;
	applies_to?: string[];
	min_length: number;
	complexity: boolean;
	history: number;
	max_age_days: number;
	min_age_days: number;
	lockout_threshold: number;
	lockout_minutes: number;
	observation_minutes: number;
}

export interface FineGrainedPolicy extends PasswordPolicy {
	id: string;
	name: string;
	precedence: number;
	groups: { id: string; name: string; dn: string }[];
	others?: number;
}

export interface PasswordPolicies {
	domain: PasswordPolicy;
	fine_grained: FineGrainedPolicy[];
	limits: { min_length: number; max_length: number };
}

export interface InstanceSettings {
	organization: Organization;
	login_formats: string[];
	public_url: string;
	session_ttl_minutes: number;
	idle_timeout_minutes: number;
	// The value is the configuration file's (no setting saved).
	session_ttl_default: boolean;
	idle_timeout_default: boolean;
	require_totp: boolean;
	version: string;
}

// ------------------------------------------------------------------ webhooks

export interface Webhook {
	id: string;
	name: string;
	url: string;
	events: string[];
	include_failures: boolean;
	enabled: boolean;
	ca_certificate: string;
	secret_hint: string;
	previous_secret_until?: string;
	created_at: string;
	updated_at: string;
	last_attempt_at?: string;
	last_success_at?: string;
	last_status?: number;
	last_error: string;
	failures: number;
	pending: number;
}

export interface WebhookInput {
	name?: string;
	url?: string;
	events?: string[];
	include_failures?: boolean;
	enabled?: boolean;
	ca_certificate?: string;
}

export interface WebhookSecret {
	webhook: Webhook;
	secret: string;
}

export interface WebhookAttempt {
	ok: boolean;
	status?: number;
	error?: string;
	duration_ms: number;
}

export interface WebhookDelivery {
	id: number;
	event_id: number;
	event_type: string;
	state: 'pending' | 'delivered' | 'failed';
	attempts: number;
	next_attempt_at?: string;
	last_status?: number;
	last_error: string;
	duration_ms?: number;
	created_at: string;
	finished_at?: string;
}

// Updates installed from the console (GET /updates).
export interface UpdateRun {
	id: number;
	target: 'console' | 'controller';
	controller_id?: string;
	hostname: string;
	from_version?: string;
	version: string;
	status: 'backup' | 'pending' | 'running' | 'ok' | 'failed';
	backup_run?: number;
	backup_skipped: boolean;
	requested_by?: string;
	created_at: string;
	sent_at?: string;
	started_at?: string;
	finished_at?: string;
	error?: string;
	output?: string;
	packages: Record<string, string> | null;
}

export interface UpdateOverview {
	console: {
		hostname: string;
		version: string;
		latest?: string;
		available: boolean;
		checked_at?: string;
		check_error?: string;
		disabled?: boolean;
		installer: boolean;
		blocked?: string;
	};
	controllers: {
		id: string;
		hostname: string;
		role: string;
		local: boolean;
		companion_version?: string;
		console_version?: string;
		version_state?: 'current' | 'outdated' | 'ahead';
		blocked?: string;
	}[];
	runs: UpdateRun[];
	backup: { configured: boolean; last_ok?: string; reused: boolean };
	target_version?: string;
}

// ------------------------------------------------------------- compliance

export interface AuditAnchor {
	id: number;
	kind: 'daily' | 'purge';
	seq: number;
	hash: string;
	signed_at: string;
	signature: string;
	purged?: number;
}

export interface AuditProblem {
	kind: 'gap' | 'altered' | 'broken' | 'anchor_mismatch' | 'anchor_signature' | 'head_mismatch' | 'unsealed' | 'unexplained_erasure';
	seq?: number;
	event_id?: number;
	count?: number;
}

export interface AuditVerification {
	ok: boolean;
	checked: number;
	from_seq: number;
	to_seq: number;
	pseudonymized: number;
	anchors: number;
	problems: AuditProblem[] | null;
	problem_count: number;
	started_at: string;
	finished_at: string;
}

export interface Retention {
	audit_days: number;
	network_days: number;
	delivery_days: number;
	updated_at: string;
	updated_by?: string;
	last_purge_at?: string;
	last_purge?: Record<string, unknown>;
}

export interface ComplianceOverview {
	chain: {
		head_seq: number;
		first_seq: number;
		pending: number;
		public_key: string;
		fingerprint: string;
		last_anchor?: AuditAnchor;
		start_anchor?: AuditAnchor;
		verifying: boolean;
		verified_at?: string;
		verification?: AuditVerification;
	};
	retention: Retention;
	requests: { open: number; due_soon: number; overdue: number };
}

export interface PrivacyRequest {
	id: string;
	kind: 'export' | 'erase';
	status: 'open' | 'done' | 'rejected';
	subject: string;
	subject_id?: string;
	identifiers: string[];
	pseudonym?: string;
	received_at: string;
	due_at: string;
	extended: boolean;
	extension_reason?: string;
	notes?: string;
	created_at: string;
	created_by?: string;
	exported_at?: string;
	closed_at?: string;
	closed_by?: string;
	reason?: string;
	result?: { pseudonym: string; recycle_bin: boolean; deleted: Record<string, number>; replaced: Record<string, number> };
	overdue: boolean;
}

// ------------------------------------------------------------- security score

export type SecurityCategory = 'identities' | 'admins' | 'devices' | 'infrastructure' | 'operations';
export type SecurityStatus = 'pass' | 'partial' | 'fail' | 'not_applicable' | 'error';

export interface SecurityResolution {
	kind: 'alternate' | 'accepted';
	reason: string;
	by: string;
	at: string;
}

export interface SecurityCheck {
	id: string;
	category: SecurityCategory;
	impact: number;
	status: SecurityStatus;
	points: number;
	affected: number;
	total: number;
	items: { id?: string; name: string; detail?: string; at?: string }[];
	items_hidden?: boolean;
	details?: Record<string, unknown>;
	link: string;
	resolution?: SecurityResolution;
	error?: string;
}

export interface SecurityScore {
	score: number;
	points: number;
	max_points: number;
	categories: { id: SecurityCategory; points: number; max_points: number }[];
	checks: SecurityCheck[];
	computed_at: string;
}

export interface SecurityScoreDay {
	day: string;
	score: number;
	points: number;
	max_points: number;
	checks: Record<string, number>;
}
