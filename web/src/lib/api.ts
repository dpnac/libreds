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
	if (res.status === 204) return undefined as T;
	const data = await res.json().catch(() => ({}));
	if (!res.ok) {
		const e = (data as { error?: { code?: string; message?: string; details?: Record<string, unknown> } }).error ?? {};
		throw new ApiError(res.status, e.code ?? 'internal', e.message ?? res.statusText, e.details);
	}
	return data as T;
}

export type Stage = 'mfa' | 'enroll' | 'password' | 'full';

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
}

export interface SystemInfo {
	version: string;
	started_at: string;
	database: { server_version: string; applied_migrations: number; pending_migrations: number[] };
	tasks: Record<string, number>;
}

export interface ControllerJob {
	id: number;
	kind: 'provision' | 'join' | 'sysvol_source' | 'sysvol_target' | string;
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
	facts: { os?: string; kernel?: string; arch?: string; samba_version?: string; addresses?: string[]; companion_version?: string; provisioned?: string };
	health: ControllerHealth;
	has_ca_cert: boolean;
	jobs: ControllerJob[];
}
