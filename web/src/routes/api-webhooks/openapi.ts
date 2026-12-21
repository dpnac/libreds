// Reading the OpenAPI description served by the console (/api/openapi.json)
// for the integrated explorer: operations, access, schemas and examples.

export interface JSONSchema {
	$ref?: string;
	type?: string | string[];
	format?: string;
	description?: string;
	enum?: unknown[];
	example?: unknown;
	default?: unknown;
	readOnly?: boolean;
	properties?: Record<string, JSONSchema>;
	required?: string[];
	items?: JSONSchema;
	additionalProperties?: boolean | JSONSchema;
	oneOf?: JSONSchema[];
	anyOf?: JSONSchema[];
	allOf?: JSONSchema[];
	minimum?: number;
	maximum?: number;
	maxLength?: number;
}

export interface Parameter {
	name: string;
	in: 'path' | 'query' | 'header' | 'cookie';
	required?: boolean;
	description?: string;
	schema?: JSONSchema;
	$ref?: string;
}

interface Content {
	schema?: JSONSchema;
}

export interface OperationObject {
	operationId?: string;
	summary?: string;
	description?: string;
	tags?: string[];
	parameters?: Parameter[];
	requestBody?: { required?: boolean; description?: string; content?: Record<string, Content> };
	responses?: Record<string, { description?: string; content?: Record<string, Content>; $ref?: string }>;
	security?: Record<string, string[]>[];
	'x-permission'?: string;
	'x-stages'?: string[];
	'x-user-stages'?: string[];
}

export interface Spec {
	info: { title: string; version: string; description?: string };
	tags?: { name: string; description?: string }[];
	paths: Record<string, Record<string, unknown>>;
	components?: {
		schemas?: Record<string, JSONSchema>;
		parameters?: Record<string, Parameter>;
		responses?: Record<string, { description?: string; content?: Record<string, Content> }>;
	};
}

// Who may call an operation.
export type Access = 'admin' | 'public' | 'companion' | 'device' | 'authClient' | 'user';

export const accessLabels: Record<Access, string> = {
	admin: 'Session d’administrateur ou compte de service',
	public: 'Publique',
	companion: 'Compagnon des contrôleurs (jeton)',
	device: 'Agent des ordinateurs (jeton)',
	authClient: 'Client d’authentification (jeton lds_svc_)',
	user: 'Session d’un utilisateur (Mon espace, SSO)'
};

export interface Operation {
	key: string; // operationId, or method + path
	method: string;
	path: string;
	tag: string;
	op: OperationObject;
	params: Parameter[];
	access: Access;
	search: string;
}

const methods = ['get', 'post', 'put', 'patch', 'delete'];

function accessOf(op: OperationObject): Access {
	if (!op.security) return 'admin';
	if (op.security.length === 0) return 'public';
	const names = op.security.flatMap((s) => Object.keys(s));
	if (names.includes('companion')) return 'companion';
	if (names.includes('device')) return 'device';
	if (names.includes('authClient')) return 'authClient';
	if (names.includes('userSession')) return 'user';
	return 'admin';
}

// fold removes accents and case, for the search.
export const fold = (s: string) =>
	s
		.normalize('NFD')
		.replace(/[\u0300-\u036f]/g, '')
		.toLowerCase();

function param(spec: Spec, p: Parameter): Parameter {
	if (p.$ref) {
		const name = p.$ref.split('/').pop() ?? '';
		return spec.components?.parameters?.[name] ?? p;
	}
	return p;
}

// operations lists every operation of the description, by tag then path.
export function operations(spec: Spec): Operation[] {
	const out: Operation[] = [];
	for (const [path, item] of Object.entries(spec.paths)) {
		const shared = ((item.parameters as Parameter[]) ?? []).map((p) => param(spec, p));
		for (const m of methods) {
			const op = item[m] as OperationObject | undefined;
			if (!op) continue;
			const own = (op.parameters ?? []).map((p) => param(spec, p));
			const params = [...shared.filter((p) => !own.some((o) => o.name === p.name && o.in === p.in)), ...own];
			const tag = op.tags?.[0] ?? 'autres';
			const access = accessOf(op);
			out.push({
				key: op.operationId ?? `${m} ${path}`,
				method: m.toUpperCase(),
				path,
				tag,
				op,
				params,
				access,
				search: fold([m, path, op.summary, op.operationId, op['x-permission'], tag, op.description].filter(Boolean).join(' '))
			});
		}
	}
	const order = new Map((spec.tags ?? []).map((t, i) => [t.name, i]));
	return out.sort((a, b) => (order.get(a.tag) ?? 999) - (order.get(b.tag) ?? 999) || a.path.localeCompare(b.path) || methods.indexOf(a.method.toLowerCase()) - methods.indexOf(b.method.toLowerCase()));
}

// resolve follows a $ref and merges an allOf.
export function resolve(spec: Spec, s: JSONSchema): { schema: JSONSchema; ref: string } {
	let ref = '';
	let cur = s;
	for (let i = 0; cur.$ref && i < 10; i++) {
		ref = cur.$ref.split('/').pop() ?? '';
		cur = spec.components?.schemas?.[ref] ?? {};
	}
	if (cur.allOf) {
		const merged: JSONSchema = { ...cur, allOf: undefined, properties: { ...(cur.properties ?? {}) }, required: [...(cur.required ?? [])] };
		for (const part of cur.allOf) {
			const p = resolve(spec, part).schema;
			Object.assign(merged.properties!, p.properties ?? {});
			merged.required!.push(...(p.required ?? []));
			merged.type ??= p.type;
			merged.description ??= p.description;
		}
		cur = merged;
	}
	return { schema: cur, ref };
}

// typeLabel names a schema in a few characters: "string (date-time)",
// "Webhook", "array of User"…
export function typeLabel(spec: Spec, s: JSONSchema): string {
	if (s.$ref) return s.$ref.split('/').pop() ?? 'object';
	const t = Array.isArray(s.type) ? s.type.filter((x) => x !== 'null').join(' | ') + (s.type.includes('null') ? ' | null' : '') : s.type;
	if (t === 'array' && s.items) return `array of ${typeLabel(spec, s.items)}`;
	if (s.oneOf || s.anyOf) return (s.oneOf ?? s.anyOf ?? []).map((x) => typeLabel(spec, x)).join(' | ');
	if (s.allOf) return s.allOf.map((x) => typeLabel(spec, x)).join(' & ');
	const base = t ?? (s.properties ? 'object' : 'any');
	return s.format ? `${base} (${s.format})` : base;
}

// example builds a JSON value from a schema: examples and defaults first,
// then a placeholder by type. Optional fields are kept for a body to edit.
export function example(spec: Spec, s: JSONSchema, depth = 0, seen: string[] = []): unknown {
	const { schema, ref } = resolve(spec, s);
	if (ref && seen.includes(ref)) return {};
	const next = ref ? [...seen, ref] : seen;
	if (schema.example !== undefined) return schema.example;
	if (schema.default !== undefined) return schema.default;
	if (schema.enum?.length) return schema.enum[0];
	const variant = schema.oneOf?.[0] ?? schema.anyOf?.[0];
	if (variant) return example(spec, variant, depth + 1, next);
	if (depth > 5) return null;
	const t = Array.isArray(schema.type) ? schema.type.find((x) => x !== 'null') : schema.type;
	if (schema.properties || t === 'object') {
		const o: Record<string, unknown> = {};
		for (const [k, p] of Object.entries(schema.properties ?? {})) {
			if (resolve(spec, p).schema.readOnly) continue;
			o[k] = example(spec, p, depth + 1, next);
		}
		return o;
	}
	switch (t) {
		case 'array':
			return schema.items ? [example(spec, schema.items, depth + 1, next)] : [];
		case 'integer':
		case 'number':
			return schema.minimum ?? 0;
		case 'boolean':
			return false;
		case 'string':
			if (schema.format === 'date-time') return new Date().toISOString();
			if (schema.format === 'uuid') return '00000000-0000-0000-0000-000000000000';
			return '';
	}
	return null;
}

// jsonBody returns the JSON schema of a request or response, if any.
export function jsonSchema(content?: Record<string, Content>): JSONSchema | null {
	if (!content) return null;
	return content['application/json']?.schema ?? Object.values(content)[0]?.schema ?? null;
}

// inline splits a description on `code` spans.
export function inline(text: string): { code: boolean; text: string }[] {
	return text.split('`').map((t, i) => ({ code: i % 2 === 1, text: t }));
}

// shell quotes a string for a POSIX shell.
export const shell = (s: string) => `'${s.replaceAll("'", `'"'"'`)}'`;
