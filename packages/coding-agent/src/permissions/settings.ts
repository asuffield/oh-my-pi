import { isRecord } from "@oh-my-pi/pi-utils";
import { register } from "../config/registry";

export type CapabilityPolicyValue =
	| "approve"
	| "deny"
	| "prompt"
	| {
			action: "approve" | "deny" | "prompt" | "nudge";
			reason?: string;
			directions?: string;
			suggested_tool?: string;
			nudge_key?: string;
			prompt?: {
				cacheable?: boolean;
				timeout_ms?: number;
			};
	  };

function parseStringArray(value: unknown): string[] | undefined {
	if (!Array.isArray(value)) return undefined;
	const out: string[] = [];
	for (const item of value) {
		if (typeof item !== "string") return undefined;
		const trimmed = item.trim();
		if (trimmed.length > 0) out.push(trimmed);
	}
	return out;
}

function isCapabilityValue(value: unknown): value is CapabilityPolicyValue {
	if (value === "approve" || value === "deny" || value === "prompt") return true;
	if (!isRecord(value)) return false;
	return (
		value.action === "approve" || value.action === "deny" || value.action === "prompt" || value.action === "nudge"
	);
}

function parseCapabilitiesRecord(value: unknown): Record<string, CapabilityPolicyValue> | undefined {
	if (!isRecord(value)) return undefined;
	const out: Record<string, CapabilityPolicyValue> = {};
	for (const [k, v] of Object.entries(value)) {
		if (v === undefined || v === null) continue;
		if (isCapabilityValue(v)) {
			out[k] = v;
		} else {
			// Preserve malformed/unknown capability values so Rego's Band 850 `builtin.policy_error`
			// fails closed instead of silently dropping the entry to default mode.
			out[k] = (typeof v === "string" ? v : { action: "__invalid__" }) as CapabilityPolicyValue;
		}
	}
	return out;
}

export const cfgPermissionsPolicies = register({
	id: "permissions.policies",
	default: [] as string[],
	type: "array",
	ui: {
		tab: "tools",
		group: "Permissions",
		label: "Permission Policies",
		description: "Additional Rego policy files or directories loaded by the operator layer",
	},
	normalize(value: unknown) {
		return parseStringArray(value) ?? [];
	},
});

export const cfgPermissionsCapabilities = register({
	id: "permissions.capabilities",
	default: {} as Record<string, CapabilityPolicyValue>,
	type: "record",
	ui: {
		tab: "tools",
		group: "Permissions",
		label: "Permission Capabilities",
		description: "Map capability IDs (e.g. gitlab.read) to approve, prompt, deny, or nudge",
	},
	normalize(value: unknown) {
		return parseCapabilitiesRecord(value) ?? {};
	},
});

export const cfgPermissionsExecutionTimeoutMs = register({
	id: "permissions.executionTimeoutMs",
	default: 50,
	type: "number",
	ui: {
		tab: "tools",
		group: "Permissions",
		label: "Permission Evaluation Timeout (ms)",
		description: "Maximum execution time in milliseconds for a single Rego policy evaluation (5–5000)",
	},
	normalize(value: unknown) {
		if (typeof value !== "number" || !Number.isFinite(value)) return 50;
		return Math.min(5000, Math.max(5, Math.round(value)));
	},
});
