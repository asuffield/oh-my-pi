import type { Judge, JudgmentState, NoulQuestion } from "@oh-my-pi/pi-ai";
import { isRecord, logger, untilAborted } from "@oh-my-pi/pi-utils";
import type { PermissionJudgeCheck, PermissionJudgeVerdict } from "./types";

export interface PermissionJudge {
	evaluate(
		checks: readonly PermissionJudgeCheck[],
		options?: { signal?: AbortSignal },
	): Promise<Array<{ id: string; score: number }>>;
}

const DEFAULT_JUDGE_THRESHOLD = 0.7;
const DEFAULT_JUDGMENT_TIMEOUT_MS = 3_000;
const PRIMARY_ARG_KEYS = ["code", "command", "input", "content", "path", "query"] as const;

const warnedMissingJudgeScopes = new WeakSet<object>();
let warnedMissingJudgeUnscoped = false;

function shouldWarnMissingJudge(scope: object | undefined): boolean {
	if (scope) {
		if (warnedMissingJudgeScopes.has(scope)) return false;
		warnedMissingJudgeScopes.add(scope);
		return true;
	}
	if (warnedMissingJudgeUnscoped) return false;
	warnedMissingJudgeUnscoped = true;
	return true;
}

/** Build a compact judgment state for evaluating a tool call with `@oh-my-pi/pi-ai` `Judge`. */
export function buildToolJudgmentState(toolName: string, args: unknown): JudgmentState {
	const lines = [`Tool: ${toolName}`];
	if (typeof args === "string") {
		lines.push(`Arguments:\n${args}`);
	} else if (isRecord(args)) {
		const emitted = new Set<string>();
		for (const key of PRIMARY_ARG_KEYS) {
			const value = args[key];
			if (typeof value === "string" && value.length > 0) {
				lines.push(`${key}:\n${value}`);
				emitted.add(key);
			}
		}
		const rest: Record<string, unknown> = {};
		for (const [key, value] of Object.entries(args)) {
			if (!emitted.has(key)) rest[key] = value;
		}
		if (Object.keys(rest).length > 0) {
			try {
				lines.push(`Other arguments: ${JSON.stringify(rest)}`);
			} catch {
				// Non-serializable args omitted from judge context.
			}
		}
	} else if (args !== undefined) {
		try {
			lines.push(`Arguments: ${JSON.stringify(args)}`);
		} catch {
			// Non-serializable args omitted.
		}
	}
	return { messages: [{ role: "user", content: lines.join("\n\n") }] };
}

/**
 * Wrap `@oh-my-pi/pi-ai`'s `Judge` into a `PermissionJudge` for a single tool call.
 */
export function createAiPermissionJudge(
	judge: Judge | (() => Judge | undefined) | undefined,
	toolName: string,
	args: unknown,
	options?: { timeoutMs?: number; warnScope?: object },
): PermissionJudge {
	const timeoutMs =
		typeof options?.timeoutMs === "number" && Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
			? options.timeoutMs
			: DEFAULT_JUDGMENT_TIMEOUT_MS;
	return {
		async evaluate(checks, evalOptions) {
			const resolvedJudge = typeof judge === "function" ? judge() : judge;
			if (!resolvedJudge) {
				if (shouldWarnMissingJudge(options?.warnScope)) {
					logger.warn("permissions: judge role unavailable; question-backed rules are failing open", {
						tool: toolName,
					});
				}
				return [];
			}
			const state = buildToolJudgmentState(toolName, args);
			const questions: Record<string, NoulQuestion> = {};
			for (const [index, check] of checks.entries()) {
				questions[`q${index}`] = { type: "noul", instructions: check.question };
			}
			const timeoutSignal = AbortSignal.timeout(timeoutMs);
			const judgeSignal = evalOptions?.signal ? AbortSignal.any([evalOptions.signal, timeoutSignal]) : timeoutSignal;
			const { answers } = await untilAborted(judgeSignal, () =>
				resolvedJudge.judge({ state, questions }, { signal: judgeSignal }),
			);
			return checks.map((check, index) => ({
				id: check.id,
				score: answers[`q${index}`]?.noul ?? 0,
			}));
		},
	};
}

async function evaluateJudgeBatch(
	checks: readonly PermissionJudgeCheck[],
	judge: PermissionJudge,
	options?: { signal?: AbortSignal },
): Promise<PermissionJudgeVerdict[]> {
	if (checks.length === 0) return [];
	let results: Array<{ id: string; score: number }>;
	try {
		results = await judge.evaluate(checks, options);
	} catch (err) {
		if (options?.signal?.aborted) throw err;
		logger.warn("permission judge evaluation failed; failing open", { err: String(err) });
		return [];
	}
	const scoreById = new Map(results.map(r => [r.id, r.score]));
	return checks.map(check => {
		const score = scoreById.get(check.id);
		const threshold = check.threshold ?? DEFAULT_JUDGE_THRESHOLD;
		return {
			id: check.id,
			matched: score !== undefined && score >= threshold,
			...(score !== undefined ? { score } : {}),
		};
	});
}

/**
 * Execute batched LLM judge checks and translate numeric scores into
 * `PermissionJudgeVerdict[]` for `runtime.applyJudgeResults(...)`.
 * Operator and project checks run in separate batches so an invalid or failing
 * project check can never suppress operator verdicts.
 */
export async function executeJudgeChecks(
	checks: readonly PermissionJudgeCheck[],
	judge: PermissionJudge | undefined,
	options?: { signal?: AbortSignal },
): Promise<PermissionJudgeVerdict[]> {
	if (checks.length === 0 || !judge) return [];
	const operatorChecks: PermissionJudgeCheck[] = [];
	const projectChecks: PermissionJudgeCheck[] = [];
	for (const check of checks) {
		if (check.layer === "project") projectChecks.push(check);
		else operatorChecks.push(check);
	}
	if (operatorChecks.length === 0) return evaluateJudgeBatch(projectChecks, judge, options);
	if (projectChecks.length === 0) return evaluateJudgeBatch(operatorChecks, judge, options);
	const [opResult, projResult] = await Promise.allSettled([
		evaluateJudgeBatch(operatorChecks, judge, options),
		evaluateJudgeBatch(projectChecks, judge, options),
	]);
	if (options?.signal?.aborted) {
		if (opResult.status === "rejected") throw opResult.reason;
		if (projResult.status === "rejected") throw projResult.reason;
	}
	const verdicts: PermissionJudgeVerdict[] = [];
	if (opResult.status === "fulfilled") verdicts.push(...opResult.value);
	if (projResult.status === "fulfilled") verdicts.push(...projResult.value);
	return verdicts;
}
