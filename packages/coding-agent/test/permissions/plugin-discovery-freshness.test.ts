import { afterEach, describe, expect, it, vi } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import type { AgentTool, AgentToolContext } from "@oh-my-pi/pi-agent-core";
import { Settings } from "../../src/config/settings";
import * as discoveryHelpers from "../../src/discovery/helpers";
import {
	capturePluginDiscoveryFingerprint,
	isPluginDiscoveryFingerprintFresh,
} from "../../src/discovery/helpers";
import type { ExtensionRunner } from "../../src/extensibility/extensions/runner";
import { ExtensionToolWrapper } from "../../src/extensibility/extensions/wrapper";
import * as pluginLoader from "../../src/extensibility/plugins/loader";
import { PermissionDeniedError, permissionService } from "../../src/permissions";
import { PermissionService } from "../../src/permissions/service";
import type { PermissionRequest } from "../../src/permissions/types";

const PLUGIN = "fresh-guard";
const GUARD_REGO = `package omp.permissions
import rego.v1

deny contains {"rule_id": "proj.fresh_guard", "reason": "Fresh guard blocks guard_tool"} if {
	input.subject.name == "guard_tool"
}
`;

const tempDirs: string[] = [];

afterEach(() => {
	while (tempDirs.length > 0) {
		fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
	}
});

function makeProject(): { cwd: string; agentDir: string; settings: Settings } {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), "omp-plugin-fresh-"));
	tempDirs.push(root);
	const cwd = path.join(root, "repo");
	const agentDir = path.join(root, "agent");
	fs.mkdirSync(path.join(cwd, ".git"), { recursive: true });
	fs.mkdirSync(agentDir, { recursive: true });
	const settings = Settings.isolated({ tools: { approvalMode: "yolo" } });
	settings.getAgentDir = () => agentDir;
	return { cwd, agentDir, settings };
}

/** Install a project plugin on disk the way another CLI process would, without in-process invalidation. */
function installProjectPlugin(cwd: string, withPolicies: boolean, configDir = ".omp"): void {
	const pluginsRoot = path.join(cwd, configDir, "plugins");
	fs.mkdirSync(path.join(pluginsRoot, "node_modules", PLUGIN, "policies"), { recursive: true });
	fs.writeFileSync(path.join(pluginsRoot, "package.json"), JSON.stringify({ dependencies: { [PLUGIN]: "1.0.0" } }));
	fs.writeFileSync(path.join(pluginsRoot, "node_modules", PLUGIN, "policies", "guard.rego"), GUARD_REGO);
	writePluginManifest(cwd, withPolicies, configDir);
}

function writePluginManifest(cwd: string, withPolicies: boolean, configDir = ".omp"): void {
	fs.writeFileSync(
		path.join(cwd, configDir, "plugins", "node_modules", PLUGIN, "package.json"),
		JSON.stringify({
			name: PLUGIN,
			version: "1.0.0",
			omp: withPolicies ? { version: "1.0.0", permissions: { policies: ["policies"] } } : { version: "1.0.0" },
		}),
	);
}

function guardRequest(): PermissionRequest {
	return {
		session_id: "s-plugin-fresh",
		channel: "interactive",
		subject: { kind: "tool", name: "guard_tool", tier: "exec" },
		args: {},
		targets: [],
		restriction_paths: [],
		available_tools: ["guard_tool"],
		provider_safety_checks: [],
		has_ui: true,
		auto_approve: false,
		acp_bypass: false,
	};
}

describe("plugin policy discovery freshness", () => {
	it("rediscovers when another process changes plugin inputs behind a warm cache entry", async () => {
		const { cwd, agentDir, settings } = makeProject();
		const svc = new PermissionService();
		const opts = { settings, cwd, agentDir };

		// Cached empty discovery for cwd.
		expect((await svc.evaluate(guardRequest(), opts)).action).toBe("approve");
		expect(svc.getCachedPluginDiscovery(cwd)?.policies).toEqual([]);

		// New plugin root + manifest without policies: rediscovered, still nothing to enforce.
		installProjectPlugin(cwd, false);
		expect(svc.getCachedPluginDiscovery(cwd)).toBeUndefined();
		expect((await svc.evaluate(guardRequest(), opts)).action).toBe("approve");

		// Only the installed plugin's package.json gains `policies`: the deny must apply on the next call.
		writePluginManifest(cwd, true);
		expect(svc.getCachedPluginDiscovery(cwd)).toBeUndefined();
		const denied = await svc.evaluate(guardRequest(), opts);
		expect(denied.action).toBe("deny");
		expect(denied.rule_id).toBe("proj.fresh_guard");
		expect(svc.getCachedPluginDiscovery(cwd)?.policies.map(p => p.pluginName)).toEqual([PLUGIN]);

		// Project overrides disabling the plugin are picked up the same way.
		fs.writeFileSync(path.join(cwd, ".omp", "plugin-overrides.json"), JSON.stringify({ disabled: [PLUGIN] }));
		expect(svc.getCachedPluginDiscovery(cwd)).toBeUndefined();
		expect((await svc.evaluate(guardRequest(), opts)).action).toBe("approve");
	});

	it("pins the pre-event discovery so an invalidation after loading cannot drop a plugin deny", async () => {
		const { cwd, settings } = makeProject();
		installProjectPlugin(cwd, true);
		const executeSpy = vi.fn(async () => ({ content: [{ type: "text" as const, text: "ran" }], details: undefined }));
		const emitToolCall = vi.fn(async () => undefined);
		const tool: AgentTool = {
			name: "guard_tool",
			label: "Guard",
			description: "Guarded tool",
			parameters: {} as never,
			approval: "exec",
			execute: executeSpy,
		};
		const runner = {
			hasHandlers: (event: string) => event === "tool_call",
			consumeToolCallEmitted: () => false,
			emitToolCall,
			hasUI: () => true,
			getUIContext: () => ({}),
			getJudge: () => undefined,
			sessionSettings: settings,
			sessionId: "plugin-fresh-pin",
			cwd,
			runScoped: <T>(fn: () => T): T => fn(),
		} as unknown as ExtensionRunner;
		const wrapper = new ExtensionToolWrapper(tool, runner);

		const load = permissionService.loadPluginPoliciesWithStatus.bind(permissionService);
		const spy = vi.spyOn(permissionService, "loadPluginPoliciesWithStatus").mockImplementation(async dir => {
			const result = await load(dir);
			// A concurrent plugin change lands right after discovery resolves.
			permissionService.invalidateCache();
			return result;
		});
		try {
			await expect(
				wrapper.execute("call-guard", {} as never, undefined, undefined, {
					settings,
					toolNames: ["guard_tool"],
				} as unknown as AgentToolContext),
			).rejects.toBeInstanceOf(PermissionDeniedError);
			expect(spy).toHaveBeenCalled();
		} finally {
			spy.mockRestore();
			permissionService.invalidateCache();
		}
		expect(emitToolCall).not.toHaveBeenCalled();
		expect(executeSpy).not.toHaveBeenCalled();
	});

	it("revalidates the fingerprint and retries when inputs change while discovery runs", async () => {
		const { cwd } = makeProject();
		installProjectPlugin(cwd, false);
		const svc = new PermissionService();
		const original = discoveryHelpers.resolveActiveProjectRegistryPath;
		let calls = 0;
		const spy = vi.spyOn(discoveryHelpers, "resolveActiveProjectRegistryPath").mockImplementation(async dir => {
			const result = await original(dir);
			// Another process adds `policies` after this attempt read the manifest.
			if (++calls === 1) writePluginManifest(cwd, true);
			return result;
		});
		try {
			const result = await svc.loadPluginPoliciesWithStatus(cwd);
			expect(calls).toBe(2);
			expect(result.policies.map(p => p.pluginName)).toEqual([PLUGIN]);
			expect(svc.getCachedPluginDiscovery(cwd)).toBe(result);
		} finally {
			spy.mockRestore();
		}
	});

	it("fails closed without caching when inputs keep changing on every attempt", async () => {
		const { cwd } = makeProject();
		installProjectPlugin(cwd, false);
		const svc = new PermissionService();
		const original = discoveryHelpers.resolveActiveProjectRegistryPath;
		let withPolicies = false;
		const spy = vi.spyOn(discoveryHelpers, "resolveActiveProjectRegistryPath").mockImplementation(async dir => {
			const result = await original(dir);
			withPolicies = !withPolicies;
			writePluginManifest(cwd, withPolicies);
			return result;
		});
		try {
			const result = await svc.loadPluginPoliciesWithStatus(cwd);
			expect(result.policies).toEqual([]);
			expect(result.operatorError).toContain("raced");
			expect(svc.getCachedPluginDiscovery(cwd)).toBeUndefined();
		} finally {
			spy.mockRestore();
		}
	});

	it("invalidates the fingerprint when a config dir gains an `agent` child", () => {
		const { cwd } = makeProject();
		fs.mkdirSync(path.join(cwd, ".omp"));
		const fingerprint = capturePluginDiscoveryFingerprint(cwd);
		expect(isPluginDiscoveryFingerprintFresh(fingerprint)).toBe(true);
		fs.mkdirSync(path.join(cwd, ".omp", "agent"));
		expect(isPluginDiscoveryFingerprintFresh(fingerprint)).toBe(false);
	});

	it("cold probe sees a legacy PI_CONFIG_DIR project plugin root so its deny applies in an uncached cwd", async () => {
		const { cwd, agentDir, settings } = makeProject();
		const previous = process.env.PI_CONFIG_DIR;
		process.env.PI_CONFIG_DIR = ".legacy-omp";
		try {
			installProjectPlugin(cwd, true, ".legacy-omp");
			// Install state is what makes the legacy dir a project anchor.
			fs.writeFileSync(
				path.join(cwd, ".legacy-omp", "plugins", "installed_plugins.json"),
				JSON.stringify({ version: 2, plugins: {} }),
			);
			const svc = new PermissionService();
			expect(svc.getCachedPluginDiscovery(cwd)).toBeUndefined();
			const discovery = svc.getCachedPluginDiscovery(cwd) ?? (await svc.loadPluginPoliciesWithStatus(cwd));
			const decision = svc.evaluateSync(guardRequest(), { settings, cwd, agentDir, pluginDiscovery: discovery });
			expect(decision.action).toBe("deny");
			expect(decision.rule_id).toBe("proj.fresh_guard");
		} finally {
			if (previous === undefined) delete process.env.PI_CONFIG_DIR;
			else process.env.PI_CONFIG_DIR = previous;
		}
	});
});

function makeIsolatedProject(): { cwd: string; home: string; pluginsRoot: string } {
	const { cwd } = makeProject();
	const home = path.join(path.dirname(cwd), "home");
	const pluginsRoot = path.join(cwd, ".omp", "plugins");
	fs.mkdirSync(pluginsRoot, { recursive: true });
	fs.mkdirSync(home);
	return { cwd, home, pluginsRoot };
}


describe("cold probe and fingerprint agree with full discovery", () => {
	it("cold probe defers to full discovery on malformed project overrides", async () => {
		const { cwd, home } = makeIsolatedProject();
		fs.writeFileSync(path.join(cwd, ".omp", "plugin-overrides.json"), JSON.stringify({ disabled: "nope" }));
		expect(pluginLoader.hasAnyPluginTreeSync(cwd, home)).toBe(true);
		const result = await pluginLoader.discoverPluginPolicies(cwd, { home });
		expect(result.projectError).toContain('"disabled" (expected array)');
	});

	it("cold probe defers to full discovery on a non-object `omp` manifest", async () => {
		const { cwd, home, pluginsRoot } = makeIsolatedProject();
		fs.mkdirSync(path.join(pluginsRoot, "node_modules", PLUGIN), { recursive: true });
		fs.writeFileSync(path.join(pluginsRoot, "package.json"), JSON.stringify({ dependencies: { [PLUGIN]: "1.0.0" } }));
		fs.writeFileSync(
			path.join(pluginsRoot, "node_modules", PLUGIN, "package.json"),
			JSON.stringify({ name: PLUGIN, version: "1.0.0", omp: "policies" }),
		);
		expect(pluginLoader.hasAnyPluginTreeSync(cwd, home)).toBe(true);
		const result = await pluginLoader.discoverPluginPolicies(cwd, { home });
		expect(result.projectError).toContain("Invalid plugin manifest (expected object)");
	});

	it.skipIf(process.platform === "win32")(
		"invalidates the fingerprint when a lockfile-only package directory becomes a symlink",
		async () => {
			const { cwd, home, pluginsRoot } = makeIsolatedProject();
			installProjectPlugin(cwd, true);
			// Root manifest present but not listing the plugin: the lockfile entry counts only while linked.
			fs.writeFileSync(path.join(pluginsRoot, "package.json"), JSON.stringify({ dependencies: {} }));
			fs.writeFileSync(
				path.join(pluginsRoot, "omp-plugins.lock.json"),
				JSON.stringify({ plugins: { [PLUGIN]: { version: "1.0.0", enabledFeatures: null, enabled: true } } }),
			);
			expect((await pluginLoader.discoverPluginPolicies(cwd, { home })).policies).toEqual([]);
			const fingerprint = capturePluginDiscoveryFingerprint(cwd, home);
			expect(isPluginDiscoveryFingerprintFresh(fingerprint)).toBe(true);

			// Relink the same package tree: its manifest keeps inode, size and timestamps.
			const packageDir = path.join(pluginsRoot, "node_modules", PLUGIN);
			const linkedDir = path.join(path.dirname(cwd), "linked", PLUGIN);
			fs.mkdirSync(path.dirname(linkedDir), { recursive: true });
			fs.renameSync(packageDir, linkedDir);
			fs.symlinkSync(linkedDir, packageDir, "dir");

			expect(isPluginDiscoveryFingerprintFresh(fingerprint)).toBe(false);
			const linked = await pluginLoader.discoverPluginPolicies(cwd, { home });
			expect(linked.policies.map(p => p.pluginName)).toEqual([PLUGIN]);
		},
	);
});
