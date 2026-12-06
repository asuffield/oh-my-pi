/**
 * Plugin loader - discovers and loads manifest entry points from installed plugins.
 *
 * Reads enabled plugins from the runtime config and loads their
 * tools/hooks/extensions/commands based on manifest entries and enabled features.
 */
import * as fs from "node:fs";
import * as path from "node:path";
import {
	getPluginsDir,
	getPluginsLockfile,
	hasFsCode,
	isEacces,
	isEnoent,
	isRecord,
	logger,
	normalizePathForComparison,
} from "@oh-my-pi/pi-utils";
import { getConfigDirPaths } from "../../config";
import {
	capturePluginDiscoveryFingerprint,
	isPluginDiscoveryFingerprintFresh,
	isWithin,
	type PluginDiscoveryFingerprint,
	projectPluginRootCandidates,
	registerPluginCacheInvalidator,
	resolveActiveProjectRegistryPath,
} from "../../discovery/helpers";
import { findExtensionDirectoryIndex, resolveExtensionDirectory } from "../extensions/directory-resolution";
import { installLegacyPiSpecifierShim } from "./legacy-pi-compat";
import { normalizePluginRuntimeConfig } from "./runtime-config";
import type { InstalledPlugin, PluginFeature, PluginManifest, PluginRuntimeConfig, ProjectPluginOverrides } from "./types";

/** Installed plugin plus the root scope that supplied its runtime metadata. */
export interface ScopedInstalledPlugin extends InstalledPlugin {
	scope: "user" | "project";
}

installLegacyPiSpecifierShim();

const enabledPluginsCache = new Map<string, Promise<ScopedInstalledPlugin[]>>();
const pluginPoliciesCache = new Map<
	string,
	{ result: PluginPolicyDiscoveryResult; fingerprint?: PluginDiscoveryFingerprint; transient?: boolean }
>();
let pluginPoliciesEpoch = 0;

function enabledPluginsCacheKey(cwd: string, home?: string): string {
	return `${path.resolve(cwd)}\0${home === undefined ? "" : path.resolve(home)}`;
}

export function clearPluginPoliciesCache(): void {
	pluginPoliciesCache.clear();
	pluginPoliciesEpoch += 1;
}

function clearEnabledPluginsCache(): void {
	enabledPluginsCache.clear();
	clearPluginPoliciesCache();
}

registerPluginCacheInvalidator(clearEnabledPluginsCache);

// =============================================================================
// Runtime Config Loading
// =============================================================================

/**
 * Load plugin runtime config from lock file.
 *
 * `home` controls which `<plugins>/omp-plugins.lock.json` is read — pass it
 * through whenever the caller is loading plugins for a tempdir-rooted
 * scenario (tests, discovery sub-surfaces that need to mirror an alternate
 * `LoadContext.home`).
 */
async function loadRuntimeConfig(home?: string): Promise<PluginRuntimeConfig> {
	const lockPath = getPluginsLockfile(home);
	try {
		return normalizePluginRuntimeConfig((await Bun.file(lockPath).json()) as Partial<PluginRuntimeConfig>);
	} catch (err) {
		if (isEnoent(err)) return normalizePluginRuntimeConfig({});
		throw err;
	}
}

/** Validate parsed project `plugin-overrides.json`. */
function parseProjectOverrides(raw: unknown, overridesPath: string): ProjectPluginOverrides {
	if (!isRecord(raw)) {
		throw new Error(`Invalid project plugin overrides (expected JSON object): ${overridesPath}`);
	}
	if (raw.settings !== undefined && !isRecord(raw.settings)) {
		throw new Error(`Invalid project plugin overrides "settings" (expected object): ${overridesPath}`);
	}
	if (raw.features !== undefined && !isRecord(raw.features)) {
		throw new Error(`Invalid project plugin overrides "features" (expected object): ${overridesPath}`);
	}
	if (raw.disabled !== undefined && !Array.isArray(raw.disabled)) {
		throw new Error(`Invalid project plugin overrides "disabled" (expected array): ${overridesPath}`);
	}
	return raw as ProjectPluginOverrides;
}

/** Validate a parsed plugin `package.json` and return its `omp`/`pi` manifest. */
function parsePluginPackage(raw: unknown, pluginPkgPath: string): { version: unknown; manifest?: PluginManifest } {
	if (!isRecord(raw)) {
		throw new Error(`Invalid plugin package.json (expected JSON object): ${pluginPkgPath}`);
	}
	const rawManifest = raw.omp ?? raw.pi;
	if (rawManifest !== undefined && !isRecord(rawManifest)) {
		throw new Error(`Invalid plugin manifest (expected object): ${pluginPkgPath}`);
	}
	return { version: raw.version, manifest: rawManifest as PluginManifest | undefined };
}

/** Package names a parsed plugin root `package.json` declares. */
function rootDependencyNames(raw: unknown, pkgJsonPath: string): string[] {
	if (!isRecord(raw)) throw new Error(`Invalid plugin root package.json (expected JSON object): ${pkgJsonPath}`);
	return isRecord(raw.dependencies) ? Object.keys(raw.dependencies) : [];
}

/**
 * Load project-local plugin overrides (checks .omp and .pi directories).
 */
async function loadProjectOverrides(cwd: string, strictErrors = false): Promise<ProjectPluginOverrides> {
	for (const overridesPath of getConfigDirPaths("plugin-overrides.json", { user: false, cwd })) {
		try {
			return parseProjectOverrides(await Bun.file(overridesPath).json(), overridesPath);
		} catch (err) {
			if (isEnoent(err)) continue;
			if (strictErrors) throw err;
			// Malformed or unreadable overrides would otherwise silently act
			// as {} — project-disabled plugins re-enable and project settings
			// vanish without a trace. Report it, then fall through like a
			// missing file so plugin collection still degrades gracefully.
			logger.warn("plugins: failed to load project plugin overrides, ignoring them", {
				path: overridesPath,
				error: String(err),
			});
		}
	}
	return {};
}
/**
 * A plugin root the process is not allowed to read is an environment
 * condition — a sandbox, restrictive permissions, or a manifest symlinked into
 * a denied path — not a broken configuration. Skip the root with a warning:
 * rethrowing aborts plugin tool-path collection, which fails agent and
 * subagent startup outright, and no plugin is worth that. A malformed manifest
 * still throws, because that one is the user's to fix.
 */
function isUnreadableRoot(err: unknown): boolean {
	return isEacces(err) || hasFsCode(err, "EPERM");
}

/**
 * Per-root enumeration of plugins from `<root>/node_modules`,
 * `<root>/package.json#dependencies`, and `<root>/omp-plugins.lock.json#plugins`.
 * Honors `projectOverrides.disabled` and `projectOverrides.features`. Returns an
 * empty array when the root has no `node_modules` yet. With a `budget`, the root's
 * package entries are reserved from it before any per-package filesystem access.
 */
interface CollectPluginsOptions {
	strictErrors?: boolean;
	perPluginErrors?: string[];
}

async function collectPluginsAtRoot(
	root: string,
	projectOverrides: ProjectPluginOverrides,
	scope: "user" | "project",
	options: CollectPluginsOptions = {},
): Promise<ScopedInstalledPlugin[]> {
	const { strictErrors = false, perPluginErrors } = options;
	const nodeModulesPath = path.join(root, "node_modules");

	let depsKeys: string[] = [];
	let hasPackageManifest = false;
	const pkgJsonPath = path.join(root, "package.json");
	try {
		depsKeys = rootDependencyNames(await Bun.file(pkgJsonPath).json(), pkgJsonPath);
		hasPackageManifest = true;
	} catch (err) {
		// Linked-only setups may have no `<root>/package.json` yet — that's
		// fine, the lockfile still records the link.
		if (isUnreadableRoot(err)) {
			if (strictErrors) throw err;
			logger.warn("plugins: skipping unreadable plugin root", { root, path: pkgJsonPath });
			return [];
		}
		if (!isEnoent(err)) throw err;
	}

	const lockPath = path.join(root, "omp-plugins.lock.json");
	let runtimeConfig: PluginRuntimeConfig;
	try {
		runtimeConfig = normalizePluginRuntimeConfig(
			(await Bun.file(lockPath).json()) as Partial<PluginRuntimeConfig>,
		);
	} catch (err) {
		if (isUnreadableRoot(err)) {
			if (strictErrors) throw err;
			logger.warn("plugins: skipping unreadable plugin root", { root, path: lockPath });
			return [];
		}
		if (!isEnoent(err)) throw err;
		runtimeConfig = normalizePluginRuntimeConfig({});
	}
	// Union: dependencies (npm/marketplace installs) ∪ runtime-config plugins
	// (links + already-recorded installs). Set preserves first-seen order,
	// putting deps before link-only entries for deterministic output.
	const dependencyNames = new Set(depsKeys);
	const names = new Set<string>(dependencyNames);
	for (const name of Object.keys(runtimeConfig.plugins ?? {})) {
		names.add(name);
	}

	const isSymlink = async (target: string): Promise<boolean> => {
		try {
			return (await fs.promises.lstat(target)).isSymbolicLink();
		} catch (err) {
			if (isEnoent(err)) return false;
			// Unreadable means unclassifiable, and the caller only asks in order
			// to keep a lockfile-only entry: treat it as not linked and let that
			// entry be skipped with its own warning.
			if (isUnreadableRoot(err)) return false;
			throw err;
		}
	};
	const plugins: ScopedInstalledPlugin[] = [];
	for (const name of names) {
		// When a package manifest exists, a lockfile-only entry is legitimate
		// only for linked plugins (`omp plugin link`, marketplace runtime
		// registration), which are symlinks into node_modules. Without a
		// manifest, retain the established lockfile-only directory layout.
		if (hasPackageManifest && !dependencyNames.has(name) && !(await isSymlink(path.join(nodeModulesPath, name)))) {
			logger.warn("plugins: skipping stale lockfile entry not declared in package.json", {
				name,
				root,
			});
			continue;
		}
		const pluginPkgPath = path.join(nodeModulesPath, name, "package.json");
		let version: string | undefined;
		let manifest: PluginManifest | undefined;
		try {
			const parsed = parsePluginPackage(await Bun.file(pluginPkgPath).json(), pluginPkgPath);
			if (typeof parsed.version === "string") version = parsed.version;
			manifest = parsed.manifest;
			if (manifest && version !== undefined) {
				manifest.version = version;
			}
		} catch (err) {
			// Lockfile entry without a corresponding node_modules tree means the
			// link was deleted out from under us; skip silently.
			if (isEnoent(err)) continue;
			// One unreadable or malformed plugin does not invalidate its siblings, so skip
			// just this one — loudly, because unlike a deleted link it is a
			// plugin the user still expects to load.
			if (perPluginErrors) {
				const msg = err instanceof Error ? err.message : String(err);
				perPluginErrors.push(`plugin "${name}": ${msg}`);
				continue;
			}
			if (isUnreadableRoot(err) && !strictErrors) {
				logger.warn("plugins: skipping unreadable plugin", { name, root, path: pluginPkgPath });
				continue;
			}
			throw err;
		}
		if (!manifest) {
			// Not an omp plugin, skip
			continue;
		}
		const runtimeState = runtimeConfig.plugins[name];

		// Check if disabled globally
		if (runtimeState && !runtimeState.enabled) {
			continue;
		}

		// Check if disabled in project
		if (projectOverrides.disabled?.includes(name)) {
			continue;
		}

		// Resolve enabled features (project overrides take precedence)
		const enabledFeatures = projectOverrides.features?.[name] ?? runtimeState?.enabledFeatures ?? null;
		plugins.push({
			name,
			version: version ?? "0.0.0",
			path: path.join(nodeModulesPath, name),
			scope,
			manifest,
			enabledFeatures,
			enabled: true,
		});
	}

	return plugins;
}

/**
 * Get list of enabled plugins with their resolved configurations.
 *
 * Enumerates two plugin roots in order: the user root
 * (`getPluginsDir(home)`) and, when a project anchor (`.omp/` or `.git/`)
 * exists at or above `cwd`, the project root
 * (`<projectAnchor>/.omp/plugins`). Each root contributes the union of its
 * `package.json#dependencies` and `omp-plugins.lock.json#plugins`. Project
 * entries shadow user entries with the same package name, matching the
 * shadow semantics of `MarketplaceManager.listInstalledPlugins`.
 *
 * The optional `home` parameter pins the user plugins root for callers that
 * need to enumerate plugins relative to a non-default home (tests with a
 * tempdir, discovery loaders threaded with `LoadContext.home`).
 */
export async function getEnabledPlugins(cwd: string, opts: { home?: string } = {}): Promise<ScopedInstalledPlugin[]> {
	const { home } = opts;
	const cacheKey = enabledPluginsCacheKey(cwd, home);
	const cached = enabledPluginsCache.get(cacheKey);
	if (cached) return cached;

	const loadPromise = loadEnabledPlugins(cwd, home);
	enabledPluginsCache.set(cacheKey, loadPromise);
	try {
		return await loadPromise;
	} catch (err) {
		if (enabledPluginsCache.get(cacheKey) === loadPromise) {
			enabledPluginsCache.delete(cacheKey);
		}
		throw err;
	}
}

async function resolveDistinctProjectPluginRoot(cwd: string, userRoot: string): Promise<string | undefined> {
	const projectRegistryPath = await resolveActiveProjectRegistryPath(cwd);
	if (!projectRegistryPath) return undefined;
	const projectRoot = path.dirname(projectRegistryPath);
	return normalizePathForComparison(projectRoot) !== normalizePathForComparison(userRoot) ? projectRoot : undefined;
}

interface ScopedPluginsDiscovery {
	userRoot: string;
	runtimeConfig: PluginRuntimeConfig;
	projectOverrides: ProjectPluginOverrides;
	userPlugins: ScopedInstalledPlugin[];
	projectPlugins: ScopedInstalledPlugin[];
	operatorError?: string;
	projectError?: string;
}

const errorMessage = (err: unknown): string => (err instanceof Error ? err.message : String(err));
const appendError = (existing: string | undefined, msg: string): string => (existing ? `${existing}; ${msg}` : msg);

/**
 * Enumerate user (operator) and distinct project plugin roots independently.
 * In non-strict mode (`loadEnabledPlugins`), errors propagate or degrade per existing loader rules;
 * in strict mode (`discoverPluginPolicies`), user and project failures are isolated into
 * `operatorError` and `projectError` so a broken project tree never suppresses operator plugins.
 */
async function discoverScopedPlugins(
	cwd: string,
	opts: { home?: string; strictErrors?: boolean } = {},
): Promise<ScopedPluginsDiscovery> {
	const strictErrors = opts.strictErrors ?? false;
	const userRoot = getPluginsDir(opts.home);
	let runtimeConfig = normalizePluginRuntimeConfig({});
	let projectOverrides: ProjectPluginOverrides = {};
	let userPlugins: ScopedInstalledPlugin[] = [];
	let projectPlugins: ScopedInstalledPlugin[] = [];
	let operatorError: string | undefined;
	let projectError: string | undefined;

	const runScoped = async (onError: (msg: string) => void, label: string, fn: () => Promise<void>): Promise<void> => {
		try {
			await fn();
		} catch (err) {
			if (!strictErrors) throw err;
			const msg = errorMessage(err);
			onError(msg);
			logger.warn(`permissions: failed to ${label}`, { cwd, err: msg });
		}
	};

	await runScoped(
		msg => {
			projectError = appendError(projectError, msg);
		},
		"load project plugin overrides",
		async () => {
			projectOverrides = await loadProjectOverrides(cwd, strictErrors);
		},
	);

	await runScoped(
		msg => {
			operatorError = appendError(operatorError, msg);
		},
		"discover user plugin policies",
		async () => {
			if (strictErrors) runtimeConfig = await loadRuntimeConfig(opts.home);
			const userPluginErrors = strictErrors ? [] : undefined;
			userPlugins = await collectPluginsAtRoot(userRoot, {}, "user", {
				strictErrors,
				perPluginErrors: userPluginErrors,
			});
			for (const msg of userPluginErrors ?? []) operatorError = appendError(operatorError, msg);
		},
	);

	await runScoped(
		msg => {
			projectError = appendError(projectError, msg);
		},
		"discover project plugin policies",
		async () => {
			const projectRoot = await resolveDistinctProjectPluginRoot(cwd, userRoot);
			if (!projectRoot) return;
			const projPluginErrors = strictErrors ? [] : undefined;
			projectPlugins = await collectPluginsAtRoot(projectRoot, projectOverrides, "project", {
				strictErrors,
				perPluginErrors: projPluginErrors,
			});
			for (const msg of projPluginErrors ?? []) projectError = appendError(projectError, msg);
		},
	);

	return { userRoot, runtimeConfig, projectOverrides, userPlugins, projectPlugins, operatorError, projectError };
}

async function loadEnabledPlugins(cwd: string, home?: string): Promise<ScopedInstalledPlugin[]> {
	const { userPlugins, projectPlugins, projectOverrides } = await discoverScopedPlugins(cwd, { home });
	const disabled = new Set(projectOverrides.disabled ?? []);
	const filteredUser = userPlugins
		.filter(plugin => !disabled.has(plugin.name))
		.map(plugin => {
			const featureOverride = projectOverrides.features?.[plugin.name];
			return featureOverride !== undefined ? { ...plugin, enabledFeatures: featureOverride } : plugin;
		});

	if (projectPlugins.length === 0) return filteredUser;
	if (filteredUser.length === 0) return projectPlugins;

	// Project entries shadow user entries with the same package name.
	const merged = new Map<string, ScopedInstalledPlugin>();
	for (const plugin of filteredUser) merged.set(plugin.name, plugin);
	for (const plugin of projectPlugins) merged.set(plugin.name, plugin);
	return Array.from(merged.values());
}

/**
 * Enabled plugins of the user root from operator inputs alone: the user lockfile's
 * enable state and features, never project `disabled`/`features` overrides or
 * same-name project installs. Operator-provenance extension discovery uses it so a
 * repository cannot hide a user plugin's policy factories.
 */
export async function getOperatorPlugins(opts: { home?: string } = {}): Promise<ScopedInstalledPlugin[]> {
	return collectPluginsAtRoot(getPluginsDir(opts.home), {}, "user");
}

// =============================================================================
// Path Resolution
// =============================================================================

const MANIFEST_ENTRY_MODULE_EXTENSIONS = [".ts", ".js", ".mjs", ".cjs"];
const MANIFEST_ENTRY_INDEX_NAMES = MANIFEST_ENTRY_MODULE_EXTENSIONS.map(ext => `index${ext}`);

/** `.d.ts` / `.d.mts` / `.d.cts` TypeScript declaration files — never loadable as modules. */
const DECLARATION_FILE_RE = /\.d\.[mc]?ts$/;

/** A loadable module file: a .ts/.js/.mjs/.cjs that is not a declaration file. */
function isModuleFile(name: string): boolean {
	return MANIFEST_ENTRY_MODULE_EXTENSIONS.includes(path.extname(name)) && !DECLARATION_FILE_RE.test(name);
}

const PLUGIN_EXTENSION_DIRECTORY_OPTIONS = {
	indexNames: MANIFEST_ENTRY_INDEX_NAMES,
	isScanFile: isModuleFile,
	sortChildren: true,
};

/**
 * Resolve a plugin manifest entry to the loadable module files it names:
 * - a file entry → that file
 * - a directory:
 *   - when `expandDirectory` (the `extensions` key), resolved by
 *     {@link resolveExtensionDirectory} — its own package.json `omp`/`pi`
 *     `extensions`, then a direct index, then a one-level scan of
 *     sub-extensions — matching the pi `extensions/<name>/index.ts` convention
 *     and OMP's configured-directory (`-e`) extension loader
 *   - otherwise (tools/hooks/commands) only a direct index.{ts,js,mjs,cjs}.
 *     The sub-extension scan and the `omp`/`pi` `extensions` manifest are
 *     extensions-specific and must not hijack a non-extension directory entry
 *     (e.g. a `tools: "."` entry must still resolve `./index.ts`).
 *
 * Returns an empty array when nothing loadable exists at `joined`, letting
 * callers flag a missing entry instead of silently dropping it.
 */
function resolveManifestEntryFiles(joined: string, expandDirectory: boolean): string[] {
	let stats: fs.Stats;
	try {
		stats = fs.statSync(joined);
	} catch {
		return [];
	}
	if (!stats.isDirectory()) {
		return [joined];
	}
	if (expandDirectory) {
		return resolveExtensionDirectory(joined, PLUGIN_EXTENSION_DIRECTORY_OPTIONS).files;
	}
	const index = findExtensionDirectoryIndex(joined, MANIFEST_ENTRY_INDEX_NAMES);
	return index ? [index] : [];
}

/**
 * Generic path resolver for plugin manifest entries (tools, hooks, commands, extensions).
 * Handles both single-string and string[] base entries, plus feature-specific entries.
 */
function resolvePluginPaths(plugin: InstalledPlugin, key: "tools" | "hooks" | "commands" | "extensions"): string[] {
	const resolved: string[] = [];
	for (const entry of resolvePluginManifestEntries(plugin, key)) {
		if (entry.resolvedPath) {
			resolved.push(entry.resolvedPath);
		}
	}
	return resolved;
}

/**
 * Declared manifest entries paired with their resolved file path. Returns one
 * record per declared entry — base entries first, then enabled-feature entries
 * — so callers (e.g. install-time validation) can detect manifest entries that
 * point at missing files instead of silently skipping them like
 * {@link resolvePluginPaths} does.
 */
export function resolvePluginManifestEntries(
	plugin: InstalledPlugin,
	key: "tools" | "hooks" | "commands" | "extensions",
): Array<{ entry: string; resolvedPath: string | null }> {
	const declared: Array<{ entry: string; resolvedPath: string | null }> = [];
	const manifest = plugin.manifest;

	const expandDirectory = key === "extensions";
	// Manifest JSON is untrusted: an entry can be an object, number, or null
	// despite the `string` type. Report it as unresolved instead of letting
	// `path.join` throw and abort loading every extension.
	const resolveEntry = (entry: unknown): Array<{ entry: string; resolvedPath: string | null }> => {
		if (typeof entry !== "string") {
			logger.warn("plugins: ignoring non-string manifest entry", { plugin: plugin.name, key, entry });
			return [{ entry: JSON.stringify(entry), resolvedPath: null }];
		}
		const files = resolveManifestEntryFiles(path.join(plugin.path, entry), expandDirectory);
		return files.length > 0 ? files.map(resolvedPath => ({ entry, resolvedPath })) : [{ entry, resolvedPath: null }];
	};

	const base = manifest[key];
	if (base) {
		const entries = Array.isArray(base) ? base : [base];
		for (const entry of entries) {
			declared.push(...resolveEntry(entry));
		}
	}

	for (const feat of activePluginFeatures(manifest, plugin.enabledFeatures)) {
		const featEntries = feat[key];
		if (!featEntries) continue;
		for (const entry of featEntries) {
			declared.push(...resolveEntry(entry));
		}
	}
	return declared;
}

export function resolvePluginToolPaths(plugin: InstalledPlugin): string[] {
	return resolvePluginPaths(plugin, "tools");
}

export function resolvePluginHookPaths(plugin: InstalledPlugin): string[] {
	return resolvePluginPaths(plugin, "hooks");
}

export function resolvePluginCommandPaths(plugin: InstalledPlugin): string[] {
	return resolvePluginPaths(plugin, "commands");
}

export function resolvePluginExtensionPaths(plugin: InstalledPlugin): string[] {
	return resolvePluginPaths(plugin, "extensions");
}

// =============================================================================
// Aggregated Discovery
// =============================================================================

/**
 * Get all tool paths from all enabled plugins.
 */
export async function getAllPluginToolPaths(cwd: string): Promise<string[]> {
	const plugins = await getEnabledPlugins(cwd);
	const paths: string[] = [];

	for (const plugin of plugins) {
		paths.push(...resolvePluginToolPaths(plugin));
	}

	return paths;
}

/**
 * Get all hook paths from all enabled plugins.
 */
export async function getAllPluginHookPaths(cwd: string): Promise<string[]> {
	const plugins = await getEnabledPlugins(cwd);
	const paths: string[] = [];

	for (const plugin of plugins) {
		paths.push(...resolvePluginHookPaths(plugin));
	}

	return paths;
}

/**
 * Get all command paths from all enabled plugins.
 */
export async function getAllPluginCommandPaths(cwd: string): Promise<string[]> {
	const plugins = await getEnabledPlugins(cwd);
	const paths: string[] = [];

	for (const plugin of plugins) {
		paths.push(...resolvePluginCommandPaths(plugin));
	}

	return paths;
}

function activePluginFeatures(manifest: PluginManifest, enabledFeatures: string[] | null): PluginFeature[] {
	if (!manifest.features) return [];
	if (enabledFeatures === null) return Object.values(manifest.features).filter(feat => Boolean(feat?.default));
	const enabledSet = new Set(enabledFeatures);
	return Object.entries(manifest.features)
		.filter(([name]) => enabledSet.has(name))
		.map(([, feat]) => feat);
}

/**
 * Return declared policy file/directory paths for an enabled plugin without dropping
 * missing or unreadable entries — Rust's fallible `collect_rego_paths` validates,
 * recursively walks directories with depth/size/cycle limits, and fails closed on missing entries.
 */
export function resolvePluginPolicyPaths(plugin: InstalledPlugin): string[] {
	const sources: unknown[] = [
		plugin.manifest.permissions?.policies,
		...activePluginFeatures(plugin.manifest, plugin.enabledFeatures).map(feat => feat.permissions?.policies),
	];
	const raw = sources.flatMap(entry => (entry == null ? [] : Array.isArray(entry) ? entry : [entry]));
	const pluginRoot = path.resolve(plugin.path);
	const canonicalPluginRoot = (() => {
		try {
			return fs.realpathSync(pluginRoot);
		} catch {
			return pluginRoot;
		}
	})();
	const out: string[] = [];
	for (const entry of raw) {
		if (typeof entry !== "string" || entry.trim().length === 0) continue;
		if (path.isAbsolute(entry)) {
			throw new Error(`Plugin "${plugin.name}" policy path must be relative to plugin root: ${entry}`);
		}
		const resolved = path.resolve(pluginRoot, entry);
		if (!isWithin(pluginRoot, resolved)) {
			throw new Error(`Plugin "${plugin.name}" policy path escapes plugin root: ${entry}`);
		}
		try {
			if (!isWithin(canonicalPluginRoot, fs.realpathSync(resolved))) {
				throw new Error(`Plugin "${plugin.name}" policy path resolves via symlink outside plugin root: ${entry}`);
			}
		} catch (err) {
			if (!isEnoent(err)) throw err;
		}
		out.push(resolved);
	}
	return out;
}

export interface ScopedPluginPolicies {
	pluginName: string;
	scope: "user" | "project";
	pluginRoot?: string;
	paths: string[];
	authoritySettings: Record<string, unknown>;
	configSettings: Record<string, unknown>;
}

function stripSecretSettings(
	manifest: InstalledPlugin["manifest"],
	raw: Record<string, unknown>,
	extraSecretKeys?: ReadonlySet<string>,
): Record<string, unknown> {
	const schema = manifest.settings ?? {};
	const out: Record<string, unknown> = {};
	for (const [k, v] of Object.entries(raw)) {
		if (schema[k]?.secret || extraSecretKeys?.has(k)) continue;
		out[k] = v;
	}
	return out;
}

function secretSettingKeys(manifest: InstalledPlugin["manifest"]): Set<string> {
	const keys = new Set<string>();
	for (const [k, def] of Object.entries(manifest.settings ?? {})) {
		if (def?.secret) keys.add(k);
	}
	return keys;
}

function pathMayExistSync(filePath: string): boolean {
	try {
		fs.lstatSync(filePath);
		return true;
	} catch (err) {
		return !isEnoent(err);
	}
}

function rootHasManifestSync(root: string): boolean {
	return pathMayExistSync(path.join(root, "package.json")) || pathMayExistSync(path.join(root, "omp-plugins.lock.json"));
}

/**
 * Fast synchronous probe: `false` only when neither the user root nor any candidate project plugin
 * root (including legacy `PI_CONFIG_DIR` roots) has a manifest, lockfile, or `plugin-overrides.json`.
 * `true` means plugin discovery may find policies or errors, so callers must run async discovery.
 */
export function hasAnyPluginTreeSync(cwd: string | undefined, home?: string): boolean {
	if (cwd && getConfigDirPaths("plugin-overrides.json", { user: false, cwd }).some(pathMayExistSync)) return true;
	if (rootHasManifestSync(getPluginsDir(home))) return true;
	if (!cwd) return false;
	return projectPluginRootCandidates(cwd, home).some(rootHasManifestSync);
}

async function readUserPluginManifest(userRoot: string, pluginName: string): Promise<PluginManifest | undefined> {
	const pkgPath = path.join(userRoot, "node_modules", pluginName, "package.json");
	try {
		const { version, manifest } = parsePluginPackage(await Bun.file(pkgPath).json(), pkgPath);
		if (!manifest) return undefined;
		return { ...manifest, version: typeof version === "string" ? version : "0.0.0" };
	} catch {
		return undefined;
	}
}

export interface PluginPolicyDiscoveryResult {
	policies: ScopedPluginPolicies[];
	operatorError?: string;
	projectError?: string;
}

/**
 * Enumerate policy-bearing plugins with strict operator/project trust and error isolation:
 * - User-root and project-root discovery fail independently so a malformed project plugin tree
 *   can never suppress operator plugins or downgrade operator denies.
 * - Operator (`user`) plugins are enumerated solely from the user root with NO project
 *   `disabled`/feature overrides and CANNOT be shadowed by same-name project installations.
 * - Global lockfile settings are ONLY exposed when scrubbed against the owning user manifest
 *   (read even if the user plugin is disabled); an untrusted project manifest can never authorize
 *   release of global settings.
 */
/**
 * Return a fresh cached plugin policy discovery result synchronously, or `{ policies: [] }`
 * when no plugin manifests/overrides exist on disk. Returns `undefined` when async discovery
 * is required (cold or invalidated cache with a plugin tree present).
 */
export function getCachedPluginPolicies(
	cwd: string,
	opts: { home?: string } = {},
): PluginPolicyDiscoveryResult | undefined {
	const key = enabledPluginsCacheKey(cwd, opts.home);
	const cached = pluginPoliciesCache.get(key);
	if (cached) {
		if (!cached.transient && cached.fingerprint && isPluginDiscoveryFingerprintFresh(cached.fingerprint)) {
			return cached.result;
		}
		pluginPoliciesCache.delete(key);
	}
	if (!hasAnyPluginTreeSync(cwd, opts.home)) return { policies: [] };
	return undefined;
}

export async function discoverPluginPolicies(
	cwd: string,
	opts: { home?: string } = {},
): Promise<PluginPolicyDiscoveryResult> {
	const key = enabledPluginsCacheKey(cwd, opts.home);
	const cached = pluginPoliciesCache.get(key);
	if (cached && !cached.transient && cached.fingerprint && isPluginDiscoveryFingerprintFresh(cached.fingerprint)) {
		return cached.result;
	}

	const maxAttempts = 3;
	for (let attempt = 0; attempt < maxAttempts; attempt++) {
		const epoch = pluginPoliciesEpoch;
		const fingerprint = capturePluginDiscoveryFingerprint(cwd, opts.home);
		const {
			userRoot,
			runtimeConfig,
			projectOverrides,
			userPlugins,
			projectPlugins,
			operatorError: initialOperatorError,
			projectError: initialProjectError,
		} = await discoverScopedPlugins(cwd, { home: opts.home, strictErrors: true });

		const policies: ScopedPluginPolicies[] = [];
		let operatorError = initialOperatorError;
		let projectError = initialProjectError;
		const projectPluginSettings = (pluginName: string): Record<string, unknown> => {
			const raw = isRecord(projectOverrides.settings) ? projectOverrides.settings[pluginName] : undefined;
			return isRecord(raw) ? raw : {};
		};
		const userByName = new Map(userPlugins.map(p => [p.name, p]));

		const materialize = async (
			plugin: ScopedInstalledPlugin,
			scope: "user" | "project",
			recordError: (msg: string) => void,
		): Promise<void> => {
			try {
				const paths = resolvePluginPolicyPaths(plugin);
				if (paths.length === 0) return;
				const globalRaw = runtimeConfig.settings[plugin.name] || {};
				const projRaw = projectPluginSettings(plugin.name);
				let authoritySettings: Record<string, unknown>;
				let configSettings: Record<string, unknown>;
				if (scope === "user") {
					authoritySettings = stripSecretSettings(plugin.manifest, globalRaw);
					configSettings = { ...authoritySettings, ...stripSecretSettings(plugin.manifest, projRaw) };
				} else {
					const userManifest =
						userByName.get(plugin.name)?.manifest ?? (await readUserPluginManifest(userRoot, plugin.name));
					const userSecrets = userManifest ? secretSettingKeys(userManifest) : undefined;
					// Never scrub retained global lockfile settings against an untrusted project manifest.
					const safeGlobal = userManifest ? stripSecretSettings(userManifest, globalRaw) : {};
					const safeProject = stripSecretSettings(plugin.manifest, projRaw, userSecrets);
					authoritySettings = {};
					configSettings = { ...safeGlobal, ...safeProject };
				}
				policies.push({
					pluginName: plugin.name,
					scope,
					pluginRoot: path.resolve(plugin.path),
					paths,
					authoritySettings,
					configSettings,
				});
			} catch (err) {
				const msg = errorMessage(err);
				recordError(msg);
				logger.warn(`permissions: failed to materialize ${scope} plugin policy`, { plugin: plugin.name, err: msg });
			}
		};

		for (const plugin of userPlugins) {
			await materialize(plugin, "user", msg => {
				operatorError = appendError(operatorError, msg);
			});
		}
		for (const plugin of projectPlugins) {
			await materialize(plugin, "project", msg => {
				projectError = appendError(projectError, msg);
			});
		}

		const result: PluginPolicyDiscoveryResult = {
			policies,
			...(operatorError ? { operatorError } : {}),
			...(projectError ? { projectError } : {}),
		};
		if (epoch === pluginPoliciesEpoch) {
			if (!isPluginDiscoveryFingerprintFresh(fingerprint)) continue;
			pluginPoliciesCache.set(key, { result, fingerprint });
			return result;
		}
		const populated = pluginPoliciesCache.get(key);
		if (
			populated &&
			!populated.transient &&
			populated.fingerprint &&
			isPluginDiscoveryFingerprintFresh(populated.fingerprint)
		) {
			return populated.result;
		}
	}

	const fallback: PluginPolicyDiscoveryResult = {
		policies: [],
		operatorError: "Plugin policy discovery raced with concurrent plugin changes",
	};
	pluginPoliciesCache.set(key, { result: fallback, transient: true });
	return fallback;
}

/**
 * Get plugin settings for use in tool/hook contexts.
 * Merges global settings with project overrides.
 */
export async function getPluginSettings(pluginName: string, cwd: string): Promise<Record<string, unknown>> {
	const runtimeConfig = await loadRuntimeConfig();
	const projectOverrides = await loadProjectOverrides(cwd);

	const global = runtimeConfig.settings[pluginName] || {};
	const project = projectOverrides.settings?.[pluginName] || {};

	return { ...global, ...project };
}
