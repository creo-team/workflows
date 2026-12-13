/**
 * Pure helpers for the OSV scan: read a lockfile, judge records, apply the
 * ignore file. No network and no file access, so every rule is unit tested.
 */

export const Severity = Object.freeze({ LOW: 'LOW', MODERATE: 'MODERATE', HIGH: 'HIGH', CRITICAL: 'CRITICAL' })

const SEVERITY_RANK = Object.freeze({ LOW: 1, MODERATE: 2, HIGH: 3, CRITICAL: 4 })

/** OpenSSF malicious-package reports carry this id prefix; any match is critical. */
export const MALICIOUS_ID_PREFIX = 'MAL-'

/** The longest an ignore may run before it must be re-decided (owner standard: 90 days). */
export const MAX_IGNORE_DAYS = 90

const NODE_MODULES = 'node_modules/'
/** The only keys an ignore entry may carry: a misspelled `package` must not widen it to every package. */
const IGNORE_KEYS = new Set(['id', 'package', 'reason', 'expires'])
const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/

/**
 * Every installed registry package in an npm v2/v3 lockfile, once per name and version.
 * Workspace links and the root entry are skipped: they are our own code.
 *
 * @param lockfile - The parsed `package-lock.json`.
 * @param includeDev - false leaves out packages only dev installs pull in.
 */
export function listLockfilePackages(lockfile, includeDev) {
	const packages = lockfile?.packages
	if (!packages || typeof packages !== 'object') {
		throw new Error('Lockfile has no "packages" map: npm lockfileVersion 2 or 3 is required')
	}
	const seen = new Map()
	for (const [path, entry] of Object.entries(packages)) {
		const name = getPackageName(path, entry)
		if (!name || entry.link || !entry.version) continue
		if (!includeDev && entry.dev) continue
		seen.set(`${name}@${entry.version}`, { name, version: entry.version })
	}
	return [...seen.values()].sort((a, b) => `${a.name}@${a.version}`.localeCompare(`${b.name}@${b.version}`))
}

function getPackageName(path, entry) {
	const index = path.lastIndexOf(NODE_MODULES)
	if (index === -1) return undefined
	return entry.name ?? path.slice(index + NODE_MODULES.length)
}

/** Splits a list into chunks of at most `size`. */
export function chunk(items, size) {
	const chunks = []
	for (let index = 0; index < items.length; index += size) chunks.push(items.slice(index, index + size))
	return chunks
}

/**
 * The severity a record should be judged by: a malicious report is critical, then the
 * GitHub Advisory Database's own label, then MODERATE when the record names none.
 */
export function getSeverity(record) {
	if (record.id.startsWith(MALICIOUS_ID_PREFIX)) return Severity.CRITICAL
	const label = String(record.database_specific?.severity ?? '').toUpperCase()
	if (label in SEVERITY_RANK) return label
	return Severity.MODERATE
}

/** True when `severity` is at or above `threshold`. */
export function isAtLeast(severity, threshold) {
	return SEVERITY_RANK[severity] >= SEVERITY_RANK[threshold]
}

/** The versions that fix `name`, read from the record's npm ranges. */
export function getFixedVersions(record, name) {
	const fixed = new Set()
	for (const affected of record.affected ?? []) {
		if (affected.package?.ecosystem !== 'npm' || affected.package?.name !== name) continue
		for (const range of affected.ranges ?? []) {
			for (const event of range.events ?? []) {
				if (event.fixed) fixed.add(event.fixed)
			}
		}
	}
	return [...fixed]
}

/**
 * Validates the ignore file and splits it into entries still in force and ones that
 * lapsed. An entry needs an id, a reason, and an expiry no more than 90 days out,
 * and may carry nothing else.
 *
 * @param today - The scan's date, so tests and runs agree on "now". Expiry is
 *   compared by whole UTC days: an entry may run through the end of day 90.
 */
export function readIgnores(entries, today) {
	if (!Array.isArray(entries)) throw new Error('Ignore file must be a JSON array')
	const active = []
	const expired = []
	const latest = Date.UTC(today.getUTCFullYear(), today.getUTCMonth(), today.getUTCDate() + MAX_IGNORE_DAYS, 23, 59, 59)
	for (const entry of entries) {
		if (!entry?.id || typeof entry.reason !== 'string' || !entry.reason.trim() || !entry.expires) {
			throw new Error(`Ignore entry needs id, reason and expires: ${JSON.stringify(entry)}`)
		}
		const unknown = Object.keys(entry).filter((key) => !IGNORE_KEYS.has(key))
		if (unknown.length) throw new Error(`Ignore entry ${entry.id} has unknown keys: ${unknown.join(', ')}`)
		const expires = readExpiry(entry.expires)
		if (expires === undefined) throw new Error(`Ignore entry ${entry.id} has an unreadable expires date`)
		if (expires > latest) throw new Error(`Ignore entry ${entry.id} expires more than ${MAX_IGNORE_DAYS} days out`)
		if (expires < today.getTime()) expired.push(entry)
		else active.push(entry)
	}
	return { active, expired }
}

/** The end of the UTC day `YYYY-MM-DD` names, or undefined for anything else (a date like 02-30 included). */
function readExpiry(value) {
	if (typeof value !== 'string' || !ISO_DATE.test(value)) return undefined
	const endOfDay = Date.parse(`${value}T23:59:59Z`)
	if (Number.isNaN(endOfDay) || new Date(endOfDay).toISOString().slice(0, 10) !== value) return undefined
	return endOfDay
}

/** True when an active ignore covers this id for this package (or every package). */
export function isIgnored(ignores, id, name) {
	return ignores.some((entry) => entry.id === id && (!entry.package || entry.package === name))
}

/**
 * Turns query results and fetched records into findings, worst first.
 *
 * @param packages - The queried packages, in the order the batch answered.
 * @param results - `results` from querybatch, merged across pages.
 * @param records - Full records by id; a withdrawn record is dropped.
 */
export function buildFindings({ packages, results, records, ignores, threshold }) {
	const findings = []
	results.forEach((result, index) => {
		const pkg = packages[index]
		for (const { id } of result?.vulns ?? []) {
			const record = records.get(id)
			if (!record || record.withdrawn) continue
			const severity = getSeverity(record)
			findings.push({
				...pkg,
				id,
				severity,
				summary: record.summary ?? '',
				fixed: getFixedVersions(record, pkg.name),
				ignored: isIgnored(ignores, id, pkg.name),
				failing: !isIgnored(ignores, id, pkg.name) && isAtLeast(severity, threshold),
			})
		}
	})
	return findings.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.name.localeCompare(b.name))
}

/** A Markdown report for the run summary. */
export function formatReport({ findings, expired, scanned, threshold }) {
	const failing = findings.filter((finding) => finding.failing)
	const lines = [
		`## OSV scan: ${failing.length ? `${failing.length} to fix` : 'clear'}`,
		'',
		`${scanned} packages scanned; failing at ${threshold} and above, and on any malicious package.`,
		'',
	]
	if (findings.length) {
		lines.push('| Package | Version | Advisory | Severity | Fixed in | Status |', '|---|---|---|---|---|---|')
		for (const finding of findings) {
			const status = finding.ignored ? 'ignored' : finding.failing ? 'FAIL' : 'below threshold'
			const link = `[${finding.id}](https://osv.dev/vulnerability/${finding.id})`
			lines.push(`| ${finding.name} | ${finding.version} | ${link} | ${finding.severity} | ${finding.fixed.join(', ') || 'none'} | ${status} |`)
		}
		lines.push('')
	}
	for (const entry of expired) lines.push(`- Ignore for ${entry.id} expired on ${entry.expires}: decide again or fix.`)
	return lines.join('\n')
}
