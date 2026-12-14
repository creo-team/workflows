/**
 * Scans an npm lockfile against OSV.dev and fails on high or critical advisories,
 * on any malicious package, and on any package below a floor in floors.json.
 * Keyless and dependency-free: Node 20+ fetch only.
 *
 * Usage: node scan.mjs [--lockfile package-lock.json] [--ignore .osv-ignore.json]
 *                      [--threshold HIGH] [--include-dev]
 */
import { appendFileSync, existsSync, readFileSync } from 'node:fs'
import { parseArgs } from 'node:util'
import { fileURLToPath } from 'node:url'
import {
	buildFindings,
	checkFloors,
	chunk,
	formatReport,
	listLockfilePackages,
	readFloors,
	readIgnores,
	Severity,
} from './lib.mjs'

/** Overridable only so the scan's own test can point it at a local fake. */
const OSV_API = process.env.OSV_API_URL ?? 'https://api.osv.dev/v1'
/** OSV documents no batch maximum (2026-12); 500 keeps each request small. */
const BATCH_SIZE = 500
const RECORD_CONCURRENCY = 8
const REQUEST_TIMEOUT_MS = 30_000
const RETRIES = 3
const RETRY_BASE_MS = 1_000
/** One floors file for every repository, beside this script, so raising a floor is one change. */
const FLOORS_PATH = fileURLToPath(new URL('./floors.json', import.meta.url))

await main()

async function main() {
	const options = readOptions()
	const lockfile = JSON.parse(readFileSync(options.lockfile, 'utf8'))
	const packages = listLockfilePackages(lockfile, options.includeDev)
	const { active, expired } = readIgnoreFile(options.ignore)
	const results = await queryAll(packages)
	const records = await getRecords(results)
	const floors = readFloors(JSON.parse(readFileSync(FLOORS_PATH, 'utf8')))
	const findings = [
		...checkFloors({ packages, floors, ignores: active }),
		...buildFindings({ packages, results, records, ignores: active, threshold: options.threshold }),
	]
	const report = formatReport({ findings, expired, scanned: packages.length, threshold: options.threshold })
	writeReport(report)
	if (findings.some((finding) => finding.failing)) process.exitCode = 1
}

function readOptions() {
	const { values } = parseArgs({
		options: {
			lockfile: { type: 'string', default: 'package-lock.json' },
			ignore: { type: 'string', default: '.osv-ignore.json' },
			threshold: { type: 'string', default: Severity.HIGH },
			'include-dev': { type: 'boolean', default: false },
		},
	})
	const threshold = values.threshold.toUpperCase()
	if (!(threshold in Severity)) throw new Error(`--threshold must be one of ${Object.keys(Severity).join(', ')}`)
	return { lockfile: values.lockfile, ignore: values.ignore, threshold, includeDev: values['include-dev'] }
}

function readIgnoreFile(path) {
	if (!existsSync(path)) return { active: [], expired: [] }
	return readIgnores(JSON.parse(readFileSync(path, 'utf8')), new Date())
}

/** Runs querybatch over every package, following page tokens per query. */
async function queryAll(packages) {
	const results = []
	for (const batch of chunk(packages, BATCH_SIZE)) {
		const queries = batch.map(({ name, version }) => ({ package: { name, ecosystem: 'npm' }, version }))
		const answers = await queryPages(queries)
		results.push(...answers)
	}
	return results
}

async function queryPages(queries) {
	const merged = queries.map(() => ({ vulns: [] }))
	let pending = queries.map((query, index) => ({ query, index }))
	while (pending.length) {
		const body = await postJson(`${OSV_API}/querybatch`, { queries: pending.map(({ query }) => query) })
		// A short answer would leave the missing packages looking clean: fail closed instead.
		if (!Array.isArray(body?.results) || body.results.length !== pending.length) {
			throw new Error(`OSV querybatch answered ${body?.results?.length ?? 'no'} results for ${pending.length} queries`)
		}
		const next = []
		body.results.forEach((result, position) => {
			const { query, index } = pending[position]
			merged[index].vulns.push(...(result.vulns ?? []))
			if (result.next_page_token) next.push({ query: { ...query, page_token: result.next_page_token }, index })
		})
		pending = next
	}
	return merged
}

/** Fetches each distinct record once, a few at a time. */
async function getRecords(results) {
	const ids = [...new Set(results.flatMap((result) => result.vulns.map((vuln) => vuln.id)))]
	const records = new Map()
	for (const group of chunk(ids, RECORD_CONCURRENCY)) {
		const fetched = await Promise.all(group.map((id) => getJson(`${OSV_API}/vulns/${encodeURIComponent(id)}`)))
		fetched.forEach((record, index) => records.set(group[index], record))
	}
	return records
}

function postJson(url, payload) {
	return requestJson(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(payload) })
}

function getJson(url) {
	return requestJson(url, { method: 'GET' })
}

/** Retries network errors and 5xx/429 with backoff; any other 4xx is a bug and fails at once. */
async function requestJson(url, init) {
	for (let attempt = 1; ; attempt++) {
		const response = await fetch(url, { ...init, signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) }).catch((error) => {
			if (attempt >= RETRIES) throw error
			return undefined
		})
		if (response?.ok) return response.json()
		const retryable = !response || response.status === 429 || response.status >= 500
		if (!retryable || attempt >= RETRIES) throw new Error(`OSV answered ${response?.status} for ${url}`)
		await new Promise((resolve) => setTimeout(resolve, RETRY_BASE_MS * 2 ** (attempt - 1)))
	}
}

function writeReport(report) {
	console.log(report)
	const summary = process.env.GITHUB_STEP_SUMMARY
	if (summary) appendFileSync(summary, `${report}\n`)
}
