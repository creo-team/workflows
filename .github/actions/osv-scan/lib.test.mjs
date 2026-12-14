import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
	buildFindings,
	checkFloors,
	compareVersions,
	FLOOR_ID_PREFIX,
	chunk,
	formatReport,
	getFixedVersions,
	getSeverity,
	listLockfilePackages,
	readFloors,
	readIgnores,
	Severity,
} from './lib.mjs'

const LOCKFILE = {
	lockfileVersion: 3,
	packages: {
		'': { name: 'app', version: '1.0.0' },
		nextjs: { name: 'web', version: '0.1.0' },
		'node_modules/web': { resolved: 'nextjs', link: true },
		'node_modules/next': { version: '15.0.0' },
		'node_modules/vitest': { version: '4.0.0', dev: true },
		'node_modules/a/node_modules/next': { version: '15.0.0' },
		'node_modules/@scope/pkg': { version: '2.1.0' },
		'node_modules/alias': { name: 'real-name', version: '1.2.3' },
	},
}

test('lists registry packages once, skipping the root, workspaces and links', () => {
	assert.deepEqual(listLockfilePackages(LOCKFILE, true), [
		{ name: '@scope/pkg', version: '2.1.0' },
		{ name: 'next', version: '15.0.0' },
		{ name: 'real-name', version: '1.2.3' },
		{ name: 'vitest', version: '4.0.0' },
	])
})

test('leaves dev-only packages out when asked', () => {
	assert.ok(!listLockfilePackages(LOCKFILE, false).some((pkg) => pkg.name === 'vitest'))
})

test('refuses a lockfile without a packages map', () => {
	assert.throws(() => listLockfilePackages({ lockfileVersion: 1, dependencies: {} }, true), /lockfileVersion 2 or 3/)
})

test('chunks without losing or repeating items', () => {
	assert.deepEqual(chunk([1, 2, 3, 4, 5], 2), [[1, 2], [3, 4], [5]])
	assert.deepEqual(chunk([], 3), [])
})

test('a malicious report is critical whatever it says', () => {
	assert.equal(getSeverity({ id: 'MAL-2026-1', database_specific: { severity: 'LOW' } }), Severity.CRITICAL)
	assert.equal(getSeverity({ id: 'GHSA-x', database_specific: { severity: 'high' } }), Severity.HIGH)
	assert.equal(getSeverity({ id: 'GHSA-y' }), Severity.MODERATE)
})

test('reads fixed versions only for the matching npm package', () => {
	const record = {
		affected: [
			{ package: { ecosystem: 'npm', name: 'next' }, ranges: [{ events: [{ introduced: '0' }, { fixed: '15.0.5' }] }] },
			{ package: { ecosystem: 'PyPI', name: 'next' }, ranges: [{ events: [{ fixed: '9.9.9' }] }] },
		],
	}
	assert.deepEqual(getFixedVersions(record, 'next'), ['15.0.5'])
})

const TODAY = new Date('2026-12-13T12:00:00Z')

test('splits ignores into active and expired, and refuses bad ones', () => {
	const { active, expired } = readIgnores(
		[
			{ id: 'A', reason: 'dev only', expires: '2027-01-01' },
			{ id: 'B', reason: 'old', expires: '2026-12-01' },
		],
		TODAY,
	)
	assert.deepEqual(active.map((entry) => entry.id), ['A'])
	assert.deepEqual(expired.map((entry) => entry.id), ['B'])
	assert.throws(() => readIgnores([{ id: 'C', expires: '2027-01-01' }], TODAY), /reason/)
	assert.throws(() => readIgnores([{ id: 'D', reason: 'x', expires: '2027-12-01' }], TODAY), /90 days/)
	assert.throws(() => readIgnores([{ id: 'E', reason: 'x', expires: 'soon' }], TODAY), /unreadable/)
	assert.throws(() => readIgnores({}, TODAY), /array/)
})

test('an ignore may run through the end of day 90, and not a day more', () => {
	assert.deepEqual(readIgnores([{ id: 'A', reason: 'r', expires: '2027-03-13' }], TODAY).active.map((entry) => entry.id), ['A'])
	assert.throws(() => readIgnores([{ id: 'B', reason: 'r', expires: '2027-03-14' }], TODAY), /90 days/)
})

test('refuses an ignore with an unknown key, an impossible date, or a blank reason', () => {
	assert.throws(() => readIgnores([{ id: 'A', reason: 'r', expires: '2027-01-01', pakage: 'next' }], TODAY), /unknown keys: pakage/)
	assert.throws(() => readIgnores([{ id: 'B', reason: 'r', expires: '2027-02-30' }], TODAY), /unreadable/)
	assert.throws(() => readIgnores([{ id: 'C', reason: 'r', expires: '2027-1-5' }], TODAY), /unreadable/)
	assert.throws(() => readIgnores([{ id: 'D', reason: ' ', expires: '2027-01-01' }], TODAY), /reason/)
})

const PACKAGES = [
	{ name: 'next', version: '15.0.0' },
	{ name: 'tiny', version: '1.0.0' },
	{ name: 'evil', version: '0.0.1' },
]
const RESULTS = [{ vulns: [{ id: 'GHSA-high' }, { id: 'GHSA-gone' }] }, { vulns: [{ id: 'GHSA-low' }] }, { vulns: [{ id: 'MAL-1' }] }]
const RECORDS = new Map([
	['GHSA-high', { id: 'GHSA-high', database_specific: { severity: 'HIGH' } }],
	['GHSA-gone', { id: 'GHSA-gone', withdrawn: '2026-12-01T00:00:00Z', database_specific: { severity: 'CRITICAL' } }],
	['GHSA-low', { id: 'GHSA-low', database_specific: { severity: 'LOW' } }],
	['MAL-1', { id: 'MAL-1' }],
])

test('fails on high and malicious findings, drops withdrawn records, and sorts worst first', () => {
	const findings = buildFindings({ packages: PACKAGES, results: RESULTS, records: RECORDS, ignores: [], threshold: Severity.HIGH })
	assert.deepEqual(
		findings.map((finding) => [finding.id, finding.failing]),
		[
			['MAL-1', true],
			['GHSA-high', true],
			['GHSA-low', false],
		],
	)
})

test('an active ignore stops a failure only for its package', () => {
	const ignores = [{ id: 'GHSA-high', package: 'next', reason: 'r', expires: '2027-01-01' }]
	const findings = buildFindings({ packages: PACKAGES, results: RESULTS, records: RECORDS, ignores, threshold: Severity.HIGH })
	const high = findings.find((finding) => finding.id === 'GHSA-high')
	assert.equal(high.ignored, true)
	assert.equal(high.failing, false)
	const other = buildFindings({
		packages: PACKAGES,
		results: RESULTS,
		records: RECORDS,
		ignores: [{ id: 'GHSA-high', package: 'other', reason: 'r', expires: '2027-01-01' }],
		threshold: Severity.HIGH,
	})
	assert.equal(other.find((finding) => finding.id === 'GHSA-high').failing, true)
})

test('the report names counts, failures, and expired ignores', () => {
	const findings = buildFindings({ packages: PACKAGES, results: RESULTS, records: RECORDS, ignores: [], threshold: Severity.HIGH })
	const report = formatReport({ findings, expired: [{ id: 'X', expires: '2026-12-01' }], scanned: 3, threshold: Severity.HIGH })
	assert.match(report, /2 to fix/)
	assert.match(report, /\[MAL-1\]\(https:\/\/osv\.dev\/vulnerability\/MAL-1\)/)
	assert.match(report, /Ignore for X expired on 2026-12-01/)
	assert.match(formatReport({ findings: [], expired: [], scanned: 0, threshold: Severity.HIGH }), /clear/)
})

test('lists each expired ignore on its own line', () => {
	const report = formatReport({
		findings: [],
		expired: [
			{ id: 'X', expires: '2026-12-01' },
			{ id: 'Y', expires: '2026-12-02' },
		],
		scanned: 0,
		threshold: Severity.HIGH,
	})
	assert.match(report, /^- Ignore for X expired on 2026-12-01: decide again or fix\.\n- Ignore for Y expired/m)
})

test('compares versions by number, with a release above its prereleases', () => {
	assert.equal(compareVersions('1.7.16', '1.7.16'), 0)
	assert.equal(compareVersions('1.7.9', '1.7.16'), -1)
	assert.equal(compareVersions('1.10.0', '1.9.99'), 1)
	assert.equal(compareVersions('1.8.0-beta.5', '1.8.0'), -1)
	assert.equal(compareVersions('1.7.16+build.1', '1.7.16'), 0)
	assert.throws(() => compareVersions('latest', '1.0.0'), /Unreadable version/)
})

test('the shared floors file is valid and names better-auth 1.7.16', async () => {
	const { readFileSync } = await import('node:fs')
	const floors = readFloors(JSON.parse(readFileSync(new URL('./floors.json', import.meta.url), 'utf8')))
	assert.ok(floors.some((floor) => floor.package === 'better-auth' && floor.min === '1.7.16'))
	assert.throws(() => readFloors([{ package: 'x', min: '1.0.0' }]), /needs package, min and reason/)
})

test('fails a locked package below its floor, whatever its advisories say', () => {
	const floors = [{ package: 'better-auth', min: '1.7.16', reason: 'session revocation', advisory: 'https://example.test/a' }]
	const packages = [
		{ name: 'better-auth', version: '1.7.14' },
		{ name: 'better-auth', version: '1.7.16' },
		{ name: 'better-auth', version: '1.7.29' },
		{ name: 'other', version: '0.0.1' },
	]
	const findings = checkFloors({ packages, floors, ignores: [] })
	assert.equal(findings.length, 1)
	assert.equal(findings[0].version, '1.7.14')
	assert.equal(findings[0].id, `${FLOOR_ID_PREFIX}better-auth`)
	assert.equal(findings[0].failing, true)
	assert.ok(formatReport({ findings, expired: [], scanned: 4, threshold: Severity.HIGH }).includes('](https://example.test/a)'))
})

test('an active ignore entry can hold a floor finding, by its FLOOR: id', () => {
	const floors = [{ package: 'better-auth', min: '1.7.16', reason: 'session revocation' }]
	const ignores = [{ id: 'FLOOR:better-auth', reason: 'adapter blocked', expires: '2027-01-01' }]
	const [finding] = checkFloors({ packages: [{ name: 'better-auth', version: '1.7.6' }], floors, ignores })
	assert.equal(finding.ignored, true)
	assert.equal(finding.failing, false)
})
