import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { mkdtempSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { promisify } from 'node:util'

const run = promisify(execFile)
const SCAN = join(import.meta.dirname, 'scan.mjs')

/** A fake OSV that pages its first answer and flakes once with a 503. */
function startFakeOsv() {
	let flaked = false
	const server = createServer((request, response) => {
		let body = ''
		request.on('data', (part) => (body += part))
		request.on('end', () => {
			if (!flaked) {
				flaked = true
				response.writeHead(503).end()
				return
			}
			response.setHeader('content-type', 'application/json')
			if (request.url === '/v1/querybatch') {
				const { queries } = JSON.parse(body)
				const results = queries.map((query) => {
					if (query.package.name !== 'next') return {}
					if (!query.page_token) return { vulns: [{ id: 'GHSA-one' }], next_page_token: 'p2' }
					return { vulns: [{ id: 'MAL-two' }] }
				})
				response.end(JSON.stringify({ results }))
				return
			}
			const id = decodeURIComponent(request.url.split('/').pop())
			response.end(JSON.stringify({ id, database_specific: { severity: 'LOW' } }))
		})
	})
	return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server)))
}

/** An ISO date `days` from now, so the fixture's ignore never lapses. */
function getDateInDays(days) {
	return new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10)
}

function writeLockfile(extra = {}) {
	const dir = mkdtempSync(join(tmpdir(), 'osv-scan-'))
	const lockfile = join(dir, 'package-lock.json')
	const packages = { '': {}, 'node_modules/next': { version: '15.0.0' }, 'node_modules/ok': { version: '1.0.0' }, ...extra }
	writeFileSync(lockfile, JSON.stringify({ lockfileVersion: 3, packages }))
	return { dir, lockfile }
}

test('follows page tokens, retries a 503, and fails on a malicious match', async () => {
	const server = await startFakeOsv()
	const { dir, lockfile } = writeLockfile()
	const env = { ...process.env, OSV_API_URL: `http://127.0.0.1:${server.address().port}/v1`, GITHUB_STEP_SUMMARY: '' }
	try {
		const failure = await run(process.execPath, [SCAN, '--lockfile', lockfile, '--ignore', join(dir, 'none.json')], { env }).catch(
			(error) => error,
		)
		assert.equal(failure.code, 1)
		assert.match(failure.stdout, /1 to fix/)
		assert.match(failure.stdout, /MAL-two/)
		assert.match(failure.stdout, /GHSA-one.*below threshold/)
	} finally {
		server.close()
	}
})

test('fails closed when OSV answers fewer results than it was asked', async () => {
	const server = createServer((request, response) => {
		request.resume()
		request.on('end', () => {
			response.setHeader('content-type', 'application/json')
			response.end(JSON.stringify({ results: [{}] }))
		})
	})
	await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
	const { dir, lockfile } = writeLockfile()
	const env = { ...process.env, OSV_API_URL: `http://127.0.0.1:${server.address().port}/v1`, GITHUB_STEP_SUMMARY: '' }
	try {
		const failure = await run(process.execPath, [SCAN, '--lockfile', lockfile, '--ignore', join(dir, 'none.json')], { env }).catch(
			(error) => error,
		)
		assert.notEqual(failure.code ?? 0, 0)
		assert.match(failure.stderr, /answered 1 results for 2 queries/)
	} finally {
		server.close()
	}
})

test('fails a package below the shared floor even when OSV reports nothing above the threshold', async () => {
	const server = await startFakeOsv()
	const { dir, lockfile } = writeLockfile({ 'node_modules/better-auth': { version: '1.7.14' } })
	writeFileSync(join(dir, 'ignore.json'), JSON.stringify([{ id: 'MAL-two', reason: 'fixture', expires: getDateInDays(30) }]))
	const env = { ...process.env, OSV_API_URL: `http://127.0.0.1:${server.address().port}/v1`, GITHUB_STEP_SUMMARY: '' }
	try {
		const failure = await run(process.execPath, [SCAN, '--lockfile', lockfile, '--ignore', join(dir, 'ignore.json')], { env }).catch(
			(error) => error,
		)
		assert.equal(failure.code, 1)
		assert.match(failure.stdout, /\| better-auth \| 1\.7\.14 \| \[FLOOR:better-auth\].*\| 1\.7\.16 \| FAIL \|/)
		assert.match(failure.stdout, /MAL-two.*ignored/)
	} finally {
		server.close()
	}
})
