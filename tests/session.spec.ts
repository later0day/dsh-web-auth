import { describe, expect, it, vi } from 'vitest'
import { credentialKey } from '@deepseek-ai/dsh-credentials'
import type { CredentialKey, CredentialProvider, CredentialRecord } from '@deepseek-ai/dsh-credentials'
import { SessionAuth } from '../src/session.ts'

const KEY = credentialKey('dsh-web-auth', 'session-secret')
const HEADERS = { host: 'isolated.test:3080' }
function fixture() {
  const records = new Map<CredentialKey, CredentialRecord>()
  const listeners = new Set<(key: CredentialKey) => void>()
  const disposers = new Set<() => void>()
  const emit = (key = KEY) => { for (const listener of listeners) listener(key) }
  const readRecord = vi.fn(async (key: CredentialKey) => records.get(key))
  const modifyRecord = vi.fn(async (key: CredentialKey, mutate: (record: CredentialRecord | undefined) => Promise<CredentialRecord | undefined>) => {
    const next = await mutate(records.get(key))
    if (next !== undefined) { records.set(key, next); emit(key) }
    return records.get(key)
  })
  const credentials = { readRecord, modifyRecord } as unknown as CredentialProvider
  const observe = (listener: (key: CredentialKey) => void, dispose: () => void) => {
    listeners.add(listener); disposers.add(dispose)
    return () => { listeners.delete(listener); disposers.delete(dispose) }
  }
  const create = () => SessionAuth.create(credentials, observe)
  const remove = () => { records.delete(KEY); emit() }
  const rotate = () => { records.set(KEY, { kind: 'grant', payload: { version: 1, secret: Buffer.alloc(32, 42).toString('base64url') } }); emit() }
  return { records, listeners, disposers, emit, readRecord, modifyRecord, create, remove, rotate }
}
async function mint(session: SessionAuth) {
  return { headers: { ...HEADERS, cookie: (await session.cookieFor(HEADERS, false)).split(';')[0] } }
}
describe('session credential revocation', () => {
  it('accepts a cookie after self-creation event and keeps verification synchronous/read-only', async () => {
    const f = fixture(); const session = await f.create(); const request = await mint(session)
    f.readRecord.mockClear(); f.modifyRecord.mockClear()
    expect(session.verify(request, false)).toBe(true)
    expect(f.readRecord).not.toHaveBeenCalled(); expect(f.modifyRecord).not.toHaveBeenCalled()
  })
  it('synchronously refuses deletion without recreating the record in verify', async () => {
    const f = fixture(); const session = await f.create(); const request = await mint(session)
    f.remove(); f.modifyRecord.mockClear()
    expect(session.verify(request, false)).toBe(false)
    expect(f.records.has(KEY)).toBe(false); expect(f.modifyRecord).not.toHaveBeenCalled()
    const fresh = await mint(session)
    expect(session.verify(fresh, false)).toBe(true); expect(session.verify(request, false)).toBe(false)
  })
  it('refuses rotated cookies until login uses the new key', async () => {
    const f = fixture(); const session = await f.create(); const request = await mint(session)
    f.rotate(); expect(session.verify(request, false)).toBe(false)
    const fresh = await mint(session)
    expect(session.verify(fresh, false)).toBe(true); expect(session.verify(request, false)).toBe(false)
  })
  it('preserves unchanged-secret cookies across restart', async () => {
    const f = fixture(); const request = await mint(await f.create())
    expect((await f.create()).verify(request, false)).toBe(true)
  })
  it('invalidates all listening instances but not unrelated records', async () => {
    const f = fixture(); const first = await f.create(); const second = await f.create(); const request = await mint(first)
    f.emit(credentialKey('dsh-web-auth', 'unrelated'))
    expect(first.verify(request, false)).toBe(true); expect(second.verify(request, false)).toBe(true)
    f.remove()
    expect(first.verify(request, false)).toBe(false); expect(second.verify(request, false)).toBe(false)
  })
  it('fails closed on login read failure and does not issue a cookie', async () => {
    const f = fixture(); const session = await f.create(); const request = await mint(session)
    f.readRecord.mockRejectedValueOnce(new Error('synthetic read failure'))
    await expect(session.cookieFor(HEADERS, false)).rejects.toThrow('synthetic read failure')
    expect(session.verify(request, false)).toBe(false)
  })
  it('fails closed on login write failure', async () => {
    const f = fixture(); const session = await f.create(); const request = await mint(session)
    f.modifyRecord.mockRejectedValueOnce(new Error('synthetic write failure'))
    await expect(session.cookieFor(HEADERS, false)).rejects.toThrow('synthetic write failure')
    expect(session.verify(request, false)).toBe(false)
  })
  it('rejects malformed records without enabling cached verification', async () => {
    const f = fixture(); const session = await f.create(); const request = await mint(session)
    f.records.set(KEY, { kind: 'grant', payload: {} }); f.emit()
    await expect(session.cookieFor(HEADERS, false)).rejects.toThrow()
    expect(session.verify(request, false)).toBe(false)
  })
  it.each(['delete', 'rotate'] as const)('does not restore a key when %s occurs during an asynchronous read', async (change) => {
    const f = fixture(); const session = await f.create(); const request = await mint(session)
    let release!: (record: CredentialRecord | undefined) => void
    let started!: () => void
    const reading = new Promise<void>((resolve) => { started = resolve })
    f.readRecord.mockImplementationOnce(() => new Promise((resolve) => { release = resolve; started() }))
    const login = session.cookieFor(HEADERS, false)
    await reading
    const stale = f.records.get(KEY)
    if (change === 'delete') f.remove(); else f.rotate()
    release(stale)
    await expect(login).rejects.toThrow('changed during login')
    expect(session.verify(request, false)).toBe(false)
  })
  it('requires reload for a provider that does not publish changes', async () => {
    const f = fixture(); const session = await f.create(); const request = await mint(session)
    f.records.delete(KEY)
    expect(session.verify(request, false)).toBe(true)
    expect((await f.create()).verify(request, false)).toBe(false)
  })
  it('keeps old cookies available and accepts both concurrent unchanged-key logins', async () => {
    const f = fixture(); const session = await f.create(); const old = await mint(session)
    let release!: (record: CredentialRecord | undefined) => void
    let started!: () => void
    const reading = new Promise<void>((resolve) => { started = resolve })
    f.readRecord.mockImplementationOnce(() => new Promise((resolve) => { release = resolve; started() }))
    const first = mint(session); await reading
    const second = mint(session)
    expect(session.verify(old, false)).toBe(true)
    release(f.records.get(KEY))
    const requests = await Promise.all([first, second])
    for (const request of requests) expect(session.verify(request, false)).toBe(true)
    expect(session.verify(old, false)).toBe(true)
  })
  it('does not restore a key after disposal during login', async () => {
    const f = fixture(); const session = await f.create(); const request = await mint(session)
    let release!: (record: CredentialRecord | undefined) => void
    let started!: () => void
    const reading = new Promise<void>((resolve) => { started = resolve })
    f.readRecord.mockImplementationOnce(() => new Promise((resolve) => { release = resolve; started() }))
    const login = session.cookieFor(HEADERS, false)
    await reading; session.dispose(); release(f.records.get(KEY))
    await expect(login).rejects.toThrow('changed during login')
    expect(session.verify(request, false)).toBe(false)
    await expect(session.cookieFor(HEADERS, false)).rejects.toThrow('disposed')
  })
  it('fails and removes its listener when disposed during startup', async () => {
    const f = fixture()
    let release!: (record: CredentialRecord | undefined) => void
    let started!: () => void
    const reading = new Promise<void>((resolve) => { started = resolve })
    f.readRecord.mockImplementationOnce(() => new Promise((resolve) => { release = resolve; started() }))
    const startup = f.create(); await reading
    for (const dispose of f.disposers) dispose()
    release(f.records.get(KEY))
    await expect(startup).rejects.toThrow('changed during login')
    expect(f.listeners.size).toBe(0)
  })
  it('fails startup on read failure', async () => {
    const f = fixture(); f.readRecord.mockRejectedValueOnce(new Error('synthetic startup failure'))
    await expect(f.create()).rejects.toThrow('synthetic startup failure')
    expect(f.listeners.size).toBe(0)
  })
})
