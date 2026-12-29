import test from "node:test"
import assert from "node:assert/strict"
import { createHmac, randomBytes } from "node:crypto"
import { mkdtemp, symlink, writeFile, rm } from "node:fs/promises"
import { tmpdir } from "node:os"
import path from "node:path"

import { PrismExport } from "./index.js"

const WEB_KEY = "test-web-key-0123456789abcdef"

function sign(webKey, context, message) {
  const key = createHmac("sha256", webKey).update(context).digest()
  return createHmac("sha256", key).update(message).digest("hex")
}

test("prism_export_provider enforces HMAC, nonce, uniqueness, hidden, BOM, host dir, size, symlink and log hygiene", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "magpie-export-test-"))
  const otherCwd = await mkdtemp(path.join(tmpdir(), "magpie-export-other-"))
  const origCwd = process.cwd()
  const origKey = process.env.MAGPIE_WEB_KEY
  const origErr = console.error
  const logs = []
  console.error = (...args) => logs.push(args.join(" "))
  try {
    // Write providers.json with UTF-8 BOM in host config dir (NOT process.cwd)
    await writeFile(
      path.join(dir, "providers.json"),
      "\uFEFF" + JSON.stringify({
        providers: [
          {
            id: "kimi",
            name: "Kimi Code",
            preset: "kimi",
            key: "sk-kimi-primary-secret-value",
            keyName: "acct-primary",
            keys: [{ id: "k2", name: "acct-backup", key: "sk-kimi-backup-secret-value" }],
          },
          {
            id: "zhipu",
            name: "Zhipu GLM",
            preset: "zhipu",
            key: "sk-zhipu-other-secret-value",
          },
          {
            id: "hidden-one",
            name: "Hidden",
            hidden: true,
            key: "sk-hidden-secret",
          },
          { id: "dup", name: "Dup 1", key: "sk-dup-1" },
          { id: "dup", name: "Dup 2", key: "sk-dup-2" },
        ],
      }),
      { mode: 0o600 },
    )
    process.chdir(otherCwd)
    process.env.MAGPIE_WEB_KEY = WEB_KEY

    const plugin = await PrismExport({ directory: dir })
    const tool = plugin.tool.prism_export_provider
    assert.ok(tool, "prism_export_provider tool should exist")
    assert.ok(plugin.tool.prism_export_signin, "prism_export_signin tool should remain available")

    const ts = Math.floor(Date.now() / 1000)
    const nonce = randomBytes(16).toString("hex")
    const sig = sign(WEB_KEY, "modelprism-export-provider-v1", `kimi\n${ts}\n${nonce}`)

    // 1. Happy path via host input.directory + BOM: returns ONLY kimi, never zhipu
    const okRes = JSON.parse(await tool.execute({ provider_id: "kimi", ts, nonce, sig }, { directory: dir }))
    assert.equal(okRes.ok, true)
    assert.equal(okRes.provider_id, "kimi")
    assert.equal(okRes.provider.key, "sk-kimi-primary-secret-value")
    assert.equal(okRes.provider.keys.length, 1)
    assert.equal(JSON.stringify(okRes).includes("sk-zhipu-other-secret-value"), false)

    // 2. Nonce replay (even with uppercase hex) must be refused
    const upperNonce = nonce.toUpperCase()
    const upperSig = sign(WEB_KEY, "modelprism-export-provider-v1", `kimi\n${ts}\n${upperNonce}`)
    const replayRes = JSON.parse(await tool.execute({ provider_id: "kimi", ts, nonce: upperNonce, sig: upperSig }))
    assert.equal(replayRes.ok, false)
    assert.match(replayRes.error, /nonce already used/)

    // 3. Cross-context signature (using signin context) must be refused
    const n2 = randomBytes(16).toString("hex")
    const wrongCtxSig = sign(WEB_KEY, "modelprism-export-v1", `kimi\n${ts}\n${n2}`)
    const wrongCtxRes = JSON.parse(await tool.execute({ provider_id: "kimi", ts, nonce: n2, sig: wrongCtxSig }))
    assert.equal(wrongCtxRes.ok, false)
    assert.match(wrongCtxRes.error, /bad signature/)

    // 4. Stale timestamp must be refused
    const oldTs = ts - 120
    const n3 = randomBytes(16).toString("hex")
    const oldSig = sign(WEB_KEY, "modelprism-export-provider-v1", `kimi\n${oldTs}\n${n3}`)
    const staleRes = JSON.parse(await tool.execute({ provider_id: "kimi", ts: oldTs, nonce: n3, sig: oldSig }))
    assert.equal(staleRes.ok, false)
    assert.match(staleRes.error, /stale ts/)

    // 5. Invalid provider_id (path traversal / wildcard) must be refused
    const n4 = randomBytes(16).toString("hex")
    const badIdSig = sign(WEB_KEY, "modelprism-export-provider-v1", `../etc\n${ts}\n${n4}`)
    const badIdRes = JSON.parse(await tool.execute({ provider_id: "../etc", ts, nonce: n4, sig: badIdSig }))
    assert.equal(badIdRes.ok, false)
    assert.match(badIdRes.error, /bad provider_id/)

    // 6. Missing, duplicate, and hidden providers must be refused
    for (const [pid, pattern] of [
      ["nonexistent", /provider not found/],
      ["dup", /duplicate provider_id/],
      ["hidden-one", /provider is hidden/],
    ]) {
      const n = randomBytes(16).toString("hex")
      const s = sign(WEB_KEY, "modelprism-export-provider-v1", `${pid}\n${ts}\n${n}`)
      const res = JSON.parse(await tool.execute({ provider_id: pid, ts, nonce: n, sig: s }))
      assert.equal(res.ok, false)
      assert.match(res.error, pattern)
    }

    // 7. Short or whitespace-only MAGPIE_WEB_KEY refused
    for (const weakKey of ["short", "                "]) {
      process.env.MAGPIE_WEB_KEY = weakKey
      const n = randomBytes(16).toString("hex")
      const s = sign(weakKey, "modelprism-export-provider-v1", `kimi\n${ts}\n${n}`)
      const res = JSON.parse(await tool.execute({ provider_id: "kimi", ts, nonce: n, sig: s }))
      assert.equal(res.ok, false)
      assert.match(res.error, /too short/)
    }

    // 8. Symlink providers.json refused via O_NOFOLLOW
    process.env.MAGPIE_WEB_KEY = WEB_KEY
    await rm(path.join(dir, "providers.json"))
    await writeFile(path.join(dir, "real.json"), JSON.stringify({ providers: [{ id: "kimi", key: "x" }] }))
    await symlink(path.join(dir, "real.json"), path.join(dir, "providers.json"))
    const n7 = randomBytes(16).toString("hex")
    const symSig = sign(WEB_KEY, "modelprism-export-provider-v1", `kimi\n${ts}\n${n7}`)
    const symRes = JSON.parse(await tool.execute({ provider_id: "kimi", ts, nonce: n7, sig: symSig }))
    assert.equal(symRes.ok, false)
    assert.match(symRes.error, /symlink/)

    // 9. Oversized providers.json (> 4 MiB) refused
    await rm(path.join(dir, "providers.json"))
    await writeFile(path.join(dir, "providers.json"), " ".repeat((4 << 20) + 16))
    const n8 = randomBytes(16).toString("hex")
    const bigSig = sign(WEB_KEY, "modelprism-export-provider-v1", `kimi\n${ts}\n${n8}`)
    const bigRes = JSON.parse(await tool.execute({ provider_id: "kimi", ts, nonce: n8, sig: bigSig }))
    assert.equal(bigRes.ok, false)
    assert.match(bigRes.error, /size out of range/)

    // 10. prism_export_signin backward compat: rejects provider-context sig and bad agent
    const signinTool = plugin.tool.prism_export_signin
    const n9 = randomBytes(16).toString("hex")
    const wrongSigninSig = sign(WEB_KEY, "modelprism-export-provider-v1", `codex\nalice@example.com\n${ts}\n${n9}`)
    const sRes = JSON.parse(await signinTool.execute({ agent: "codex", user: "alice@example.com", ts, nonce: n9, sig: wrongSigninSig }))
    assert.equal(sRes.ok, false)
    assert.match(sRes.error, /bad signature/)

    // 11. Log hygiene: zero secrets or signatures leaked to stderr
    const allLogs = logs.join("\n")
    for (const secret of [WEB_KEY, sig, "sk-kimi-primary-secret-value", "sk-kimi-backup-secret-value", "sk-zhipu-other-secret-value"]) {
      assert.equal(allLogs.includes(secret), false, `log must not contain ${secret}`)
    }
  } finally {
    console.error = origErr
    process.chdir(origCwd)
    if (origKey === undefined) delete process.env.MAGPIE_WEB_KEY
    else process.env.MAGPIE_WEB_KEY = origKey
    await rm(dir, { recursive: true, force: true })
    await rm(otherCwd, { recursive: true, force: true })
  }
})
