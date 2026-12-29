// Magpie 插件：让 ModelPrism 经 Magpie 的插件工具接口（/mcp/magpie/tools）导出：
//   1. prism_export_signin：导出单个 ChatGPT（codex）或 Claude 登录（OAuth），用于跨站搬号；
//   2. prism_export_provider：按 provider_id 导出 providers.json 中的单个供应商配置（含 API Key / 多 Key / 云账号 AK·SK / 路由），用于无 SSH 跨站迁移第三方 Key 类供应商。
//
// 统一安全模型：
//   - prism_export_signin：
//       sig = HMAC-SHA256(HMAC-SHA256(MAGPIE_WEB_KEY, "modelprism-export-v1"),
//                         agent + "\n" + user + "\n" + ts + "\n" + nonce)
//   - prism_export_provider：
//       sig = HMAC-SHA256(HMAC-SHA256(MAGPIE_WEB_KEY, "modelprism-export-provider-v1"),
//                         provider_id + "\n" + ts + "\n" + nonce)
// 以下任一情况直接拒绝，什么都不运行：进程环境里没有 MAGPIE_WEB_KEY、参数形状不对、
// |now - ts| > 60 秒、签名不对（常量时间比较）、nonce 10 分钟内用过（大小写归一）。
// 日志只写 "export ... ok|failed"，不写签名，也不写凭据或文件内容。
//
// 导出不改变源站：号与配置仍留在源站上（ChatGPT OAuth 号会在目标站导入时刷新令牌，源站那份随即失效）。

import { createHmac, timingSafeEqual } from "node:crypto"
import { spawn } from "node:child_process"
import { constants as fsConstants } from "node:fs"
import { lstat, mkdtemp, open, readdir, rm } from "node:fs/promises"
import { homedir, tmpdir } from "node:os"
import path from "node:path"

const TOOL_SIGNIN = "prism_export_signin"
const TOOL_PROVIDER = "prism_export_provider"
const CONTEXT_SIGNIN = "modelprism-export-v1"
const CONTEXT_PROVIDER = "modelprism-export-provider-v1"
const SKEW_S = 60
const NONCE_TTL_MS = 10 * 60 * 1000
const NONCE_MAX = 10000
const EXPORT_TIMEOUT_MS = 30_000
const FILE_MAX = 4 << 20
const MIN_PROVIDER_WEB_KEY_LEN = 16
const O_NOFOLLOW = fsConstants.O_NOFOLLOW ?? 0
const SYMLINK_ERR_CODES = new Set(["ELOOP", "EMLINK", "EFTYPE"])

// 10 分钟内见过的 nonce（只记签名验过的），值是过期时间。宿主重启后清空，
// 那时还有 60 秒的时间窗挡着。
const seen = new Map()

const AGENTS = new Set(["codex", "claude"])
const NONCE = /^[0-9a-fA-F]{16,128}$/
const SIG = /^[0-9a-fA-F]{64}$/
// 控制字符、路径分隔符
const BAD_USER = /[\u0000-\u001f\u007f/\\]/
// provider_id 只允许安全标识字符，拒绝通配符、空白与路径字符
const PROVIDER_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/

class Refused extends Error {}

function log(line) {
  // 宿主把 console 接到 magpie 的日志
  console.error("prism-export: " + line)
}

function signMessage(webKey, context, message) {
  const key = createHmac("sha256", webKey).update(context).digest()
  return createHmac("sha256", key).update(message).digest()
}

function prune(now) {
  for (const [n, until] of seen) if (until <= now) seen.delete(n)
}

function verifyEnvelope({ ts, nonce, sig }, webKey, context, message, nonceScope, nowMs, minKeyLen = 1) {
  if (typeof webKey !== "string" || webKey === "") throw new Refused("MAGPIE_WEB_KEY is not set on this site")
  if (webKey.trim().length < minKeyLen) throw new Refused("MAGPIE_WEB_KEY is too short")
  if (!Number.isSafeInteger(ts)) throw new Refused("ts must be unix seconds")
  if (typeof nonce !== "string" || !NONCE.test(nonce)) throw new Refused("nonce must be 16+ hex characters")
  if (typeof sig !== "string" || !SIG.test(sig)) throw new Refused("bad signature")
  if (Math.abs(nowMs / 1000 - ts) > SKEW_S) throw new Refused("stale ts")
  const want = signMessage(webKey, context, message)
  if (!timingSafeEqual(Buffer.from(sig, "hex"), want)) throw new Refused("bad signature")
  prune(nowMs)
  const nonceKey = `${nonceScope}:${nonce.toLowerCase()}`
  if (seen.has(nonceKey)) throw new Refused("nonce already used")
  if (seen.size >= NONCE_MAX) throw new Refused("too many exports, try later")
  seen.set(nonceKey, nowMs + NONCE_TTL_MS)
}

// checkSignin 在运行任何东西之前验完参数、时间、签名和 nonce；通过后记下 nonce。
function checkSignin(args, webKey, nowMs) {
  const { agent, user, ts, nonce, sig } = args ?? {}
  if (typeof agent !== "string" || !AGENTS.has(agent)) throw new Refused("agent must be codex or claude")
  if (typeof user !== "string" || user.trim() === "" || user !== user.trim() || user.length > 256 ||
      user.startsWith("-") || BAD_USER.test(user) || user.includes("..")) {
    throw new Refused("bad user")
  }
  verifyEnvelope(
    { ts, nonce, sig },
    webKey,
    CONTEXT_SIGNIN,
    `${agent}\n${user}\n${ts}\n${nonce}`,
    "signin",
    nowMs,
  )
  return { agent, user }
}

// checkProvider 在读取 providers.json 之前验完 provider_id、时间、签名和 nonce；通过后记下 nonce。
function checkProvider(args, webKey, nowMs) {
  const { provider_id: providerId, ts, nonce, sig } = args ?? {}
  if (typeof providerId !== "string" || !PROVIDER_ID.test(providerId)) {
    throw new Refused("bad provider_id")
  }
  verifyEnvelope(
    { ts, nonce, sig },
    webKey,
    CONTEXT_PROVIDER,
    `${providerId}\n${ts}\n${nonce}`,
    "provider",
    nowMs,
    MIN_PROVIDER_WEB_KEY_LEN,
  )
  return { providerId }
}

// readRegularFileBounded 使用 O_NOFOLLOW + fh.stat + 有界读取，避免 lstat->readFile TOCTOU 与大文件 OOM。
// 文件不存在时返回 null；遇到符号链接、非常规文件或超限抛出 Refused。
async function readRegularFileBounded(filePath, label, maxBytes) {
  if (!O_NOFOLLOW) {
    // Windows 等不支持 O_NOFOLLOW 平台的兜底检查
    let st
    try {
      st = await lstat(filePath)
    } catch (e) {
      if (e?.code === "ENOENT" || e?.code === "ENOTDIR") return null
      throw new Refused(`${label} is not readable`)
    }
    if (st.isSymbolicLink()) throw new Refused(`${label} must not be a symlink`)
  }
  let fh
  try {
    fh = await open(filePath, fsConstants.O_RDONLY | O_NOFOLLOW)
  } catch (e) {
    if (e?.code === "ENOENT" || e?.code === "ENOTDIR") return null
    if (SYMLINK_ERR_CODES.has(e?.code)) throw new Refused(`${label} must not be a symlink`)
    throw new Refused(`${label} is not readable`)
  }
  try {
    const st = await fh.stat()
    if (!st.isFile()) return null
    if (st.size === 0 || st.size > maxBytes) throw new Refused(`${label} size out of range`)
    const buf = Buffer.allocUnsafe(maxBytes + 1)
    let total = 0
    while (total <= maxBytes) {
      const { bytesRead } = await fh.read(buf, total, buf.length - total, total)
      if (bytesRead === 0) break
      total += bytesRead
    }
    if (total === 0 || total > maxBytes) throw new Refused(`${label} size out of range`)
    return buf.subarray(0, total).toString("utf8")
  } finally {
    await fh.close().catch(() => {})
  }
}

// run 运行 argv（不经 shell），返回退出码和 stderr 的最后一行（只在出错时用，CLI 不打印令牌）。
function run(argv, signal) {
  return new Promise((resolve) => {
    let err = ""
    let done = false
    const child = spawn(argv[0], argv.slice(1), { stdio: ["ignore", "ignore", "pipe"], env: process.env, shell: false })
    const finish = (code) => {
      if (done) return
      done = true
      clearTimeout(timer)
      signal?.removeEventListener?.("abort", stop)
      resolve({ code, err })
    }
    const stop = () => {
      try { child.kill("SIGKILL") } catch {}
      finish(-1)
    }
    const timer = setTimeout(stop, EXPORT_TIMEOUT_MS)
    signal?.addEventListener?.("abort", stop, { once: true })
    child.stderr.on("data", (b) => { if (err.length < 8192) err += String(b) })
    child.on("error", () => finish(-1))
    child.on("close", (code) => finish(code ?? -1))
  })
}

// lastLine 是 stderr 的最后一行，截短，去掉像令牌的长串。
function lastLine(s) {
  const line = s.split("\n").map((l) => l.trim()).filter(Boolean).pop() ?? ""
  return line.replace(/[A-Za-z0-9_\-.+/=]{40,}/g, "…").slice(0, 200)
}

async function exportOne(agent, user, signal) {
  const exe = process.env.MAGPIE_EXE
  if (!exe) throw new Refused("MAGPIE_EXE is not set")
  const dir = await mkdtemp(path.join(tmpdir(), "prism-export-"))
  try {
    const { code, err } = await run([exe, "accounts", "export", agent, user, "--format", "sub2api", "--to", dir, "--yes"], signal)
    if (code !== 0) {
      const why = lastLine(err)
      throw new Refused("export failed" + (code === -1 ? " (timed out)" : "") + (why ? ": " + why : ""))
    }
    const names = await readdir(dir)
    if (names.length !== 1) throw new Refused(`export wrote ${names.length} files, want 1`)
    const file = path.join(dir, names[0])
    const text = await readRegularFileBounded(file, "export file", FILE_MAX)
    if (text === null) throw new Refused("export file is not readable")
    let data
    try {
      data = JSON.parse(text.replace(/^\uFEFF/, ""))
    } catch {
      throw new Refused("export file is not JSON")
    }
    if (data?.type !== "sub2api-data" || !Array.isArray(data.accounts) || data.accounts.length !== 1) {
      throw new Refused("export file does not hold exactly one account")
    }
    return text
  } finally {
    await rm(dir, { recursive: true, force: true }).catch(() => log("could not remove a temp dir"))
  }
}

function candidateProvidersPaths(hostDirs) {
  const out = []
  const add = (p) => {
    if (p && !out.includes(p)) out.push(p)
  }
  // 优先采用 Magpie 宿主显式传入的配置目录（ctx.directory / input.directory），仅接受绝对路径
  for (const d of hostDirs) {
    if (typeof d === "string" && path.isAbsolute(d)) {
      add(path.join(d, "providers.json"))
    }
  }
  // 其次回退插件宿主工作目录（默认即为 Magpie 配置目录）
  add(path.join(process.cwd(), "providers.json"))
  // 仅当 XDG_CONFIG_HOME 为绝对路径时生效（与 Magpie appdir.Config() 保持一致）
  const xdg = process.env.XDG_CONFIG_HOME
  if (typeof xdg === "string" && path.isAbsolute(xdg)) {
    add(path.join(xdg, "magpie", "providers.json"))
  }
  const home = homedir()
  if (home && path.isAbsolute(home)) {
    add(path.join(home, ".config", "magpie", "providers.json"))
  }
  return out
}

async function readProvidersFile(hostDirs) {
  let text = null
  for (const p of candidateProvidersPaths(hostDirs)) {
    text = await readRegularFileBounded(p, "providers.json", FILE_MAX)
    if (text !== null) break
  }
  if (text === null) throw new Refused("providers.json not found")
  let data
  try {
    // 兼容带可选 UTF-8 BOM 的 providers.json（与 Magpie 自身读取逻辑一致）
    data = JSON.parse(text.replace(/^\uFEFF/, ""))
  } catch {
    throw new Refused("providers.json is not valid JSON")
  }
  if (!data || !Array.isArray(data.providers)) {
    throw new Refused("providers.json has no providers list")
  }
  return data.providers
}

async function exportProvider(providerId, hostDirs) {
  const providers = await readProvidersFile(hostDirs)
  const matches = providers.filter((p) => p && typeof p === "object" && p.id === providerId)
  if (matches.length === 0) throw new Refused("provider not found")
  if (matches.length > 1) throw new Refused("duplicate provider_id")
  if (matches[0].hidden === true) throw new Refused("provider is hidden")
  return matches[0]
}

export const PrismExport = async (input) => {
  const initDir = typeof input?.directory === "string" ? input.directory : ""
  return {
    tool: {
      [TOOL_SIGNIN]: {
        description: "ModelPrism internal: exports one signed-in account for a move between magpie sites. " +
          "Needs ModelPrism's HMAC signature; an agent can't use it.",
        args: {
          type: "object",
          properties: {
            agent: { type: "string", enum: ["codex", "claude"] },
            user: { type: "string" },
            ts: { type: "integer", description: "unix seconds" },
            nonce: { type: "string", description: "16+ hex characters, used once" },
            sig: { type: "string", description: "hex HMAC-SHA256" },
          },
          required: ["agent", "user", "ts", "nonce", "sig"],
          additionalProperties: false,
        },
        async execute(args, ctx) {
          let who = { agent: "?", user: "?" }
          try {
            who = checkSignin(args, process.env.MAGPIE_WEB_KEY, Date.now())
            const file = await exportOne(who.agent, who.user, ctx?.abort)
            log(`export ${who.agent} ${who.user} ok`)
            return JSON.stringify({ ok: true, agent: who.agent, user: who.user, file })
          } catch (e) {
            const error = e instanceof Refused ? e.message : "export failed"
            log(`export ${who.agent} ${who.user} failed: ${error}`)
            return JSON.stringify({ ok: false, error })
          }
        },
      },
      [TOOL_PROVIDER]: {
        description: "ModelPrism internal: exports one API-key provider entry from providers.json by exact provider_id " +
          "for a move between magpie sites. Needs ModelPrism's HMAC signature; an agent can't use it.",
        args: {
          type: "object",
          properties: {
            provider_id: { type: "string", description: "exact provider id in providers.json (e.g. kimi, zhipu, deepseek)" },
            ts: { type: "integer", description: "unix seconds" },
            nonce: { type: "string", description: "16+ hex characters, used once" },
            sig: { type: "string", description: "hex HMAC-SHA256" },
          },
          required: ["provider_id", "ts", "nonce", "sig"],
          additionalProperties: false,
        },
        async execute(args, ctx) {
          let pid = "?"
          try {
            const checked = checkProvider(args, process.env.MAGPIE_WEB_KEY, Date.now())
            pid = checked.providerId
            const hostDirs = [ctx?.directory, initDir]
            const provider = await exportProvider(pid, hostDirs)
            log(`export provider ${pid} ok`)
            return JSON.stringify({ ok: true, provider_id: pid, provider })
          } catch (e) {
            const error = e instanceof Refused ? e.message : "export failed"
            log(`export provider ${pid} failed: ${error}`)
            return JSON.stringify({ ok: false, error })
          }
        },
      },
    },
  }
}
