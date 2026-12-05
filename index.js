// Magpie 插件：让 ModelPrism 经 Magpie 的插件工具接口（/mcp/magpie/tools）导出一个
// ChatGPT（codex）或 Claude 登录，用来在两个 Magpie 站之间搬号，不用 SSH。
//
// 只有一个工具 prism_export_signin，参数 {agent, user, ts, nonce, sig}：
//   sig = HMAC-SHA256(key = HMAC-SHA256(key = MAGPIE_WEB_KEY, msg = "modelprism-export-v1"),
//                     msg = agent + "\n" + user + "\n" + ts + "\n" + nonce)，小写或大写 hex。
// 以下任一情况直接拒绝，什么都不运行：进程环境里没有 MAGPIE_WEB_KEY、参数形状不对、
// |now - ts| > 60 秒、签名不对（常量时间比较）、nonce 10 分钟内用过。
// 通过后用 $MAGPIE_EXE accounts export <agent> <user> --format sub2api --to <私有临时目录> --yes
// 导出（参数数组，不经 shell），读出唯一的文件，无论成败都删掉临时目录。
// 返回文本 JSON：{"ok":true,"agent","user","file"} 或 {"ok":false,"error":"简短原因"}。
// 日志只写 "export <agent> <user> ok|failed"，不写签名，也不写文件内容。
//
// 导出不改变源站：号还在源站上，ChatGPT 号会在目标站导入时刷新令牌，源站那份随即失效。

import { createHmac, timingSafeEqual } from "node:crypto"
import { spawn } from "node:child_process"
import { lstat, mkdtemp, readdir, readFile, rm } from "node:fs/promises"
import { tmpdir } from "node:os"
import path from "node:path"

const TOOL = "prism_export_signin"
const CONTEXT = "modelprism-export-v1"
const SKEW_S = 60
const NONCE_TTL_MS = 10 * 60 * 1000
const NONCE_MAX = 10000
const EXPORT_TIMEOUT_MS = 30_000
const FILE_MAX = 4 << 20

// 10 分钟内见过的 nonce（只记签名验过的），值是过期时间。宿主重启后清空，
// 那时还有 60 秒的时间窗挡着。
const seen = new Map()

const AGENTS = new Set(["codex", "claude"])
const NONCE = /^[0-9a-fA-F]{16,128}$/
const SIG = /^[0-9a-fA-F]{64}$/
// 控制字符、路径分隔符
const BAD_USER = /[\u0000-\u001f\u007f/\\]/

class Refused extends Error {}

function log(line) {
  // 宿主把 console 接到 magpie 的日志
  console.error("prism-export: " + line)
}

function signature(webKey, agent, user, ts, nonce) {
  const key = createHmac("sha256", webKey).update(CONTEXT).digest()
  return createHmac("sha256", key).update(`${agent}\n${user}\n${ts}\n${nonce}`).digest()
}

function prune(now) {
  for (const [n, until] of seen) if (until <= now) seen.delete(n)
}

// check 在运行任何东西之前验完参数、时间、签名和 nonce；通过后记下 nonce。
function check(args, webKey, nowMs) {
  if (!webKey) throw new Refused("MAGPIE_WEB_KEY is not set on this site")
  const { agent, user, ts, nonce, sig } = args ?? {}
  if (typeof agent !== "string" || !AGENTS.has(agent)) throw new Refused("agent must be codex or claude")
  if (typeof user !== "string" || user.trim() === "" || user !== user.trim() || user.length > 256 ||
      user.startsWith("-") || BAD_USER.test(user) || user.includes("..")) {
    throw new Refused("bad user")
  }
  if (!Number.isSafeInteger(ts)) throw new Refused("ts must be unix seconds")
  if (typeof nonce !== "string" || !NONCE.test(nonce)) throw new Refused("nonce must be 16+ hex characters")
  if (typeof sig !== "string" || !SIG.test(sig)) throw new Refused("bad signature")
  if (Math.abs(nowMs / 1000 - ts) > SKEW_S) throw new Refused("stale ts")
  const want = signature(webKey, agent, user, ts, nonce)
  if (!timingSafeEqual(Buffer.from(sig, "hex"), want)) throw new Refused("bad signature")
  prune(nowMs)
  if (seen.has(nonce)) throw new Refused("nonce already used")
  if (seen.size >= NONCE_MAX) throw new Refused("too many exports, try later")
  seen.set(nonce, nowMs + NONCE_TTL_MS)
  return { agent, user }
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
    const st = await lstat(file)
    if (!st.isFile() || st.size === 0 || st.size > FILE_MAX) throw new Refused("export file is not readable")
    const text = await readFile(file, "utf8")
    let data
    try {
      data = JSON.parse(text)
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

export const PrismExport = async () => ({
  tool: {
    [TOOL]: {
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
          who = check(args, process.env.MAGPIE_WEB_KEY, Date.now())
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
  },
})
