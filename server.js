const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const express = require("express");
require("dotenv").config();

const app = express();

const PORT = Number(process.env.PORT || 3000);
const APP_KEY = process.env.WEIBO_APP_KEY || "";
const APP_SECRET = process.env.WEIBO_APP_SECRET || "";
const REDIRECT_URI = process.env.WEIBO_REDIRECT_URI || "";
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || "";
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");
const USERS_FILE = path.join(DATA_DIR, "authorized-users.json");

app.disable("x-powered-by");
app.set("trust proxy", true);
app.use(express.static(path.join(__dirname, "public"), { extensions: ["html"] }));

function ensureDataFile() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(USERS_FILE)) fs.writeFileSync(USERS_FILE, "[]\n");
}

function readUsers() {
  ensureDataFile();
  try {
    const raw = fs.readFileSync(USERS_FILE, "utf8");
    return JSON.parse(raw);
  } catch {
    return [];
  }
}

function writeUsers(users) {
  ensureDataFile();
  fs.writeFileSync(USERS_FILE, `${JSON.stringify(users, null, 2)}\n`);
}

function publicBaseUrl(req) {
  const configured = process.env.PUBLIC_BASE_URL;
  if (configured) return configured.replace(/\/$/, "");
  return `${req.protocol}://${req.get("host")}`;
}

function createState(req) {
  const payload = {
    nonce: crypto.randomBytes(16).toString("hex"),
    createdAt: Date.now(),
    ip: req.ip
  };
  const encodedPayload = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const signature = crypto
    .createHmac("sha256", APP_SECRET)
    .update(encodedPayload)
    .digest("base64url");
  return `${encodedPayload}.${signature}`;
}

function verifyState(state) {
  const [encodedPayload, signature] = String(state || "").split(".");
  if (!encodedPayload || !signature) return false;

  const expected = crypto
    .createHmac("sha256", APP_SECRET)
    .update(encodedPayload)
    .digest("base64url");

  const providedBuffer = Buffer.from(signature);
  const expectedBuffer = Buffer.from(expected);
  if (providedBuffer.length !== expectedBuffer.length) return false;
  if (!crypto.timingSafeEqual(providedBuffer, expectedBuffer)) return false;

  try {
    const payload = JSON.parse(Buffer.from(encodedPayload, "base64url").toString("utf8"));
    return Date.now() - Number(payload.createdAt) < 10 * 60 * 1000;
  } catch {
    return false;
  }
}

function renderPage(title, body) {
  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${title}</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body>
  <main class="shell">${body}</main>
</body>
</html>`;
}

function requireConfig(res) {
  if (APP_KEY && APP_SECRET && REDIRECT_URI) return true;
  res.status(500).send(renderPage("应用未配置", `
    <section class="panel">
      <h1>应用暂未配置完成</h1>
      <p>服务器缺少微博授权所需环境变量，请稍后再试。</p>
    </section>
  `));
  return false;
}

app.get("/", (req, res) => {
  const ready = APP_KEY && REDIRECT_URI;
  res.send(renderPage("Extractor", `
    <section class="hero">
      <div>
        <p class="eyebrow">Weibo App</p>
        <h1>Extractor</h1>
        <p class="lead">用于完成微博开放平台授权登记。应用不会发布内容、不会修改账号信息，也不会在页面内提供额外操作。</p>
      </div>
      <a class="button ${ready ? "" : "disabled"}" href="/auth/weibo" aria-disabled="${ready ? "false" : "true"}">微博授权登录</a>
    </section>
    <nav class="links">
      <a href="/privacy">隐私政策</a>
      <a href="/terms">服务条款</a>
    </nav>
  `));
});

app.get("/auth/weibo", (req, res) => {
  if (!requireConfig(res)) return;

  const params = new URLSearchParams({
    client_id: APP_KEY,
    response_type: "code",
    redirect_uri: REDIRECT_URI,
    state: createState(req)
  });

  res.redirect(`https://api.weibo.com/oauth2/authorize?${params.toString()}`);
});

app.get("/auth/weibo/callback", async (req, res) => {
  if (!requireConfig(res)) return;

  const code = String(req.query.code || "");
  const state = String(req.query.state || "");
  const error = String(req.query.error || "");

  if (error) {
    res.status(400).send(renderPage("授权未完成", `
      <section class="panel">
        <h1>授权未完成</h1>
        <p>微博返回了授权取消或失败状态。</p>
        <a class="text-link" href="/">返回首页</a>
      </section>
    `));
    return;
  }

  if (!verifyState(state)) {
    res.status(400).send(renderPage("授权状态无效", `
      <section class="panel">
        <h1>授权状态无效</h1>
        <p>授权请求已过期或状态校验失败，请重新发起授权。</p>
        <a class="text-link" href="/">返回首页</a>
      </section>
    `));
    return;
  }

  if (!code) {
    res.status(400).send(renderPage("缺少授权码", `
      <section class="panel">
        <h1>缺少授权码</h1>
        <p>没有收到微博授权码，请重新发起授权。</p>
        <a class="text-link" href="/">返回首页</a>
      </section>
    `));
    return;
  }

  try {
    const tokenRes = await fetch("https://api.weibo.com/oauth2/access_token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: APP_KEY,
        client_secret: APP_SECRET,
        grant_type: "authorization_code",
        code,
        redirect_uri: REDIRECT_URI
      })
    });

    const tokenBody = await tokenRes.json();
    if (!tokenRes.ok || !tokenBody.uid) {
      throw new Error(tokenBody.error_description || tokenBody.error || "微博授权换取 access_token 失败");
    }

    const users = readUsers();
    const now = new Date().toISOString();
    const existingIndex = users.findIndex((user) => String(user.uid) === String(tokenBody.uid));
    const record = {
      uid: String(tokenBody.uid),
      expiresIn: tokenBody.expires_in,
      remindIn: tokenBody.remind_in,
      updatedAt: now,
      firstAuthorizedAt: existingIndex >= 0 ? users[existingIndex].firstAuthorizedAt : now
    };

    if (existingIndex >= 0) users[existingIndex] = { ...users[existingIndex], ...record };
    else users.push(record);
    writeUsers(users);

    res.send(renderPage("授权成功", `
      <section class="panel success">
        <p class="eyebrow">Authorized</p>
        <h1>授权成功</h1>
        <p>本次授权的 OpenAPI access token 如下。复制后即可用于测试接口。</p>
        <label class="token-label" for="access-token">access_token</label>
        <textarea id="access-token" class="token-box" readonly>${escapeHtml(tokenBody.access_token)}</textarea>
        <p class="meta">uid: ${escapeHtml(tokenBody.uid)} · expires_in: ${escapeHtml(tokenBody.expires_in)}</p>
      </section>
    `));
  } catch (error) {
    res.status(502).send(renderPage("授权失败", `
      <section class="panel">
        <h1>授权失败</h1>
        <p>${escapeHtml(error.message || "微博授权服务暂时不可用，请稍后再试。")}</p>
        <a class="text-link" href="/">返回首页</a>
      </section>
    `));
  }
});

app.get("/api/stats", (req, res) => {
  if (!ADMIN_TOKEN || req.get("authorization") !== `Bearer ${ADMIN_TOKEN}`) {
    res.status(401).json({ error: "unauthorized" });
    return;
  }

  const users = readUsers();
  res.json({
    authorizedUsers: users.length,
    latestAuthorizedAt: users.reduce((latest, user) => {
      if (!latest || user.updatedAt > latest) return user.updatedAt;
      return latest;
    }, null)
  });
});

app.get("/privacy", (req, res) => {
  res.send(renderPage("隐私政策", `
    <section class="panel doc">
      <h1>隐私政策</h1>
      <p>Extractor 仅用于完成微博开放平台授权登记。应用会保存微博授权返回的 uid、过期时间和授权时间，用于统计授权用户数量及后续开放平台能力申请。</p>
      <p>应用不会主动发布微博、评论、点赞、私信或修改用户资料。除微博开放平台授权流程所需信息外，应用不收集额外个人资料。</p>
      <p>如需撤销授权，请在微博账号的应用授权管理中取消对 Extractor 的授权。</p>
      <a class="text-link" href="/">返回首页</a>
    </section>
  `));
});

app.get("/terms", (req, res) => {
  res.send(renderPage("服务条款", `
    <section class="panel doc">
      <h1>服务条款</h1>
      <p>Extractor 当前仅提供微博授权登记能力，不承诺提供内容抓取、搜索、发布或账号管理功能。</p>
      <p>用户可以自愿完成授权，也可以随时通过微博平台撤销授权。继续使用即表示你理解该应用的当前用途。</p>
      <a class="text-link" href="/">返回首页</a>
    </section>
  `));
});

app.get("/healthz", (req, res) => {
  res.json({ ok: true, baseUrl: publicBaseUrl(req) });
});

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

app.listen(PORT, () => {
  console.log(`Extractor listening on http://localhost:${PORT}`);
});
