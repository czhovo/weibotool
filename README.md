# Extractor

一个最小微博 OAuth 授权网页应用。它只做三件事：

- 引导用户进入微博授权页
- 在回调时换取授权结果，并加密保存 uid、access token 与授权时间
- 通过受保护接口查看授权用户数量

## 本地运行

```powershell
Copy-Item .env.example .env
npm install
npm start
```

打开 `http://localhost:3000`。

## 微博开放平台配置

在微博开放平台的 `extractor` 应用后台填写回调地址：

```text
https://你的域名/auth/weibo/callback
```

然后在 `.env` 中设置：

```text
WEIBO_APP_KEY=应用 App Key
WEIBO_APP_SECRET=应用 App Secret
WEIBO_REDIRECT_URI=https://你的域名/auth/weibo/callback
PUBLIC_BASE_URL=https://你的域名
ADMIN_TOKEN=一个足够长的随机字符串
```

`WEIBO_REDIRECT_URI` 必须和微博后台登记的回调地址完全一致。

## 查看授权人数

```powershell
curl.exe -H "Authorization: Bearer 你的_ADMIN_TOKEN" https://你的域名/api/stats
```

返回示例：

```json
{
  "authorizedUsers": 12,
  "latestAuthorizedAt": "2026-06-10T10:00:00.000Z"
}
```

## 导出 OpenAPI access token

```powershell
curl.exe -H "Authorization: Bearer 你的_ADMIN_TOKEN" https://你的域名/api/tokens
```

返回示例：

```json
{
  "tokens": [
    {
      "uid": "123456",
      "accessToken": "2.00xxxxxxxx",
      "expiresIn": 157679999,
      "remindIn": "157679999",
      "firstAuthorizedAt": "2026-06-10T10:00:00.000Z",
      "updatedAt": "2026-06-10T10:00:00.000Z"
    }
  ]
}
```

## 部署建议

可以部署到任何支持 Node.js 18+ 的平台。生产环境务必使用 HTTPS，并通过平台环境变量配置 `.env` 中的密钥。

授权用户记录默认保存在 `DATA_DIR/authorized-users.json`。如果部署平台的磁盘不是持久化存储，请改用持久化卷，或后续替换为数据库。
