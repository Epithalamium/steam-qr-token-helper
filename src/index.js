const STEAM_API_BEGIN_QR =
  "https://api.steampowered.com/IAuthenticationService/BeginAuthSessionViaQR/v1/";
const STEAM_API_POLL =
  "https://api.steampowered.com/IAuthenticationService/PollAuthSessionStatus/v1/";
const STEAM_FINALIZE_URL = "https://login.steampowered.com/jwt/finalizelogin";

// --- 精簡 Protobuf 編解碼工具 (零依賴) ---
function encodeVarint(value) {
  let v = BigInt(value);
  const bytes = [];
  while (v > 0x7fn) {
    bytes.push(Number((v & 0x7fn) | 0x80n));
    v >>= 7n;
  }
  bytes.push(Number(v));
  return new Uint8Array(bytes);
}

function decodeVarint(buf, pos) {
  let result = 0n;
  let shift = 0n;
  while (pos < buf.length) {
    const b = BigInt(buf[pos++]);
    result |= (b & 0x7fn) << shift;
    if ((b & 0x80n) === 0n) return [result, pos];
    shift += 7n;
  }
  throw new Error("Truncated varint");
}

function concatBytes(...arrays) {
  const total = arrays.reduce((acc, a) => acc + a.length, 0);
  const res = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    res.set(a, offset);
    offset += a.length;
  }
  return res;
}

function toBase64(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++)
    binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}

function fromBase64(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

// 構造 BeginAuthSessionViaQR 請求 (WebBrowser 平台)
function buildBeginQRProtobuf() {
  const deviceName = new TextEncoder().encode("Chrome (Steam Web Helper)");
  // field 1: device_friendly_name (string)
  const f1 = concatBytes(
    new Uint8Array([0x0a]),
    encodeVarint(deviceName.length),
    deviceName,
  );
  // field 2: platform_type = 2 (k_EAuthTokenPlatformType_WebBrowser)
  const f2 = concatBytes(new Uint8Array([0x10]), encodeVarint(2));
  return toBase64(concatBytes(f1, f2));
}

// 解析 BeginAuthSessionViaQR 回應
function parseBeginQRResponse(buf) {
  let pos = 0;
  let clientId = "";
  let challengeUrl = "";
  let requestId = null;

  while (pos < buf.length) {
    const [tag, nextPos] = decodeVarint(buf, pos);
    pos = nextPos;
    const field = Number(tag >> 3n);
    const wire = Number(tag & 0x07n);

    if (wire === 0) {
      const [val, p] = decodeVarint(buf, pos);
      pos = p;
      if (field === 1) clientId = val.toString();
    } else if (wire === 2) {
      const [len, p] = decodeVarint(buf, pos);
      const valBytes = buf.slice(p, p + Number(len));
      pos = p + Number(len);
      if (field === 2) challengeUrl = new TextDecoder().decode(valBytes);
      if (field === 3) requestId = toBase64(valBytes);
    } else if (wire === 1) {
      pos += 8;
    } else if (wire === 5) {
      pos += 4;
    }
  }
  return { clientId, challengeUrl, requestId };
}

// 構造 PollAuthSessionStatus 請求
function buildPollProtobuf(clientId, requestIdB64) {
  const reqBytes = fromBase64(requestIdB64);
  // field 1: client_id (uint64)
  const f1 = concatBytes(new Uint8Array([0x08]), encodeVarint(clientId));
  // field 2: request_id (bytes)
  const f2 = concatBytes(
    new Uint8Array([0x12]),
    encodeVarint(reqBytes.length),
    reqBytes,
  );
  return toBase64(concatBytes(f1, f2));
}

// 解析 PollAuthSessionStatus 回應
function parsePollResponse(buf) {
  let pos = 0;
  let refreshToken = "";
  let accessToken = "";
  let accountName = "";

  while (pos < buf.length) {
    const [tag, nextPos] = decodeVarint(buf, pos);
    pos = nextPos;
    const field = Number(tag >> 3n);
    const wire = Number(tag & 0x07n);

    if (wire === 0) {
      const [, p] = decodeVarint(buf, pos);
      pos = p;
    } else if (wire === 2) {
      const [len, p] = decodeVarint(buf, pos);
      const valBytes = buf.slice(p, p + Number(len));
      pos = p + Number(len);
      const text = new TextDecoder().decode(valBytes);
      if (field === 3) refreshToken = text;
      if (field === 4) accessToken = text;
      if (field === 6) accountName = text;
    } else if (wire === 1) {
      pos += 8;
    } else if (wire === 5) {
      pos += 4;
    }
  }
  return { refreshToken, accessToken, accountName };
}

// --- 前端網頁 HTML ---
const HTML_PAGE = `<!DOCTYPE html>
<html lang="zh-Hant">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Steam Web Refresh Token 產生器 (無痕版)</title>
  <script src="https://cdnjs.cloudflare.com/ajax/libs/qrcodejs/1.0.0/qrcode.min.js"></script>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #171a21; color: #c7d5e0; display: flex; justify-content: center; align-items: center; min-height: 100vh; margin: 0; }
    .card { background: #1b2838; padding: 2rem; border-radius: 8px; box-shadow: 0 8px 24px rgba(0,0,0,0.5); max-width: 460px; width: 90%; text-align: center; }
    h2 { color: #ffffff; margin-top: 0; }
    p.desc { font-size: 0.9rem; color: #8f98a0; line-height: 1.5; }
    button { background: linear-gradient(90deg, #06BFFF 0%, #2D73FF 100%); border: none; color: white; padding: 12px 24px; font-size: 1rem; font-weight: bold; border-radius: 4px; cursor: pointer; margin-top: 1rem; }
    button:disabled { opacity: 0.5; cursor: not-allowed; }
    #qr-box { margin: 1.5rem auto; background: #fff; padding: 12px; border-radius: 8px; display: none; width: fit-content; }
    #result-box { display: none; margin-top: 1.5rem; text-align: left; }
    textarea { width: 100%; height: 110px; background: #101822; color: #66c0f4; border: 1px solid #2a475e; border-radius: 4px; padding: 10px; font-family: monospace; font-size: 0.85rem; box-sizing: border-box; resize: none; }
    .status { margin-top: 1rem; font-size: 0.9rem; color: #66c0f4; }
    .badge { display: inline-block; background: #2a475e; color: #66c0f4; font-size: 0.75rem; padding: 3px 8px; border-radius: 4px; margin-bottom: 10px; }
  </style>
</head>
<body>
  <div class="card">
    <span class="badge">Zero-Log · 純記憶體無痕運行</span>
    <h2>Steam Refresh Token 獲取</h2>
    <p class="desc">點擊下方按鈕產生一次性登入二維碼，使用手機 Steam App 掃描確認後，將直接提取純 Web <code>refresh_token</code> 並銷毀所有會話狀態。</p>
    <button id="start-btn" onclick="startLogin()">產生 Steam 掃碼二維碼</button>
    <div id="qr-box"><div id="qr-container"></div></div>
    <div id="status" class="status"></div>
    <div id="result-box">
      <p style="font-size:0.85rem; color:#a4d007; margin-bottom:6px;">✓ 獲取成功（純 Web Refresh Token）：</p>
      <textarea id="token-output" readonly></textarea>
      <button style="width:100%; margin-top:8px;" onclick="copyToken()">複製 Token</button>
    </div>
  </div>

  <script>
    let pollTimer = null;

    async function startLogin() {
      clearInterval(pollTimer);
      document.getElementById("result-box").style.display = "none";
      const qrBox = document.getElementById("qr-box");
      const qrContainer = document.getElementById("qr-container");
      qrBox.style.display = "none";
      qrContainer.innerHTML = "";

      const btn = document.getElementById("start-btn");
      const status = document.getElementById("status");
      btn.disabled = true;
      status.textContent = "正在向 Steam 請求二維碼...";

      try {
        const res = await fetch("/api/qr", { method: "POST" });
        const data = await res.json();
        if (!data.challengeUrl) throw new Error(data.error || "無法取得二維碼");

        new QRCode(qrContainer, {
          text: data.challengeUrl,
          width: 220,
          height: 220,
          correctLevel: QRCode.CorrectLevel.M
        });
        qrBox.style.display = "block";
        status.textContent = "請使用手機 Steam App 掃描上方二維碼並確認登入...";
        btn.disabled = false;
        btn.textContent = "重新產生二維碼";

        pollTimer = setInterval(() => pollStatus(data.clientId, data.requestId), 2500);
      } catch (e) {
        status.textContent = "錯誤：" + e.message;
        btn.disabled = false;
      }
    }

    async function pollStatus(clientId, requestId) {
      try {
        const res = await fetch("/api/poll", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ clientId, requestId })
        });
        const data = await res.json();

        if (data.status === "done" && data.refreshToken) {
          clearInterval(pollTimer);
          document.getElementById("qr-box").style.display = "none";
          document.getElementById("status").textContent = "伺服器記憶體已清空，請複製下方 Token：";
          document.getElementById("token-output").value = data.refreshToken;
          document.getElementById("result-box").style.display = "block";
        } else if (data.status === "expired") {
          clearInterval(pollTimer);
          document.getElementById("status").textContent = "二維碼已過期，請重新產生。";
        }
      } catch (e) {
        // 忽略單次網路波動，繼續輪詢
      }
    }

    function copyToken() {
      const textarea = document.getElementById("token-output");
      textarea.select();
      navigator.clipboard.writeText(textarea.value);
      alert("已複製到剪貼簿！");
    }
  </script>
</body>
</html>`;

export default {
  async fetch(request) {
    const url = new URL(request.url);

    // 1. 首頁 UI
    if (request.method === "GET" && url.pathname === "/") {
      return new Response(HTML_PAGE, {
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
        },
      });
    }

    // 2. 產生 Steam 掃碼會話
    if (request.method === "POST" && url.pathname === "/api/qr") {
      try {
        const body = new URLSearchParams({
          input_protobuf_encoded: buildBeginQRProtobuf(),
        });
        const resp = await fetch(STEAM_API_BEGIN_QR, {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
            "User-Agent":
              "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
          },
          body,
        });
        const buf = new Uint8Array(await resp.arrayBuffer());
        const parsed = parseBeginQRResponse(buf);
        return Response.json(parsed, {
          headers: { "Cache-Control": "no-store" },
        });
      } catch (err) {
        return Response.json({ error: err.message }, { status: 500 });
      }
    }

    // 3. 輪詢掃碼狀態並提取純 Web refresh_token
    if (request.method === "POST" && url.pathname === "/api/poll") {
      try {
        const { clientId, requestId } = await request.json();
        const body = new URLSearchParams({
          input_protobuf_encoded: buildPollProtobuf(clientId, requestId),
        });
        const resp = await fetch(STEAM_API_POLL, {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
            "User-Agent":
              "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
          },
          body,
        });

        const eresult = resp.headers.get("x-eresult");
        if (eresult && eresult !== "1") {
          // 27 = Expired
          if (eresult === "27") {
            return Response.json(
              { status: "expired" },
              { headers: { "Cache-Control": "no-store" } },
            );
          }
          return Response.json(
            { status: "pending" },
            { headers: { "Cache-Control": "no-store" } },
          );
        }

        const buf = new Uint8Array(await resp.arrayBuffer());
        const parsed = parsePollResponse(buf);

        if (parsed.refreshToken) {
          // 可選：驗證一次 finalizelogin 確保該 token 可正常換發 Web Cookie，但不保存任何 Set-Cookie
          const sessionId = crypto.randomUUID().replace(/-/g, "").slice(0, 24);
          await fetch(STEAM_FINALIZE_URL, {
            method: "POST",
            headers: {
              "Content-Type": "application/x-www-form-urlencoded",
              Origin: "https://store.steampowered.com",
              Referer: "https://store.steampowered.com/",
            },
            body: new URLSearchParams({
              nonce: parsed.refreshToken,
              sessionid: sessionId,
              redir:
                "https://store.steampowered.com/login/checkstoredlogin/?redirectURL=",
            }),
          });

          return Response.json(
            { status: "done", refreshToken: parsed.refreshToken },
            { headers: { "Cache-Control": "no-store" } },
          );
        }

        return Response.json(
          { status: "pending" },
          { headers: { "Cache-Control": "no-store" } },
        );
      } catch (err) {
        return Response.json({ error: err.message }, { status: 500 });
      }
    }

    return new Response("Not Found", { status: 404 });
  },
};
