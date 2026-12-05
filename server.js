import fastify from "fastify";
import cors from "@fastify/cors";
import fastifyStatic from "@fastify/static";
import fetch from "node-fetch";
import fs from "fs";
import path from "path";
import crypto from "crypto";
import { fileURLToPath } from "url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// ==================== CẤU HÌNH ====================
const PORT = process.env.PORT || 3000;
const MIN_SESSIONS = 5;
const KEYS_FILE = path.join(__dirname, "keys.json");

// Mật khẩu admin khó (có thể ghi đè bằng biến môi trường ADMIN_PASSWORD)
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "D3tR!x#984@Gb$2026*Z9";
const ADMIN_SALT = crypto.randomBytes(16).toString("hex");
const ADMIN_PASS_HASH = crypto.scryptSync(ADMIN_PASSWORD, ADMIN_SALT, 64);
const ADMIN_SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const adminTokens = new Map();

const API_URL_HU  = "https://wtx.tele68.com/v1/tx/lite-sessions?cp=R&cl=R&pf=web&at=83991213bfd4c554dc94bcd98979bdc5";
const API_URL_MD5 = "https://wtxmd52.tele68.com/v1/txmd5/sessions";

const HITCLUB_MD5_URL = "https://apihitclubhihi.onrender.com/api/hitclub/md5";
const HITCLUB_HU_URL  = "https://apihitclubhihi.onrender.com/api/hitclub/hu";
const MAX789_MD5_URL  = "https://taixiumd5.maksh3979madfw.com/api/md5luckydice/GetSoiCau";
const MAX789_HU_URL   = "https://taixiu.maksh3979madfw.com/api/luckydice/GetSoiCau";

const SUNWIN_TX_URL    = "https://exemption-continues-helmet-quit.trycloudflare.com/api/tx/history";
const SUNWIN_SICBO_URL = "https://api.wsktnus8.net/v2/history/getLastResult?gameId=ktrng_3979&size=100&tableId=39791215743193&curPage=1";

const BETVIP_HU_URL  = "https://wtx.macminim6.online/v1/tx/sessions";
const BETVIP_MD5_URL = "https://wtxmd52.macminim6.online/v1/txmd5/sessions";

const PACKAGES = {
  "12h":      { label: "12h / 15k",        price: "15k",  durationMs: 12 * 60 * 60 * 1000 },
  "1d":       { label: "1d / 25k",         price: "25k",  durationMs: 24 * 60 * 60 * 1000 },
  "3d":       { label: "3d / 50k",         price: "50k",  durationMs: 3 * 24 * 60 * 60 * 1000 },
  "7d":       { label: "7d / 100k",        price: "100k", durationMs: 7 * 24 * 60 * 60 * 1000 },
  "vinhvien": { label: "Vĩnh viễn / 350k", price: "350k", durationMs: null }
};

/* ================================================================
 *  CẤU HÌNH GAME (dùng chung cho ccccc.html và admin.html)
 * ================================================================ */
const GAMES = {
  lc79: {
    key: "lc79", name: "lc79", order: 1, maintenance: false,
    url: "https://play.lc79v.vin/",
    tables: {
      md5: { label: "MD5", feed: "lc79_md5" },
      hu:  { label: "HŨ",  feed: "lc79_hu"  }
    }
  },
  hitclub: {
    key: "hitclub", name: "hitclub", order: 2, maintenance: false,
    url: "",
    tables: {
      md5: { label: "MD5", feed: "hitclub_md5" },
      hu:  { label: "HŨ",  feed: "hitclub_hu"  }
    }
  },
  sunwin: {
    key: "sunwin", name: "sunwin", order: 3, maintenance: false,
    url: "",
    tables: {
      taixiu: { label: "TÀI XỈU", feed: "sunwin_taixiu" },
      sicbo:  { label: "SICBO",   feed: "sunwin_sicbo", hasVi: true }
    }
  },
  b52: {
    key: "b52", name: "b52", order: 4, maintenance: true,
    url: "",
    tables: {
      md5: { label: "MD5", feed: null },
      hu:  { label: "HŨ",  feed: null }
    }
  },
  betvip: {
    key: "betvip", name: "betvip", order: 5, maintenance: false,
    url: "",
    tables: {
      md5: { label: "MD5", feed: "betvip_md5" },
      hu:  { label: "HŨ",  feed: "betvip_hu"  }
    }
  },
  max789: {
    key: "max789", name: "max789", order: 6, maintenance: false,
    url: "",
    tables: {
      md5: { label: "MD5", feed: "max789_md5" },
      hu:  { label: "HŨ",  feed: "max789_hu"  }
    }
  }
};

function sortedGames() {
  return Object.values(GAMES).sort((a, b) => (a.order || 0) - (b.order || 0));
}

function publicGameList() {
  return sortedGames().map(g => ({
    key: g.key,
    name: g.name,
    maintenance: !!g.maintenance,
    url: g.url || ""
  }));
}

function adminGameList() {
  return sortedGames().map(g => ({
    key: g.key,
    name: g.name,
    maintenance: !!g.maintenance,
    tables: Object.entries(g.tables || {}).map(([k, t]) => ({ key: k, label: t.label }))
  }));
}

/* ================================================================
 *  XÁC THỰC ADMIN
 * ================================================================ */
function verifyAdminPassword(inputPass) {
  if (typeof inputPass !== "string" || inputPass.length === 0) return false;
  const derived = crypto.scryptSync(inputPass, ADMIN_SALT, 64);
  return crypto.timingSafeEqual(derived, ADMIN_PASS_HASH);
}

function createAdminToken() {
  const token = crypto.randomBytes(32).toString("hex");
  const expiresAt = Date.now() + ADMIN_SESSION_TTL_MS;
  adminTokens.set(token, expiresAt);
  return { token, expiresAt };
}

function isAdminTokenValid(token) {
  if (!token || typeof token !== "string") return false;
  const exp = adminTokens.get(token);
  if (!exp) return false;
  if (exp <= Date.now()) {
    adminTokens.delete(token);
    return false;
  }
  return true;
}

async function requireAdminAuth(request, reply) {
  const authHeader = request.headers["authorization"] || "";
  const bearer = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
  const token = request.headers["x-admin-token"] || bearer;
  if (!isAdminTokenValid(token)) {
    return reply.status(401).send({ error: "Chưa xác thực admin hoặc phiên đã hết hạn." });
  }
}

/* ================================================================
 *  QUẢN LÝ KEY (TẠO, KÍCH HOẠT 1 THIẾT BỊ, TỰ ĐỘNG XOÁ KHI HẾT HẠN)
 * ================================================================ */
let keysStore = [];

function loadKeysFromDisk() {
  try {
    if (fs.existsSync(KEYS_FILE)) {
      const raw = fs.readFileSync(KEYS_FILE, "utf8");
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        keysStore = parsed;
      }
    }
  } catch (e) {
    console.error("❌ Lỗi đọc keys.json:", e.message);
    keysStore = [];
  }
}

function saveKeysToDisk() {
  try {
    fs.writeFileSync(KEYS_FILE, JSON.stringify(keysStore, null, 2), "utf8");
  } catch (e) {
    console.error("❌ Lỗi ghi keys.json:", e.message);
  }
}

function randomSeg3() {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  let out = "";
  const bytes = crypto.randomBytes(3);
  for (let i = 0; i < 3; i++) {
    out += chars[bytes[i] % chars.length];
  }
  return out;
}

function generateUniqueKeyCode() {
  let code = "";
  do {
    code = `Detrix-${randomSeg3()}-${randomSeg3()}-${randomSeg3()}`;
  } while (keysStore.some(k => k.key === code));
  return code;
}

function purgeExpiredKeys() {
  const now = Date.now();
  const before = keysStore.length;
  keysStore = keysStore.filter(item => {
    if (!item.expiresAt) return true;
    return item.expiresAt > now;
  });
  if (keysStore.length !== before) {
    saveKeysToDisk();
  }
}

function createKeys(pkgId, count = 1, hoursOverride = null) {
  purgeExpiredKeys();

  let pkg = PACKAGES[pkgId];
  let effectivePkgId = pkgId;

  const hoursNum = Number(hoursOverride);
  if (!pkg && Number.isFinite(hoursNum) && hoursNum > 0) {
    const h = Math.min(Math.max(Math.round(hoursNum), 1), 8760);
    pkg = { label: `${h} giờ`, price: "-", durationMs: h * 60 * 60 * 1000 };
    effectivePkgId = `custom-${h}h`;
  }

  if (!pkg) return null;

  const qty = Math.min(Math.max(parseInt(count, 10) || 1, 1), 50);
  const created = [];
  const now = Date.now();

  for (let i = 0; i < qty; i++) {
    const entry = {
      key: generateUniqueKeyCode(),
      pkg: effectivePkgId,
      pkgLabel: pkg.label,
      durationMs: pkg.durationMs,
      createdAt: now,
      activatedAt: null,
      expiresAt: null,
      deviceId: null
    };
    keysStore.unshift(entry);
    created.push(entry);
  }

  saveKeysToDisk();
  return created;
}

function verifyOrActivateKey(keyCode, deviceId) {
  purgeExpiredKeys();
  const cleanKey = String(keyCode || "").trim();
  const cleanDev = String(deviceId || "").trim();

  if (!cleanKey || !cleanDev) {
    return { valid: false, reason: "Thiếu mã key hoặc ID thiết bị." };
  }

  const idx = keysStore.findIndex(k => k.key === cleanKey);
  if (idx === -1) {
    return { valid: false, reason: "Key không tồn tại hoặc đã hết hạn / bị xoá." };
  }

  const item = keysStore[idx];
  const now = Date.now();

  if (item.expiresAt && item.expiresAt <= now) {
    keysStore.splice(idx, 1);
    saveKeysToDisk();
    return { valid: false, reason: "Key đã hết hạn và đã bị xoá." };
  }

  if (!item.deviceId) {
    item.deviceId = cleanDev;
    item.activatedAt = now;
    item.expiresAt = item.durationMs ? now + item.durationMs : null;
    saveKeysToDisk();
  } else if (item.deviceId !== cleanDev) {
    return { valid: false, reason: "Key này đã được kích hoạt trên thiết bị khác (chỉ dùng 1 thiết bị)." };
  }

  const remainingMs = item.expiresAt ? Math.max(0, item.expiresAt - now) : null;
  const remainingHours = remainingMs !== null ? Number((remainingMs / (1000 * 60 * 60)).toFixed(2)) : null;

  return {
    valid: true,
    key: item.key,
    pkg: item.pkg,
    pkgLabel: item.pkgLabel,
    deviceId: item.deviceId,
    expiresAt: item.expiresAt,
    remainingMs,
    remainingHours
  };
}

function getKeysSummaryForAdmin() {
  purgeExpiredKeys();
  const now = Date.now();

  const unused = [];
  const used = [];

  for (const item of keysStore) {
    if (!item.deviceId) {
      unused.push({
        key: item.key,
        pkg: item.pkg,
        pkgLabel: item.pkgLabel,
        createdAt: item.createdAt
      });
    } else {
      const isPermanent = !item.expiresAt;
      const remMs = isPermanent ? null : Math.max(0, item.expiresAt - now);
      const remHours = isPermanent ? null : Number((remMs / (1000 * 60 * 60)).toFixed(2));
      used.push({
        key: item.key,
        pkg: item.pkg,
        pkgLabel: item.pkgLabel,
        deviceId: item.deviceId,
        activatedAt: item.activatedAt,
        expiresAt: item.expiresAt,
        isPermanent,
        remainingMs: remMs,
        remainingHours: remHours
      });
    }
  }

  return { unused, used };
}

function deleteKeyByCode(keyCode) {
  purgeExpiredKeys();
  const cleanKey = String(keyCode || "").trim();
  const before = keysStore.length;
  keysStore = keysStore.filter(k => k.key !== cleanKey);
  if (keysStore.length !== before) {
    saveKeysToDisk();
    return true;
  }
  return false;
}
/* ================================================================
 *  PATTERN DATABASE & CẤU HÌNH THUẬT TOÁN NÂNG CẤP
 * ================================================================ */
const PATTERN_DATABASE = {
  // CẦU ĐƠN GIẢN
  "1-1":        { patterns: ["tx", "xt"],                     weight: 1.0 },
  "bet_2":      { patterns: ["tt", "xx"],                     weight: 1.1 },
  "bet_3":      { patterns: ["ttt", "xxx"],                   weight: 1.3 },
  "bet_4":      { patterns: ["tttt", "xxxx"],                 weight: 1.4 },
  "bet_5":      { patterns: ["ttttt", "xxxxx"],               weight: 1.5 },
  "bet_6":      { patterns: ["tttttt", "xxxxxx"],             weight: 1.6 },
  "2-2":        { patterns: ["ttxx", "xxtt"],                 weight: 1.2 },
  "3-3":        { patterns: ["tttxxx", "xxxttt"],             weight: 1.3 },
  "4-4":        { patterns: ["ttttxxxx", "xxxxtttt"],         weight: 1.3 },
  "5-5":        { patterns: ["tttttxxxxx", "xxxxxttttt"],     weight: 1.2 },

  // CẦU PHỨC TẠP
  "1-2-1":      { patterns: ["txxxt", "xtttx"],               weight: 1.4 },
  "2-1-2":      { patterns: ["ttxtt", "xxtxx"],               weight: 1.4 },
  "1-2-3":      { patterns: ["txxttt", "xttxxx"],             weight: 1.2 },
  "3-2-3":      { patterns: ["tttxttt", "xxxtxxx"],           weight: 1.3 },
  "4-2-4":      { patterns: ["ttttxxtttt", "xxxxttxxxx"],     weight: 1.2 },
  "3-1-3":      { patterns: ["tttxttt", "xxxtxxx"],           weight: 1.3 },
  "1-3-1":      { patterns: ["txtttx", "xtxxxt"],             weight: 1.3 },
  "2-3-2":      { patterns: ["ttxxtt", "xxttxx"],             weight: 1.3 },
  "3-4-3":      { patterns: ["tttxxxxttt", "xxxttttxxx"],     weight: 1.2 },

  // ZIGZAG
  "zigzag_2":   { patterns: ["txtx", "xtxt"],                 weight: 1.1 },
  "zigzag_3":   { patterns: ["txtxt", "xtxtx"],               weight: 1.3 },
  "zigzag_4":   { patterns: ["txtxtx", "xtxtxt"],             weight: 1.4 },
  "zigzag_5":   { patterns: ["txtxtxt", "xtxtxtx"],           weight: 1.5 },
  "zigzag_6":   { patterns: ["txtxtxtx", "txtxtxtxt"],        weight: 1.5 },

  // CHU KỲ HỖN HỢP
  "1-2-1-2":    { patterns: ["txxxtx", "xtttxt"],             weight: 1.3 },
  "2-1-2-1":    { patterns: ["ttxttx", "xxtxxt"],             weight: 1.3 },
  "1-1-2-2":    { patterns: ["txttxx", "xtxxxt"],             weight: 1.2 },
  "2-2-1-1":    { patterns: ["ttxxtx", "xxttxx"],             weight: 1.2 },
  "1-1-1-2":    { patterns: ["txttx", "xtxxt"],               weight: 1.2 },

  // ĐỐI XỨNG
  "symmetry_3": { patterns: ["ttxxtt", "xxttxx"],             weight: 1.3 },
  "symmetry_4": { patterns: ["tttxxxttt", "xxxxttxxx"],       weight: 1.4 }
};

const LENGTH_WEIGHT = { 2: 1.2, 3: 1.3, 4: 1.2, 5: 1.1, 6: 1.0, 7: 1.0, 8: 0.9 };

const DEFAULT_ALGO_CONFIG = {
  lookback: 15,
  temperature: 0.8,
  halfLife: 5,
  fuzzyThreshold: 0.6,
  mismatchPenalty: 0.15,
  priorStrength: 10,
  ensembleWeights: { pattern: 0.5, markov: 0.2, runLength: 0.3 },
  platt: { a: 1, b: 0 }
};

function normSide(r) {
  if (r == null) return null;
  if (r === 0 || r === "0") return "TAI";
  if (r === 1 || r === "1") return "XIU";
  const s = String(r).trim().toUpperCase();
  if (s === "TAI" || s === "TÀI" || s === "T" || s === "B" || s === "BIG") return "TAI";
  if (s === "XIU" || s === "XỈU" || s === "X" || s === "S" || s === "SMALL") return "XIU";
  return null;
}
const labelSide = s => s === "TAI" ? "TÀI" : "XỈU";
const opposite  = s => s === "TAI" ? "XIU" : "TAI";

function judge(predictSide, actual) {
  const p = normSide(predictSide);
  const a = normSide(actual);
  if (!p || !a) return null;
  return p === a;
}

function clamp(val, min, max) {
  return Math.min(max, Math.max(min, val));
}

function sigmoid(x) {
  if (x >= 0) {
    const z = Math.exp(-x);
    return 1 / (1 + z);
  }
  const z = Math.exp(x);
  return z / (1 + z);
}

function getPatternGroup(name) {
  if (name.startsWith("bet_")) return "bet";
  if (name.startsWith("zigzag_")) return "zigzag";
  if (name.startsWith("symmetry_")) return "symmetry";
  return "complex";
}

function getLengthWeight(len) {
  if (LENGTH_WEIGHT[len] !== undefined) return LENGTH_WEIGHT[len];
  if (len < 2) return 1.0;
  return 0.9;
}

// [1] FUZZY MATCHING
function computeFuzzySimilarity(subSeq, pattern, mismatchPenalty) {
  const len = pattern.length;
  if (len === 0 || subSeq.length !== len) return 0;
  let matches = 0;
  for (let i = 0; i < len; i++) {
    if (subSeq[i] === pattern[i]) matches++;
  }
  const mismatches = len - matches;
  return Math.max(0, (matches - mismatchPenalty * mismatches) / len);
}

// [4] BAYESIAN WEIGHT
function computeBayesianWeight(baseWeight, patternState, priorStrength) {
  if (!patternState || typeof patternState.alpha !== "number" || typeof patternState.beta !== "number") {
    return clamp(baseWeight, 0.3, 2.0);
  }
  const alpha = Math.max(0, patternState.alpha);
  const beta = Math.max(0, patternState.beta);
  const total = alpha + beta;
  if (total <= 0) return clamp(baseWeight, 0.3, 2.0);

  const smoothedHitRate = alpha / total;
  const sampleConfidence = total / (total + priorStrength);
  const bayesWeight = smoothedHitRate * 2 * sampleConfidence + baseWeight * (1 - sampleConfidence);
  return clamp(bayesWeight, 0.3, 2.0);
}

// [5] REGIME DETECTION (trên 20 phiên gần nhất)
function detectRegime(charSeq) {
  const recent = charSeq.slice(-20);
  const n = recent.length;
  if (n < 2) {
    return {
      regime: "mixed",
      regimeStrength: 0.5,
      currentRun: n,
      multipliers: { bet: 1.0, zigzag: 1.0, complex: 1.0, symmetry: 1.0 }
    };
  }

  let sameCount = 0;
  for (let i = 1; i < n; i++) {
    if (recent[i] === recent[i - 1]) sameCount++;
  }
  const streakRatio = sameCount / (n - 1);
  const alternateRatio = 1 - streakRatio;

  let currentRun = 1;
  for (let i = charSeq.length - 1; i > 0; i--) {
    if (charSeq[i] === charSeq[i - 1]) currentRun++;
    else break;
  }

  if (streakRatio > 0.65) {
    return {
      regime: "streak",
      regimeStrength: streakRatio,
      currentRun,
      multipliers: { bet: 1.4, zigzag: 0.6, complex: 1.0, symmetry: 1.0 }
    };
  }
  if (alternateRatio > 0.65) {
    return {
      regime: "alternate",
      regimeStrength: alternateRatio,
      currentRun,
      multipliers: { bet: 0.5, zigzag: 1.5, complex: 1.2, symmetry: 1.3 }
    };
  }
  return {
    regime: "mixed",
    regimeStrength: Math.max(streakRatio, alternateRatio),
    currentRun,
    multipliers: { bet: 1.0, zigzag: 1.0, complex: 1.0, symmetry: 1.0 }
  };
}

// [1] + [2] + [3] + [4] + [5] PATTERN EXPERT
function runPatternExpert(charSeq, regimeInfo, cfg, patternStates) {
  const windowSeq = charSeq.slice(-cfg.lookback);
  const winLen = windowSeq.length;
  const lastChar = charSeq[charSeq.length - 1];
  const lastSide = lastChar === "t" ? "TAI" : "XIU";

  const matchedCandidates = [];

  for (const [name, meta] of Object.entries(PATTERN_DATABASE)) {
    const group = getPatternGroup(name);
    const regimeMult = regimeInfo.multipliers[group] ?? 1.0;
    const state = patternStates ? patternStates[name] : null;
    const effWeight = computeBayesianWeight(meta.weight, state, cfg.priorStrength);

    for (const pat of meta.patterns) {
      const pLen = pat.length;
      if (pLen > winLen) continue;

      const lWeight = getLengthWeight(pLen);
      const isBet = name.startsWith("bet_");
      const predSide = isBet ? lastSide : opposite(lastSide);

      // Sliding window trên đuôi chuỗi (distance = số phiên từ vị trí khớp đến hiện tại)
      for (let endIdx = winLen; endIdx >= pLen; endIdx--) {
        const startIdx = endIdx - pLen;
        const distance = winLen - endIdx;
        const subStr = windowSeq.slice(startIdx, endIdx);

        const similarity = computeFuzzySimilarity(subStr, pat, cfg.mismatchPenalty);
        if (similarity < cfg.fuzzyThreshold) continue;

        // [2] TIME-DECAY SCORING + [5] REGIME MULTIPLIER
        const decay = Math.pow(0.5, distance / cfg.halfLife);
        const score = effWeight * lWeight * similarity * decay * 2 * regimeMult;

        matchedCandidates.push({
          name,
          pattern: pat,
          prediction: predSide,
          score,
          similarity
        });
      }
    }
  }

  // [3] SOFTMAX VOTE (trừ maxScore để tránh tràn số mũ Math.exp)
  let pT = 0.5;
  let pX = 0.5;

  if (matchedCandidates.length > 0) {
    const T = Math.max(0.05, cfg.temperature);
    const maxScore = matchedCandidates.reduce((m, c) => (c.score > m ? c.score : m), -Infinity);
    let sumExpT = 0;
    let sumExpX = 0;

    for (const c of matchedCandidates) {
      const w = Math.exp((c.score - maxScore) / T);
      if (c.prediction === "TAI") sumExpT += w;
      else sumExpX += w;
    }

    const totalExp = sumExpT + sumExpX;
    if (totalExp > 0) {
      pT = sumExpT / totalExp;
      pX = sumExpX / totalExp;
    }
  }

  const topPatterns = matchedCandidates
    .slice()
    .sort((a, b) => b.score - a.score)
    .slice(0, 5)
    .map(item => ({
      name: item.name,
      pattern: item.pattern,
      prediction: item.prediction,
      score: Number(item.score.toFixed(4)),
      similarity: Number(item.similarity.toFixed(4))
    }));

  return { pT, pX, topPatterns };
}

// [6.2] MARKOV EXPERT (order-1, Laplace +1 trên toàn history)
function runMarkovExpert(charSeq) {
  if (charSeq.length < 2) {
    return { pT: 0.5, pX: 0.5 };
  }
  const lastChar = charSeq[charSeq.length - 1];
  let countToT = 0;
  let countToX = 0;

  for (let i = 0; i < charSeq.length - 1; i++) {
    if (charSeq[i] === lastChar) {
      if (charSeq[i + 1] === "t") countToT++;
      else if (charSeq[i + 1] === "x") countToX++;
    }
  }

  // Laplace smoothing prior +1
  const pT = (countToT + 1) / (countToT + countToX + 2);
  const pX = 1 - pT;
  return { pT, pX };
}

// [6.3] RUN-LENGTH EXPERT
function runRunLengthExpert(charSeq, currentRun) {
  const lastChar = charSeq[charSeq.length - 1];
  const streakSide = lastChar === "t" ? "TAI" : "XIU";

  let probFollow = 0.5;
  if (currentRun >= 4) probFollow = 0.65;
  else if (currentRun === 3) probFollow = 0.58;

  if (streakSide === "TAI") {
    return { pT: probFollow, pX: 1 - probFollow };
  }
  return { pT: 1 - probFollow, pX: probFollow };
}

/**
 * Hàm phân tích cầu chính — tương thích cả input mảng sessions hoặc chuỗi 't'/'x'
 * @param {Array|string} inputSessions - Mảng session [{result}] (cũ->mới) hoặc chuỗi 'txttx...'
 * @param {object} brainOrOptions - Có thể truyền brain object của feed hoặc { config, patternStates }
 */
function analyzeSequence(inputSessions, brainOrOptions = {}) {
  const userCfg = (brainOrOptions && brainOrOptions.config) || {};
  const patternStates = (brainOrOptions && (brainOrOptions.patternStates || brainOrOptions.patterns)) || null;

  const cfg = {
    ...DEFAULT_ALGO_CONFIG,
    ...userCfg,
    ensembleWeights: {
      ...DEFAULT_ALGO_CONFIG.ensembleWeights,
      ...(userCfg.ensembleWeights || {})
    },
    platt: {
      ...DEFAULT_ALGO_CONFIG.platt,
      ...(userCfg.platt || {})
    }
  };

  let charSeq = "";
  if (typeof inputSessions === "string") {
    charSeq = inputSessions.toLowerCase().replace(/[^tx]/g, "");
  } else if (Array.isArray(inputSessions)) {
    for (const s of inputSessions) {
      const side = normSide(typeof s === "string" ? s : s?.result);
      if (side === "TAI") charSeq += "t";
      else if (side === "XIU") charSeq += "x";
    }
  }

  if (charSeq.length === 0) {
    return {
      prediction: "TAI",
      probability: 0.5,
      confidence: 50,
      regime: "mixed",
      regimeStrength: 0.5,
      currentRun: 0,
      breakdown: {
        pattern:   { pT: 0.5, pX: 0.5 },
        markov:    { pT: 0.5, pX: 0.5 },
        runLength: { pT: 0.5, pX: 0.5 }
      },
      topPatterns: []
    };
  }

  // [5] Regime Detection
  const regimeInfo = detectRegime(charSeq);

  // [6] Ensemble 3 chuyên gia
  const patternRes = runPatternExpert(charSeq, regimeInfo, cfg, patternStates);
  const markovRes  = runMarkovExpert(charSeq);
  const runRes     = runRunLengthExpert(charSeq, regimeInfo.currentRun);

  const wP = cfg.ensembleWeights.pattern;
  const wM = cfg.ensembleWeights.markov;
  const wR = cfg.ensembleWeights.runLength;
  const wSum = (wP + wM + wR) || 1;

  const pT_final = (wP * patternRes.pT + wM * markovRes.pT + wR * runRes.pT) / wSum;
  const pX_final = (wP * patternRes.pX + wM * markovRes.pX + wR * runRes.pX) / wSum;

  const prediction = pT_final >= pX_final ? "TAI" : "XIU";
  const rawProb = Math.max(pT_final, pX_final);

  // [7] Platt Scaling Calibration (mặc định a=1, b=0 -> không đổi)
  const a = Number.isFinite(cfg.platt.a) ? cfg.platt.a : 1;
  const b = Number.isFinite(cfg.platt.b) ? cfg.platt.b : 0;
  const calibratedProb = (a === 1 && b === 0) ? rawProb : sigmoid(a * rawProb + b);

  return {
    prediction,
    probability: Number(rawProb.toFixed(4)),
    confidence: Number((calibratedProb * 100).toFixed(2)),
    regime: regimeInfo.regime,
    regimeStrength: Number(regimeInfo.regimeStrength.toFixed(4)),
    currentRun: regimeInfo.currentRun,
    breakdown: {
      pattern:   { pT: Number(patternRes.pT.toFixed(4)), pX: Number(patternRes.pX.toFixed(4)) },
      markov:    { pT: Number(markovRes.pT.toFixed(4)),  pX: Number(markovRes.pX.toFixed(4))  },
      runLength: { pT: Number(runRes.pT.toFixed(4)),     pX: Number(runRes.pX.toFixed(4))     }
    },
    topPatterns: patternRes.topPatterns
  };
}
/* ================================================================
 *  BỘ NÃO CÓ TRỌNG SỐ + TỰ RESET KHI SAI LIÊN TIẾP
 * ================================================================ */
const BRAIN_DEFAULT = { pattern: 1, markov: 1, runLength: 1 };
const MAX_LOSE_STREAK = 5;
const W_MAX = 1.85, W_MIN = 0.30;

function newBrain() {
  return {
    weights: { ...BRAIN_DEFAULT },
    patternStates: {},
    loseStreak: 0,
    winStreak: 0,
    bestWinStreak: 0,
    resets: 0,
    lastResetAt: null,
    scored: 0,
    hits: 0
  };
}

function ensureBrain(feed) {
  if (!feed.brain) feed.brain = newBrain();
  if (!feed.brain.weights) feed.brain.weights = { ...BRAIN_DEFAULT };
  if (!feed.brain.patternStates) feed.brain.patternStates = {};
  for (const k of Object.keys(BRAIN_DEFAULT)) {
    if (typeof feed.brain.weights[k] !== "number") feed.brain.weights[k] = BRAIN_DEFAULT[k];
  }
  return feed.brain;
}

function pickFromBreakdown(sideObj) {
  if (!sideObj || typeof sideObj.pT !== "number" || typeof sideObj.pX !== "number") return null;
  if (Math.abs(sideObj.pT - sideObj.pX) < 1e-6) return null;
  return sideObj.pT > sideObj.pX ? "TAI" : "XIU";
}

function resetBrain(feed, why) {
  const b = ensureBrain(feed);
  b.weights = { ...BRAIN_DEFAULT };
  b.loseStreak = 0;
  b.winStreak = 0;
  b.resets += 1;
  b.lastResetAt = Date.now();
  console.log(`🧠 [${feed.label}] RESET NÃO (${why}) — trọng số về mặc định, tổng reset: ${b.resets}`);
}

function learnBrain(feed, rec) {
  const b = ensureBrain(feed);
  const votes = rec.votes || {};
  const actual = rec.actual;
  if (!actual) return;

  for (const key of Object.keys(BRAIN_DEFAULT)) {
    const vote = votes[key];
    if (!vote) continue;
    if (vote === actual) {
      b.weights[key] = Math.min(W_MAX, b.weights[key] * (rec.correct ? 1.07 : 1.03));
    } else {
      b.weights[key] = Math.max(W_MIN, b.weights[key] * (rec.correct ? 0.95 : 0.90));
    }
  }

  b.scored += 1;
  if (rec.correct) {
    b.hits += 1;
    b.loseStreak = 0;
    b.winStreak += 1;
    if (b.winStreak > b.bestWinStreak) b.bestWinStreak = b.winStreak;
  } else {
    b.loseStreak += 1;
    b.winStreak = 0;
    if (b.loseStreak > MAX_LOSE_STREAK) {
      resetBrain(feed, `sai ${b.loseStreak} phiên liên tiếp`);
    }
  }
}

function predict(sessions, brain) {
  const bWeights = (brain && brain.weights) || BRAIN_DEFAULT;
  const patternStates = (brain && brain.patternStates) || null;

  if (!sessions || sessions.length < MIN_SESSIONS) {
    return {
      prediction: "TAI",
      probability: 0.5,
      confidence: 0.5,
      confidencePercent: 50,
      regime: "mixed",
      regimeStrength: 0.5,
      currentRun: 0,
      breakdown: {
        pattern:   { pT: 0.5, pX: 0.5 },
        markov:    { pT: 0.5, pX: 0.5 },
        runLength: { pT: 0.5, pX: 0.5 }
      },
      topPatterns: [],
      matchedPatterns: [],
      votes: {},
      reason: "Không đủ dữ liệu"
    };
  }

  // Kết hợp trọng số nền với trọng số thích nghi của bộ não
  const ensembleWeights = {
    pattern:   DEFAULT_ALGO_CONFIG.ensembleWeights.pattern   * (bWeights.pattern   ?? 1),
    markov:    DEFAULT_ALGO_CONFIG.ensembleWeights.markov    * (bWeights.markov    ?? 1),
    runLength: DEFAULT_ALGO_CONFIG.ensembleWeights.runLength * (bWeights.runLength ?? 1)
  };

  const analysis = analyzeSequence(sessions, {
    config: { ensembleWeights },
    patternStates
  });

  const votes = {
    pattern:   pickFromBreakdown(analysis.breakdown.pattern),
    markov:    pickFromBreakdown(analysis.breakdown.markov),
    runLength: pickFromBreakdown(analysis.breakdown.runLength)
  };

  const matchedPatterns = analysis.topPatterns.map(tp => ({
    name: tp.name,
    pattern: tp.pattern,
    weight: tp.score,
    similarity: tp.similarity,
    vote: tp.prediction
  }));

  return {
    prediction: analysis.prediction,
    probability: analysis.probability,
    confidence: analysis.confidence / 100, // tương thích tỷ lệ [0..1] cho caller cũ
    confidencePercent: analysis.confidence, // calibrated * 100
    regime: analysis.regime,
    regimeStrength: analysis.regimeStrength,
    currentRun: analysis.currentRun,
    breakdown: analysis.breakdown,
    topPatterns: analysis.topPatterns,
    matchedPatterns,
    votes,
    reason: `Regime=${analysis.regime}(run=${analysis.currentRun}) | pT=${analysis.breakdown.pattern.pT} | Top=${analysis.topPatterns[0]?.name || "none"}`
  };
}

/* ================================================================
 *  GỢI Ý 3 VỊ (SICBO) — tính theo phân phối xúc xắc + lịch sử thật
 * ================================================================ */
const DICE_SUM_THEORY = {
  3:1, 4:3, 5:6, 6:10, 7:15, 8:21, 9:25, 10:27,
  11:27, 12:25, 13:21, 14:15, 15:10, 16:6, 17:3, 18:1
};

function predictSicboVi(predictionSide, history) {
  const side = normSide(predictionSide) || "TAI";
  const pool = side === "TAI" ? [11, 12, 13, 14, 15, 16, 17] : [4, 5, 6, 7, 8, 9, 10];

  const recent = (history || []).slice(0, 30);
  const histFreq = new Map();
  let histTotal = 0;
  for (const h of recent) {
    const sum = Number(h.score) || (Array.isArray(h.dice) ? h.dice.reduce((a, b) => a + b, 0) : 0);
    if (!sum) continue;
    histFreq.set(sum, (histFreq.get(sum) || 0) + 1);
    histTotal++;
  }

  const faceFreq = new Array(7).fill(0);
  let faceTotal = 0;
  for (const h of (history || []).slice(0, 60)) {
    if (!Array.isArray(h.dice)) continue;
    for (const d of h.dice) {
      const n = Number(d);
      if (n >= 1 && n <= 6) { faceFreq[n]++; faceTotal++; }
    }
  }
  const faceP = new Array(7).fill(0);
  for (let f = 1; f <= 6; f++) {
    faceP[f] = faceTotal >= 30 ? (faceFreq[f] + 6) / (faceTotal + 36) : 1 / 6;
  }

  const conv = new Map();
  for (let a = 1; a <= 6; a++)
    for (let b = 1; b <= 6; b++)
      for (let c = 1; c <= 6; c++) {
        const sum = a + b + c;
        conv.set(sum, (conv.get(sum) || 0) + faceP[a] * faceP[b] * faceP[c]);
      }

  const scoreOf = v => {
    const theory = DICE_SUM_THEORY[v] || 1;
    const th = theory / 27;
    const bl = conv.get(v) || 0;
    const hs = histTotal ? (histFreq.get(v) || 0) / histTotal : th;
    return 0.45 * th + 0.35 * hs + 0.20 * bl;
  };

  const ranked = [...pool].sort((a, b) => scoreOf(b) - scoreOf(a));
  const picked = ranked.slice(0, 3).sort((a, b) => a - b);
  return picked;
    }
/* ================================================================
 *  CHUẨN HÓA & ĐỒNG BỘ DỮ LIỆU CÁC NGUỒN GAME
 * ================================================================ */
function extractRawArray(data) {
  if (Array.isArray(data)) return data;
  if (!data || typeof data !== "object") return [];
  if (Array.isArray(data.history)) return data.history;
  if (Array.isArray(data.list)) return data.list;
  if (Array.isArray(data.data)) return data.data;
  if (Array.isArray(data.sessions)) return data.sessions;
  if (Array.isArray(data.records)) return data.records;
  if (data.data && Array.isArray(data.data.list)) return data.data.list;
  if (data.data && Array.isArray(data.data.history)) return data.data.history;
  if (data.data && Array.isArray(data.data.records)) return data.data.records;
  if (Array.isArray(data.resultList)) return data.resultList;
  if (data.data && Array.isArray(data.data.resultList)) return data.data.resultList;
  if (data.data && data.data.data && Array.isArray(data.data.data.resultList)) return data.data.data.resultList;
  return [];
}

function parseDiceArray(item) {
  if (
    item.FirstDice !== undefined ||
    item.SecondDice !== undefined ||
    item.ThirdDice !== undefined
  ) {
    return [
      Number(item.FirstDice) || 0,
      Number(item.SecondDice) || 0,
      Number(item.ThirdDice) || 0
    ];
  }

  if (
    item.xuc_xac_1 !== undefined ||
    item.xuc_xac_2 !== undefined ||
    item.xuc_xac_3 !== undefined
  ) {
    return [
      Number(item.xuc_xac_1) || 0,
      Number(item.xuc_xac_2) || 0,
      Number(item.xuc_xac_3) || 0
    ];
  }

  if (Array.isArray(item.facesList) && item.facesList.length >= 3) {
    return item.facesList.slice(0, 3).map(v => Number(v) || 0);
  }
  if (typeof item.keyR === "string" && /^\d-\d-\d$/.test(item.keyR.trim())) {
    return item.keyR.trim().split("-").map(Number);
  }
  if (Array.isArray(item.faces) && item.faces.length >= 3) {
    return item.faces.slice(0, 3).map(v => Number(v) || 0);
  }

  const rawDice =
    item.dices ??
    item.dice ??
    item.Dice ??
    item.xucXac ??
    item.XucXac ??
    item.resultDice ??
    item.diceList;

  if (Array.isArray(rawDice) && rawDice.length >= 3) {
    return rawDice.slice(0, 3).map(v => Number(v) || 0);
  }
  if (typeof rawDice === "string") {
    const nums = rawDice.match(/\d/g);
    if (nums && nums.length >= 3) return nums.slice(0, 3).map(Number);
  }
  return [0, 0, 0];
}

function normalizeFeedData(data, mode = "hu") {
  const rows = extractRawArray(data);
  if (!rows.length) return [];

  const parsed = [];
  for (const item of rows) {
    if (!item || typeof item !== "object") continue;

    const sessionRaw =
      item.SessionId ??
      item.phien ??
      item.Phien ??
      item.gameNum ??
      item.issue ??
      item.roundId ??
      item.gameNo ??
      item.id ??
      item.session;

    const sessionNum = Number(String(sessionRaw ?? "").replace(/[^0-9]/g, ""));
    const session = Number.isFinite(sessionNum) ? sessionNum : NaN;
    if (!Number.isFinite(session) || session <= 0) continue;

    const dice = parseDiceArray(item);
    const sumDice = dice.reduce((a, b) => a + b, 0);
    const pointRaw =
      item.DiceSum ??
      item.tong ??
      item.Tong ??
      item.point ??
      item.score ??
      item.Point ??
      item.Score ??
      item.total ??
      item.sum;

    const score = Number.isFinite(Number(pointRaw)) && Number(pointRaw) > 0
      ? Number(pointRaw)
      : sumDice;

    let result = null;
    if (mode === "md5" && item.resultTruyenThong) {
      result = normSide(item.resultTruyenThong);
    }
    if (!result && item.resultType !== undefined && item.resultType !== null) {
      result = normSide(item.resultType === 3 || item.resultType === "3" ? "TAI"
                      : item.resultType === 4 || item.resultType === "4" ? "XIU" : null);
    }
    if (!result && item.BetSide !== undefined && item.BetSide !== null) {
      result = normSide(item.BetSide);
    }
    if (!result) {
      const rawSide =
        item.ket_qua ??
        item.ketQua ??
        item.KetQua ??
        item.result ??
        item.Result ??
        item.side ??
        item.winner;
      result = normSide(rawSide);
    }
    if (!result && score > 0) {
      result = score >= 11 ? "TAI" : "XIU";
    }
    if (!result) continue;

    parsed.push({ session, dice, score, result });
  }

  const uniqueMap = new Map();
  for (const row of parsed) {
    uniqueMap.set(row.session, row);
  }
  return Array.from(uniqueMap.values()).sort((a, b) => a.session - b.session);
}

const FEEDS = {
  lc79_hu: {
    label: "HŨ",
    url: API_URL_HU,
    mode: "hu",
    history: [],
    currentSessionId: null,
    predictionLog: [],
    brain: newBrain(),
    loadedOnce: false
  },
  lc79_md5: {
    label: "MD5",
    url: API_URL_MD5,
    mode: "md5",
    history: [],
    currentSessionId: null,
    predictionLog: [],
    brain: newBrain(),
    loadedOnce: false
  },
  hitclub_hu: {
    label: "HitClub Hũ",
    url: HITCLUB_HU_URL,
    mode: "hu",
    history: [],
    currentSessionId: null,
    predictionLog: [],
    brain: newBrain(),
    loadedOnce: false
  },
  hitclub_md5: {
    label: "HitClub MD5",
    url: HITCLUB_MD5_URL,
    mode: "md5",
    history: [],
    currentSessionId: null,
    predictionLog: [],
    brain: newBrain(),
    loadedOnce: false
  },
  sunwin_taixiu: {
    label: "Sunwin Tài Xỉu",
    url: SUNWIN_TX_URL,
    mode: "hu",
    history: [],
    currentSessionId: null,
    predictionLog: [],
    brain: newBrain(),
    loadedOnce: false
  },
  sunwin_sicbo: {
    label: "Sunwin Sicbo",
    url: SUNWIN_SICBO_URL,
    mode: "hu",
    hasVi: true,
    history: [],
    currentSessionId: null,
    predictionLog: [],
    brain: newBrain(),
    loadedOnce: false
  },
  betvip_hu: {
    label: "Betvip Hũ",
    url: BETVIP_HU_URL,
    mode: "hu",
    history: [],
    currentSessionId: null,
    predictionLog: [],
    brain: newBrain(),
    loadedOnce: false
  },
  betvip_md5: {
    label: "Betvip MD5",
    url: BETVIP_MD5_URL,
    mode: "md5",
    history: [],
    currentSessionId: null,
    predictionLog: [],
    brain: newBrain(),
    loadedOnce: false
  },
  max789_hu: {
    label: "Max789 Hũ",
    url: MAX789_HU_URL,
    mode: "hu",
    history: [],
    currentSessionId: null,
    predictionLog: [],
    brain: newBrain(),
    loadedOnce: false
  },
  max789_md5: {
    label: "Max789 MD5",
    url: MAX789_MD5_URL,
    mode: "md5",
    history: [],
    currentSessionId: null,
    predictionLog: [],
    brain: newBrain(),
    loadedOnce: false
  }
};

/* ================================================================
 *  LƯU TRẠNG THÁI BỘ NÃO RA ĐĨA
 * ================================================================ */
const STATE_FILE = path.join(__dirname, "brain-state.json");

function loadState() {
  try {
    if (!fs.existsSync(STATE_FILE)) return;
    const raw = JSON.parse(fs.readFileSync(STATE_FILE, "utf8"));
    for (const [key, val] of Object.entries(raw || {})) {
      const feed = FEEDS[key];
      if (!feed || !val) continue;
      if (val.brain) {
        feed.brain = {
          ...newBrain(),
          ...val.brain,
          weights: { ...BRAIN_DEFAULT, ...(val.brain.weights || {}) },
          patternStates: val.brain.patternStates || {}
        };
      }
      if (Array.isArray(val.log)) feed.predictionLog = val.log.slice(-300);
    }
    console.log("💾 Đã nạp trạng thái bộ não từ brain-state.json");
  } catch (e) {
    console.error("⚠️ Không nạp được brain-state.json:", e.message);
  }
}

function saveState() {
  try {
    const out = {};
    for (const [key, feed] of Object.entries(FEEDS)) {
      out[key] = { brain: feed.brain, log: (feed.predictionLog || []).slice(-250) };
    }
    fs.writeFileSync(STATE_FILE, JSON.stringify(out));
  } catch (e) {
    // im lặng, không làm sập server
  }
}

function recordPrediction(log, session, prediction) {
  if (log.find(p => p.session === session)) return;
  log.push({
    session,
    predict:    normSide(prediction.predict),
    confidence: prediction.confidence,
    reason:     prediction.reason,
    votes:      prediction.votes || {},
    actual:     null,
    correct:    null,
    createdAt:  Date.now()
  });
  if (log.length > 500) log.splice(0, log.length - 500);
}

function verifyPredictions(feed, history) {
  if (!history || !history.length) return;
  const log = feed.predictionLog;
  const map = new Map(history.map(h => [h.session, normSide(h.result)]));

  for (const p of log) {
    if (!map.has(p.session)) continue;
    const actual = map.get(p.session);
    if (!actual) continue;

    const wasResolved = p.correct !== null;
    p.actual  = actual;
    p.correct = judge(p.predict, actual);

    if (!wasResolved && p.correct !== null) {
      p.resolvedAt = Date.now();
      learnBrain(feed, p);
    }
  }
}

function backfillHistory(feed, max = 60) {
  if (!feed || feed.predictionLog.length) return;
  if (!feed.history || feed.history.length < MIN_SESSIONS + 1) return;

  const chronological = [...feed.history].reverse();
  const brain = { weights: { ...BRAIN_DEFAULT }, patternStates: {} };
  const rows = [];

  for (let i = MIN_SESSIONS; i < chronological.length; i++) {
    const target = chronological[i];
    const past = chronological.slice(0, i);
    const r = predict(past, brain);
    const actual = normSide(target.result);
    if (!actual) continue;
    rows.push({
      session:    target.session,
      predict:    normSide(r.prediction),
      confidence: Math.round(r.confidencePercent),
      reason:     r.reason,
      votes:      r.votes || {},
      actual,
      correct:    judge(r.prediction, actual),
      backfilled: true
    });
  }

  feed.predictionLog = rows.slice(-max);
  const ok = feed.predictionLog.filter(r => r.correct === true).length;
  console.log(`🧪 [${feed.label}] backfill ${feed.predictionLog.length} phiên (đúng ${ok})`);
}

function cleanupOrphanLogs(log, history) {
  if (!history.length) return;
  const maxSession = history[0].session;
  const cutoff = maxSession - 300;
  for (let i = log.length - 1; i >= 0; i--) {
    if (log[i].actual === null && log[i].session < cutoff) {
      log.splice(i, 1);
    }
  }
}

async function fetchFeed(feedKey) {
  const feed = FEEDS[feedKey];
  if (!feed) return;

  try {
    const res = await fetch(feed.url, { timeout: 10000 });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const newHistory = normalizeFeedData(data, feed.mode);
    if (newHistory.length === 0) return;

    const lastSession = newHistory.at(-1);

    if (!feed.currentSessionId) {
      feed.history = newHistory.slice().reverse();
      feed.currentSessionId = lastSession.session;
      if (!feed.loadedOnce) {
        console.log(`✅ [${feed.label}] Đã tải ${newHistory.length} phiên`);
        feed.loadedOnce = true;
        backfillHistory(feed);
      }
    } else if (lastSession.session > feed.currentSessionId) {
      const newRecords = newHistory
        .filter(r => r.session > feed.currentSessionId)
        .sort((a, b) => b.session - a.session);
      for (const r of newRecords) feed.history.unshift(r);
      if (feed.history.length > 1000) feed.history = feed.history.slice(0, 800);
      feed.currentSessionId = lastSession.session;
      if (newRecords.length > 0) {
        console.log(`🆕 [${feed.label}] +${newRecords.length} phiên mới`);
      }
    }

    verifyPredictions(feed, feed.history);
    cleanupOrphanLogs(feed.predictionLog, feed.history);
  } catch (e) {
    console.error(`❌ [${feed.label}] Lỗi:`, e.message);
  }
}

async function fetchAllFeeds() {
  await Promise.all(Object.keys(FEEDS).map(key => fetchFeed(key)));
  ensureAllPredictions();
}

function ensureAllPredictions() {
  for (const feed of Object.values(FEEDS)) {
    try {
      verifyPredictions(feed, feed.history);
      ensurePrediction(feed);
      cleanupOrphanLogs(feed.predictionLog, feed.history);
    } catch (e) {
      console.error(`❌ ensurePrediction ${feed.label}:`, e.message);
    }
  }
}

function ensurePrediction(feed) {
  if (!feed || !feed.history || feed.history.length < MIN_SESSIONS) return null;
  const last = feed.history[0];
  if (!last) return null;
  const targetSession = last.session + 1;
  const existed = feed.predictionLog.find(p => p.session === targetSession);

  const chronological = [...feed.history].reverse();
  const brain = ensureBrain(feed);
  const result = predict(chronological, brain);

  if (!existed) {
    recordPrediction(feed.predictionLog, targetSession, {
      predict:    result.prediction,
      confidence: Math.round(result.confidencePercent),
      reason:     result.reason,
      votes:      result.votes
    });
  }

  return { targetSession, result, brain, last, existed };
}
  function buildResponse(feed, gameName) {
  const { history } = feed;
  const last = history[0];

  const info = ensurePrediction(feed) || {};
  const result = info.result;
  const targetSession = info.targetSession ?? (last.session + 1);

  const payload = {
    "game":           gameName,
    "Phien Truoc":    last.session,
    "Xuc Xac":        `${last.dice[0]}; ${last.dice[1]}; ${last.dice[2]}`,
    "Ket Qua":        labelSide(normSide(last.result)),
    "Phien Hien Tai": targetSession,
    "Du Doan":        labelSide(result.prediction),
    "Ti Le":          `${Math.round(result.confidencePercent)}%`,
    "ChiTietThuatToan": {
      prediction:     result.prediction,
      probability:    result.probability,
      confidence:     result.confidencePercent,
      regime:         result.regime,
      regimeStrength: result.regimeStrength,
      currentRun:     result.currentRun,
      breakdown:      result.breakdown,
      topPatterns:    result.topPatterns
    }
  };

  if (feed.hasVi) {
    payload["Vi Du Doan"] = predictSicboVi(result.prediction, history);
  }

  const brain = ensureBrain(feed);
  payload["Nao"] = {
    resets:       brain.resets,
    saiLienTiep:  brain.loseStreak,
    dungLienTiep: brain.winStreak,
    tongDaCham:   brain.scored,
    dung:         brain.hits,
    tiLe:         brain.scored ? `${(brain.hits / brain.scored * 100).toFixed(1)}%` : "0%",
    trongSo:      Object.fromEntries(Object.entries(brain.weights).map(([k, v]) => [k, Number(v.toFixed(2))])),
    resetLuc:     brain.lastResetAt
  };

  return payload;
}

function buildHistoryReport(feed, limit = 30) {
  const log = feed ? feed.predictionLog : [];
  const rows = log
    .slice()
    .sort((a, b) => b.session - a.session)
    .slice(0, limit)
    .map(p => ({
      "Phien Du Doan": p.session,
      "Du Doan":       p.predict ? labelSide(normSide(p.predict)) : null,
      "Ket Qua":       p.actual ? labelSide(normSide(p.actual)) : "CHỜ",
      "Nhan Xet":      p.correct === true ? "Đúng✅" : (p.correct === false ? "Sai❌" : null)
    }));

  const finished = log.filter(p => p.correct !== null);
  const dung  = finished.filter(p => p.correct === true).length;
  const sai   = finished.filter(p => p.correct === false).length;
  const brain = feed ? ensureBrain(feed) : newBrain();

  return {
    history: rows,
    thong_ke: {
      tong:  finished.length,
      dung,
      sai,
      ti_le: finished.length > 0 ? `${(dung / finished.length * 100).toFixed(1)}%` : "0%",
      nao: {
        resets:       brain.resets,
        saiLienTiep:  brain.loseStreak,
        trongSo:      Object.fromEntries(Object.entries(brain.weights).map(([k, v]) => [k, Number(v.toFixed(2))])),
        resetLuc:     brain.lastResetAt
      }
    }
  };
}

/* ================================================================
 *  FASTIFY SERVER
 * ================================================================ */
loadKeysFromDisk();
purgeExpiredKeys();
loadState();

const app = fastify({ logger: false });
await app.register(cors, { origin: "*" });
await app.register(fastifyStatic, {
  root: path.join(__dirname, "img"),
  prefix: "/img/",
  decorateReply: false,
  serve: true,
  cacheControl: true,
  maxAge: "1d"
});

async function requireValidKey(request, reply) {
  const key = request.headers["x-detrix-key"] || request.query.key;
  const deviceId = request.headers["x-device-id"] || request.query.deviceId;
  const check = verifyOrActivateKey(key, deviceId);
  if (!check.valid) {
    return reply.status(401).send({
      error: check.reason || "Key không hợp lệ hoặc đã hết hạn."
    });
  }
}

/* ---------- ROUTE GIAO DIỆN ---------- */
app.get("/", async (request, reply) => {
  return reply.type("text/html; charset=utf-8").send(
    fs.readFileSync(path.join(__dirname, "ccccc.html"), "utf8")
  );
});

app.get("/admin-giabao@153-923-cvc", async (request, reply) => {
  return reply.type("text/html; charset=utf-8").send(
    fs.readFileSync(path.join(__dirname, "admin.html"), "utf8")
  );
});

/* ---------- ROUTE ĐĂNG NHẬP ADMIN ---------- */
app.post("/api/admin/login", async (request, reply) => {
  const { password } = request.body || {};
  if (!verifyAdminPassword(password)) {
    return reply.status(401).send({ ok: false, error: "Mật khẩu admin không chính xác." });
  }
  const session = createAdminToken();
  return { ok: true, token: session.token, expiresAt: session.expiresAt };
});

app.get("/api/admin/session", { preHandler: requireAdminAuth }, async () => {
  return { ok: true };
});

/* ---------- ROUTE API KEY & ADMIN ---------- */
app.post("/api/key/verify", async (request) => {
  const { key, deviceId } = request.body || {};
  return verifyOrActivateKey(key, deviceId);
});

app.get("/api/games", async () => {
  return { ok: true, games: publicGameList() };
});

app.get("/api/admin/games", { preHandler: requireAdminAuth }, async () => {
  return { ok: true, games: adminGameList() };
});

app.get("/api/admin/games/history", { preHandler: requireAdminAuth }, async (request, reply) => {
  const gameKey = String(request.query.game || "").trim();
  const tableKey = String(request.query.table || "").trim();
  const limit = Math.min(Math.max(parseInt(request.query.limit, 10) || 100, 1), 500);

  const game = GAMES[gameKey];
  if (!game) return reply.status(404).send({ ok: false, error: "Game không tồn tại." });

  const table = game.tables ? game.tables[tableKey] : null;
  if (!table) return reply.status(404).send({ ok: false, error: "Bàn không tồn tại trong game này." });

  const feedKey = table.feed;
  const feed = feedKey ? FEEDS[feedKey] : null;
  const log = feed ? feed.predictionLog : [];

  const rows = log
    .slice()
    .sort((a, b) => b.session - a.session)
    .slice(0, limit)
    .map(p => ({
      session: p.session,
      predict: p.predict || null,
      actual: p.actual || null,
      correct: p.correct === true ? true : (p.correct === false ? false : null),
      confidence: p.confidence ?? null,
      resolvedAt: p.resolvedAt || null
    }));
  const brain = feed ? ensureBrain(feed) : newBrain();

  const finished = rows.filter(r => r.correct !== null);
  const dung = finished.filter(r => r.correct === true).length;
  const sai = finished.filter(r => r.correct === false).length;

  return {
    ok: true,
    game: game.key,
    table: tableKey,
    maintenance: !!game.maintenance,
    rows,
    stats: {
      total: finished.length,
      dung,
      sai,
      rate: finished.length ? `${(dung / finished.length * 100).toFixed(1)}%` : "0%"
    },
    brain: {
      resets: brain.resets,
      loseStreak: brain.loseStreak,
      winStreak: brain.winStreak,
      scored: brain.scored,
      hits: brain.hits,
      weights: Object.fromEntries(Object.entries(brain.weights).map(([k, v]) => [k, Number(v.toFixed(2))])),
      lastResetAt: brain.lastResetAt
    }
  };
});

app.get("/api/admin/keys", { preHandler: requireAdminAuth }, async () => {
  return getKeysSummaryForAdmin();
});

app.post("/api/admin/keys/create", { preHandler: requireAdminAuth }, async (request, reply) => {
  const { pkg, count, hours } = request.body || {};
  const created = createKeys(pkg, count, hours);
  if (!created) {
    return reply.status(400).send({
      error: "Gói không hợp lệ. Chọn một trong: 12h, 1d, 3d, 7d, vinhvien — hoặc nhập số giờ hợp lệ (>= 1)."
    });
  }
  return { ok: true, created };
});

app.delete("/api/admin/keys/:code", { preHandler: requireAdminAuth }, async (request, reply) => {
  const { code } = request.params || {};
  const deleted = deleteKeyByCode(decodeURIComponent(code));
  if (!deleted) {
    return reply.status(404).send({ ok: false, error: "Không tìm thấy key." });
  }
  return { ok: true, deletedKey: decodeURIComponent(code) };
});

/* ---------- HELPER TẠO ROUTE DỰ ĐOÁN & LỊCH SỬ ---------- */
function registerPredictionRoutes(basePath, feedKey, displayName) {
  app.get(basePath, { preHandler: requireValidKey }, async (request, reply) => {
    const feed = FEEDS[feedKey];
    if (!feed || feed.history.length < MIN_SESSIONS) {
      return reply.status(503).send({
        error: `Đang phân tích dữ liệu ${displayName}, vui lòng chờ...`,
        need: `Cần ít nhất ${MIN_SESSIONS} phiên`,
        current: feed ? feed.history.length : 0
      });
    }
    return buildResponse(feed, displayName);
  });

  app.get(`${basePath}/prediction-history`, { preHandler: requireValidKey }, async (request) => {
    const feed = FEEDS[feedKey];
    const limit = Math.min(parseInt(request.query.limit) || 30, 200);
    return buildHistoryReport(feed, limit);
  });
}

// LC79
registerPredictionRoutes("/api/taixiu/lc79", "lc79_hu", "HŨ");
registerPredictionRoutes("/api/md5/lc79", "lc79_md5", "MD5");

// HitClub
registerPredictionRoutes("/api/taixiu/hitclub", "hitclub_hu", "HitClub Hũ");
registerPredictionRoutes("/api/md5/hitclub", "hitclub_md5", "HitClub MD5");

// Sunwin
registerPredictionRoutes("/api/taixiu/sunwin", "sunwin_taixiu", "Sunwin Tài Xỉu");
registerPredictionRoutes("/api/sicbo/sunwin", "sunwin_sicbo", "Sunwin Sicbo");

// Betvip
registerPredictionRoutes("/api/taixiu/betvip", "betvip_hu", "Betvip Hũ");
registerPredictionRoutes("/api/md5/betvip", "betvip_md5", "Betvip MD5");

// Max789
registerPredictionRoutes("/api/taixiu/max789", "max789_hu", "Max789 Hũ");
registerPredictionRoutes("/api/md5/max789", "max789_md5", "Max789 MD5");

/* ================================================================
 *  START SERVER
 * ================================================================ */
const start = async () => {
  try {
    await app.listen({ port: PORT, host: "0.0.0.0" });
  } catch (err) {
    console.error("❌ Lỗi khởi động server:", err.message);
    process.exit(1);
  }

  fetchAllFeeds();

  setInterval(fetchAllFeeds, 5000);
  setInterval(purgeExpiredKeys, 15000);
  setInterval(saveState, 20000);

  setInterval(() => {
    for (const feed of Object.values(FEEDS)) {
      verifyPredictions(feed, feed.history);
    }
  }, 3000);

  console.log("\n╔══════════════════════════════════════════════════════════════╗");
  console.log("║  TÀI XỈU HŨ & MD5 — ENSEMBLE 3 EXPERT + FUZZY BAYES ENGINE   ║");
  console.log("╠══════════════════════════════════════════════════════════════╣");
  console.log(`║  🚀 Server port: ${PORT}`);
  console.log("║  🌐 Trang chính: / -> ccccc.html                             ║");
  console.log("║  🛡️ Admin:      /admin-giabao@153-923-cvc -> admin.html      ║");
  console.log("╚══════════════════════════════════════════════════════════════╝\n");
};

process.on("SIGINT", () => { saveState(); process.exit(0); });
process.on("SIGTERM", () => { saveState(); process.exit(0); });

start()
