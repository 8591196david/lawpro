require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const path = require('path');
const fs = require('fs');
const multer = require('multer');
const archiver = require('archiver');
const nodemailer = require('nodemailer');
const cron = require('node-cron');
const mammoth = require('mammoth');

const app = express();
const PORT = 3000;
// JWT secret — loaded from env var (.env). Fallback to a per-machine random secret
// generated on first run so the old hardcoded value can never be re-used to forge tokens.
// IF the env var changes OR the fallback file is deleted, ALL existing JWTs are invalidated
// (every user is forced to log in again — by design).
const _SECRET_FALLBACK = require('path').join(__dirname, '.jwt_secret');
function _loadJwtSecret() {
  const _fs = require('fs');
  if (process.env.JWT_SECRET) return process.env.JWT_SECRET;
  if (_fs.existsSync(_SECRET_FALLBACK)) {
    try { const s = _fs.readFileSync(_SECRET_FALLBACK, 'utf8').trim(); if (s) return s; } catch(e) {}
  }
  const generated = require('crypto').randomBytes(48).toString('base64');
  try { _fs.writeFileSync(_SECRET_FALLBACK, generated, { mode: 0o600 }); } catch(e) {}
  console.log('[boot] generated new JWT secret → saved to .jwt_secret (keep this file private)');
  return generated;
}
const JWT_SECRET = _loadJwtSecret();
const DB_FILE = './lawpro_data.json';
const UPLOADS_DIR = path.join(__dirname, 'uploads');
if (!fs.existsSync(UPLOADS_DIR)) fs.mkdirSync(UPLOADS_DIR, { recursive: true });

// === File upload security ===
// Whitelist of MIME types that are safe to store (documents + images, NO executables / archives / scripts)
const ALLOWED_MIME_TYPES = new Set([
  'application/pdf',
  'application/msword',                                                          // .doc
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',     // .docx
  'application/vnd.ms-excel',                                                    // .xls
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',           // .xlsx
  'application/vnd.ms-powerpoint',                                               // .ppt
  'application/vnd.openxmlformats-officedocument.presentationml.presentation',   // .pptx
  'image/jpeg', 'image/png', 'image/gif', 'image/webp', 'image/heic', 'image/heif', 'image/bmp',
  'text/plain', 'text/csv',
  'text/html',                                                                   // generated agreements
  'audio/mpeg', 'audio/mp4', 'audio/wav', 'audio/ogg', 'audio/x-m4a',           // voice notes
  'video/mp4', 'video/quicktime', 'video/x-msvideo',
  'application/octet-stream'                                                     // some browsers don't set MIME
]);
const ALLOWED_EXTENSIONS = new Set([
  'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx',
  'jpg', 'jpeg', 'png', 'gif', 'webp', 'heic', 'heif', 'bmp',
  'txt', 'csv', 'html', 'htm',
  'mp3', 'm4a', 'wav', 'ogg', 'opus',
  'mp4', 'mov', 'avi'
]);
// EXPLICITLY DENIED extensions — even if MIME type tricks the filter
const DENIED_EXTENSIONS = new Set([
  'exe', 'msi', 'bat', 'cmd', 'com', 'scr', 'pif', 'vbs', 'vbe', 'js', 'jse', 'wsf', 'wsh',
  'ps1', 'ps2', 'sh', 'bash', 'jar', 'apk', 'app', 'dmg',
  'dll', 'sys', 'drv',
  'php', 'asp', 'aspx', 'jsp', 'cgi', 'py', 'pl', 'rb'
]);

// Sanitize filename — strip path separators, leading dots, control chars; cap length
function sanitizeFilename(name) {
  let s = String(name || '').trim();
  // Remove any path traversal attempts
  s = s.replace(/[\\/]/g, '_').replace(/\.\.+/g, '_');
  // Strip control chars + chars Windows/Linux can't handle
  s = s.replace(/[\x00-\x1f<>:"|?*]/g, '_');
  // No leading dots (hidden files / Linux convention)
  s = s.replace(/^\.+/, '');
  // Cap length (preserve extension)
  if (s.length > 200) {
    const dot = s.lastIndexOf('.');
    if (dot > 0 && dot > s.length - 12) {
      s = s.slice(0, 200 - (s.length - dot)) + s.slice(dot);
    } else {
      s = s.slice(0, 200);
    }
  }
  return s || ('file_' + Date.now());
}

// Multer file filter — runs BEFORE writing to disk. Rejects bad files early.
function multerFileFilter(req, file, cb) {
  const original = Buffer.from(file.originalname, 'latin1').toString('utf8');
  const ext = (original.split('.').pop() || '').toLowerCase();
  if (DENIED_EXTENSIONS.has(ext)) {
    return cb(new Error('סוג קובץ אסור: .' + ext + ' (קבצי הרצה לא נתמכים)'));
  }
  if (!ALLOWED_EXTENSIONS.has(ext)) {
    return cb(new Error('סוג קובץ לא נתמך: .' + ext + ' (מותר: PDF, Word, Excel, תמונות, אודיו, וידאו, טקסט)'));
  }
  const mime = String(file.mimetype || '').toLowerCase();
  if (!ALLOWED_MIME_TYPES.has(mime) && !mime.startsWith('image/') && !mime.startsWith('audio/') && !mime.startsWith('video/')) {
    return cb(new Error('סוג MIME לא נתמך: ' + mime));
  }
  cb(null, true);
}

// Multer storage — saves to uploads/<caseId>/<timestamp>_<safeName>
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    // Defense in depth: reject any case ID that isn't a positive integer (no path traversal possible)
    const caseId = String(req.params.id || '');
    if (!/^\d+$/.test(caseId)) return cb(new Error('Invalid case id'));
    const dir = path.join(UPLOADS_DIR, caseId);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    cb(null, dir);
  },
  filename: (req, file, cb) => {
    const original = Buffer.from(file.originalname, 'latin1').toString('utf8');
    const safe = sanitizeFilename(original).replace(/[^\w.\-֐-׿]/g, '_');
    cb(null, Date.now() + '_' + safe);
  }
});
const upload = multer({
  storage,
  fileFilter: multerFileFilter,
  limits: {
    fileSize: 50 * 1024 * 1024,  // 50MB per file
    files: 20,                    // max 20 files per request
    fields: 10                    // max non-file fields
  }
});

function loadDB() {
  if (!fs.existsSync(DB_FILE)) {
    const init = {users:[],leads:[],cases:[],hearings:[],tasks:[],invoices:[],timeEntries:[],signRequests:[],nextId:{users:1,leads:1,cases:1,hearings:1,tasks:1,invoices:1,timeEntries:1,signRequests:1}};
    fs.writeFileSync(DB_FILE, JSON.stringify(init, null, 2));
  }
  const db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
  // Migrations
  if (!db.timeEntries) db.timeEntries = [];
  if (!db.nextId.timeEntries) db.nextId.timeEntries = 1;
  if (!db.signRequests) db.signRequests = [];
  if (!db.nextId.signRequests) db.nextId.signRequests = 1;
  // === MIGRATION: punch-clock attendance log ===
  if (!db.attendance) db.attendance = [];
  if (!db.nextId.attendance) db.nextId.attendance = 1;
  // === MIGRATION: seed/sync the curated list of important professional links (one-time per URL) ===
  try {
    const REQUESTED_LINKS = [
      { category: 'gov',   label: 'רישום / ביטול הערת אזהרה (gov.il)',    url: 'https://www.gov.il/he/service/caveat_filling',         notes: 'משרד המשפטים — רישום או ביטול הערת אזהרה' },
      { category: 'gov',   label: 'מיסוי מקרקעין (רשות המסים)',             url: 'https://secapp.taxes.gov.il/taxes-login/login/general', notes: 'התחברות למערכת מיסוי מקרקעין' },
      { category: 'gov',   label: 'איתור כתובת (gov.il)',                    url: 'https://www.gov.il/he/service/address_identification', notes: 'אימות כתובת מגורים מול משרד הפנים' },
      { category: 'gov',   label: 'מערכת מייצגים — ביטוח לאומי',             url: 'https://www.btl.gov.il/Pages/MeyatzegGimlaot.aspx',    notes: 'ייצוג מבוטחים מול הביטוח הלאומי' },
      { category: 'court', label: 'נט המשפט',                                 url: 'https://www.court.gov.il/ngcs.web.site/homepage.aspx', notes: 'מערכת בתי המשפט — תיקים אזרחיים, פליליים, משפחה' },
      { category: 'court', label: 'כלים שלובים — הוצאה לפועל',                url: 'https://publicsso.eca.gov.il/he/home',                  notes: 'מערכת ההוצאה לפועל — תיקים, צווים, גביה' },
      { category: 'other', label: 'נבו — מאגר משפטי',                         url: 'https://www.nevo.co.il/',                               notes: 'חקיקה, פסיקה ומאמרים משפטיים' },
      { category: 'gov',   label: 'רישום משכנתא (gov.il)',                     url: 'https://www.gov.il/he/service/mortgage_registration',    notes: 'משרד המשפטים — רישום משכנתא בלשכת רישום מקרקעין (טאבו)' }
    ];
    if (!Array.isArray(db.importantLinks)) db.importantLinks = [];
    if (typeof db.nextId.links !== 'number') db.nextId.links = (db.importantLinks.reduce((m, x) => Math.max(m, x.id||0), 0) + 1);
    let seeded = 0;
    const existingUrls = new Set(db.importantLinks.map(l => (l.url||'').trim()));
    for (const want of REQUESTED_LINKS) {
      if (existingUrls.has(want.url)) continue;
      db.importantLinks.push({ id: db.nextId.links++, ...want, createdAt: now(), createdBy: 'מערכת' });
      seeded++;
    }
    if (seeded > 0) {
      console.log('[migration] seeded', seeded, 'professional links');
      fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
    }
  } catch(e) { console.warn('[migration] link-seed failed:', e.message); }
  // === MIGRATION: clean out raw signature PNGs that were saved before the "no-raw-PNG" fix ===
  try {
    let cleaned = 0;
    (db.cases || []).forEach(c => {
      if (!Array.isArray(c.files) || c.files.length === 0) return;
      const remove = [];
      c.files.forEach(f => {
        // Match anything that looks like an individual signature PNG (regardless of folder)
        const looksLikeSig =
          f.isRawSignature === true ||
          (f.type === 'image/png' && /^חתימה_/.test(f.name || '')) ||
          (f.stored && /^signature_\d+/.test(f.stored));
        if (looksLikeSig) remove.push(f);
      });
      if (remove.length === 0) return;
      remove.forEach(f => {
        // Delete the file from disk too
        try {
          const p = path.join(UPLOADS_DIR, String(c.id), f.stored);
          if (fs.existsSync(p)) fs.unlinkSync(p);
        } catch(e) {}
        cleaned++;
      });
      const removeIds = new Set(remove.map(r => r.id));
      c.files = c.files.filter(f => !removeIds.has(f.id));
    });
    if (cleaned > 0) {
      console.log('[migration] deleted', cleaned, 'orphaned raw signature PNGs');
      fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
    }
  } catch(e) { console.warn('[migration] sig-cleanup failed:', e.message); }
  // Re-classify existing signed composites that are still in the generic "signed_documents" folder
  // — so they correctly satisfy the missing-folder banner check. One-time per file (marked _foldered=true).
  try {
    let migrated = 0;
    (db.cases || []).forEach(c => {
      (c.files || []).forEach(f => {
        if (f.isSignedComposite && f.folder === 'signed_documents' && !f._reclassified) {
          const orig = (c.files || []).find(x => x.id === f.originalFileId);
          const sourceName = (orig && orig.name) || (f.name || '').replace(/^חתום_(מאוחד_)?/, '');
          const correctFolder = inferSignedFolderSafe(sourceName);
          if (correctFolder !== 'signed_documents') {
            f.folder = correctFolder;
            f._reclassified = true;
            migrated++;
          }
        }
      });
    });
    if (migrated > 0) {
      console.log('[migration] re-classified', migrated, 'signed composites into specific folders');
      // Persist the migration so we don't re-do it
      fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
    }
  } catch(e) { console.warn('[migration] signed-folder reclassify failed:', e.message); }
  return db;
}
// Same as inferSignedFolder — duplicated here to be available before the main function declaration
function inferSignedFolderSafe(originalFileName) {
  const n = String(originalFileName || '').toLowerCase();
  if (/הסכם.*שכ|שכר.*טרחה|שכ"ט|שכט/.test(originalFileName) || /skt|pltd|bl_avoda|bl_other|bl_nechut/.test(n)) return 'signed_fee';
  if (/ייפוי.*כוח|יפוי.*כוח|ייפו"כ|ייפוי כח/.test(originalFileName) || /yiput|bl_yiput|poa|power-of-attorney/.test(n)) return 'signed_poa';
  if (/ויתור.*סודיות|ויתור סוד/.test(originalFileName) || /vitor|waiver/.test(n)) return 'signed_waiver';
  if (/הגבלת.*שכ|הגבלת שכ"ט/.test(originalFileName) || /bl_hagbala|hagbala/.test(n)) return 'signed_bl_hagbala';
  return 'signed_documents';
}
const crypto = require('crypto');
function genSignToken() { return crypto.randomBytes(16).toString('hex'); }

// === Signed-document tamper protection ===
// Compute SHA-256 hash + ISO timestamp for a signed file. Stored as metadata.
// Audit trail: if anyone modifies the file later, the hash won't match what's in the audit log.
function buildSignedMetadata(buffer, sr, signerIp) {
  const hash = crypto.createHash('sha256').update(buffer).digest('hex');
  const ts = new Date().toISOString();
  return {
    sha256: hash,
    signedAt: ts,
    signerName: sr.signerName,
    signerIp: signerIp || '',
    signRequestId: sr.id,
    fileToken: sr.token,
    note: 'תעודת חתימה אלקטרונית רגילה (לא חתימה מאובטחת לפי חוק חתימה אלקטרונית התשס"א-2001). ניתן לאמת את שלמות הקובץ ע"י השוואת SHA-256 שלו לערך הרשום מעלה.'
  };
}

// === Public base URL — used to build sign links that work across machines ===
// Priority: DB setting (admin-configured) → LAN IP (so localhost links don't break for remote signers) → req host
const _os = require('os');
function getServerLanIp() {
  try {
    const ifs = _os.networkInterfaces();
    for (const name of Object.keys(ifs)) {
      for (const iface of ifs[name]) {
        if (iface && iface.family === 'IPv4' && !iface.internal) return iface.address;
      }
    }
  } catch(e) {}
  return null;
}
const SERVER_LAN_IP = getServerLanIp();
console.log('[boot] LAN IP detected:', SERVER_LAN_IP || '(none)');
function getPublicBaseUrl(db, req) {
  if (db && db.settings && db.settings.publicBaseUrl) {
    return String(db.settings.publicBaseUrl).replace(/\/+$/, '');
  }
  if (process.env.PUBLIC_BASE_URL) {
    return String(process.env.PUBLIC_BASE_URL).replace(/\/+$/, '');
  }
  let host = req.get('host') || 'localhost:3000';
  // Swap localhost/127 with LAN IP so signers on another machine can actually open the link
  if (SERVER_LAN_IP && /^(localhost|127\.0\.0\.1|0\.0\.0\.0)(:|$)/i.test(host)) {
    const portMatch = host.match(/:(\d+)$/);
    const portSuffix = portMatch ? ':' + portMatch[1] : '';
    host = SERVER_LAN_IP + portSuffix;
  }
  return req.protocol + '://' + host;
}

const { PDFDocument, StandardFonts, rgb } = require('pdf-lib');
// Sign a PDF by embedding signature images at marked positions
// spots: array of {id, page, x, y, w, h} as percentages of the page (0-100); page is 1-based
// signatures: array of {spotId, signature (base64 PNG)}
async function signPdfWithImages(pdfPath, spots, signatures) {
  const pdfBytes = fs.readFileSync(pdfPath);
  const pdfDoc = await PDFDocument.load(pdfBytes);
  const pages = pdfDoc.getPages();
  if (pages.length === 0) return null;
  // Build a map: spotId -> spot
  const spotMap = {};
  spots.forEach((s, i) => { spotMap[s.id || (i+1)] = { ...s, index: i+1 }; });
  for (const sig of signatures) {
    const spot = spotMap[sig.spotId];
    if (!spot || !sig.signature) continue;
    // Page index — clamp to valid range, fall back to first page
    const pageIdx = Math.min(Math.max(0, (parseInt(spot.page) || 1) - 1), pages.length - 1);
    const targetPage = pages[pageIdx];
    const pageW = targetPage.getWidth();
    const pageH = targetPage.getHeight();
    const sigBytes = Buffer.from(sig.signature.replace(/^data:image\/png;base64,/, ''), 'base64');
    const sigImage = await pdfDoc.embedPng(sigBytes);
    const w = (spot.w || 18) / 100 * pageW;
    const h = (spot.h || 5) / 100 * pageH;
    // PDF coords are bottom-left origin, but our spots are top-left
    const x = (spot.x / 100) * pageW - w/2;
    const y = pageH - ((spot.y / 100) * pageH) - h/2;
    targetPage.drawImage(sigImage, { x, y, width: w, height: h });
  }
  return await pdfDoc.save();
}
// Infer the destination folder for a SIGNED composite based on the original file name.
// Maps to the same folders the dashboard's "missing-docs banner" checks against.
function inferSignedFolder(originalFileName) {
  const n = String(originalFileName || '').toLowerCase();
  // Hebrew patterns — match the doc generator template names
  if (/הסכם.*שכ|שכר.*טרחה|שכ"ט|שכט/.test(originalFileName) || /skt|pltd|bl_avoda|bl_other|bl_nechut/.test(n)) return 'signed_fee';
  if (/ייפוי.*כוח|יפוי.*כוח|ייפו"כ|ייפוי כח/.test(originalFileName) || /yiput|bl_yiput|poa|power-of-attorney/.test(n)) return 'signed_poa';
  if (/ויתור.*סודיות|ויתור סוד/.test(originalFileName) || /vitor|waiver/.test(n)) return 'signed_waiver';
  if (/הגבלת.*שכ|הגבלת שכ"ט/.test(originalFileName) || /bl_hagbala|hagbala/.test(n)) return 'signed_bl_hagbala';
  return 'signed_documents'; // generic fallback — keeps current behavior for unrecognized docs
}

// Multi-signer consolidation: when EVERY signer in a sign-request group has signed,
// merge all their signatures into ONE final PDF.
// Works for BOTH PDF originals (re-render with signPdfWithImages) AND HTML originals
// (use the first signer's composite as the base and overlay the OTHER signers' signatures via pdf-lib).
async function consolidateGroupSignaturesIfReady(db, groupId) {
  if (!groupId) return null;
  const group = db.signRequests.filter(s => s.groupId === groupId);
  if (group.length === 0) return null;
  if (group.some(s => s.status !== 'signed')) return null; // still waiting
  // Avoid re-running once we've already consolidated
  if (group.some(s => s.consolidatedFileId)) return null;
  const first = group[0];
  const c = db.cases.find(x => x.id == first.caseId);
  if (!c) return null;
  const origFile = (c.files || []).find(x => x.id == first.fileId);
  if (!origFile) return null;
  const origExt = (origFile.name || '').split('.').pop().toLowerCase();
  const dir = path.join(UPLOADS_DIR, String(first.caseId));
  let consolidatedBytes = null;
  try {
    if (origExt === 'pdf') {
      // === PDF ORIGINAL — render the original PDF with ALL signatures from all signers ===
      const origPath = path.join(dir, origFile.stored);
      if (!fs.existsSync(origPath)) return null;
      const allSpots = [];
      const allSigs = [];
      for (const sr of group) {
        const sigs = sr.savedSignatures || [];
        for (const spot of (sr.spots || [])) {
          const sig = sigs.find(x => x.spotId == spot.id);
          if (!sig || !sig.signature) continue;
          const uniqueId = sr.id * 10000 + (spot.id || 0);
          allSpots.push({ ...spot, id: uniqueId });
          allSigs.push({ spotId: uniqueId, signature: sig.signature });
        }
      }
      if (allSpots.length === 0) return null;
      consolidatedBytes = await signPdfWithImages(origPath, allSpots, allSigs);
    } else {
      // === HTML/IMAGE ORIGINAL — take the first signer's composite (which already has the document image)
      // and overlay the OTHER signers' signatures on top via pdf-lib ===
      // Find the first signer's composite to use as a base
      let baseComposite = null;
      let baseSrIdx = -1;
      for (let i = 0; i < group.length; i++) {
        const sr = group[i];
        const f = (c.files || []).find(x => x.id === sr.compositeFileId);
        if (f) { baseComposite = f; baseSrIdx = i; break; }
      }
      if (!baseComposite) return null;
      const basePath = path.join(dir, baseComposite.stored);
      if (!fs.existsSync(basePath)) return null;
      const baseBytes = fs.readFileSync(basePath);
      const pdfDoc = await PDFDocument.load(baseBytes);
      const page = pdfDoc.getPage(0);
      const pageW = page.getWidth();
      const pageH = page.getHeight();
      // For each OTHER signer (not baseSrIdx), embed their signatures at THEIR spot positions
      for (let i = 0; i < group.length; i++) {
        if (i === baseSrIdx) continue; // base already has signer's own sigs baked in
        const sr = group[i];
        const sigs = sr.savedSignatures || [];
        for (const spot of (sr.spots || [])) {
          const sig = sigs.find(x => x.spotId == spot.id);
          if (!sig || !sig.signature) continue;
          try {
            const sigBytes = Buffer.from(sig.signature.replace(/^data:image\/png;base64,/, ''), 'base64');
            const sigImage = await pdfDoc.embedPng(sigBytes);
            const w = (spot.w || 18) / 100 * pageW;
            const h = (spot.h || 5) / 100 * pageH;
            const x = (spot.x / 100) * pageW - w/2;
            const y = pageH - ((spot.y / 100) * pageH) - h/2;
            page.drawImage(sigImage, { x, y, width: w, height: h });
          } catch(e) { console.warn('embed sig failed for spot', spot.id, e.message); }
        }
      }
      consolidatedBytes = await pdfDoc.save();
    }
    if (!consolidatedBytes) return null;
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    const ts = Date.now();
    const stored = `signed_consolidated_${ts}.pdf`;
    fs.writeFileSync(path.join(dir, stored), consolidatedBytes);
    // Remove the per-signer intermediate composites — replaced by one unified file
    const oldIds = group.map(sr => sr.compositeFileId).filter(Boolean);
    if (oldIds.length) {
      for (const oldId of oldIds) {
        const oldFile = c.files.find(f => f.id === oldId);
        if (oldFile && oldFile.stored) {
          const p = path.join(dir, oldFile.stored);
          if (fs.existsSync(p)) try { fs.unlinkSync(p); } catch(e) {}
        }
      }
      c.files = c.files.filter(f => !oldIds.includes(f.id));
    }
    const signerList = group.map(g => g.signerName).join(' + ');
    const baseName = origFile.name.replace(/\.[^.]+$/, '') + '.pdf';
    const compMeta = {
      id: ts,
      name: 'חתום_מאוחד_' + baseName,
      stored,
      size: consolidatedBytes.length,
      type: 'application/pdf',
      folder: inferSignedFolder(origFile.name),
      uploadedAt: now(),
      uploadedBy: signerList + ' (חתימה מרחוק — מסמך מאוחד)',
      isSignedComposite: true,
      isConsolidatedFinal: true,
      originalFileId: first.fileId,
      signRequestGroup: groupId,
      signerCount: group.length
    };
    c.files.push(compMeta);
    group.forEach(sr => {
      sr.consolidatedFileId = compMeta.id;
      sr.savedSignatures = [];
    });
    if (!c.updates) c.updates = [];
    c.updates.unshift({
      date: today(),
      text: `✅ כל החותמים סיימו: ${signerList} — נוצר מסמך חתום מאוחד "${compMeta.name}"`,
      type: 'claim'
    });
    return compMeta.id;
  } catch(e) {
    console.warn('consolidateGroupSignatures failed:', e);
    return null;
  }
}
// === Password policy ===
// Strong-password validator. Returns null if OK, else a Hebrew error message.
const COMMON_PASSWORDS = new Set([
  '123456','password','12345678','qwerty','12345','123123','111111','1234567','1234567890',
  'abc123','password1','iloveyou','qwerty123','000000','1q2w3e4r','admin','admin123',
  'lawpro','lawpro2024','lawpro2025','lawpro2026','welcome','letmein','monkey','dragon',
  'football','baseball','master','sunshine','princess','شالoma','שלום','סיסמה','אדמין'
]);
function validatePassword(pwd, username) {
  if (typeof pwd !== 'string') return 'סיסמה לא תקינה';
  if (pwd.length < 12) return 'הסיסמה חייבת להכיל לפחות 12 תווים';
  if (pwd.length > 128) return 'הסיסמה ארוכה מדי';
  if (!/[A-Za-z֐-׿]/.test(pwd)) return 'הסיסמה חייבת לכלול לפחות אות אחת (לועזית או עברית)';
  if (!/[0-9]/.test(pwd))       return 'הסיסמה חייבת לכלול לפחות ספרה אחת';
  if (COMMON_PASSWORDS.has(pwd.toLowerCase())) return 'הסיסמה נפוצה מדי — בחר משהו ייחודי יותר';
  if (username && pwd.toLowerCase().includes(String(username).toLowerCase())) return 'הסיסמה לא יכולה להכיל את שם המשתמש';
  return null;
}

function saveDB(data) { fs.writeFileSync(DB_FILE, JSON.stringify(data, null, 2)); }

const _db = loadDB();
if (_db.users.length === 0) {
  // First-run admin user. Password MUST be changed on first login (mustChangePassword flag).
  _db.users.push({id:1,name:'דוד פרידמן',username:'admin',password:require('bcryptjs').hashSync('admin123',10),role:'admin',initials:'דמ',mustChangePassword:true,createdAt:now()});
  _db.nextId.users = 2;
  saveDB(_db);
}

app.use(cors());
app.use(express.json({ limit: '20mb' }));

// === Security headers (lightweight inline alternative to `helmet`) ===
// Sets the headers most browsers honor to mitigate XSS, clickjacking, MIME-sniffing, and info leaks.
app.use((req, res, next) => {
  // Prevent the browser from sniffing the MIME type — esp. important for uploaded files
  res.setHeader('X-Content-Type-Options', 'nosniff');
  // Forbid embedding in an <iframe> from another origin (clickjacking protection)
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  // Hide stale "X-Powered-By: Express" header (fingerprinting)
  res.removeHeader('X-Powered-By');
  // Restrict where the browser sends Referer
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  // Disable potentially-dangerous browser features we don't use
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(self), geolocation=(), payment=()');
  // Cross-origin policies — block sharing of resources with unrelated origins
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  // CSP — limits where scripts/styles/images can come from. NOTE: 'unsafe-inline' is required
  // because the app uses inline event handlers (onclick=...) and inline <style>. Removing those would
  // be a separate, large refactor.
  res.setHeader('Content-Security-Policy', [
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "img-src 'self' data: blob: https:",
    "font-src 'self' data: https://fonts.gstatic.com",
    "connect-src 'self' blob: data: https://generativelanguage.googleapis.com",   // blob:/data: needed by pdf.js for in-memory PDF loading + html2canvas
    "media-src 'self' blob: data:",
    "object-src 'self' blob: data:",          // PDF embedding via <object>
    "frame-src 'self' blob: data:",           // iframes loading uploaded files via blob URLs (sign modal preview)
    "child-src 'self' blob: data:",           // legacy fallback for frame-src
    "worker-src 'self' blob:",                // pdf.js spawns a Web Worker from a blob URL
    "frame-ancestors 'self'",
    "base-uri 'self'",
    "form-action 'self'"
  ].join('; '));
  next();
});

app.use(express.static(path.join(__dirname, '../client/public')));

// === Rate limiting — simple in-memory sliding-window per IP ===
// Lightweight and dependency-free. Suitable for single-server / small-office use.
// For larger deployments, swap in `express-rate-limit` + Redis.
const _rateBuckets = new Map(); // key -> { hits: number[], blockedUntil: number }
function _rateKey(req, scope) { return scope + ':' + (req.ip || req.connection?.remoteAddress || 'unknown'); }
function makeRateLimiter({ windowMs, max, scope, message, blockMs }) {
  blockMs = blockMs || windowMs;
  return (req, res, next) => {
    const k = _rateKey(req, scope);
    const now = Date.now();
    let bucket = _rateBuckets.get(k);
    if (!bucket) { bucket = { hits: [], blockedUntil: 0 }; _rateBuckets.set(k, bucket); }
    // Still blocked?
    if (bucket.blockedUntil > now) {
      res.set('Retry-After', Math.ceil((bucket.blockedUntil - now) / 1000));
      return res.status(429).json({ error: message || 'יותר מדי בקשות — נסה שוב מאוחר יותר', retryAfterSec: Math.ceil((bucket.blockedUntil - now) / 1000) });
    }
    // Prune hits older than window
    bucket.hits = bucket.hits.filter(t => t > now - windowMs);
    if (bucket.hits.length >= max) {
      bucket.blockedUntil = now + blockMs;
      res.set('Retry-After', Math.ceil(blockMs / 1000));
      return res.status(429).json({ error: message || 'יותר מדי בקשות — נסה שוב מאוחר יותר', retryAfterSec: Math.ceil(blockMs / 1000) });
    }
    bucket.hits.push(now);
    next();
  };
}
// Periodic cleanup so the Map doesn't grow unbounded
setInterval(() => {
  const cutoff = Date.now() - 3600 * 1000; // anything quiet for 1h gets dropped
  for (const [k, b] of _rateBuckets) {
    if (b.blockedUntil < Date.now() && (b.hits.length === 0 || b.hits[b.hits.length - 1] < cutoff)) {
      _rateBuckets.delete(k);
    }
  }
}, 600 * 1000).unref();

// Limiter presets — tuned for small-office traffic
const rateLimitLogin   = makeRateLimiter({ windowMs: 10 * 60 * 1000, max: 20,  scope: 'login',   message: 'יותר מדי ניסיונות התחברות — נסה בעוד 10 דקות', blockMs: 30 * 60 * 1000 });
const rateLimitUpload  = makeRateLimiter({ windowMs: 60 * 1000,      max: 30,  scope: 'upload',  message: 'יותר מדי העלאות בדקה — המתן רגע' });
const rateLimitSign    = makeRateLimiter({ windowMs: 60 * 1000,      max: 10,  scope: 'sign',    message: 'יותר מדי בקשות חתימה — נסה שוב בעוד דקה' });
const rateLimitGeneral = makeRateLimiter({ windowMs: 60 * 1000,      max: 300, scope: 'general', message: 'יותר מדי בקשות API בדקה' });
// Apply general limiter to all /api/* requests (very generous threshold; only catches abuse)
app.use('/api/', rateLimitGeneral);

// === Audit log — write-side actions on protected resources ===
// In-memory ring buffer + persisted in DB for last 90 days. Admin can view & export.
const AUDIT_LOG_MAX_DAYS = 90;
function auditLogAppend(entry) {
  try {
    const db = loadDB();
    if (!Array.isArray(db.auditLog)) db.auditLog = [];
    if (typeof db.nextId.audit !== 'number') db.nextId.audit = 1;
    db.auditLog.push({ id: db.nextId.audit++, at: now(), ...entry });
    // Auto-prune older than 90 days
    const cutoff = Date.now() - AUDIT_LOG_MAX_DAYS * 86400000;
    db.auditLog = db.auditLog.filter(a => new Date(a.at).getTime() >= cutoff);
    saveDB(db);
  } catch(e) { console.warn('[audit] append failed:', e.message); }
}
// Middleware that logs every write request on /api/* after the response is sent
app.use((req, res, next) => {
  if (!req.path.startsWith('/api/')) return next();
  if (!['POST','PUT','PATCH','DELETE'].includes(req.method)) return next();
  if (req.path === '/api/login') return next(); // login has its own logging
  res.on('finish', () => {
    if (!req.user) return; // skip if auth failed (handled by login)
    if (res.statusCode >= 400) return; // only log successful actions
    // Sanitize body — drop large/sensitive fields
    const body = req.body || {};
    const safeBody = {};
    for (const k of Object.keys(body)) {
      if (['password','adminPassword','signature','composite'].includes(k)) continue;
      const v = body[k];
      if (typeof v === 'string' && v.length > 200) safeBody[k] = v.slice(0,200) + '…';
      else safeBody[k] = v;
    }
    auditLogAppend({
      userId: req.user.id, userName: req.user.name, role: req.user.role,
      method: req.method, path: req.path,
      ip: req.ip || req.connection?.remoteAddress || '',
      body: safeBody
    });
  });
  next();
});

function auth(req,res,next){const t=req.headers['authorization']?.split(' ')[1];if(!t)return res.status(401).json({error:'לא מורשה'});try{req.user=jwt.verify(t,JWT_SECRET);next();}catch{res.status(401).json({error:'טוקן לא תקין'});}}
function adm(req,res,next){if(req.user.role!=='admin')return res.status(403).json({error:'מנהל בלבד'});next();}

// === Case-level access — OPEN to all authenticated users in this office (small-team model) ===
// Admin-only protection is enforced separately on specific PAGES/endpoints via the `adm` middleware
// (income, invoices, reports, users, audit, backups, team-tasks, office-report, client-debts, etc).
// The middleware here just verifies the case exists; access is granted to anyone logged in.
function canAccessCase(user, caseObj) {
  // Office-wide model: every authenticated user sees every case.
  return !!user && !!caseObj;
}
function requireCaseAccess(req, res, next) {
  const db = loadDB();
  const cid = req.params.id || req.params.caseId;
  const c = db.cases.find(x => x.id == cid);
  if (!c) return res.status(404).json({ error: 'תיק לא נמצא' });
  // Cache for downstream handlers
  req._case = c; req._db = db;
  next();
}
// Allow case deletion for admin OR office_manager
function canDeleteCase(req,res,next){
  if(req.user.role==='admin' || req.user.role==='office_manager') return next();
  return res.status(403).json({error:'אין הרשאה למחיקת תיקים — מותר רק למנהל מערכת או מנהל/ת משרד'});
}
function today(){return new Date().toISOString().slice(0,10);}
function now(){return new Date().toISOString();}

const DOC_KEYS=['medicalExpenses','xray','discharge','mda','forensic','testimony','expertise','damageCalc','claim','defense'];

// === Brute-force protection for login ===
// In-memory: per username + per IP. After 5 failed attempts in 10 min → lock for 30 min.
const _loginAttempts = new Map(); // key → { fails, firstAt, lockedUntil }
const MAX_FAILS = 5;
const WINDOW_MS = 10 * 60 * 1000;
const LOCK_MS = 30 * 60 * 1000;
function bfKey(req, username) { return (req.ip || 'noip') + '|' + (username || 'nouser').toLowerCase(); }
function bfStatus(key) {
  const r = _loginAttempts.get(key);
  if (!r) return { allowed: true };
  const nowMs = Date.now();
  if (r.lockedUntil && r.lockedUntil > nowMs) {
    return { allowed: false, retryAt: r.lockedUntil, mins: Math.ceil((r.lockedUntil - nowMs) / 60000) };
  }
  if (r.lockedUntil && r.lockedUntil <= nowMs) { _loginAttempts.delete(key); return { allowed: true }; }
  if (r.firstAt && nowMs - r.firstAt > WINDOW_MS) { _loginAttempts.delete(key); return { allowed: true }; }
  return { allowed: true, fails: r.fails };
}
function bfRecordFail(key) {
  const nowMs = Date.now();
  const r = _loginAttempts.get(key) || { fails: 0, firstAt: nowMs };
  r.fails = (r.fails || 0) + 1;
  if (!r.firstAt) r.firstAt = nowMs;
  if (r.fails >= MAX_FAILS) r.lockedUntil = nowMs + LOCK_MS;
  _loginAttempts.set(key, r);
}
function bfRecordSuccess(key) { _loginAttempts.delete(key); }

app.post('/api/login', rateLimitLogin, (req, res) => {
  const username = (req.body.username || '').toString();
  const password = (req.body.password || '').toString();
  const key = bfKey(req, username);
  const status = bfStatus(key);
  if (!status.allowed) {
    auditLogAppend({ userId: null, userName: '(' + username + ')', role: '', method: 'POST', path: '/api/login', ip: req.ip || '', body: { result: 'LOCKED', mins: status.mins } });
    return res.status(429).json({ error: `נחסם זמנית עקב ניסיונות כושלים. נסה שוב בעוד ${status.mins} דקות.` });
  }
  const db = loadDB();
  const u = db.users.find(u => u.username === username);
  if (!u || !bcrypt.compareSync(password, u.password)) {
    bfRecordFail(key);
    const fails = (_loginAttempts.get(key) || {}).fails || 0;
    auditLogAppend({ userId: null, userName: '(' + username + ')', role: '', method: 'POST', path: '/api/login', ip: req.ip || '', body: { result: 'FAIL', fails } });
    return res.status(401).json({ error: 'שם משתמש או סיסמה שגויים' + (fails >= 3 ? ` (ניסיון ${fails}/${MAX_FAILS} — לאחר ${MAX_FAILS} ניסיונות החשבון יינעל זמנית)` : '') });
  }
  bfRecordSuccess(key);
  const t = jwt.sign({ id: u.id, name: u.name, role: u.role, initials: u.initials }, JWT_SECRET, { expiresIn: '7d' });
  auditLogAppend({ userId: u.id, userName: u.name, role: u.role, method: 'POST', path: '/api/login', ip: req.ip || '', body: { result: 'OK' } });
  res.json({
    token: t,
    user: { id: u.id, name: u.name, role: u.role, initials: u.initials },
    mustChangePassword: !!u.mustChangePassword     // client should force the change-password flow if true
  });
});

// === Audit log endpoints (admin only) ===
app.get('/api/audit-log', auth, adm, (req, res) => {
  const db = loadDB();
  const all = (db.auditLog || []).slice();
  // Optional filtering
  const limit = Math.min(parseInt(req.query.limit || '500', 10), 5000);
  const userId = req.query.userId ? parseInt(req.query.userId, 10) : null;
  const path = req.query.path || '';
  const since = req.query.since || '';
  const from = req.query.from || '';   // ISO timestamp inclusive
  const to   = req.query.to   || '';   // ISO timestamp inclusive
  let filtered = all;
  if (userId) filtered = filtered.filter(x => x.userId === userId);
  if (path) filtered = filtered.filter(x => (x.path || '').includes(path));
  if (since) filtered = filtered.filter(x => x.at >= since);
  if (from) filtered = filtered.filter(x => x.at >= from);
  if (to)   filtered = filtered.filter(x => x.at <= to);
  // Newest first
  filtered.sort((a, b) => (b.at || '').localeCompare(a.at || ''));
  res.json({ total: filtered.length, items: filtered.slice(0, limit) });
});

// === Office activity report — admin full page ===
// Returns aggregated stats for the office activity report page:
//  - summary: totals across all users for the period
//  - byUser: per-user activity (count + breakdown by action type)
//  - byType: count per action category (cases / docs / tasks / hearings / invoices / time / signing / etc.)
//  - daily: count per day (for the flow chart timeline)
//  - userDetail: per-user list of every action (sliced for size — first 200 per user)
// === Per-user task completion time stats — admin office report ===
// Returns avg time-to-complete (in hours) per user, plus min/max/count for context.
// Computed from tasks where status==='done' and we have both created_at and a completion timestamp.
app.get('/api/audit-log/task-duration-stats', auth, adm, (req, res) => {
  const db = loadDB();
  const days = Math.min(Math.max(parseInt(req.query.days || '30', 10), 1), 365);
  const sinceMs = Date.now() - days * 86400000;
  // Build a userId → user lookup
  const userById = {};
  (db.users || []).forEach(u => { userById[u.id] = { id: u.id, name: u.name, role: u.role }; });
  // From the audit log: find when each task transitioned to status='done'
  // Track by taskId → latest done timestamp
  const doneAtByTask = {};
  for (const a of (db.auditLog || [])) {
    if (!a.path || a.method !== 'PUT') continue;
    const m = a.path.match(/\/api\/tasks\/(\d+)/);
    if (!m) continue;
    const tid = parseInt(m[1], 10);
    const newStatus = a.body && (a.body.status || (a.body.status === 'done' ? 'done' : null));
    if (newStatus === 'done') {
      if (!doneAtByTask[tid] || a.at > doneAtByTask[tid]) doneAtByTask[tid] = a.at;
    }
  }
  // Walk all tasks (assume db.tasks is the array of all tasks)
  const allTasks = db.tasks || [];
  const buckets = {}; // userId → { durations: [hours], count, totalH }
  const overallDurations = [];
  for (const t of allTasks) {
    if (t.status !== 'done') continue;
    const userId = t.assignedTo;
    if (!userId) continue;
    // Resolve completion time: prefer the audit-log done timestamp; fall back to t.completedAt or t.updatedAt
    const completedIso = doneAtByTask[t.id] || t.completedAt || t.updatedAt || t.updated_at;
    if (!completedIso) continue;
    const createdIso = t.created_at || t.createdAt;
    if (!createdIso) continue;
    const created = new Date(createdIso).getTime();
    const completed = new Date(completedIso).getTime();
    if (isNaN(created) || isNaN(completed) || completed <= created) continue;
    // Only count tasks completed within the requested window
    if (completed < sinceMs) continue;
    const durationH = (completed - created) / (60 * 60 * 1000);
    // Cap at 30 days max (avoid extreme outliers from tasks left open for months)
    if (durationH > 720) continue;
    if (!buckets[userId]) buckets[userId] = { userId, durations: [], totalH: 0 };
    buckets[userId].durations.push(durationH);
    buckets[userId].totalH += durationH;
    overallDurations.push(durationH);
  }
  // Build response
  const stats = Object.values(buckets).map(b => {
    const n = b.durations.length;
    const avgH = n > 0 ? b.totalH / n : 0;
    const sorted = b.durations.slice().sort((a, c) => a - c);
    const medianH = n > 0 ? sorted[Math.floor(n/2)] : 0;
    const minH = n > 0 ? sorted[0] : 0;
    const maxH = n > 0 ? sorted[n-1] : 0;
    const u = userById[b.userId] || { name: '— משתמש לא ידוע —', role: '' };
    return {
      userId: b.userId,
      userName: u.name,
      role: u.role,
      tasksCompleted: n,
      avgHours: +avgH.toFixed(2),
      medianHours: +medianH.toFixed(2),
      minHours: +minH.toFixed(2),
      maxHours: +maxH.toFixed(2)
    };
  }).sort((a, b) => a.avgHours - b.avgHours); // fastest first
  const overallAvg = overallDurations.length > 0
    ? +(overallDurations.reduce((s, d) => s + d, 0) / overallDurations.length).toFixed(2)
    : 0;
  res.json({
    days,
    overallAvgHours: overallAvg,
    totalCompleted: overallDurations.length,
    stats
  });
});

app.get('/api/audit-log/office-report', auth, adm, (req, res) => {
  const db = loadDB();
  const days = Math.min(Math.max(parseInt(req.query.days || '30', 10), 1), 365);
  const since = new Date(Date.now() - days * 86400000).toISOString();
  // Categorize a path → human-readable category (Hebrew)
  const categorize = (path) => {
    if (!path) return 'אחר';
    if (path.includes('/cases') && path.includes('/files')) return 'ניהול מסמכים';
    if (path.includes('/cases') && path.includes('/expenses')) return 'הוצאות לגביה';
    if (path.includes('/cases') && path.includes('/updates')) return 'עדכוני תיק';
    if (path.includes('/cases')) return 'תיקים';
    if (path.includes('/leads')) return 'לידים';
    if (path.includes('/tasks')) return 'משימות';
    if (path.includes('/hearings')) return 'דיונים';
    if (path.includes('/invoices')) return 'חשבוניות';
    if (path.includes('/time-entries')) return 'דיווח שעות';
    if (path.includes('/sign-request') || path.includes('/sign/')) return 'חתימות מרחוק';
    if (path.includes('/users')) return 'ניהול משתמשים';
    if (path.includes('/phonebook')) return 'אלפון';
    if (path.includes('/contacts')) return 'אנשי קשר';
    if (path.includes('/settings')) return 'הגדרות';
    if (path.includes('/login')) return 'התחברויות';
    return 'אחר';
  };
  // Buckets
  const byUser = new Map();
  for (const u of db.users) byUser.set(u.id, {
    userId: u.id, userName: u.name, role: u.role,
    total: 0, byCategory: {}, byMethod: { POST:0, PUT:0, PATCH:0, DELETE:0 },
    actions: []
  });
  const byType = {};   // category → count
  const daily = {};    // 'YYYY-MM-DD' → count
  let total = 0;
  for (const a of (db.auditLog || [])) {
    if (!a.at || a.at < since) continue;
    if (a.path === '/api/login' && (a.body && a.body.result !== 'OK')) continue; // skip failed logins
    total++;
    const cat = categorize(a.path);
    byType[cat] = (byType[cat] || 0) + 1;
    const day = a.at.slice(0, 10);
    daily[day] = (daily[day] || 0) + 1;
    const bucket = byUser.get(a.userId);
    if (bucket) {
      bucket.total++;
      bucket.byCategory[cat] = (bucket.byCategory[cat] || 0) + 1;
      const m = a.method || '?';
      bucket.byMethod[m] = (bucket.byMethod[m] || 0) + 1;
      if (bucket.actions.length < 200) {
        bucket.actions.push({ at: a.at, method: a.method, path: a.path, category: cat, ip: a.ip || '' });
      }
    }
  }
  const byUserArr = [...byUser.values()].sort((a, b) => b.total - a.total);
  // Active vs inactive users
  const activeUsers = byUserArr.filter(u => u.total > 0).length;
  res.json({
    days, since,
    summary: { total, activeUsers, totalUsers: db.users.length, daysCovered: Object.keys(daily).length },
    byUser: byUserArr,
    byType: Object.entries(byType).map(([cat, count]) => ({ cat, count })).sort((a, b) => b.count - a.count),
    daily: Object.entries(daily).map(([date, count]) => ({ date, count })).sort((a, b) => a.date.localeCompare(b.date))
  });
});

// === Client debts — admin only ===
// Aggregates unpaid expenses across all cases per client, with totals + per-case breakdown
app.get('/api/clients/debts', auth, adm, (req, res) => {
  const db = loadDB();
  const liveCases = (db.cases || []).filter(c => !c.deletedAt);
  // Group by client (prefer idNum; fall back to name)
  const byClient = new Map();
  for (const c of liveCases) {
    const expenses = Array.isArray(c.expenses) ? c.expenses : [];
    if (expenses.length === 0) continue;
    const idn = String(c.idNum || c.id_num || '').trim();
    const nm  = (c.clientName || c.client_name || c.name || '').trim();
    const key = idn || ('name:' + nm.toLowerCase());
    if (!byClient.has(key)) {
      byClient.set(key, {
        key, name: nm, idNum: idn,
        phone: c.phone || '', email: c.email || '',
        totalUnpaid: 0, totalPaid: 0,
        countUnpaid: 0, countPaid: 0,
        oldestReminder: null,
        nextReminder: null,
        cases: []
      });
    }
    const g = byClient.get(key);
    const unpaid = expenses.filter(e => !e.paid);
    const paid   = expenses.filter(e =>  e.paid);
    const sumU = unpaid.reduce((s, e) => s + (Number(e.amount)||0), 0);
    const sumP = paid.reduce((s, e) => s + (Number(e.amount)||0), 0);
    if (sumU === 0 && sumP === 0) continue;
    g.totalUnpaid += sumU;
    g.totalPaid += sumP;
    g.countUnpaid += unpaid.length;
    g.countPaid += paid.length;
    // Track earliest / next-due reminder (only for unpaid)
    unpaid.forEach(e => {
      if (!e.reminderDate) return;
      if (!g.oldestReminder || e.reminderDate < g.oldestReminder) g.oldestReminder = e.reminderDate;
      if (!g.nextReminder || e.reminderDate < g.nextReminder) g.nextReminder = e.reminderDate;
    });
    g.cases.push({
      caseId: c.id,
      caseNum: c.caseNum || c.case_num || '',
      type: c.type,
      status: c.status,
      unpaid: unpaid.map(e => ({ id: e.id, label: e.label, amount: e.amount, date: e.date, reminderDate: e.reminderDate, notes: e.notes })),
      sumUnpaid: sumU,
      sumPaid: sumP
    });
  }
  // Filter clients with unpaid debt
  const list = [...byClient.values()].filter(g => g.totalUnpaid > 0)
    .sort((a, b) => b.totalUnpaid - a.totalUnpaid);
  const grandTotalUnpaid = list.reduce((s, g) => s + g.totalUnpaid, 0);
  const grandTotalPaid   = list.reduce((s, g) => s + g.totalPaid, 0);
  res.json({
    summary: {
      clientsWithDebt: list.length,
      grandTotalUnpaid,
      grandTotalPaid,
      totalUnpaidItems: list.reduce((s, g) => s + g.countUnpaid, 0)
    },
    clients: list
  });
});

// === Team activity stats — admin dashboard widget ===
// Aggregates the audit log per user for the last N days (default 30).
// Returns per-user totals + buckets (today / week / month) + most common action types.
app.get('/api/audit-log/team-stats', auth, adm, (req, res) => {
  const db = loadDB();
  const days = Math.min(Math.max(parseInt(req.query.days || '30', 10), 1), 365);
  const since = new Date(Date.now() - days * 86400000).toISOString();
  const todayStart = new Date(); todayStart.setHours(0, 0, 0, 0);
  const todayIso = todayStart.toISOString();
  const weekAgoIso = new Date(Date.now() - 7 * 86400000).toISOString();
  // Buckets per known user (so even users with 0 activity show up)
  const byUser = new Map();
  for (const u of db.users) {
    byUser.set(u.id, {
      userId: u.id, userName: u.name, role: u.role,
      total: 0, today: 0, week: 0, month: 0,
      byAction: { POST: 0, PUT: 0, PATCH: 0, DELETE: 0 },
      topPaths: {}, lastSeen: ''
    });
  }
  const entries = (db.auditLog || []).filter(a => a.at && a.at >= since);
  for (const a of entries) {
    const bucket = byUser.get(a.userId);
    if (!bucket) continue; // skip anonymous / removed-user entries
    bucket.total++;
    bucket.month++;
    if (a.at >= todayIso)   bucket.today++;
    if (a.at >= weekAgoIso) bucket.week++;
    const k = a.method || '?';
    bucket.byAction[k] = (bucket.byAction[k] || 0) + 1;
    // Normalize path: /api/cases/123 → /api/cases/:id (so we can count grouped activity)
    const p = (a.path || '').replace(/\/\d+/g, '/:id');
    bucket.topPaths[p] = (bucket.topPaths[p] || 0) + 1;
    if (!bucket.lastSeen || a.at > bucket.lastSeen) bucket.lastSeen = a.at;
  }
  const stats = [...byUser.values()].sort((a, b) => b.total - a.total);
  res.json({ days, since, stats });
});
app.get('/api/users',auth,adm,(req,res)=>{const db=loadDB();res.json(db.users.map(u=>({id:u.id,name:u.name,username:u.username,role:u.role,initials:u.initials})));});
// Minimal user list — available to ANY authenticated user, used to populate dropdowns
// (assignees / handlers / case owners). Returns only the safe public fields.
app.get('/api/users/list', auth, (req, res) => {
  const db = loadDB();
  res.json((db.users || []).map(u => ({
    id: u.id,
    name: u.name,
    role: u.role,
    initials: u.initials || (u.name||'').slice(0,2)
  })));
});
app.post('/api/users', auth, adm, (req, res) => {
  const db = loadDB();
  if (db.users.find(u => u.username === req.body.username)) return res.status(400).json({ error: 'שם משתמש קיים' });
  const err = validatePassword(req.body.password || '', req.body.username);
  if (err) return res.status(400).json({ error: err });
  const u = {
    id: db.nextId.users++,
    ...req.body,
    password: bcrypt.hashSync(req.body.password, 10),
    mustChangePassword: true,        // new user is required to change password on first login
    createdAt: now(),
    passwordChangedAt: null
  };
  db.users.push(u);
  saveDB(db);
  pushEvent('user-changed', { action: 'created', userId: u.id, name: u.name });
  res.json({ id: u.id, mustChangePassword: true, note: 'המשתמש יחויב לשנות סיסמה בכניסה הראשונה' });
});
app.delete('/api/users/:id', auth, adm, (req, res) => {
  const db = loadDB();
  db.users = db.users.filter(u => u.id != req.params.id);
  saveDB(db);
  pushEvent('user-changed', { action: 'deleted', userId: parseInt(req.params.id, 10) });
  res.json({ ok: true });
});
// Password change: admin can change anyone's password; non-admin can change only their own
app.put('/api/users/:id/password', auth, (req, res) => {
  const db = loadDB();
  const targetId = parseInt(req.params.id);
  if (req.user.role !== 'admin' && req.user.id !== targetId) {
    return res.status(403).json({ error: 'אין הרשאה לשנות סיסמה של משתמש אחר' });
  }
  const u = db.users.find(u => u.id == targetId);
  if (!u) return res.status(404).json({ error: 'משתמש לא נמצא' });
  const newPass = (req.body.password || '').toString();
  const err = validatePassword(newPass, u.username);
  if (err) return res.status(400).json({ error: err });
  // Block reusing the OLD password (very simple but useful)
  if (u.password && bcrypt.compareSync(newPass, u.password)) {
    return res.status(400).json({ error: 'הסיסמה החדשה זהה לישנה — בחר סיסמה אחרת' });
  }
  u.password = bcrypt.hashSync(newPass, 10);
  u.mustChangePassword = false;   // user explicitly changed it
  u.passwordChangedAt = now();
  saveDB(db);
  res.json({ ok: true });
});

// Admin: edit user profile (name, username, role, initials)
app.put('/api/users/:id', auth, adm, (req, res) => {
  const db = loadDB();
  const u = db.users.find(u => u.id == req.params.id);
  if (!u) return res.status(404).json({ error: 'משתמש לא נמצא' });
  const newUsername = (req.body.username || '').trim();
  if (newUsername && newUsername !== u.username) {
    const dup = db.users.find(x => x.username === newUsername && x.id != u.id);
    if (dup) return res.status(400).json({ error: 'שם משתמש כבר קיים' });
    u.username = newUsername;
  }
  if (req.body.name !== undefined) u.name = (req.body.name || '').trim() || u.name;
  if (req.body.role !== undefined) u.role = req.body.role || u.role;
  if (req.body.initials !== undefined) u.initials = (req.body.initials || '').trim() || u.initials;
  saveDB(db);
  pushEvent('user-changed', { action: 'updated', userId: u.id, name: u.name });
  res.json({ ok: true, user: { id: u.id, name: u.name, username: u.username, role: u.role, initials: u.initials } });
});
app.get('/api/leads',auth,(req,res)=>{const db=loadDB();res.json([...db.leads].reverse());});
app.post('/api/leads',auth,(req,res)=>{const db=loadDB();const l={id:db.nextId.leads++,...req.body,created_at:now()};db.leads.push(l);saveDB(db);pushEvent('lead-created',{leadId:l.id,name:l.name});res.json(l);});
app.put('/api/leads/:id',auth,(req,res)=>{const db=loadDB();const i=db.leads.findIndex(l=>l.id==req.params.id);if(i>=0)db.leads[i]={...db.leads[i],...req.body};saveDB(db);pushEvent('lead-updated',{leadId:parseInt(req.params.id,10)});res.json({ok:true});});
app.delete('/api/leads/:id', auth, adm, (req, res) => {
  const db = loadDB();
  const adminPass = (req.body?.adminPassword || '').toString();
  if (!adminPass) return res.status(401).json({ error: 'חסרה סיסמת מנהל לאישור המחיקה' });
  const admins = (db.users || []).filter(u => u.role === 'admin');
  const ok = admins.some(u => bcrypt.compareSync(adminPass, u.password));
  if (!ok) return res.status(403).json({ error: 'סיסמת המנהל שגויה — מחיקה נחסמה' });
  const lead = db.leads.find(l => l.id == req.params.id);
  db.leads = db.leads.filter(l => l.id != req.params.id);
  saveDB(db);
  pushEvent && pushEvent('lead-deleted', { leadId: parseInt(req.params.id, 10) });
  res.json({ ok: true });
});
app.get('/api/cases',auth,(req,res)=>{
  const db=loadDB();
  purgeOldDeletedCases(db);
  // Filter by access — admin/office_manager see all; others see only theirs
  const list = [...db.cases].filter(c => !c.deletedAt && canAccessCase(req.user, c)).reverse();
  res.json(list);
});
app.get('/api/cases/:id',auth,requireCaseAccess,(req,res)=>{const c=req._case;if(!c.docs){c.docs={};DOC_KEYS.forEach(k=>c.docs[k]=false);}if(!c.updates)c.updates=[];res.json(c);});
app.post('/api/cases',auth,(req,res)=>{
  const db=loadDB();
  const year=new Date().getFullYear();
  const cnt=db.cases.filter(c=>c.case_num&&c.case_num.startsWith(year+'-')).length;
  const caseNum=year+'-'+String(cnt+1).padStart(3,'0');
  const docs={};DOC_KEYS.forEach(k=>docs[k]=false);
  const nc={
    id:db.nextId.cases++,
    case_num:caseNum,
    ...req.body,
    status:'active',
    stage:'פתיחת תיק',
    open_date:today(),
    last_activity:today(),
    created_at:now(),
    createdBy: req.user.name,        // for access-control — creator can always access
    createdById: req.user.id,
    docs,
    updates:[{date:today(),text:'פתיחת תיק',type:'open'}]
  };
  db.cases.push(nc);
  saveDB(db);
  pushEvent('case-created', { caseId: nc.id, caseNum: nc.case_num, type: nc.type });
  res.json({id:nc.id,caseNum});
});
app.put('/api/cases/:id',auth,requireCaseAccess,(req,res)=>{
  const db=req._db;
  const i=db.cases.findIndex(c=>c.id==req.params.id);
  if(i>=0)db.cases[i]={...db.cases[i],...req.body,last_activity:today()};
  saveDB(db);
  pushEvent('case-updated', { caseId: parseInt(req.params.id, 10) });
  res.json({ok:true});
});
app.put('/api/cases/:id/docs',auth,requireCaseAccess,(req,res)=>{const db=loadDB();const c=db.cases.find(c=>c.id==req.params.id);if(c){c.docs={...c.docs,...req.body};c.last_activity=today();}saveDB(db);res.json({ok:true});});

// === Case expenses (הוצאות לגביה) — money the client owes the office (advanced costs / fees pending) ===
// Each expense: { id, label, amount, date, reminderDate, notes, paid:bool, paidAt, createdAt, createdBy }
app.get('/api/cases/:id/expenses', auth, requireCaseAccess, (req, res) => {
  const db = loadDB();
  const c = db.cases.find(x => x.id == req.params.id);
  if (!c) return res.status(404).json({ error: 'תיק לא נמצא' });
  res.json(c.expenses || []);
});
app.post('/api/cases/:id/expenses', auth, requireCaseAccess, (req, res) => {
  const db = loadDB();
  const c = db.cases.find(x => x.id == req.params.id);
  if (!c) return res.status(404).json({ error: 'תיק לא נמצא' });
  const label = (req.body.label || '').trim();
  const amount = Number(req.body.amount) || 0;
  if (!label || amount <= 0) return res.status(400).json({ error: 'יש להזין תיאור וסכום חיובי' });
  if (!Array.isArray(c.expenses)) c.expenses = [];
  if (typeof c._nextExpenseId !== 'number') c._nextExpenseId = 1;
  const exp = {
    id: c._nextExpenseId++,
    label, amount,
    date: req.body.date || today(),
    reminderDate: req.body.reminderDate || '',
    notes: (req.body.notes || '').trim(),
    paid: false,
    paidAt: null,
    createdAt: now(),
    createdBy: req.user.name
  };
  c.expenses.push(exp);
  c.last_activity = today();
  if (!c.updates) c.updates = [];
  c.updates.unshift({ date: today(), text: `📒 נוספה הוצאה לגביה: "${label}" — ₪${amount.toLocaleString('he-IL')}${exp.reminderDate?' (תזכורת: '+exp.reminderDate+')':''}`, type: 'claim' });
  saveDB(db);
  pushEvent('expense-changed', { caseId: parseInt(req.params.id, 10), action: 'created' });
  res.json({ ok: true, expense: exp });
});
app.put('/api/cases/:id/expenses/:expId', auth, requireCaseAccess, (req, res) => {
  const db = loadDB();
  const c = db.cases.find(x => x.id == req.params.id);
  if (!c || !Array.isArray(c.expenses)) return res.status(404).json({ error: 'תיק/הוצאה לא נמצאו' });
  const e = c.expenses.find(x => x.id == req.params.expId);
  if (!e) return res.status(404).json({ error: 'הוצאה לא נמצאה' });
  ['label','amount','date','reminderDate','notes'].forEach(k => { if (req.body[k] !== undefined) e[k] = (k === 'amount' ? Number(req.body[k]) : req.body[k]); });
  if (req.body.paid !== undefined) {
    const wasPaid = e.paid;
    e.paid = !!req.body.paid;
    e.paidAt = e.paid ? now() : null;
    if (!wasPaid && e.paid) {
      if (!c.updates) c.updates = [];
      c.updates.unshift({ date: today(), text: `✅ סומן ש-"${e.label}" שולם (₪${(e.amount||0).toLocaleString('he-IL')})`, type: 'claim' });
    }
  }
  c.last_activity = today();
  saveDB(db);
  pushEvent('expense-changed', { caseId: parseInt(req.params.id, 10), action: 'updated' });
  res.json({ ok: true });
});
app.delete('/api/cases/:id/expenses/:expId', auth, requireCaseAccess, (req, res) => {
  const db = loadDB();
  const c = db.cases.find(x => x.id == req.params.id);
  if (!c || !Array.isArray(c.expenses)) return res.status(404).json({ error: 'תיק/הוצאה לא נמצאו' });
  const before = c.expenses.length;
  c.expenses = c.expenses.filter(e => e.id != req.params.expId);
  if (c.expenses.length === before) return res.status(404).json({ error: 'הוצאה לא נמצאה' });
  c.last_activity = today();
  saveDB(db);
  pushEvent('expense-changed', { caseId: parseInt(req.params.id, 10), action: 'deleted' });
  res.json({ ok: true });
});
app.post('/api/cases/:id/updates',auth,requireCaseAccess,(req,res)=>{const db=loadDB();const c=db.cases.find(c=>c.id==req.params.id);if(c){if(!c.updates)c.updates=[];c.updates.unshift({date:today(),text:req.body.text,type:req.body.type});c.last_activity=today();}saveDB(db);pushEvent('case-update-added',{caseId:parseInt(req.params.id,10)});res.json({ok:true});});
// Soft-delete: mark with deletedAt; the case stays in DB for 30 days then auto-purges.
// REQUIRES admin password confirmation in body { adminPassword } — even for admin users —
// so no case can be deleted without explicit approval.
app.delete('/api/cases/:id',auth,canDeleteCase,(req,res)=>{
  const db=loadDB();
  const c = db.cases.find(c => c.id == req.params.id);
  if (!c) return res.status(404).json({error:'לא נמצא'});
  const adminPass = (req.body?.adminPassword || '').toString();
  if (!adminPass) return res.status(401).json({error:'חסרה סיסמת מנהל לאישור המחיקה'});
  // Find any admin user whose password matches the supplied one
  const admins = (db.users || []).filter(u => u.role === 'admin');
  const ok = admins.some(u => bcrypt.compareSync(adminPass, u.password));
  if (!ok) return res.status(403).json({error:'סיסמת המנהל שגויה — מחיקה נחסמה'});
  c.deletedAt = now();
  c.deletedBy = req.user.name;
  saveDB(db);
  pushEvent('case-deleted', { caseId: parseInt(req.params.id, 10) });
  res.json({ok:true, soft:true});
});

// Recycle bin endpoints
function purgeOldDeletedCases(db) {
  if (!db || !Array.isArray(db.cases)) return false;
  const cutoff = Date.now() - 30 * 86400000; // 30 days
  let changed = false;
  const remaining = [];
  for (const c of db.cases) {
    if (c.deletedAt && new Date(c.deletedAt).getTime() < cutoff) {
      // Permanent delete: also drop uploaded files dir
      const dir = path.join(UPLOADS_DIR, String(c.id));
      if (fs.existsSync(dir)) {
        try { fs.rmSync(dir, { recursive: true, force: true }); } catch(e) {}
      }
      changed = true;
      continue; // skip — purge it
    }
    remaining.push(c);
  }
  if (changed) {
    db.cases = remaining;
    saveDB(db);
  }
  return changed;
}

// List cases currently in the recycle bin (deleted, not yet purged)
app.get('/api/recycle-bin', auth, (req, res) => {
  const db = loadDB();
  purgeOldDeletedCases(db);
  const list = (db.cases || [])
    .filter(c => c.deletedAt)
    .map(c => {
      const deletedTime = new Date(c.deletedAt).getTime();
      const daysSinceDeleted = Math.floor((Date.now() - deletedTime) / 86400000);
      const daysRemaining = Math.max(0, 30 - daysSinceDeleted);
      return {
        id: c.id,
        clientName: c.clientName || c.client_name || c.name || '',
        caseNum: c.caseNum || c.case_num || '',
        caseType: c.caseType || c.case_type || '',
        deletedAt: c.deletedAt,
        deletedBy: c.deletedBy || '',
        daysRemaining
      };
    })
    .sort((a, b) => b.deletedAt.localeCompare(a.deletedAt));
  res.json(list);
});

// Restore a deleted case
app.post('/api/cases/:id/restore', auth, canDeleteCase, (req, res) => {
  const db = loadDB();
  const c = db.cases.find(c => c.id == req.params.id);
  if (!c) return res.status(404).json({error:'לא נמצא'});
  if (!c.deletedAt) return res.status(400).json({error:'התיק לא נמצא בסל המיחזור'});
  delete c.deletedAt;
  delete c.deletedBy;
  c.last_activity = today();
  if (!c.updates) c.updates = [];
  c.updates.unshift({date: today(), text: '♻️ התיק שוחזר מסל המיחזור ע"י ' + req.user.name, type: 'open'});
  saveDB(db);
  res.json({ok:true});
});

// Permanently delete a case from the recycle bin (admin/office_manager only)
app.delete('/api/recycle-bin/:id', auth, canDeleteCase, (req, res) => {
  const db = loadDB();
  const idx = db.cases.findIndex(c => c.id == req.params.id);
  if (idx < 0) return res.status(404).json({error:'לא נמצא'});
  const c = db.cases[idx];
  if (!c.deletedAt) return res.status(400).json({error:'התיק לא נמצא בסל המיחזור — מחק אותו רגיל קודם'});
  const dir = path.join(UPLOADS_DIR, String(c.id));
  if (fs.existsSync(dir)) {
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch(e) {}
  }
  db.cases.splice(idx, 1);
  saveDB(db);
  res.json({ok:true});
});

// === Case file attachments (real disk storage via multer) ===
// Upload one or more files to a case, optionally tagged with a folder
app.post('/api/cases/:id/files', auth, requireCaseAccess, rateLimitUpload, upload.array('files', 20), (req, res) => {
  const db = loadDB();
  const c = db.cases.find(x => x.id == req.params.id);
  if (!c) return res.status(404).json({error:'תיק לא נמצא'});
  if (!c.files) c.files = [];
  const folder = req.body.folder || 'misc';
  const added = [];
  for (const f of req.files || []) {
    const original = Buffer.from(f.originalname, 'latin1').toString('utf8');
    const meta = {
      id: Date.now() + Math.floor(Math.random()*1000),
      name: original,
      stored: f.filename,
      size: f.size,
      type: f.mimetype,
      folder,
      uploadedAt: now(),
      uploadedBy: req.user.name
    };
    c.files.push(meta);
    added.push(meta);
  }
  c.last_activity = today();
  saveDB(db);
  pushEvent('file-uploaded', { caseId: parseInt(req.params.id, 10), count: added.length });
  res.json({ok:true, added});
});
// Download a file by id
app.get('/api/cases/:id/files/:fileId', auth, requireCaseAccess, (req, res) => {
  const db = loadDB();
  const c = db.cases.find(x => x.id == req.params.id);
  if (!c) return res.status(404).end();
  const f = (c.files || []).find(x => x.id == req.params.fileId);
  if (!f) return res.status(404).end();
  const filePath = path.join(UPLOADS_DIR, String(req.params.id), f.stored);
  if (!fs.existsSync(filePath)) return res.status(404).end();
  res.download(filePath, f.name);
});
// Inline view a file (for previews in browser)
app.get('/api/cases/:id/files/:fileId/view', auth, requireCaseAccess, (req, res) => {
  const db = loadDB();
  const c = db.cases.find(x => x.id == req.params.id);
  if (!c) return res.status(404).end();
  const f = (c.files || []).find(x => x.id == req.params.fileId);
  if (!f) return res.status(404).end();
  const filePath = path.join(UPLOADS_DIR, String(req.params.id), f.stored);
  if (!fs.existsSync(filePath)) return res.status(404).end();
  res.setHeader('Content-Type', f.type || 'application/octet-stream');
  res.sendFile(filePath);
});
// === AI summary of a medical document ===
// Supports Google Gemini (free!) or Anthropic Claude (paid)
async function callAiForSummary(filePath, mediaType, fileName) {
  const provider = (process.env.AI_PROVIDER || 'gemini').toLowerCase();
  if (provider === 'gemini') return callGeminiForSummary(filePath, mediaType, fileName);
  return callClaudeForSummary(filePath, mediaType, fileName);
}

// Google Gemini — free up to 1,500 summaries/day
// Small files (<10MB) → inline base64; larger files → Files API (up to 2GB)
async function callGeminiForSummary(filePath, mediaType, fileName) {
  if (!process.env.GOOGLE_API_KEY) throw new Error('NO_GOOGLE_KEY');
  const buf = fs.readFileSync(filePath);
  const supportedPdf = mediaType === 'application/pdf';
  const supportedImg = mediaType.startsWith('image/');
  if (!supportedPdf && !supportedImg) throw new Error('UNSUPPORTED_TYPE');
  const promptText = buildMedicalPrompt(fileName);
  const model = process.env.GEMINI_MODEL || 'gemini-2.5-flash';
  const apiKey = process.env.GOOGLE_API_KEY;

  // 10MB threshold — base64 expansion (~33%) + request overhead must stay under 20MB inline limit
  const INLINE_LIMIT = 10 * 1024 * 1024;
  let contentParts;
  if (buf.length <= INLINE_LIMIT) {
    const base64 = buf.toString('base64');
    contentParts = [
      { inline_data: { mime_type: mediaType, data: base64 } },
      { text: promptText }
    ];
  } else {
    console.log(`[gemini] uploading large file via Files API (${(buf.length/1024/1024).toFixed(1)}MB): ${fileName}`);
    const file = await uploadFileToGemini(buf, mediaType, fileName, apiKey);
    contentParts = [
      { file_data: { mime_type: mediaType, file_uri: file.uri } },
      { text: promptText }
    ];
  }

  // Try the preferred model first; on 503/429/500 retry with backoff, then fall back to alt models.
  // gemini-flash-latest is an alias that load-balances across available servers — best fallback.
  const candidates = [model];
  ['gemini-flash-latest', 'gemini-2.5-flash', 'gemini-2.5-flash-lite', 'gemini-2.5-pro'].forEach(m => {
    if (!candidates.includes(m)) candidates.push(m);
  });

  const requestBody = JSON.stringify({
    contents: [{ parts: contentParts }],
    generationConfig: { temperature: 0.2, maxOutputTokens: 4096 }
  });

  let lastErr = '';
  for (const tryModel of candidates) {
    // Up to 3 attempts per model with exponential backoff for transient failures
    for (let attempt = 1; attempt <= 3; attempt++) {
      const r = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${tryModel}:generateContent?key=${encodeURIComponent(apiKey)}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: requestBody
      });
      if (r.ok) {
        const data = await r.json();
        const text = data.candidates?.[0]?.content?.parts?.map(p => p.text).filter(Boolean).join('\n');
        if (tryModel !== model) console.log(`[gemini] succeeded on fallback model ${tryModel}`);
        return text || 'לא התקבל סיכום מ-Gemini';
      }
      const errText = await r.text();
      lastErr = `${tryModel} → ${r.status} ${errText.slice(0, 200)}`;
      // Retry only on transient errors (503 overloaded, 429 rate-limit, 500 server error)
      const transient = r.status === 503 || r.status === 429 || r.status === 500;
      if (!transient) break;
      console.log(`[gemini] ${tryModel} returned ${r.status} (attempt ${attempt}/3) — retrying`);
      await new Promise(resolve => setTimeout(resolve, attempt * 2000));
    }
    console.log(`[gemini] ${tryModel} exhausted — trying next model`);
  }
  throw new Error('GEMINI_ERROR: כל המודלים עמוסים. ' + lastErr);
}

// Upload a large file to Gemini via the Files API (resumable upload)
// Returns the file resource (with .uri) once it reaches ACTIVE state.
async function uploadFileToGemini(buf, mediaType, fileName, apiKey) {
  const fileSize = buf.length;
  // 1. Start resumable upload — get upload URL
  const startRes = await fetch(`https://generativelanguage.googleapis.com/upload/v1beta/files?key=${encodeURIComponent(apiKey)}`, {
    method: 'POST',
    headers: {
      'X-Goog-Upload-Protocol': 'resumable',
      'X-Goog-Upload-Command': 'start',
      'X-Goog-Upload-Header-Content-Length': String(fileSize),
      'X-Goog-Upload-Header-Content-Type': mediaType,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({ file: { display_name: fileName } })
  });
  if (!startRes.ok) {
    const t = await startRes.text();
    throw new Error('GEMINI_UPLOAD_START: ' + startRes.status + ' ' + t.slice(0, 200));
  }
  const uploadUrl = startRes.headers.get('x-goog-upload-url');
  if (!uploadUrl) throw new Error('GEMINI_UPLOAD_URL_MISSING');

  // 2. Upload the bytes + finalize in one call
  const uploadRes = await fetch(uploadUrl, {
    method: 'POST',
    headers: {
      'Content-Length': String(fileSize),
      'X-Goog-Upload-Offset': '0',
      'X-Goog-Upload-Command': 'upload, finalize'
    },
    body: buf
  });
  if (!uploadRes.ok) {
    const t = await uploadRes.text();
    throw new Error('GEMINI_UPLOAD: ' + uploadRes.status + ' ' + t.slice(0, 200));
  }
  const uploadJson = await uploadRes.json();
  let file = uploadJson.file;
  if (!file || !file.uri || !file.name) throw new Error('GEMINI_FILE_URI_MISSING');

  // 3. Poll until file state is ACTIVE (PDFs need processing time)
  let state = file.state || 'PROCESSING';
  let waited = 0;
  while (state === 'PROCESSING' && waited < 120000) {
    await new Promise(r => setTimeout(r, 2000));
    waited += 2000;
    const stateRes = await fetch(`https://generativelanguage.googleapis.com/v1beta/${file.name}?key=${encodeURIComponent(apiKey)}`);
    if (!stateRes.ok) break;
    const stateJson = await stateRes.json();
    state = stateJson.state;
    if (state === 'ACTIVE') { file = stateJson; break; }
    if (state === 'FAILED') throw new Error('GEMINI_FILE_PROCESS_FAILED');
  }
  if (state !== 'ACTIVE') throw new Error('GEMINI_FILE_NOT_ACTIVE: ' + state);
  return file;
}

function buildMedicalPrompt(fileName) {
  return `אתה אנליסט רפואי-משפטי בכיר עבור משרד עו"ד דוד פרידמן (תיקי נזיקין, פלת"ד וביטוח לאומי). הוטל עליך לקרוא את כל המסמך הרפואי "${fileName}" מראשיתו ועד סופו ולהפיק סיכום משפטי-רפואי מקיף בעברית.

חובה — סקור את **כל** המסמך, אל תדלג על עמודים, ואל תסתכל רק בעמוד הראשון.

ערוך את הסיכום לפי המבנה הבא, **בכותרות ברורות** (השתמש ב-### בכותרות), והרחב בכל סעיף שיש בו מידע במסמך:

### 📄 פרטי המסמך
- סוג המסמך (סיכום אשפוז / חוות דעת / מכתב שחרור / דו"ח רפואי / תוצאת בדיקה / טופס ועדה / וכו')
- תאריך
- שם המוסד הרפואי / המחלקה
- שם הרופא/ים החותמ/ים + תפקיד + מספר רישיון אם מצוין

### 👤 פרטי המטופל
- שם, ת.ז., גיל
- כל פרט אישי רלוונטי

### 🩺 רקע ותלונה עיקרית
- מהי הסיבה לפנייה / האירוע
- תאריך האירוע / הפגיעה
- מנגנון הפגיעה אם רלוונטי

### 🔬 בדיקות וממצאים
- כל הבדיקות שבוצעו (CT, MRI, רנטגן, מעבדה וכו')
- ממצאים מפורטים בכל בדיקה
- אבחנות (כולל ICD אם מצוין)

### 💊 טיפולים והליכים
- ניתוחים, טיפולים שמרניים, פיזיותרפיה
- תרופות (שמות, מינונים, משך טיפול)
- הפניות והמלצות נוספות

### 📊 הערכת נזק / נכות
- אחוזי נכות (זמנית / קבועה / רפואית / תפקודית)
- מגבלות תפקודיות שתועדו
- צורך בעזרת זולת / שיקום
- כושר עבודה

### ⚖️ נקודות בעלות חשיבות משפטית
- ציטוטים מדויקים של אבחנות / קביעות חשובות
- סתירות או אי-עקביות (אם יש)
- חוסרים במסמך / נקודות שדורשות בירור
- האם המסמך תומך בתביעה או מחליש

### 📝 המלצות לעורך הדין
- מהן הפעולות הבאות המומלצות (חוו"ד נוספת, מסמכים נוספים שצריך לבקש וכו')

הקפד: **בעברית מלאה ומקצועית**, ללא קיצורים מבלבלים. אם סעיף מסוים אין בו מידע — כתוב "—" ועבור הלאה. אל תוסיף הקדמה כללית, ענה ישר במבנה.`;
}

async function callClaudeForSummary(filePath, mediaType, fileName) {
  if (!process.env.ANTHROPIC_API_KEY) {
    throw new Error('NO_API_KEY');
  }
  const buf = fs.readFileSync(filePath);
  const base64 = buf.toString('base64');
  // Build the multimodal content
  const detailedPrompt = buildMedicalPrompt(fileName);

  let contentBlocks;
  if (mediaType === 'application/pdf') {
    contentBlocks = [
      { type: 'document', source: { type: 'base64', media_type: 'application/pdf', data: base64 } },
      { type: 'text', text: detailedPrompt }
    ];
  } else if (mediaType.startsWith('image/')) {
    const supportedImage = ['image/jpeg','image/png','image/gif','image/webp'].includes(mediaType) ? mediaType : 'image/jpeg';
    contentBlocks = [
      { type: 'image', source: { type: 'base64', media_type: supportedImage, data: base64 } },
      { type: 'text', text: detailedPrompt }
    ];
  } else {
    throw new Error('UNSUPPORTED_TYPE');
  }
  const r = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: {
      'x-api-key': process.env.ANTHROPIC_API_KEY,
      'anthropic-version': '2023-06-01',
      'content-type': 'application/json'
    },
    body: JSON.stringify({
      model: process.env.ANTHROPIC_MODEL || 'claude-sonnet-4-6',
      max_tokens: 4096,
      messages: [{ role: 'user', content: contentBlocks }]
    })
  });
  if (!r.ok) {
    const errText = await r.text();
    throw new Error('API_ERROR: ' + r.status + ' ' + errText.slice(0,200));
  }
  const data = await r.json();
  return data.content?.[0]?.text || 'לא התקבל סיכום';
}

app.post('/api/cases/:id/files/:fileId/summarize', auth, requireCaseAccess, async (req, res) => {
  const db = loadDB();
  const c = db.cases.find(x => x.id == req.params.id);
  if (!c) return res.status(404).json({error: 'תיק לא נמצא'});
  const f = (c.files || []).find(x => x.id == req.params.fileId);
  if (!f) return res.status(404).json({error: 'קובץ לא נמצא'});
  // Return cached summary if already generated and not forced refresh
  if (f.aiSummary && !req.body?.refresh) {
    return res.json({ summary: f.aiSummary, cached: true, generatedAt: f.aiSummaryAt });
  }
  const filePath = path.join(UPLOADS_DIR, String(req.params.id), f.stored);
  if (!fs.existsSync(filePath)) return res.status(404).json({error: 'קובץ פיזי חסר'});
  try {
    const stat = fs.statSync(filePath);
    console.log(`[summarize] start — file="${f.name}" type=${f.type} size=${(stat.size/1024/1024).toFixed(2)}MB caseId=${req.params.id}`);
    const summary = await callAiForSummary(filePath, f.type || 'application/octet-stream', f.name);
    f.aiSummary = summary;
    f.aiSummaryAt = now();
    f.aiSummaryBy = req.user.name;
    f.aiProvider = (process.env.AI_PROVIDER || 'gemini').toLowerCase();
    saveDB(db);
    console.log(`[summarize] success — file="${f.name}" len=${summary.length}`);
    res.json({ summary, cached: false, generatedAt: f.aiSummaryAt });
  } catch(e) {
    console.error(`[summarize] FAIL — file="${f.name}" err=${e.message}\n${e.stack}`);
    if (e.message === 'NO_GOOGLE_KEY') {
      return res.status(400).json({error: 'GEMINI_NO_KEY'});
    }
    if (e.message === 'NO_API_KEY') {
      return res.status(400).json({error: 'CLAUDE_NO_KEY'});
    }
    if (e.message === 'UNSUPPORTED_TYPE') {
      return res.status(400).json({error: 'סוג קובץ לא נתמך לסיכום AI. נתמך: PDF, JPG, PNG, GIF, WebP.'});
    }
    res.status(500).json({error: 'שגיאה בקריאה ל-AI: ' + e.message});
  }
});

// Move a file to another folder (same case) and/or another case
// === BL Hagbala — official PDF template, auto-filled with client name + ID on page 3 ===
const BL_HAGBALA_PDF = path.join(__dirname, 'templates', 'bl_hagbala.pdf');
const HEB_FONT_PATH = path.join(__dirname, 'fonts', 'NotoSansHebrew-Regular.ttf');
const fontkit = (() => { try { return require('@pdf-lib/fontkit'); } catch(e) { return null; } })();

// Helper: produce a PDF with optional auto-filled name + ID on page 3.
async function produceBlHagbalaPdf(caseObj) {
  if (!fs.existsSync(BL_HAGBALA_PDF)) throw new Error('TEMPLATE_MISSING');
  const tplBytes = fs.readFileSync(BL_HAGBALA_PDF);
  if (!caseObj) return tplBytes; // raw download — no fill
  const pdfDoc = await PDFDocument.load(tplBytes);
  if (fontkit) {
    try { pdfDoc.registerFontkit(fontkit); } catch(e) {}
  }
  let hebFont = null;
  if (fontkit && fs.existsSync(HEB_FONT_PATH)) {
    try { hebFont = await pdfDoc.embedFont(fs.readFileSync(HEB_FONT_PATH), { subset: true }); } catch(e) { console.warn('Heb font embed failed:', e.message); }
  }
  const pages = pdfDoc.getPages();
  if (pages.length < 3) return await pdfDoc.save();
  const page3 = pages[2]; // index 2 = page 3
  const fullName = (caseObj.clientName || caseObj.client_name || caseObj.name ||
    [(caseObj.firstName||''), (caseObj.lastName||'')].filter(Boolean).join(' ')).trim();
  const idNum = (caseObj.idNum || caseObj.id_num || '').toString();
  // Coordinates on page 3 — bottom row "שם מלא | תעודת זהות | חתימה | תאריך"
  // PDF origin = bottom-left. Page is 595 x 842.
  // The table row sits roughly at y ≈ 110, columns evenly split for the 4 labels.
  const FONT_SIZE = 11;
  const Y = 110;
  const draw = (text, x) => {
    if (!text) return;
    if (hebFont) {
      // Reverse for RTL display since pdf-lib draws LTR by default
      const reversed = text.split('').reverse().join('');
      page3.drawText(reversed, { x, y: Y, size: FONT_SIZE, font: hebFont });
    } else {
      // Fallback — write in standard font (Hebrew may not render correctly)
      try { page3.drawText(text, { x, y: Y, size: FONT_SIZE }); } catch(e) {}
    }
  };
  if (fullName) draw(fullName, 470);   // שם מלא — rightmost column
  if (idNum)    draw(idNum,    340);   // תעודת זהות — second-from-right column
  return await pdfDoc.save();
}

// Endpoint — returns the BL Hagbala PDF, optionally pre-filled with client info
app.post('/api/docs/bl-hagbala', auth, async (req, res) => {
  try {
    const caseId = req.body.caseId ? parseInt(req.body.caseId, 10) : null;
    let caseObj = null;
    if (caseId) {
      const db = loadDB();
      caseObj = db.cases.find(c => c.id === caseId);
      if (!caseObj) return res.status(404).json({ error: 'תיק לא נמצא' });
    }
    const bytes = await produceBlHagbalaPdf(caseObj);
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', 'inline; filename="bl_hagbala.pdf"');
    res.send(Buffer.from(bytes));
  } catch(e) {
    if (e.message === 'TEMPLATE_MISSING') return res.status(500).json({ error: 'תבנית bl_hagbala.pdf חסרה בשרת (server/templates/)' });
    console.error('[bl-hagbala] failed:', e);
    res.status(500).json({ error: e.message });
  }
});

// AI-suggest folder for an uploaded file using Gemini (returns folder key from the case's allowed list)
app.post('/api/cases/:id/files/:fileId/suggest-folder', auth, requireCaseAccess, async (req, res) => {
  if (!process.env.GOOGLE_API_KEY) return res.status(400).json({ error: 'Gemini לא מוגדר' });
  const db = loadDB();
  const c = db.cases.find(x => x.id == req.params.id);
  if (!c) return res.status(404).json({ error: 'תיק לא נמצא' });
  const f = (c.files || []).find(x => x.id == req.params.fileId);
  if (!f) return res.status(404).json({ error: 'קובץ לא נמצא' });
  // Build folder catalog from request body — client knows the case-specific folders
  const folders = Array.isArray(req.body.folders) ? req.body.folders : [];
  if (folders.length === 0) return res.status(400).json({ error: 'חסרה רשימת תיקיות' });
  const catalog = folders.map(fd => `- ${fd.key}: ${fd.label}`).join('\n');
  const prompt = `You are classifying a legal/medical document into one of these folders. Reply with ONLY the folder key (the part before the colon), nothing else.

Folders available:
${catalog}

Document filename: "${f.name}"
Document type: ${f.type || 'unknown'}

If the filename is not informative enough to be sure, pick the closest match or "misc". Reply with just one folder key.`;
  try {
    const apiKey = process.env.GOOGLE_API_KEY;
    const filePath = path.join(UPLOADS_DIR, String(c.id), f.stored);
    const buf = fs.existsSync(filePath) ? fs.readFileSync(filePath) : null;
    const isPdf = (f.type||'').includes('pdf');
    const isImg = (f.type||'').startsWith('image/');
    const parts = [{ text: prompt }];
    if (buf && (isPdf || isImg) && buf.length < 8 * 1024 * 1024) {
      parts.unshift({ inline_data: { mime_type: f.type, data: buf.toString('base64') } });
    }
    const r = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/gemini-flash-latest:generateContent?key=${encodeURIComponent(apiKey)}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ contents: [{ parts }], generationConfig: { temperature: 0.1, maxOutputTokens: 60 } })
    });
    if (!r.ok) { const t = await r.text(); return res.status(500).json({ error: 'Gemini: ' + r.status + ' ' + t.slice(0,150) }); }
    const data = await r.json();
    const raw = (data.candidates?.[0]?.content?.parts?.[0]?.text || '').trim().toLowerCase().replace(/[^a-z_]/g, '');
    const valid = folders.find(fd => fd.key.toLowerCase() === raw);
    res.json({ suggestion: valid ? valid.key : 'misc', label: valid ? valid.label : 'אחר', raw });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// Convert image / DOCX file to PDF and save it as a new file in the same case+folder.
app.post('/api/cases/:id/files/:fileId/convert-to-pdf', auth, requireCaseAccess, async (req, res) => {
  const db = loadDB();
  const c = db.cases.find(x => x.id == req.params.id);
  if (!c) return res.status(404).json({ error: 'תיק לא נמצא' });
  const f = (c.files || []).find(x => x.id == req.params.fileId);
  if (!f) return res.status(404).json({ error: 'קובץ לא נמצא' });
  const filePath = path.join(UPLOADS_DIR, String(req.params.id), f.stored);
  if (!fs.existsSync(filePath)) return res.status(404).json({ error: 'קובץ פיזי חסר' });
  const ext = (f.name || '').split('.').pop().toLowerCase();
  const mt = (f.type || '').toLowerCase();
  const isImage = mt.startsWith('image/') || ['jpg','jpeg','png','gif','webp','bmp'].includes(ext);
  const isDocx = ext === 'docx';
  const isDoc = ext === 'doc';
  const isHtml = ext === 'html' || ext === 'htm' || mt.includes('html');
  if (isDoc) return res.status(400).json({ error: 'פורמט DOC ישן לא נתמך — שמור את הקובץ כ-DOCX או PDF ב-Word, ואז המר.' });
  if (!isImage && !isDocx && !isHtml) return res.status(400).json({ error: 'הקובץ אינו ניתן להמרה ל-PDF (נתמך: HTML / תמונות / DOCX).' });

  try {
    const pdfDoc = await PDFDocument.create();
    const baseName = (f.name || 'document').replace(/\.[^.]+$/, '');
    let outName, outBytes;

    if (isImage) {
      const buf = fs.readFileSync(filePath);
      const isPng = ext === 'png' || mt.includes('png');
      const isJpg = ext === 'jpg' || ext === 'jpeg' || mt.includes('jpeg');
      let img;
      if (isPng) img = await pdfDoc.embedPng(buf);
      else if (isJpg) img = await pdfDoc.embedJpg(buf);
      else {
        // GIF/WEBP/BMP — try as PNG (pdf-lib supports png/jpg only). Convert via canvas-less fallback: re-encode using Sharp would help but isn't installed. Reject for now.
        return res.status(400).json({ error: `פורמט ${ext.toUpperCase()} לא נתמך — נתמך JPG/PNG. שמור את התמונה כ-JPG או PNG ונסה שוב.` });
      }
      const A4_W = 595.28, A4_H = 841.89;
      const { width, height } = img.scale(1);
      const ratio = Math.min(A4_W / width, A4_H / height);
      const w = width * ratio;
      const h = height * ratio;
      const page = pdfDoc.addPage([A4_W, A4_H]);
      page.drawImage(img, { x: (A4_W - w) / 2, y: (A4_H - h) / 2, width: w, height: h });
      outName = baseName + '.pdf';
      outBytes = await pdfDoc.save();
    } else if (isHtml) {
      // HTML → text → render as paragraphs into PDF using the Hebrew font (so Hebrew renders correctly)
      const raw = fs.readFileSync(filePath, 'utf8');
      // Strip <style>/<script>, replace <br>/<p>/<div>/<li> with newlines, strip remaining tags, decode common entities
      let text = raw
        .replace(/<style[\s\S]*?<\/style>/gi, '')
        .replace(/<script[\s\S]*?<\/script>/gi, '')
        .replace(/<\/(p|div|h[1-6]|li|tr|td|th)>/gi, '\n')
        .replace(/<br\s*\/?>/gi, '\n')
        .replace(/<\/?[^>]+>/g, '')
        .replace(/&nbsp;/g, ' ')
        .replace(/&amp;/g, '&')
        .replace(/&lt;/g, '<')
        .replace(/&gt;/g, '>')
        .replace(/&quot;/g, '"')
        .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(parseInt(n, 10)))
        .replace(/\n{3,}/g, '\n\n')
        .trim();
      if (!text) return res.status(400).json({ error: 'המסמך HTML ריק או שלא ניתן לחלץ ממנו טקסט.' });
      // Use the Hebrew TTF font (custom registration) so RTL Hebrew letters render properly
      pdfDoc.registerFontkit(fontkit);
      const hebFontPath = path.join(__dirname, 'fonts', 'NotoSansHebrew-Regular.ttf');
      let font;
      try {
        const fontBytes = fs.readFileSync(hebFontPath);
        font = await pdfDoc.embedFont(fontBytes);
      } catch (e) {
        font = await pdfDoc.embedFont(StandardFonts.Helvetica);
      }
      const A4_W = 595.28, A4_H = 841.89;
      const margin = 50;
      const fontSize = 11;
      const lineHeight = 16;
      const maxWidth = A4_W - 2 * margin;
      // Wrap each paragraph into lines that fit
      const wrap = (paragraph) => {
        const words = paragraph.split(/\s+/);
        const lines = [];
        let cur = '';
        for (const w of words) {
          const test = cur ? cur + ' ' + w : w;
          try {
            const width = font.widthOfTextAtSize(test, fontSize);
            if (width > maxWidth && cur) { lines.push(cur); cur = w; }
            else cur = test;
          } catch (e) { cur = test; }
        }
        if (cur) lines.push(cur);
        return lines.length ? lines : [''];
      };
      const allLines = [];
      text.split(/\r?\n/).forEach(p => {
        if (!p.trim()) { allLines.push(''); return; }
        wrap(p).forEach(l => allLines.push(l));
      });
      let page = pdfDoc.addPage([A4_W, A4_H]);
      let y = A4_H - margin;
      for (const line of allLines) {
        if (y < margin + lineHeight) {
          page = pdfDoc.addPage([A4_W, A4_H]);
          y = A4_H - margin;
        }
        try {
          // For RTL Hebrew — draw aligned to the right edge
          const textWidth = font.widthOfTextAtSize(line, fontSize);
          page.drawText(line, { x: A4_W - margin - textWidth, y, size: fontSize, font, color: rgb(0, 0, 0) });
        } catch (e) {}
        y -= lineHeight;
      }
      outName = baseName + '.pdf';
      outBytes = await pdfDoc.save();
    } else {
      // DOCX → text via mammoth → render as paragraphs into PDF (basic, formatting lost)
      const result = await mammoth.extractRawText({ path: filePath });
      const text = (result.value || '').trim();
      if (!text) return res.status(400).json({ error: 'המסמך ריק או שלא ניתן לחלץ ממנו טקסט.' });
      const font = await pdfDoc.embedFont(StandardFonts.Helvetica);
      const A4_W = 595.28, A4_H = 841.89;
      const margin = 40;
      const fontSize = 11;
      const lineHeight = 16;
      const maxWidth = A4_W - 2 * margin;
      // Wrap text into lines that fit. Note: Standard fonts don't render Hebrew correctly — text remains readable in many viewers but may show as boxes for Hebrew. We do our best.
      const wrap = (paragraph) => {
        const words = paragraph.split(/\s+/);
        const lines = [];
        let cur = '';
        for (const w of words) {
          const test = cur ? cur + ' ' + w : w;
          const width = font.widthOfTextAtSize(test, fontSize);
          if (width > maxWidth && cur) { lines.push(cur); cur = w; }
          else cur = test;
        }
        if (cur) lines.push(cur);
        return lines.length ? lines : [''];
      };
      const allLines = [];
      text.split(/\r?\n/).forEach(p => {
        if (!p.trim()) { allLines.push(''); return; }
        wrap(p).forEach(l => allLines.push(l));
      });
      let page = pdfDoc.addPage([A4_W, A4_H]);
      let y = A4_H - margin;
      for (const line of allLines) {
        if (y < margin + lineHeight) {
          page = pdfDoc.addPage([A4_W, A4_H]);
          y = A4_H - margin;
        }
        try { page.drawText(line, { x: margin, y, size: fontSize, font, color: rgb(0, 0, 0) }); } catch(e) {}
        y -= lineHeight;
      }
      outName = baseName + '.pdf';
      outBytes = await pdfDoc.save();
    }

    // Save as new file in same case+folder
    const dir = path.join(UPLOADS_DIR, String(c.id));
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    const ts = Date.now();
    const stored = `converted_${ts}.pdf`;
    fs.writeFileSync(path.join(dir, stored), outBytes);
    if (!c.files) c.files = [];
    const newFile = {
      id: ts,
      name: outName,
      stored,
      size: outBytes.length,
      type: 'application/pdf',
      folder: f.folder || 'misc',
      uploadedAt: now(),
      uploadedBy: req.user.name + ' (המרה אוטומטית)',
      convertedFrom: f.id
    };
    c.files.push(newFile);
    c.last_activity = today();
    if (!c.updates) c.updates = [];
    c.updates.unshift({ date: today(), text: `📄 הומר ל-PDF: "${f.name}" → "${outName}"`, type: 'open' });
    saveDB(db);
    res.json({ ok: true, fileName: outName, fileId: newFile.id, size: outBytes.length, isDocx });
  } catch(e) {
    console.error('[convert-to-pdf] failed:', e);
    res.status(500).json({ error: 'שגיאה בהמרה: ' + e.message });
  }
});

// Rename a file (changes the displayed name only — the stored filename on disk is unchanged)
app.post('/api/cases/:id/files/:fileId/rename', auth, requireCaseAccess, (req, res) => {
  const db = loadDB();
  const c = db.cases.find(x => x.id == req.params.id);
  if (!c) return res.status(404).json({ error: 'תיק לא נמצא' });
  const f = (c.files || []).find(x => x.id == req.params.fileId);
  if (!f) return res.status(404).json({ error: 'קובץ לא נמצא' });
  const newName = (req.body.newName || '').toString().trim();
  if (!newName) return res.status(400).json({ error: 'שם חדש נדרש' });
  if (newName.length > 200) return res.status(400).json({ error: 'שם ארוך מדי (מקסימום 200 תווים)' });
  // Preserve the original file extension if the user didn't supply one
  const oldExt = (f.name || '').split('.').pop();
  let finalName = newName;
  if (oldExt && !newName.toLowerCase().endsWith('.' + oldExt.toLowerCase())) {
    finalName = newName + '.' + oldExt;
  }
  const oldName = f.name;
  f.name = finalName;
  f.renamedAt = now();
  f.renamedBy = req.user.name;
  if (!c.updates) c.updates = [];
  c.updates.unshift({ date: today(), text: `✏️ שונה שם קובץ: "${oldName}" → "${finalName}"`, type: 'open' });
  c.last_activity = today();
  saveDB(db);
  pushEvent('file-renamed', { caseId: parseInt(req.params.id, 10), fileId: parseInt(req.params.fileId, 10), oldName, newName: finalName });
  res.json({ ok: true, name: finalName });
});

app.post('/api/cases/:id/files/:fileId/move', auth, requireCaseAccess, (req, res) => {
  const db = loadDB();
  const c = db.cases.find(x => x.id == req.params.id);
  if (!c) return res.status(404).json({error: 'תיק מקור לא נמצא'});
  const idx = (c.files || []).findIndex(x => x.id == req.params.fileId);
  if (idx < 0) return res.status(404).json({error: 'קובץ לא נמצא'});
  const f = c.files[idx];
  const targetCaseId = req.body.targetCaseId || c.id;
  const targetFolder = req.body.targetFolder || f.folder;
  if (targetCaseId == c.id) {
    // Same case — just change folder
    f.folder = targetFolder;
    c.last_activity = today();
    saveDB(db);
    return res.json({ok: true});
  }
  // Different case — move file on disk and update DB
  const targetCase = db.cases.find(x => x.id == targetCaseId);
  if (!targetCase) return res.status(404).json({error: 'תיק יעד לא נמצא'});
  const oldPath = path.join(UPLOADS_DIR, String(c.id), f.stored);
  const newDir = path.join(UPLOADS_DIR, String(targetCaseId));
  if (!fs.existsSync(newDir)) fs.mkdirSync(newDir, { recursive: true });
  const newStored = Date.now() + '_' + f.stored;
  const newPath = path.join(newDir, newStored);
  if (fs.existsSync(oldPath)) {
    fs.copyFileSync(oldPath, newPath);
    try { fs.unlinkSync(oldPath); } catch(e) {}
  }
  c.files.splice(idx, 1);
  if (!targetCase.files) targetCase.files = [];
  targetCase.files.push({ ...f, stored: newStored, folder: targetFolder, movedAt: now(), movedBy: req.user.name, movedFromCase: c.caseNum||c.case_num });
  c.last_activity = today();
  targetCase.last_activity = today();
  saveDB(db);
  res.json({ok: true});
});

// Delete a file
app.delete('/api/cases/:id/files/:fileId', auth, requireCaseAccess, (req, res) => {
  const db = loadDB();
  const c = db.cases.find(x => x.id == req.params.id);
  if (!c) return res.status(404).end();
  const idx = (c.files || []).findIndex(x => x.id == req.params.fileId);
  if (idx < 0) return res.status(404).end();
  const f = c.files[idx];
  const filePath = path.join(UPLOADS_DIR, String(req.params.id), f.stored);
  if (fs.existsSync(filePath)) try { fs.unlinkSync(filePath); } catch(e){}
  c.files.splice(idx, 1);
  saveDB(db);
  pushEvent('file-deleted', { caseId: parseInt(req.params.id, 10), fileId: parseInt(req.params.fileId, 10) });
  res.json({ok:true});
});
app.get('/api/hearings',auth,(req,res)=>{const db=loadDB();res.json(db.hearings.sort((a,b)=>a.date.localeCompare(b.date)));});
app.post('/api/hearings',auth,(req,res)=>{const db=loadDB();const h={id:db.nextId.hearings++,...req.body,created_at:now()};db.hearings.push(h);saveDB(db);pushEvent('hearing-created',{hearingId:h.id});res.json({id:h.id});});
// Update a hearing — used for "done" (status), reschedule (date/time), and editing fields.
app.put('/api/hearings/:id', auth, (req, res) => {
  const db = loadDB();
  const h = db.hearings.find(x => x.id == req.params.id);
  if (!h) return res.status(404).json({ error: 'דיון לא נמצא' });
  const editable = ['date', 'time', 'type', 'court', 'judge', 'notes', 'reminder', 'status', 'doneAt'];
  editable.forEach(k => { if (req.body[k] !== undefined) h[k] = req.body[k]; });
  if (req.body.status === 'done' && !h.doneAt) h.doneAt = now();
  if (req.body.status && req.body.status !== 'done') h.doneAt = undefined;
  h.updatedAt = now();
  h.updatedBy = req.user.name;
  saveDB(db);
  pushEvent('hearing-updated', { hearingId: h.id });
  res.json({ ok: true });
});
app.delete('/api/hearings/:id',auth,(req,res)=>{const db=loadDB();db.hearings=db.hearings.filter(h=>h.id!=req.params.id);saveDB(db);pushEvent('hearing-deleted',{hearingId:parseInt(req.params.id,10)});res.json({ok:true});});
app.get('/api/tasks', auth, (req, res) => {
  const db = loadDB();
  let tasks = db.tasks || [];
  if (req.user.role !== 'admin') {
    // Non-admin sees ONLY tasks explicitly assigned to them or that they created.
    // Tasks with no assignedTo (private to whoever created — usually admin) are hidden.
    tasks = tasks.filter(t => t.assignedTo === req.user.id || t.createdBy === req.user.id);
  }
  res.json(tasks);
});
// Team tasks (admin only) — full list
app.get('/api/tasks/team', auth, adm, (req, res) => { const db = loadDB(); res.json(db.tasks || []); });

// === Agenda events (general calendar items, separate from hearings) ===
function ensureEvents(db) {
  if (!Array.isArray(db.events)) db.events = [];
  if (!db.nextId.events) db.nextId.events = 1;
  return db.events;
}
app.get('/api/events', auth, (req, res) => {
  const db = loadDB();
  res.json(ensureEvents(db));
});
app.post('/api/events', auth, (req, res) => {
  const db = loadDB();
  ensureEvents(db);
  if (!(req.body.title || '').trim()) return res.status(400).json({ error: 'כותרת חסרה' });
  if (!req.body.date) return res.status(400).json({ error: 'חובה להזין תאריך' });
  const ev = {
    id: db.nextId.events++,
    title: (req.body.title || '').trim(),
    date: req.body.date,
    time: req.body.time || '',
    notes: req.body.notes || '',
    createdAt: now(),
    createdBy: req.user.name,
    createdByUserId: req.user.id,
    createdByRole: req.user.role
  };
  db.events.push(ev);
  saveDB(db);
  res.json({ ok: true, id: ev.id });
});
app.put('/api/events/:id', auth, (req, res) => {
  const db = loadDB();
  ensureEvents(db);
  const ev = db.events.find(e => e.id == req.params.id);
  if (!ev) return res.status(404).json({ error: 'לא נמצא' });
  if (req.body.date === '' || req.body.date === null) return res.status(400).json({ error: 'חובה להזין תאריך' });
  // Non-admin can't edit reminders/events created by admin
  const isAdminCreated = ev.createdByRole === 'admin';
  if (req.user.role !== 'admin' && isAdminCreated) {
    return res.status(403).json({ error: 'אין הרשאה — תזכורת זו נוצרה ע"י מנהל מערכת' });
  }
  ['title', 'date', 'time', 'notes'].forEach(k => { if (req.body[k] !== undefined) ev[k] = req.body[k]; });
  saveDB(db);
  res.json({ ok: true });
});
app.delete('/api/events/:id', auth, (req, res) => {
  const db = loadDB();
  ensureEvents(db);
  const ev = db.events.find(e => e.id == req.params.id);
  if (!ev) return res.status(404).json({ error: 'לא נמצא' });
  // Admin-only deletion with admin password (same protection as cases/leads)
  if (ev.createdByRole === 'admin' || req.user.role !== 'admin') {
    if (req.user.role !== 'admin') return res.status(403).json({ error: 'מחיקת תזכורת מותרת ל-admin בלבד' });
    const adminPass = (req.body?.adminPassword || '').toString();
    if (!adminPass) return res.status(401).json({ error: 'חסרה סיסמת מנהל לאישור המחיקה' });
    const admins = (db.users || []).filter(u => u.role === 'admin');
    const ok = admins.some(u => bcrypt.compareSync(adminPass, u.password));
    if (!ok) return res.status(403).json({ error: 'סיסמת המנהל שגויה — מחיקה נחסמה' });
  }
  db.events = db.events.filter(e => e.id != req.params.id);
  saveDB(db);
  res.json({ ok: true });
});

// === Per-case contacts (additional people related to a case) ===
function ensureCaseContacts(c) {
  if (!Array.isArray(c.contacts)) c.contacts = [];
  if (typeof c.nextContactId !== 'number') c.nextContactId = 1;
  return c.contacts;
}

app.post('/api/cases/:id/contacts', auth, requireCaseAccess, (req, res) => {
  const db = loadDB();
  const c = db.cases.find(x => x.id == req.params.id);
  if (!c) return res.status(404).json({ error: 'תיק לא נמצא' });
  const list = ensureCaseContacts(c);
  const name = (req.body.name || '').trim();
  const phone = (req.body.phone || '').trim();
  if (!name || !phone) return res.status(400).json({ error: 'שם וטלפון חובה' });
  const ct = {
    id: c.nextContactId++,
    name, phone,
    role: (req.body.role || '').trim(),
    email: (req.body.email || '').trim(),
    fax: (req.body.fax || '').trim(),
    notes: (req.body.notes || '').trim(),
    createdAt: now(),
    createdBy: req.user.name
  };
  list.push(ct);
  c.last_activity = today();
  saveDB(db);
  res.json({ ok: true, id: ct.id });
});

app.put('/api/cases/:id/contacts/:contactId', auth, requireCaseAccess, (req, res) => {
  const db = loadDB();
  const c = db.cases.find(x => x.id == req.params.id);
  if (!c) return res.status(404).json({ error: 'תיק לא נמצא' });
  const list = ensureCaseContacts(c);
  const ct = list.find(x => x.id == req.params.contactId);
  if (!ct) return res.status(404).json({ error: 'איש קשר לא נמצא' });
  ['name', 'phone', 'role', 'email', 'fax', 'notes'].forEach(k => {
    if (req.body[k] !== undefined) ct[k] = req.body[k];
  });
  c.last_activity = today();
  saveDB(db);
  res.json({ ok: true });
});

app.delete('/api/cases/:id/contacts/:contactId', auth, requireCaseAccess, (req, res) => {
  const db = loadDB();
  const c = db.cases.find(x => x.id == req.params.id);
  if (!c) return res.status(404).json({ error: 'תיק לא נמצא' });
  c.contacts = (c.contacts || []).filter(x => x.id != req.params.contactId);
  c.last_activity = today();
  saveDB(db);
  res.json({ ok: true });
});

// === Lead sources — admin-managed list, shared with all users ===
const DEFAULT_LEAD_SOURCES = ['קל זכות', 'קו המידע', 'גוגל', 'פייסבוק', 'מומלץ ע״י לקוח קודם', 'מומלץ ע״י עו״ד', 'אתר המשרד', 'פנייה ישירה'];
function ensureLeadSources(db) {
  if (!db.settings) db.settings = {};
  if (!Array.isArray(db.settings.leadSources)) {
    db.settings.leadSources = DEFAULT_LEAD_SOURCES.slice();
    saveDB(db);
  }
  return db.settings.leadSources;
}
app.get('/api/settings/lead-sources', auth, (req, res) => {
  const db = loadDB();
  res.json(ensureLeadSources(db));
});

// === Custom case types (admin-defined) — additional case types beyond the built-in ones ===
// Stored at db.settings.customCaseTypes — array of { key, label, icon }
// 'key' is auto-generated as 'custom_<slug>'; 'label' is Hebrew name; 'icon' is an emoji.
function ensureCustomCaseTypes(db) {
  if (!db.settings) db.settings = {};
  if (!Array.isArray(db.settings.customCaseTypes)) db.settings.customCaseTypes = [];
  return db.settings.customCaseTypes;
}
app.get('/api/settings/case-types', auth, (req, res) => {
  const db = loadDB();
  res.json(ensureCustomCaseTypes(db));
});
app.post('/api/settings/case-types', auth, adm, (req, res) => {
  const db = loadDB();
  const list = ensureCustomCaseTypes(db);
  const label = (req.body.label || '').trim();
  const icon  = (req.body.icon || '📁').trim().slice(0, 4);
  if (!label) return res.status(400).json({ error: 'יש להזין שם סוג תיק' });
  // Slug — lowercase ASCII + Hebrew, replace whitespace with underscore
  const slug = String(label).toLowerCase().replace(/\s+/g, '_').replace(/[^\wא-ת_]/g, '').slice(0, 40) || ('t' + Date.now());
  const key = 'custom_' + slug;
  // Reject duplicates by key
  if (list.find(t => t.key === key)) return res.status(400).json({ error: 'סוג תיק עם שם דומה כבר קיים' });
  const entry = { key, label, icon, createdAt: now(), createdBy: req.user.name };
  list.push(entry);
  saveDB(db);
  pushEvent('case-types-changed', { count: list.length });
  res.json({ ok: true, type: entry });
});
app.put('/api/settings/case-types/:key', auth, adm, (req, res) => {
  const db = loadDB();
  const list = ensureCustomCaseTypes(db);
  const t = list.find(x => x.key === req.params.key);
  if (!t) return res.status(404).json({ error: 'סוג לא נמצא' });
  if (req.body.label !== undefined) t.label = (req.body.label || '').trim() || t.label;
  if (req.body.icon  !== undefined) t.icon  = (req.body.icon  || '📁').trim().slice(0,4);
  saveDB(db);
  pushEvent('case-types-changed', { count: list.length });
  res.json({ ok: true });
});
app.delete('/api/settings/case-types/:key', auth, adm, (req, res) => {
  const db = loadDB();
  const list = ensureCustomCaseTypes(db);
  const before = list.length;
  // Block deletion if there are cases using this type (to avoid orphans)
  const inUse = (db.cases || []).some(c => c.type === req.params.key);
  if (inUse) return res.status(400).json({ error: 'סוג זה בשימוש בתיקים קיימים — אי אפשר למחוק' });
  db.settings.customCaseTypes = list.filter(x => x.key !== req.params.key);
  if (db.settings.customCaseTypes.length === before) return res.status(404).json({ error: 'סוג לא נמצא' });
  saveDB(db);
  pushEvent('case-types-changed', { count: db.settings.customCaseTypes.length });
  res.json({ ok: true });
});
app.put('/api/settings/lead-sources', auth, adm, (req, res) => {
  const db = loadDB();
  if (!db.settings) db.settings = {};
  if (!Array.isArray(req.body.sources)) return res.status(400).json({ error: 'נדרשת רשימה' });
  // Clean: trim, dedupe, drop empty
  const cleaned = [...new Set(req.body.sources.map(s => String(s||'').trim()).filter(Boolean))];
  db.settings.leadSources = cleaned;
  saveDB(db);
  pushEvent('lead-sources-changed', { count: cleaned.length });
  res.json({ ok: true, sources: cleaned });
});

// === Important links directory ===
const DEFAULT_LINKS = [
  { category: 'gov', label: 'דו"ח משטרה — תאונת דרכים (gov.il)', url: 'https://www.gov.il/he/service/traffic-accident-notice', notes: 'הגשת הודעה על תאונת דרכים אונליין' }
];
function ensureLinks(db) {
  if (!Array.isArray(db.importantLinks)) {
    db.importantLinks = DEFAULT_LINKS.map((l, i) => ({ id: i + 1, ...l, createdAt: now() }));
    db.nextId.links = DEFAULT_LINKS.length + 1;
    saveDB(db);
  }
  if (typeof db.nextId.links !== 'number') db.nextId.links = (db.importantLinks.reduce((m, x) => Math.max(m, x.id||0), 0) + 1);
  return db.importantLinks;
}

app.get('/api/links', auth, (req, res) => {
  const db = loadDB();
  const list = ensureLinks(db);
  res.json(list);
});
app.post('/api/links', auth, adm, (req, res) => {
  const db = loadDB();
  const list = ensureLinks(db);
  const cat = ['gov','court','insurance','medical','other'].includes(req.body.category) ? req.body.category : 'other';
  const label = (req.body.label || '').trim();
  const url = (req.body.url || '').trim();
  if (!label || !url) return res.status(400).json({ error: 'שם וכתובת חובה' });
  const entry = {
    id: db.nextId.links++,
    category: cat,
    label,
    url,
    notes: (req.body.notes || '').trim(),
    createdAt: now(),
    createdBy: req.user.name
  };
  list.push(entry);
  saveDB(db);
  res.json({ ok: true, id: entry.id });
});
app.put('/api/links/:id', auth, adm, (req, res) => {
  const db = loadDB();
  const list = ensureLinks(db);
  const e = list.find(x => x.id == req.params.id);
  if (!e) return res.status(404).json({ error: 'לא נמצא' });
  ['category','label','url','notes'].forEach(k => { if (req.body[k] !== undefined) e[k] = req.body[k]; });
  saveDB(db);
  res.json({ ok: true });
});
app.delete('/api/links/:id', auth, adm, (req, res) => {
  const db = loadDB();
  const list = ensureLinks(db);
  db.importantLinks = list.filter(x => x.id != req.params.id);
  saveDB(db);
  res.json({ ok: true });
});

// === Phonebook (auto from cases + manual entries) ===
function ensurePhonebook(db) {
  if (!Array.isArray(db.phonebook)) db.phonebook = [];
  if (!db.nextId.phonebook) db.nextId.phonebook = 1;
  return db.phonebook;
}

// GET /api/phonebook → { clients:[...], lawyers:[...], vendors:[...] }
// Aggregates: client phones from non-deleted cases (read-only) + all manual entries.
app.get('/api/phonebook', auth, (req, res) => {
  const db = loadDB();
  const manual = ensurePhonebook(db);
  const out = { clients: [], lawyers: [], vendors: [], experts: [] };
  // Auto-pull client phones from active (non-deleted) cases — keeps the directory in sync.
  (db.cases || []).filter(c => !c.deletedAt).forEach(c => {
    const phone = c.phone || c.client_phone || '';
    if (!phone) return;
    out.clients.push({
      id: 'case-' + c.id,
      source: 'case',
      caseId: c.id,
      caseNum: c.caseNum || c.case_num || '',
      category: 'clients',
      name: c.clientName || c.client_name || c.name || '',
      phone,
      email: c.email || '',
      role: 'לקוח/ה'
    });
  });
  // Manual entries: dedupe phone-by-name within each category against auto entries
  manual.forEach(e => {
    const cat = ['clients','lawyers','vendors','experts'].includes(e.category) ? e.category : 'vendors';
    out[cat].push({ ...e, source: 'manual' });
  });
  res.json(out);
});

app.post('/api/phonebook', auth, (req, res) => {
  const db = loadDB();
  const list = ensurePhonebook(db);
  const cat = ['clients','lawyers','vendors','experts'].includes(req.body.category) ? req.body.category : 'vendors';
  const name = (req.body.name || '').trim();
  const phone = (req.body.phone || '').trim();
  if (!name || !phone) return res.status(400).json({ error: 'שם וטלפון חובה' });
  const entry = {
    id: db.nextId.phonebook++,
    category: cat,
    name,
    phone,
    role: (req.body.role || '').trim(),
    email: (req.body.email || '').trim(),
    notes: (req.body.notes || '').trim(),
    createdAt: now(),
    createdBy: req.user.name
  };
  list.push(entry);
  saveDB(db);
  res.json({ ok: true, id: entry.id });
});

app.put('/api/phonebook/:id', auth, (req, res) => {
  const db = loadDB();
  const list = ensurePhonebook(db);
  const e = list.find(x => x.id == req.params.id);
  if (!e) return res.status(404).json({ error: 'לא נמצא' });
  ['category','name','phone','role','email','notes'].forEach(k => {
    if (req.body[k] !== undefined) e[k] = req.body[k];
  });
  saveDB(db);
  res.json({ ok: true });
});

app.delete('/api/phonebook/:id', auth, (req, res) => {
  const db = loadDB();
  const list = ensurePhonebook(db);
  db.phonebook = list.filter(x => x.id != req.params.id);
  saveDB(db);
  res.json({ ok: true });
});
app.post('/api/tasks', auth, (req, res) => {
  if (!(req.body.due || req.body.dueDate || req.body.due_date)) return res.status(400).json({ error: 'חובה להזין תאריך יעד למשימה' });
  if (!(req.body.title || '').trim()) return res.status(400).json({ error: 'חובה להזין כותרת למשימה' });
  const db = loadDB();
  const assignedTo = req.body.assignedTo ? parseInt(req.body.assignedTo, 10) : null;
  const assignee = assignedTo ? (db.users || []).find(u => u.id === assignedTo) : null;
  const t = {
    id: db.nextId.tasks++,
    ...req.body,
    assignedTo: assignedTo || null,
    assignedToName: assignee ? assignee.name : null,
    createdBy: req.user.id,
    createdByName: req.user.name,
    createdByRole: req.user.role,  // remembered for "non-admin can't edit admin's tasks" rule
    status: 'todo',
    created_at: now()
  };
  db.tasks.push(t);
  saveDB(db);
  pushEvent('task-created', { taskId: t.id, assignedTo: t.assignedTo, createdBy: t.createdBy }, [t.createdBy, t.assignedTo].filter(Boolean));
  res.json({ id: t.id });
});
app.put('/api/tasks/:id', auth, (req, res) => {
  const db = loadDB();
  const t = db.tasks.find(t => t.id == req.params.id);
  if (!t) return res.status(404).json({ error: 'לא נמצא' });
  // Required field check (when explicitly clearing the due date)
  if (req.body.due === '' || req.body.due === null) return res.status(400).json({ error: 'חובה להזין תאריך יעד' });
  // Permission: admin can edit anything; non-admin can only edit tasks they created/assigned to.
  // If the task was CREATED BY AN ADMIN, non-admin can ONLY change status (start/done) — not title/notes/etc.
  const creator = (db.users || []).find(u => u.id === t.createdBy);
  const taskCreatedByAdmin = (t.createdByRole === 'admin') || (creator && creator.role === 'admin');
  if (req.user.role !== 'admin') {
    const isOwner = t.createdBy === req.user.id || t.assignedTo === req.user.id;
    if (!isOwner) return res.status(403).json({ error: 'אין הרשאה לערוך משימה זו' });
    if (taskCreatedByAdmin) {
      // Allow ONLY status updates — block any other field changes
      const allowedKeys = new Set(['status']);
      const blocked = Object.keys(req.body).filter(k => !allowedKeys.has(k));
      if (blocked.length) return res.status(403).json({ error: 'משימה זו הוקצתה ע"י מנהל מערכת — מותר רק לעדכן סטטוס. השינויים שניסית: ' + blocked.join(', ') });
    }
  }
  // Status — anyone with edit access can change
  if (req.body.status !== undefined) {
    t.status = req.body.status;
    if (req.body.status === 'done' && !t.completedAt) t.completedAt = now();
    if (req.body.status !== 'done') t.completedAt = undefined;
  }
  // Editable fields (full edit)
  ['title','case_id','case_name','due','priority','notes'].forEach(k => {
    if (req.body[k] !== undefined) t[k] = req.body[k];
  });
  // Assignee — admin only
  if (req.user.role === 'admin' && req.body.assignedTo !== undefined) {
    const newAssignee = req.body.assignedTo ? parseInt(req.body.assignedTo, 10) : null;
    t.assignedTo = newAssignee || null;
    const u = newAssignee ? (db.users || []).find(x => x.id === newAssignee) : null;
    t.assignedToName = u ? u.name : null;
  }
  t.updatedAt = now();
  t.updatedBy = req.user.name;
  saveDB(db);
  pushEvent('task-updated', { taskId: t.id, assignedTo: t.assignedTo, createdBy: t.createdBy }, [t.createdBy, t.assignedTo].filter(Boolean));
  res.json({ ok: true });
});
app.delete('/api/tasks/:id', auth, (req, res) => {
  const db = loadDB();
  const t = db.tasks.find(x => x.id == req.params.id);
  if (!t) return res.status(404).json({ error: 'לא נמצא' });
  // Admin password required (same protection as cases/leads/reminders)
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'מחיקת משימה מותרת ל-admin בלבד' });
  const adminPass = (req.body?.adminPassword || '').toString();
  if (!adminPass) return res.status(401).json({ error: 'חסרה סיסמת מנהל לאישור המחיקה' });
  const admins = (db.users || []).filter(u => u.role === 'admin');
  const ok = admins.some(u => bcrypt.compareSync(adminPass, u.password));
  if (!ok) return res.status(403).json({ error: 'סיסמת המנהל שגויה — מחיקה נחסמה' });
  db.tasks = db.tasks.filter(x => x.id != req.params.id);
  saveDB(db);
  pushEvent('task-deleted', { taskId: parseInt(req.params.id,10) }, [t.createdBy, t.assignedTo].filter(Boolean));
  res.json({ ok: true });
});

// Add a note / status update to a task
app.post('/api/tasks/:id/notes', auth, (req, res) => {
  const db = loadDB();
  const t = db.tasks.find(x => x.id == req.params.id);
  if (!t) return res.status(404).json({ error: 'משימה לא נמצאה' });
  const text = (req.body.text || '').trim();
  if (!text) return res.status(400).json({ error: 'יש להזין טקסט' });
  if (!Array.isArray(t.noteHistory)) t.noteHistory = [];
  t.noteHistory.push({ text, at: now(), by: req.user.name });
  saveDB(db);
  pushEvent('task-note-added', { taskId: t.id }, [t.createdBy, t.assignedTo].filter(Boolean));
  res.json({ ok: true });
});

// Delete a single note from a task
app.delete('/api/tasks/:id/notes/:idx', auth, (req, res) => {
  const db = loadDB();
  const t = db.tasks.find(x => x.id == req.params.id);
  if (!t || !Array.isArray(t.noteHistory)) return res.status(404).json({ error: 'לא נמצא' });
  const i = parseInt(req.params.idx);
  if (i < 0 || i >= t.noteHistory.length) return res.status(400).json({ error: 'אינדקס לא תקין' });
  t.noteHistory.splice(i, 1);
  saveDB(db);
  res.json({ ok: true });
});
app.get('/api/invoices',auth,adm,(req,res)=>{const db=loadDB();res.json([...db.invoices].reverse());});
app.post('/api/invoices',auth,adm,(req,res)=>{const db=loadDB();const year=new Date().getFullYear();const num='INV-'+year+'-'+String(db.invoices.length+1).padStart(3,'0');const inv={id:db.nextId.invoices++,num,...req.body,status:'open',created_at:now()};db.invoices.push(inv);saveDB(db);pushEvent('invoice-created',{invoiceId:inv.id,num});res.json({id:inv.id,num});});
app.put('/api/invoices/:id/status',auth,adm,(req,res)=>{const db=loadDB();const inv=db.invoices.find(i=>i.id==req.params.id);if(inv)inv.status=req.body.status;saveDB(db);pushEvent('invoice-updated',{invoiceId:parseInt(req.params.id,10),status:req.body.status});res.json({ok:true});});
app.delete('/api/invoices/:id',auth,adm,(req,res)=>{const db=loadDB();db.invoices=db.invoices.filter(i=>i.id!=req.params.id);saveDB(db);res.json({ok:true});});
// === Full backup as ZIP — admin only ===
app.get('/api/backup', auth, adm, (req, res) => {
  const stamp = new Date().toISOString().slice(0,19).replace(/[:T]/g,'-');
  res.setHeader('Content-Type', 'application/zip');
  res.setHeader('Content-Disposition', `attachment; filename=lawpro_backup_${stamp}.zip`);
  const archive = archiver('zip', { zlib: { level: 9 } });
  archive.on('error', err => { try { res.status(500).end(); } catch(e){} });
  archive.pipe(res);
  // 1. The main JSON DB
  if (fs.existsSync(DB_FILE)) archive.file(DB_FILE, { name: 'lawpro_data.json' });
  // 2. Uploaded case files folder
  if (fs.existsSync(UPLOADS_DIR)) archive.directory(UPLOADS_DIR, 'uploads');
  // 3. Readme
  const readme = `LawPro Backup\n=============\nCreated: ${new Date().toISOString()}\nBy: ${req.user.name}\n\nContents:\n- lawpro_data.json — full database (users, cases, leads, hearings, tasks, invoices, file metadata)\n- uploads/ — all attached files organised by case ID\n\nTo restore: place files back in their original locations on the server.\n`;
  archive.append(readme, { name: 'README.txt' });
  archive.finalize();
});

// === Remote signing ===
// Create sign request(s) — supports both single-signer (legacy) and multi-signer modes.
// Multi-signer: body = {signers:[{id,name,phone,email}], message, spots:[{label,x,y,w,h,signerId}]}
//   → creates one signRequest per signer with that signer's spots only, returns {signers:[{...,url}]}
// Legacy single: body = {signerName, signerPhone, signerEmail, message, spots}
//   → creates one signRequest, returns {url}
app.post('/api/cases/:caseId/files/:fileId/sign-request', auth, requireCaseAccess, (req, res) => {
  const db = loadDB();
  const c = db.cases.find(x => x.id == req.params.caseId);
  if (!c) return res.status(404).json({error: 'תיק לא נמצא'});
  const f = (c.files || []).find(x => x.id == req.params.fileId);
  if (!f) return res.status(404).json({error: 'קובץ לא נמצא'});
  const expiresAt = new Date(Date.now() + 30*86400000).toISOString();
  const message = req.body.message || '';
  const allSpots = Array.isArray(req.body.spots) ? req.body.spots : [];
  // Helper: normalize a spot, keeping coords (x,y,w,h) so the sign page can render them
  const normSpot = (s, i) => ({
    id: i+1,
    label: s.label || ('חתימה ' + (i+1)),
    hint: s.hint || '',
    page: typeof s.page === 'number' && s.page > 0 ? s.page : 1,
    x: typeof s.x === 'number' ? s.x : 50,
    y: typeof s.y === 'number' ? s.y : 90,
    w: typeof s.w === 'number' ? s.w : 18,
    h: typeof s.h === 'number' ? s.h : 5
  });

  // Multi-signer mode
  if (Array.isArray(req.body.signers) && req.body.signers.length > 0) {
    const out = [];
    // All requests in this batch share a groupId — used for consolidation when ALL are signed
    const groupId = 'g_' + Date.now() + '_' + Math.random().toString(36).slice(2, 10);
    for (const signer of req.body.signers) {
      if (!signer || !signer.name) continue;
      // Pick the spots assigned to this signer (by signerId match)
      const mySpotsRaw = allSpots.filter(s => s.signerId === signer.id);
      if (mySpotsRaw.length === 0) continue; // skip signer with no spots
      const mySpots = mySpotsRaw.map(normSpot);
      const token = genSignToken();
      const sr = {
        id: db.nextId.signRequests++,
        token,
        caseId: c.id,
        fileId: f.id,
        fileName: f.name,
        signerName: signer.name,
        signerEmail: signer.email || '',
        signerPhone: signer.phone || '',
        message,
        spots: mySpots,
        groupId,
        createdAt: now(),
        createdBy: req.user.name,
        status: 'pending',
        expiresAt
      };
      db.signRequests.push(sr);
      const url = `${getPublicBaseUrl(db, req)}/sign.html?t=${token}`;
      out.push({ id: sr.id, token, url, name: signer.name, phone: signer.phone || '', email: signer.email || '' });
    }
    if (out.length === 0) return res.status(400).json({error: 'לא נוצר קישור — ודא שלכל חותם משוייך לפחות מקום חתימה אחד'});
    saveDB(db);
    return res.json({ signers: out });
  }

  // Legacy single-signer mode
  let spots = allSpots.length ? allSpots : [{label:'חתימת לקוח'}];
  spots = spots.map(normSpot);
  const token = genSignToken();
  const sr = {
    id: db.nextId.signRequests++,
    token,
    caseId: c.id,
    fileId: f.id,
    fileName: f.name,
    signerName: req.body.signerName || c.clientName || c.client_name || c.name,
    signerEmail: req.body.signerEmail || c.email || '',
    signerPhone: req.body.signerPhone || c.phone || '',
    message,
    spots,
    createdAt: now(),
    createdBy: req.user.name,
    status: 'pending',
    expiresAt
  };
  db.signRequests.push(sr);
  saveDB(db);
  pushEvent('sign-request-created', { caseId: c.id, fileId: f.id, signerName: sr.signerName });
  const url = `${getPublicBaseUrl(db, req)}/sign.html?t=${token}`;
  res.json({ id: sr.id, token, url });
});

// Public — get sign request info (no auth)
app.get('/api/sign/:token', rateLimitSign, (req, res) => {
  const db = loadDB();
  const sr = db.signRequests.find(s => s.token === req.params.token);
  if (!sr) return res.status(404).json({error: 'בקשת חתימה לא נמצאה או פגה'});
  if (sr.status === 'signed') return res.status(400).json({error: 'מסמך זה כבר נחתם', signed: true, signedAt: sr.signedAt});
  if (new Date(sr.expiresAt) < new Date()) {
    sr.status = 'expired';
    saveDB(db);
    return res.status(400).json({error: 'בקשת החתימה פגה'});
  }
  // Mark as viewed
  if (sr.status === 'pending') {
    sr.status = 'viewed';
    sr.viewedAt = now();
    saveDB(db);
  }
  res.json({
    fileName: sr.fileName,
    signerName: sr.signerName,
    message: sr.message,
    spots: sr.spots || [{id:1, label:'חתימת לקוח', hint:''}],
    fileUrl: `/api/sign/${sr.token}/file`
  });
});

// Public — get the file content (no auth, by token)
app.get('/api/sign/:token/file', (req, res) => {
  const db = loadDB();
  const sr = db.signRequests.find(s => s.token === req.params.token);
  if (!sr) return res.status(404).end();
  const c = db.cases.find(x => x.id == sr.caseId);
  if (!c) return res.status(404).end();
  const f = (c.files || []).find(x => x.id == sr.fileId);
  if (!f) return res.status(404).end();
  const filePath = path.join(UPLOADS_DIR, String(sr.caseId), f.stored);
  if (!fs.existsSync(filePath)) return res.status(404).end();
  res.setHeader('Content-Type', f.type || 'application/octet-stream');
  res.sendFile(filePath);
});

// Public — submit signature(s) + composite signed document
app.post('/api/sign/:token/submit', rateLimitSign, async (req, res) => {
  const db = loadDB();
  const sr = db.signRequests.find(s => s.token === req.params.token);
  if (!sr) return res.status(404).json({error: 'בקשה לא נמצאה'});
  if (sr.status === 'signed') return res.status(400).json({error: 'כבר נחתם'});
  // signatures: array of {spotId, signature (base64 PNG)}
  let signatures = req.body.signatures;
  if (!signatures && req.body.signature) {
    signatures = [{spotId: 1, signature: req.body.signature}];
  }
  if (!Array.isArray(signatures) || signatures.length === 0) return res.status(400).json({error: 'חתימה חסרה'});
  const c = db.cases.find(x => x.id == sr.caseId);
  if (!c) return res.status(404).json({error: 'תיק לא נמצא'});
  const dir = path.join(UPLOADS_DIR, String(sr.caseId));
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  if (!c.files) c.files = [];
  // === Save the COMPOSITE (signed document with signatures embedded) ===
  let compositeFileId = null;
  // Find the original file
  const origFile = (c.files || []).find(x => x.id == sr.fileId);
  const origExt = (origFile?.name || '').split('.').pop().toLowerCase();
  // For PDFs — try server-side embed via pdf-lib
  if (origFile && origExt === 'pdf' && req.body.spots && req.body.spots.length > 0) {
    try {
      const origPath = path.join(UPLOADS_DIR, String(sr.caseId), origFile.stored);
      if (fs.existsSync(origPath)) {
        const signedPdfBytes = await signPdfWithImages(origPath, req.body.spots, signatures);
        if (signedPdfBytes) {
          const ts = Date.now();
          const compStored = `signed_doc_${ts}.pdf`;
          fs.writeFileSync(path.join(dir, compStored), signedPdfBytes);
          const compMeta = {
            id: ts,
            name: 'חתום_' + sr.fileName,
            stored: compStored,
            size: signedPdfBytes.length,
            type: 'application/pdf',
            folder: inferSignedFolder(sr.fileName),
            uploadedAt: now(),
            uploadedBy: sr.signerName + ' (חתימה מרחוק)',
            isSignedComposite: true,
            originalFileId: sr.fileId,
            signRequestId: sr.id,
            signatureProof: buildSignedMetadata(signedPdfBytes, sr, req.ip || req.connection?.remoteAddress)
          };
          c.files.push(compMeta);
          compositeFileId = compMeta.id;
        }
      }
    } catch(e) { console.warn('PDF signing failed:', e); }
  }
  // For HTML/images — wrap the client-built composite PNG into a PDF (so everything is PDF)
  if (!compositeFileId && req.body.composite && req.body.composite.startsWith('data:image/png;base64,')) {
    try {
      const compBuf = Buffer.from(req.body.composite.replace(/^data:image\/png;base64,/, ''), 'base64');
      // Build a PDF from the composite image
      const pdfDoc = await PDFDocument.create();
      const png = await pdfDoc.embedPng(compBuf);
      const { width, height } = png.scale(1);
      // Fit into A4 portrait if too large; preserve aspect
      const A4_W = 595.28, A4_H = 841.89;
      let pageW = width, pageH = height;
      if (width > A4_W || height > A4_H) {
        const scale = Math.min(A4_W / width, A4_H / height);
        pageW = width * scale;
        pageH = height * scale;
      }
      const page = pdfDoc.addPage([pageW, pageH]);
      page.drawImage(png, { x: 0, y: 0, width: pageW, height: pageH });
      const pdfBytes = await pdfDoc.save();
      const ts = Date.now();
      const compStored = `signed_doc_${ts}.pdf`;
      fs.writeFileSync(path.join(dir, compStored), pdfBytes);
      const compMeta = {
        id: ts,
        name: 'חתום_' + sr.fileName.replace(/\.[^.]+$/, '') + '.pdf',
        stored: compStored,
        size: pdfBytes.length,
        type: 'application/pdf',
        folder: inferSignedFolder(sr.fileName),
        uploadedAt: now(),
        uploadedBy: sr.signerName + ' (חתימה מרחוק)',
        isSignedComposite: true,
        originalFileId: sr.fileId,
        signRequestId: sr.id,
        signatureProof: buildSignedMetadata(pdfBytes, sr, req.ip || req.connection?.remoteAddress)
      };
      c.files.push(compMeta);
      compositeFileId = compMeta.id;
    } catch(e) { console.warn('composite save failed', e); }
  }
  // We intentionally do NOT save the raw signature PNGs as separate files —
  // the user only wants the signed COMPOSITE document in the case (no clutter).
  const savedFiles = [];
  if (!compositeFileId) return res.status(400).json({error: 'לא נוצר מסמך חתום — אנא נסה שוב'});
  sr.status = 'signed';
  sr.signedAt = now();
  sr.signerIp = req.ip || req.connection?.remoteAddress || '';
  sr.signatureFileIds = savedFiles;
  sr.compositeFileId = compositeFileId;
  // Stash the raw signatures for multi-signer consolidation (cleared after merge)
  sr.savedSignatures = signatures.map(s => ({ spotId: s.spotId, signature: s.signature }));
  if (!c.updates) c.updates = [];
  const spotsList = (sr.spots || []).map(s => s.label).join(', ');
  const compositeNote = compositeFileId ? ' — מסמך חתום נשמר בתיקיית "מסמכים חתומים"' : '';
  c.updates.unshift({date: today(), text: `✍️ ${sr.signerName} חתם מרחוק על "${sr.fileName}" (${signatures.length} חתימות: ${spotsList})${compositeNote}`, type: 'claim'});
  c.last_activity = today();
  // If this request is part of a multi-signer group AND every signer is now done — merge into ONE final PDF
  let consolidatedFileId = null;
  if (sr.groupId) {
    consolidatedFileId = await consolidateGroupSignaturesIfReady(db, sr.groupId);
  }
  saveDB(db);
  // Push real-time event so the admin's dashboard / case page refresh immediately when a client signs
  pushEvent('sign-completed', { caseId: sr.caseId, signerName: sr.signerName, compositeFileId, consolidatedFileId });
  res.json({ok: true, compositeFileId, consolidatedFileId });
});

// List sign requests for a case (for admin)
app.get('/api/cases/:caseId/sign-requests', auth, (req, res) => {
  const db = loadDB();
  const list = db.signRequests.filter(s => s.caseId == req.params.caseId);
  res.json(list);
});

// === Time entries (דיווח שעות) ===
app.get('/api/time-entries', auth, (req, res) => {
  const db = loadDB();
  // Non-admin sees only own entries; admin/office_manager sees all
  const isPriv = req.user.role === 'admin' || req.user.role === 'office_manager';
  const list = isPriv ? db.timeEntries : db.timeEntries.filter(e => e.userId === req.user.id);
  res.json([...list].sort((a,b) => (b.date||'').localeCompare(a.date||'')));
});
app.post('/api/time-entries', auth, (req, res) => {
  const db = loadDB();
  const e = {
    id: db.nextId.timeEntries++,
    userId: req.body.userId || req.user.id,
    userName: req.body.userName || req.user.name,
    caseId: req.body.caseId || null,
    caseName: req.body.caseName || '',
    date: req.body.date || today(),
    startTime: req.body.startTime || '',
    endTime: req.body.endTime || '',
    hours: parseFloat(req.body.hours) || 0,
    description: req.body.description || '',
    activity: req.body.activity || '',
    billable: req.body.billable !== false,
    hourlyRate: parseFloat(req.body.hourlyRate) || null,
    created_at: now(),
    created_by: req.user.name
  };
  db.timeEntries.push(e);
  saveDB(db);
  res.json({id: e.id});
});
app.put('/api/time-entries/:id', auth, (req, res) => {
  const db = loadDB();
  const i = db.timeEntries.findIndex(e => e.id == req.params.id);
  if (i < 0) return res.status(404).json({error: 'לא נמצא'});
  // Only owner / admin / office_manager can edit
  const isPriv = req.user.role === 'admin' || req.user.role === 'office_manager';
  if (db.timeEntries[i].userId !== req.user.id && !isPriv) return res.status(403).json({error: 'אין הרשאה'});
  db.timeEntries[i] = { ...db.timeEntries[i], ...req.body, updated_at: now() };
  saveDB(db);
  res.json({ok: true});
});
app.delete('/api/time-entries/:id', auth, (req, res) => {
  // SECURITY / AUDIT: deletion of time entries is restricted to ADMIN only.
  // Employees (including the time entry's owner) cannot delete their own reports
  // — this is required so time tracking has a tamper-resistant audit trail.
  if (req.user.role !== 'admin') {
    return res.status(403).json({ error: 'מחיקת דיווחי שעות מותרת רק למנהל מערכת.' });
  }
  const db = loadDB();
  const i = db.timeEntries.findIndex(e => e.id == req.params.id);
  if (i < 0) return res.status(404).json({error: 'לא נמצא'});
  db.timeEntries.splice(i, 1);
  saveDB(db);
  res.json({ok: true});
});

// ============================================================
// ATTENDANCE / PUNCH-CLOCK (שעון נוכחות)
// ============================================================
// Each entry: { id, userId, userName, type: 'clock_in'|'clock_out'|'break_start'|'break_end', at: ISO, note }
//
// Computed state for a given user/day:
//   - state: 'in' | 'out' | 'on_break'
//   - clockInAt, clockOutAt
//   - workedMinutes (excluding breaks)
//   - breakMinutes
//   - sessionStartAt (when did the current state start)

function getDayBounds(dateStr) {
  // dateStr in YYYY-MM-DD; returns [startMs, endMs] in local time
  const d = dateStr ? new Date(dateStr + 'T00:00:00') : new Date();
  d.setHours(0, 0, 0, 0);
  const start = d.getTime();
  return [start, start + 86400000];
}

function computeAttendanceState(events, dayBoundMs) {
  // events MUST be sorted ascending by `at`. Returns the daily summary.
  // dayBoundMs (optional) = millisecond timestamp at which to STOP counting an open session.
  //   - For TODAY: pass Date.now() (or omit) — counts to "right now".
  //   - For PAST days where the user forgot to clock out: pass end-of-day or last event time,
  //     so we don't accidentally count "hours" that span across days.
  let state = 'out';
  let clockInAt = null, clockOutAt = null;
  let workedMin = 0, breakMin = 0;
  let lastTransitionMs = null;
  for (const ev of events) {
    const t = new Date(ev.at).getTime();
    // accumulate time spent in previous state
    if (lastTransitionMs != null) {
      const delta = Math.max(0, Math.round((t - lastTransitionMs) / 60000));
      if (state === 'in') workedMin += delta;
      else if (state === 'on_break') breakMin += delta;
    }
    if (ev.type === 'clock_in')      { state = 'in';       if (!clockInAt) clockInAt = ev.at; }
    else if (ev.type === 'clock_out'){ state = 'out';      clockOutAt = ev.at; }
    else if (ev.type === 'break_start'){ state = 'on_break'; }
    else if (ev.type === 'break_end'){   state = 'in'; }
    lastTransitionMs = t;
  }
  // If still in a non-out state, count time from last transition to dayBoundMs (default = now)
  const endMs = dayBoundMs != null ? dayBoundMs : Date.now();
  if (state !== 'out' && lastTransitionMs != null && endMs > lastTransitionMs) {
    const delta = Math.max(0, Math.round((endMs - lastTransitionMs) / 60000));
    if (state === 'in') workedMin += delta;
    else if (state === 'on_break') breakMin += delta;
  }
  return {
    state, clockInAt, clockOutAt,
    workedMinutes: workedMin,
    breakMinutes:  breakMin,
    sessionStartAt: lastTransitionMs ? new Date(lastTransitionMs).toISOString() : null
  };
}

function getUserDayEvents(db, userId, dateStr) {
  const [s, e] = getDayBounds(dateStr);
  return (db.attendance || [])
    .filter(a => a.userId === userId && new Date(a.at).getTime() >= s && new Date(a.at).getTime() < e)
    .sort((a, b) => new Date(a.at) - new Date(b.at));
}

// Generic punch endpoint — type must be one of the 4 allowed events.
function recordPunch(req, res, type) {
  const ALLOWED = ['clock_in', 'clock_out', 'break_start', 'break_end'];
  if (!ALLOWED.includes(type)) return res.status(400).json({ error: 'סוג רישום לא חוקי' });
  const db = loadDB();
  const today = new Date().toISOString().slice(0, 10);
  const events = getUserDayEvents(db, req.user.id, today);
  const cur = computeAttendanceState(events);
  // Validate the transition
  const ok = {
    'clock_in':    cur.state === 'out',
    'clock_out':   cur.state === 'in' || cur.state === 'on_break',
    'break_start': cur.state === 'in',
    'break_end':   cur.state === 'on_break'
  }[type];
  if (!ok) {
    const msg = {
      'clock_in':    'אתה כבר רשום לכניסה. סיים את היום קודם.',
      'clock_out':   'אתה לא רשום לכניסה. אי אפשר לרשום יציאה.',
      'break_start': 'אפשר לצאת להפסקה רק אחרי דיווח כניסה.',
      'break_end':   'אתה לא בהפסקה. אין מה לסיים.'
    }[type];
    return res.status(409).json({ error: msg });
  }
  const entry = {
    id: db.nextId.attendance++,
    userId: req.user.id,
    userName: req.user.name,
    type,
    at: new Date().toISOString(),
    note: (req.body?.note || '').toString().slice(0, 200)
  };
  db.attendance.push(entry);

  // When user clocks OUT — auto-create a timesheet entry for the day so the
  // hours appear in the regular דיווח שעות table + monthly/weekly totals.
  // We update an existing auto-entry if one was already created today (so multiple
  // clock-out/in cycles in one day don't create duplicate rows).
  let createdTimeEntryId = null;
  if (type === 'clock_out') {
    const finalEvents = getUserDayEvents(db, req.user.id, today);
    const finalState = computeAttendanceState(finalEvents);
    const hours = +(finalState.workedMinutes / 60).toFixed(2);
    if (hours > 0) {
      const todayDate = today; // YYYY-MM-DD
      // Find an existing auto-created entry for today (same user)
      const existing = (db.timeEntries || []).find(e =>
        e.userId === req.user.id &&
        e.date === todayDate &&
        e._fromPunchClock === true
      );
      const desc = `🕐 שעון נוכחות: ${('0'+new Date(finalState.clockInAt).getHours()).slice(-2)}:${('0'+new Date(finalState.clockInAt).getMinutes()).slice(-2)} – ${('0'+new Date(entry.at).getHours()).slice(-2)}:${('0'+new Date(entry.at).getMinutes()).slice(-2)}` +
        (finalState.breakMinutes > 0 ? ` (${finalState.breakMinutes} דק׳ הפסקה)` : '');
      if (existing) {
        existing.hours = hours;
        existing.endTime = ('0'+new Date(entry.at).getHours()).slice(-2)+':'+('0'+new Date(entry.at).getMinutes()).slice(-2);
        existing.description = desc;
        existing.updated_at = now();
        createdTimeEntryId = existing.id;
      } else {
        const startStr = ('0'+new Date(finalState.clockInAt).getHours()).slice(-2)+':'+('0'+new Date(finalState.clockInAt).getMinutes()).slice(-2);
        const endStr   = ('0'+new Date(entry.at).getHours()).slice(-2)+':'+('0'+new Date(entry.at).getMinutes()).slice(-2);
        const te = {
          id: db.nextId.timeEntries++,
          userId: req.user.id,
          userName: req.user.name,
          date: todayDate,
          caseId: null,
          caseName: '',
          startTime: startStr,
          endTime: endStr,
          hours,
          activity: 'נוכחות במשרד',
          billable: false,            // attendance hours are NOT billable to a client
          hourlyRate: null,
          description: desc,
          _fromPunchClock: true,      // marker so the row can be updated, not duplicated
          created_at: now()
        };
        db.timeEntries.push(te);
        createdTimeEntryId = te.id;
      }
    }
  }

  saveDB(db);
  pushEvent('attendance-changed', { userId: req.user.id, type, at: entry.at });
  // When we created/updated a timesheet entry, also push that so the timesheet table refreshes
  if (createdTimeEntryId) pushEvent('time-entry-changed', { id: createdTimeEntryId, userId: req.user.id });
  // Return the new computed state so the UI can update without refetch
  const updatedEvents = getUserDayEvents(db, req.user.id, today);
  res.json({ ok: true, entry, state: computeAttendanceState(updatedEvents) });
}

app.post('/api/attendance/clock-in',    auth, (req, res) => recordPunch(req, res, 'clock_in'));
app.post('/api/attendance/clock-out',   auth, (req, res) => recordPunch(req, res, 'clock_out'));
app.post('/api/attendance/break-start', auth, (req, res) => recordPunch(req, res, 'break_start'));
app.post('/api/attendance/break-end',   auth, (req, res) => recordPunch(req, res, 'break_end'));

// Get the current user's state + today's events
app.get('/api/attendance/me', auth, (req, res) => {
  const db = loadDB();
  const today = new Date().toISOString().slice(0, 10);
  const events = getUserDayEvents(db, req.user.id, today);
  res.json({
    today,
    events,
    state: computeAttendanceState(events)
  });
});

// Get one user's full history for a date range (defaults: last 30 days)
app.get('/api/attendance/history', auth, (req, res) => {
  const db = loadDB();
  const targetUserId = req.query.userId ? parseInt(req.query.userId, 10) : req.user.id;
  // Non-admins can only view their own history
  const isPriv = req.user.role === 'admin' || req.user.role === 'office_manager';
  if (targetUserId !== req.user.id && !isPriv) return res.status(403).json({ error: 'אין הרשאה' });
  const fromStr = req.query.from || new Date(Date.now() - 30 * 86400000).toISOString().slice(0, 10);
  const toStr   = req.query.to   || new Date().toISOString().slice(0, 10);
  const fromMs = new Date(fromStr + 'T00:00:00').getTime();
  const toMs   = new Date(toStr   + 'T23:59:59').getTime();
  const events = (db.attendance || [])
    .filter(a => a.userId === targetUserId && new Date(a.at).getTime() >= fromMs && new Date(a.at).getTime() <= toMs)
    .sort((a, b) => new Date(a.at) - new Date(b.at));
  // Group by day and compute per-day stats
  const byDay = {};
  for (const ev of events) {
    const day = ev.at.slice(0, 10);
    (byDay[day] = byDay[day] || []).push(ev);
  }
  const todayStr = new Date().toISOString().slice(0, 10);
  const days = Object.keys(byDay).sort().map(day => {
    // For past days where user forgot to clock out, cap the calculation at the LAST event
    // (so we don't claim they worked 30 hours straight). For TODAY, count to right now.
    let dayBoundMs = Date.now();
    if (day !== todayStr) {
      const lastEv = byDay[day][byDay[day].length - 1];
      dayBoundMs = new Date(lastEv.at).getTime();
    }
    return {
      date: day,
      events: byDay[day],
      summary: computeAttendanceState(byDay[day], dayBoundMs)
    };
  });
  res.json({ userId: targetUserId, from: fromStr, to: toStr, days });
});

// Admin/manager: get today's snapshot of ALL employees (who's in, who's out, who's on break)
app.get('/api/attendance/today-all', auth, (req, res) => {
  const isPriv = req.user.role === 'admin' || req.user.role === 'office_manager';
  if (!isPriv) return res.status(403).json({ error: 'זמין למנהל מערכת בלבד' });
  const db = loadDB();
  const today = new Date().toISOString().slice(0, 10);
  const rows = (db.users || []).map(u => {
    const events = getUserDayEvents(db, u.id, today);
    return {
      userId: u.id,
      userName: u.name,
      role: u.role,
      events,
      summary: computeAttendanceState(events)
    };
  });
  res.json({ today, rows });
});

// Admin only: delete an ENTIRE day's punch-clock entries for a user (one click cleanup)
// Body: { userId, date: 'YYYY-MM-DD' }
// IMPORTANT: this route must be defined BEFORE /api/attendance/:id below
// (otherwise Express matches `/day` as `:id`)
app.delete('/api/attendance/day', auth, adm, (req, res) => {
  const userId = parseInt(req.body.userId, 10);
  const date = req.body.date;
  if (!userId || !date) return res.status(400).json({ error: 'נדרשים userId + date' });
  const db = loadDB();
  const [s, e] = getDayBounds(date);
  const before = (db.attendance || []).length;
  // Remove all attendance events for this user on this date
  db.attendance = (db.attendance || []).filter(a => {
    if (a.userId !== userId) return true;
    const t = new Date(a.at).getTime();
    if (t >= s && t < e) return false;
    return true;
  });
  // Also remove the auto-created time-entry for that day (so the row disappears from the table)
  db.timeEntries = (db.timeEntries || []).filter(te =>
    !(te.userId === userId && te.date === date && te._fromPunchClock === true)
  );
  const removed = before - db.attendance.length;
  saveDB(db);
  pushEvent('attendance-changed', { userId, type: 'day-deleted', at: date });
  pushEvent('time-entry-changed', { userId, date });
  res.json({ ok: true, removed });
});

// Admin only: delete a single punch entry by ID (for fine-grained corrections)
app.delete('/api/attendance/:id', auth, adm, (req, res) => {
  const db = loadDB();
  const i = (db.attendance || []).findIndex(a => a.id == req.params.id);
  if (i < 0) return res.status(404).json({ error: 'רישום לא נמצא' });
  const deleted = db.attendance.splice(i, 1)[0];
  saveDB(db);
  pushEvent('attendance-changed', { userId: deleted.userId, type: 'deleted', at: deleted.at });
  res.json({ ok: true });
});

app.get('/api/stats', auth, (req, res) => {
  const db = loadDB();
  purgeOldDeletedCases(db);
  // Exclude soft-deleted cases from all stats
  const liveCases = db.cases.filter(c => !c.deletedAt);
  const activeCases = liveCases.filter(c => c.status === 'active').length;
  // "לידים פתוחים" = leads still in the active pipeline.
  // Excludes leads that are "done" (won/lost) AND leads marked as irrelevant/not_interested.
  const CLOSED_LEAD_STATUSES = new Set(['won','lost','irrelevant','not_interested']);
  const openLeads = db.leads.filter(l => !CLOSED_LEAD_STATUSES.has(l.status)).length;
  const paidIncome = db.invoices.filter(i => i.status === 'paid').reduce((s, i) => s + i.amount, 0);
  const n = Date.now();
  const inactiveCases = liveCases.filter(c => c.status === 'active' && (n - new Date(c.last_activity)) > 30 * 86400000);
  const upcomingHearings = db.hearings.filter(h => h.date >= today()).sort((a, b) => a.date.localeCompare(b.date)).slice(0, 5);
  // Latest signed documents across all cases (composite signed files saved by remote-signing flow)
  const signedDocs = [];
  liveCases.forEach(c => {
    (c.files || []).forEach(f => {
      if (f.isSignedComposite || f.folder === 'signed_documents') {
        // Trace back to the actual sign request(s) to get exact sign time + signer IP
        let signedAt = '';
        let signerIp = '';
        if (f.signRequestGroup) {
          // Consolidated multi-signer file — gather time + IPs from every signer in the group
          const group = (db.signRequests || []).filter(sr => sr.groupId === f.signRequestGroup && sr.status === 'signed');
          if (group.length) {
            signedAt = group.map(sr => sr.signedAt || '').sort().pop() || ''; // latest
            const ips = [...new Set(group.map(sr => sr.signerIp).filter(Boolean))];
            signerIp = ips.join(', ');
          }
        } else if (f.signRequestId) {
          const sr = (db.signRequests || []).find(s => s.id === f.signRequestId);
          if (sr) {
            signedAt = sr.signedAt || '';
            signerIp = sr.signerIp || '';
          }
        }
        signedDocs.push({
          caseId: c.id,
          caseNum: c.caseNum || c.case_num || '',
          clientName: c.clientName || c.client_name || c.name || '',
          fileId: f.id,
          fileName: f.name,
          uploadedAt: f.uploadedAt || '',
          uploadedBy: f.uploadedBy || '',
          signedAt,        // exact submission time (when client clicked submit)
          signerIp         // signer's remote IP (or comma-separated list for multi-signer)
        });
      }
    });
  });
  signedDocs.sort((a, b) => (b.uploadedAt || '').localeCompare(a.uploadedAt || ''));
  const recentSignedDocs = signedDocs.slice(0, 35);
  res.json({ activeCases, openLeads, paidIncome, inactiveCases, upcomingHearings, recentSignedDocs });
});

// =================================================================
// === Daily email summary — manual button + automatic cron @ 18:00 ===
// =================================================================
function getEmailSettings(db) {
  if (!db.emailSettings) db.emailSettings = { recipient: '', autoEnabled: false, lastSentAt: null };
  return db.emailSettings;
}

function makeMailTransporter() {
  const host = process.env.SMTP_HOST;
  const port = parseInt(process.env.SMTP_PORT || '587');
  const user = process.env.SMTP_USER;
  const pass = process.env.SMTP_PASS;
  if (!host || !user || !pass) return null;
  return nodemailer.createTransport({
    host, port,
    secure: port === 465,
    auth: { user, pass }
  });
}

// Build the HTML body of the daily summary email
function buildDailySummary(db, dateStr) {
  const day = dateStr || today();
  const cases = db.cases || [];
  const tasks = db.tasks || [];
  const hearings = db.hearings || [];
  const invoices = db.invoices || [];
  const leads = db.leads || [];
  const timeEntries = db.timeEntries || [];

  // 1. Today's case updates
  const updatesToday = [];
  cases.forEach(c => {
    (c.updates || []).forEach(u => {
      if (u.date === day) updatesToday.push({ ...u, caseName: c.clientName||c.client_name||c.name, caseNum: c.caseNum||c.case_num });
    });
  });

  // 2. New cases opened today
  const newCases = cases.filter(c => (c.openDate || c.open_date || '').slice(0, 10) === day);

  // 3. Tasks completed today
  const tasksDoneToday = tasks.filter(t => t.status === 'done' && (t.completedAt || '').slice(0, 10) === day);

  // 4. Tasks created today
  const tasksCreatedToday = tasks.filter(t => (t.createdAt || '').slice(0, 10) === day);

  // 5. Hearings today
  const hearingsToday = hearings.filter(h => h.date === day);

  // 6. Invoices issued/paid today
  const invToday = invoices.filter(i => (i.issueDate || i.issue_date || '').slice(0, 10) === day);
  const invPaidToday = invoices.filter(i => (i.paidAt || '').slice(0, 10) === day);

  // 7. Time entries logged today
  const timeToday = timeEntries.filter(t => (t.date || '').slice(0, 10) === day);
  const totalMinutesToday = timeToday.reduce((s, t) => s + (parseInt(t.minutes) || 0), 0);

  // 8. New leads today
  const newLeadsToday = leads.filter(l => (l.createdAt || '').slice(0, 10) === day);

  // 9. Tasks due TODAY (reminders)
  const tasksDueToday = tasks.filter(t => t.status !== 'done' && (t.due || t.dueDate || t.due_date) === day);

  // 10. Tasks due in next 7 days (excluding today)
  const upcomingTasks = [];
  const now = new Date(day);
  for (let i = 1; i <= 7; i++) {
    const d = new Date(now); d.setDate(now.getDate() + i);
    const dStr = d.toISOString().slice(0, 10);
    tasks.filter(t => t.status !== 'done' && (t.due || t.dueDate || t.due_date) === dStr)
      .forEach(t => upcomingTasks.push({ ...t, daysAway: i }));
  }

  // 11. Hearings in next 7 days
  const upcomingHearings = [];
  for (let i = 0; i <= 7; i++) {
    const d = new Date(now); d.setDate(now.getDate() + i);
    const dStr = d.toISOString().slice(0, 10);
    hearings.filter(h => h.date === dStr).forEach(h => upcomingHearings.push({ ...h, daysAway: i }));
  }

  // Helpers
  const esc = s => String(s||'').replace(/[<>&"]/g, c => ({'<':'&lt;','>':'&gt;','&':'&amp;','"':'&quot;'}[c]));
  const fmtDate = d => { try { const dt = new Date(d); return dt.toLocaleDateString('he-IL'); } catch(e) { return d; } };
  const fmtDateTime = d => { try { return new Date(d).toLocaleString('he-IL'); } catch(e) { return d; } };
  const sectionStart = (icon, title, count) => `<h2 style="color:#0a2d6e;font-size:16px;margin:20px 0 8px;border-bottom:2px solid #1a4fa0;padding-bottom:4px">${icon} ${esc(title)}${count != null ? ` <span style="color:#64748b;font-size:13px;font-weight:400">(${count})</span>` : ''}</h2>`;
  const empty = msg => `<p style="color:#94a3b8;font-style:italic;font-size:13px;margin:6px 0">${esc(msg)}</p>`;
  const liItem = (icon, content) => `<div style="background:#f8fafc;border-right:3px solid #1a4fa0;padding:8px 12px;margin-bottom:6px;border-radius:4px;font-size:13px;line-height:1.6">${icon} ${content}</div>`;

  // Build summary
  let html = `<div style="font-family:Segoe UI,Arial,sans-serif;direction:rtl;text-align:right;max-width:720px;margin:0 auto;background:#fff;padding:20px;color:#1e293b">
    <div style="background:linear-gradient(135deg,#0a2d6e 0%,#2563c7 100%);color:#fff;padding:18px 22px;border-radius:10px;margin-bottom:18px">
      <h1 style="font-size:22px;margin:0">📋 סיכום יומי — ${fmtDate(day)}</h1>
      <p style="font-size:13px;margin-top:4px;color:#dbeafe">דוד פרידמן, עו"ד | LawPro</p>
    </div>`;

  // Activities done today
  html += sectionStart('🕘', 'פעולות שבוצעו היום', updatesToday.length + newCases.length + tasksDoneToday.length + invToday.length + invPaidToday.length + timeToday.length + newLeadsToday.length);
  if (newCases.length) {
    html += `<h3 style="font-size:13px;color:#1a4fa0;margin:8px 0 4px">📂 תיקים חדשים שנפתחו (${newCases.length})</h3>`;
    newCases.forEach(c => html += liItem('📂', `<strong>${esc(c.clientName||c.client_name||c.name)}</strong> — ${esc(c.caseNum||c.case_num||'')}`));
  }
  if (updatesToday.length) {
    html += `<h3 style="font-size:13px;color:#1a4fa0;margin:8px 0 4px">📝 עדכוני תיקים (${updatesToday.length})</h3>`;
    updatesToday.forEach(u => html += liItem('📝', `<strong>${esc(u.caseName)}</strong> (${esc(u.caseNum)}): ${esc(u.text)}`));
  }
  if (tasksDoneToday.length) {
    html += `<h3 style="font-size:13px;color:#16a34a;margin:8px 0 4px">✅ משימות שהושלמו (${tasksDoneToday.length})</h3>`;
    tasksDoneToday.forEach(t => html += liItem('✅', `<strong>${esc(t.title || t.text || 'משימה')}</strong>${(t.case_id||t.caseId) ? ' — ' + (t.case_name||t.caseName||'תיק #' + (t.case_id||t.caseId)) : ''}`));
  }
  if (tasksCreatedToday.length) {
    html += `<h3 style="font-size:13px;color:#1a4fa0;margin:8px 0 4px">➕ משימות שנוצרו (${tasksCreatedToday.length})</h3>`;
    tasksCreatedToday.forEach(t => html += liItem('➕', `<strong>${esc(t.title || t.text || 'משימה')}</strong>${t.dueDate ? ' — יעד: ' + fmtDate(t.dueDate) : ''}`));
  }
  if (hearingsToday.length) {
    html += `<h3 style="font-size:13px;color:#dc2626;margin:8px 0 4px">📅 דיונים שהתקיימו היום (${hearingsToday.length})</h3>`;
    hearingsToday.forEach(h => html += liItem('📅', `${esc(h.time||'')} ${esc(h.type||'')} — ${esc(h.case_name||h.caseName||'')}`));
  }
  if (invToday.length) {
    html += `<h3 style="font-size:13px;color:#1a4fa0;margin:8px 0 4px">🧾 חשבוניות שהונפקו (${invToday.length})</h3>`;
    invToday.forEach(i => html += liItem('🧾', `<strong>${esc(i.invoiceNum||i.invoice_num||'#'+i.id)}</strong> — ₪${(i.amount||0).toLocaleString()} — ${esc(i.clientName||i.client_name||'')}`));
  }
  if (invPaidToday.length) {
    html += `<h3 style="font-size:13px;color:#16a34a;margin:8px 0 4px">💰 חשבוניות ששולמו (${invPaidToday.length})</h3>`;
    invPaidToday.forEach(i => html += liItem('💰', `<strong>${esc(i.invoiceNum||i.invoice_num||'#'+i.id)}</strong> — ₪${(i.amount||0).toLocaleString()}`));
  }
  if (timeToday.length) {
    html += `<h3 style="font-size:13px;color:#1a4fa0;margin:8px 0 4px">⏱️ שעות עבודה שנרשמו (${timeToday.length} רישומים — סה"כ ${(totalMinutesToday/60).toFixed(1)} שעות)</h3>`;
    timeToday.forEach(t => html += liItem('⏱️', `${(parseInt(t.minutes)||0)} דקות — ${esc(t.description||t.text||'')}`));
  }
  if (newLeadsToday.length) {
    html += `<h3 style="font-size:13px;color:#ea580c;margin:8px 0 4px">🌟 לידים חדשים (${newLeadsToday.length})</h3>`;
    newLeadsToday.forEach(l => html += liItem('🌟', `<strong>${esc(l.name||'')}</strong> — ${esc(l.phone||'')}`));
  }
  if (updatesToday.length + newCases.length + tasksDoneToday.length + tasksCreatedToday.length + invToday.length + invPaidToday.length + timeToday.length + newLeadsToday.length + hearingsToday.length === 0) {
    html += empty('לא בוצעו פעולות היום');
  }

  // Reminders for tasks due today
  html += sectionStart('🔔', 'משימות לביצוע היום', tasksDueToday.length);
  if (tasksDueToday.length === 0) html += empty('אין משימות לביצוע היום');
  else tasksDueToday.forEach(t => html += liItem('🔔', `<strong>${esc(t.title||t.text||'')}</strong>${(t.case_id||t.caseId) ? ' — ' + (t.case_name||t.caseName||'תיק #' + (t.case_id||t.caseId)) : ''}${t.assignedTo ? ' (אחראי: ' + esc(t.assignedTo) + ')' : ''}`));

  // Upcoming tasks (next 7 days)
  html += sectionStart('📆', 'משימות לשבעת הימים הקרובים', upcomingTasks.length);
  if (upcomingTasks.length === 0) html += empty('אין משימות בשבוע הקרוב');
  else upcomingTasks.forEach(t => {
    const dayLabel = t.daysAway === 1 ? 'מחר' : `בעוד ${t.daysAway} ימים`;
    html += liItem('📆', `<strong>${esc(t.title||t.text||'')}</strong> — ${dayLabel} (${fmtDate(t.dueDate||t.due_date)})${(t.case_id||t.caseId) ? ' — ' + (t.case_name||t.caseName||'תיק #' + (t.case_id||t.caseId)) : ''}`);
  });

  // Upcoming hearings (next 7 days)
  html += sectionStart('⚖️', 'דיונים בשבעת הימים הקרובים', upcomingHearings.length);
  if (upcomingHearings.length === 0) html += empty('אין דיונים בשבוע הקרוב');
  else upcomingHearings.forEach(h => {
    const dayLabel = h.daysAway === 0 ? 'היום' : (h.daysAway === 1 ? 'מחר' : `בעוד ${h.daysAway} ימים`);
    html += liItem('⚖️', `<strong>${fmtDate(h.date)} ${esc(h.time||'')}</strong> — ${dayLabel} | ${esc(h.type||'')} — ${esc(h.case_name||h.caseName||'')}`);
  });

  html += `<div style="border-top:1px solid #e2e8f0;margin-top:20px;padding-top:12px;text-align:center;color:#94a3b8;font-size:11px">
    סיכום אוטומטי נשלח ב-${fmtDateTime(new Date())} | LawPro — מערכת ניהול משרד עורכי דין
  </div></div>`;
  return html;
}

async function sendDailySummary(recipient) {
  const transporter = makeMailTransporter();
  if (!transporter) throw new Error('SMTP_NOT_CONFIGURED');
  if (!recipient || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(recipient)) throw new Error('INVALID_RECIPIENT');
  const db = loadDB();
  const html = buildDailySummary(db);
  const subject = `📋 סיכום יומי LawPro — ${new Date().toLocaleDateString('he-IL')}`;
  const fromAddr = process.env.SMTP_FROM || process.env.SMTP_USER;
  const info = await transporter.sendMail({
    from: `"LawPro - דוד פרידמן, עו\"ד" <${fromAddr}>`,
    to: recipient,
    subject,
    html
  });
  // Mark in DB
  const settings = getEmailSettings(db);
  settings.lastSentAt = now();
  saveDB(db);
  return { messageId: info.messageId, accepted: info.accepted };
}

// GET / PUT public base URL — controls the host portion of remote-signing links
app.get('/api/settings/public-url', auth, (req, res) => {
  const db = loadDB();
  res.json({
    configured: (db.settings && db.settings.publicBaseUrl) || '',
    detected: getPublicBaseUrl(db, req),
    lanIp: SERVER_LAN_IP || ''
  });
});
app.put('/api/settings/public-url', auth, adm, (req, res) => {
  const db = loadDB();
  if (!db.settings) db.settings = {};
  let v = (req.body.url || '').trim();
  if (v && !/^https?:\/\//i.test(v)) v = 'http://' + v;       // tolerate missing scheme
  v = v.replace(/\/+$/, '');
  db.settings.publicBaseUrl = v;
  saveDB(db);
  res.json({ ok: true, publicBaseUrl: v });
});

// GET email settings
app.get('/api/settings/email', auth, (req, res) => {
  const db = loadDB();
  const s = getEmailSettings(db);
  const transporter = makeMailTransporter();
  res.json({
    recipient: s.recipient || '',
    autoEnabled: !!s.autoEnabled,
    lastSentAt: s.lastSentAt || null,
    smtpConfigured: !!transporter
  });
});

// UPDATE email settings (recipient, autoEnabled)
app.post('/api/settings/email', auth, adm, (req, res) => {
  const db = loadDB();
  const s = getEmailSettings(db);
  if (typeof req.body.recipient === 'string') s.recipient = req.body.recipient.trim();
  if (typeof req.body.autoEnabled === 'boolean') s.autoEnabled = req.body.autoEnabled;
  saveDB(db);
  res.json({ ok: true, recipient: s.recipient, autoEnabled: s.autoEnabled });
});

// Manually trigger daily summary now
app.post('/api/email/daily-summary/send-now', auth, adm, async (req, res) => {
  try {
    const db = loadDB();
    const s = getEmailSettings(db);
    const recipient = (req.body.recipient || s.recipient || '').trim();
    if (!recipient) return res.status(400).json({ error: 'יש להגדיר כתובת מייל יעד תחילה' });
    const result = await sendDailySummary(recipient);
    res.json({ ok: true, sentTo: recipient, ...result });
  } catch(e) {
    console.error('[email] send-now failed:', e.message);
    if (e.message === 'SMTP_NOT_CONFIGURED') return res.status(400).json({ error: 'SMTP לא מוגדר ב-.env (חסרים SMTP_HOST/SMTP_USER/SMTP_PASS)' });
    if (e.message === 'INVALID_RECIPIENT') return res.status(400).json({ error: 'כתובת מייל לא תקינה' });
    res.status(500).json({ error: 'שגיאה בשליחת המייל: ' + e.message });
  }
});

// Preview the summary HTML (admin only) — useful for debugging
app.get('/api/email/daily-summary/preview', auth, adm, (req, res) => {
  const db = loadDB();
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.send(buildDailySummary(db, req.query.date || undefined));
});

// === Real-time push (SSE) — clients open a long connection and get instant updates ===
const _sseClients = new Set(); // each = { res, userId, role }
app.get('/api/events/stream', (req, res) => {
  const token = (req.query.token || '').toString();
  if (!token) { console.log('[sse] connection refused — no token'); return res.status(401).end(); }
  let user;
  try { user = jwt.verify(token, JWT_SECRET); } catch(e) { console.log('[sse] connection refused — bad token'); return res.status(401).end(); }
  res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders();
  const client = { res, userId: user.id, role: user.role, name: user.name };
  _sseClients.add(client);
  console.log(`[sse] ✅ CONNECT — user=${user.name} (id=${user.id}, role=${user.role}). total connections=${_sseClients.size}`);
  res.write('event: connected\ndata: {"ok":true}\n\n');
  const hb = setInterval(() => { try { res.write(': heartbeat\n\n'); } catch(e) {} }, 25000);
  req.on('close', () => {
    clearInterval(hb);
    _sseClients.delete(client);
    console.log(`[sse] ❌ DISCONNECT — user=${user.name}. total connections=${_sseClients.size}`);
  });
});

function pushEvent(type, payload, targetUserIds) {
  const msg = `event: ${type}\ndata: ${JSON.stringify(payload || {})}\n\n`;
  let sent = 0, total = _sseClients.size;
  for (const c of _sseClients) {
    const ok = !targetUserIds || c.role === 'admin' || targetUserIds.includes(c.userId);
    if (!ok) continue;
    try { c.res.write(msg); sent++; } catch(e) { _sseClients.delete(c); }
  }
  console.log(`[sse] 📡 PUSH "${type}" — sent to ${sent}/${total} connections (target=${targetUserIds ? JSON.stringify(targetUserIds) : 'ALL'}, payload=${JSON.stringify(payload)})`);
}

// === Auto-backup: daily snapshot at 02:00 — keep last 14 in /backups ===
const BACKUPS_DIR = path.join(__dirname, 'backups');
if (!fs.existsSync(BACKUPS_DIR)) fs.mkdirSync(BACKUPS_DIR, { recursive: true });

async function runDailyBackup() {
  return new Promise((resolve, reject) => {
    try {
      const ts = new Date().toISOString().replace(/[:.]/g,'-').slice(0,19);
      const out = path.join(BACKUPS_DIR, 'lawpro_auto_' + ts + '.zip');
      const archive = archiver('zip', { zlib: { level: 9 } });
      const stream = fs.createWriteStream(out);
      stream.on('close', () => resolve(out));
      archive.on('error', err => reject(err));
      archive.pipe(stream);
      if (fs.existsSync(DB_FILE)) archive.file(DB_FILE, { name: 'lawpro_data.json' });
      if (fs.existsSync(UPLOADS_DIR)) archive.directory(UPLOADS_DIR, 'uploads');
      archive.append(`Auto-backup\nCreated: ${new Date().toISOString()}\n`, { name: 'README.txt' });
      archive.finalize();
    } catch(e) { reject(e); }
  });
}
function pruneOldBackups(keep = 14) {
  try {
    const files = fs.readdirSync(BACKUPS_DIR)
      .filter(f => f.startsWith('lawpro_auto_') && f.endsWith('.zip'))
      .map(f => ({ f, m: fs.statSync(path.join(BACKUPS_DIR, f)).mtimeMs }))
      .sort((a,b) => b.m - a.m);
    files.slice(keep).forEach(x => { try { fs.unlinkSync(path.join(BACKUPS_DIR, x.f)); } catch(e){} });
  } catch(e) {}
}
cron.schedule('0 2 * * *', async () => {
  try {
    const file = await runDailyBackup();
    pruneOldBackups(14);
    console.log('[backup] daily backup created:', path.basename(file));
  } catch(e) { console.error('[backup] cron failed:', e.message); }
}, { timezone: 'Asia/Jerusalem' });

// On-demand backup endpoint (admin) + listing
app.post('/api/backups/run-now', auth, adm, async (req, res) => {
  try { const file = await runDailyBackup(); pruneOldBackups(14); res.json({ ok: true, file: path.basename(file) }); }
  catch(e) { res.status(500).json({ error: e.message }); }
});
app.get('/api/backups', auth, adm, (req, res) => {
  try {
    const files = fs.readdirSync(BACKUPS_DIR)
      .filter(f => f.endsWith('.zip'))
      .map(f => { const st = fs.statSync(path.join(BACKUPS_DIR, f)); return { name: f, size: st.size, at: new Date(st.mtimeMs).toISOString() }; })
      .sort((a,b) => b.at.localeCompare(a.at));
    res.json(files);
  } catch(e) { res.status(500).json({ error: e.message }); }
});
app.get('/api/backups/:name', auth, adm, (req, res) => {
  const safe = req.params.name.replace(/[^a-zA-Z0-9._-]/g, '');
  const fp = path.join(BACKUPS_DIR, safe);
  if (!fp.startsWith(BACKUPS_DIR) || !fs.existsSync(fp)) return res.status(404).end();
  res.download(fp);
});

// === Cron: every day at 18:00 server time, send the summary if auto-enabled ===
cron.schedule('0 18 * * *', async () => {
  try {
    const db = loadDB();
    const s = getEmailSettings(db);
    if (!s.autoEnabled || !s.recipient) return;
    if (!makeMailTransporter()) {
      console.warn('[email] cron skipped — SMTP not configured');
      return;
    }
    console.log('[email] cron — sending daily summary to', s.recipient);
    await sendDailySummary(s.recipient);
    console.log('[email] cron — sent successfully');
  } catch(e) {
    console.error('[email] cron failed:', e.message);
  }
}, { timezone: 'Asia/Jerusalem' });

// === Reports: profitability per case + cash-flow forecast (admin only) ===
app.get('/api/reports/profitability', auth, adm, (req, res) => {
  const db = loadDB();
  const liveCases = (db.cases || []).filter(c => !c.deletedAt);
  const timeByCase = {};
  (db.timeEntries || []).forEach(t => {
    const cid = t.case_id || t.caseId; if (!cid) return;
    timeByCase[cid] = (timeByCase[cid] || 0) + (parseInt(t.minutes) || 0);
  });
  const invByCase = {};
  (db.invoices || []).forEach(i => {
    const cid = i.case_id || i.caseId; if (!cid) return;
    if (!invByCase[cid]) invByCase[cid] = { paid: 0, open: 0 };
    if (i.status === 'paid') invByCase[cid].paid += (i.amount || 0);
    else invByCase[cid].open += (i.amount || 0);
  });
  const rows = liveCases.map(c => {
    const minutes = timeByCase[c.id] || 0;
    const hours = minutes / 60;
    const inv = invByCase[c.id] || { paid: 0, open: 0 };
    const revenuePerHour = hours > 0 ? inv.paid / hours : 0;
    return {
      caseId: c.id,
      caseNum: c.caseNum || c.case_num || '',
      clientName: c.clientName || c.client_name || c.name || '',
      type: c.type || '',
      status: c.status || '',
      hours: Math.round(hours * 10) / 10,
      paidIncome: inv.paid,
      openIncome: inv.open,
      revenuePerHour: Math.round(revenuePerHour)
    };
  }).sort((a, b) => b.paidIncome - a.paidIncome);
  res.json({ items: rows, totals: {
    cases: rows.length,
    hours: rows.reduce((s,r)=>s+r.hours,0),
    paid: rows.reduce((s,r)=>s+r.paidIncome,0),
    open: rows.reduce((s,r)=>s+r.openIncome,0)
  }});
});

// Cash-flow forecast — projected income from current pipeline, by stage probability
app.get('/api/reports/cash-flow', auth, adm, (req, res) => {
  const db = loadDB();
  const stageWeights = {
    'פתיחת תיק': 0.10, 'איסוף מסמכים': 0.20, 'הגשת תביעה': 0.40,
    'משא ומתן': 0.55, 'דיון': 0.70, 'פסק דין': 0.85, 'גבייה': 0.95
  };
  const liveCases = (db.cases || []).filter(c => !c.deletedAt && c.status === 'active');
  // Open invoices = realistic short-term cash
  const invs = db.invoices || [];
  const openInv = invs.filter(i => i.status !== 'paid');
  const now = Date.now();
  const buckets = { overdue: 0, days30: 0, days60: 0, days90: 0, beyond: 0 };
  openInv.forEach(i => {
    const due = i.dueDate || i.due_date;
    if (!due) { buckets.beyond += i.amount || 0; return; }
    const days = Math.floor((new Date(due) - now) / 86400000);
    if (days < 0) buckets.overdue += i.amount || 0;
    else if (days <= 30) buckets.days30 += i.amount || 0;
    else if (days <= 60) buckets.days60 += i.amount || 0;
    else if (days <= 90) buckets.days90 += i.amount || 0;
    else buckets.beyond += i.amount || 0;
  });
  // Pipeline — uses ONLY user-entered estimates per case (no defaults). Cases without estimate appear with 0.
  const pipeline = liveCases.map(c => {
    const est = parseFloat(c.estimatedValue) || 0;
    const w = stageWeights[c.stage] || 0.20;
    return { caseId: c.id, caseNum: c.caseNum || c.case_num, clientName: c.clientName || c.client_name || c.name, stage: c.stage, type: c.type, est, weighted: Math.round(est * w), hasEstimate: est > 0 };
  }).sort((a, b) => b.weighted - a.weighted);
  const pipelineTotal = pipeline.reduce((s, p) => s + p.weighted, 0);
  res.json({ buckets, pipeline, pipelineTotal });
});

// Multer error handler — returns clean JSON errors for file-upload failures
app.use((err, req, res, next) => {
  if (!err) return next();
  // Multer's built-in errors
  if (err.name === 'MulterError') {
    let msg = err.message;
    if (err.code === 'LIMIT_FILE_SIZE')   msg = 'הקובץ גדול מ-50MB — לא ניתן להעלות';
    if (err.code === 'LIMIT_FILE_COUNT')  msg = 'מותר עד 20 קבצים בפעם';
    if (err.code === 'LIMIT_FIELD_COUNT') msg = 'יותר מדי שדות בטופס';
    return res.status(400).json({ error: msg, code: err.code });
  }
  // Our file-filter errors (Hebrew messages from multerFileFilter)
  if (err.message && (/סוג קובץ|סוג MIME|Invalid case id/.test(err.message))) {
    return res.status(400).json({ error: err.message });
  }
  // Unknown error — log + return 500
  console.error('[err]', err.message || err);
  res.status(500).json({ error: 'שגיאת שרת — נסה שוב מאוחר יותר' });
});

app.get('*',(req,res)=>res.sendFile(path.join(__dirname,'../client/public/index.html')));
app.listen(PORT,()=>console.log('✅ LawPro פועל על http://localhost:'+PORT));