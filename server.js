// server.js

require('dotenv').config();
const express = require('express');
const http = require('http');
const WebSocket = require('ws');
const mongoose = require('mongoose');
const { v4: uuidv4 } = require('uuid');
const fs = require('fs');
const path = require('path');
const multer = require('multer');
const twilio = require('twilio');
const speakeasy = require('speakeasy');
const crypto = require('crypto');
const qrcode = require('qrcode');
const { logYaz, logTypes } = require('./utils/logger');
const app = express();
const server = http.createServer(app);
const ws = new WebSocket.Server({ server });

// Security Headers
app.use((req, res, next) => {
  // Content Security Policy
  res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline';");
  // XSS Protection
  res.setHeader('X-XSS-Protection', '1; mode=block');
  // Prevent MIME type sniffing
  res.setHeader('X-Content-Type-Options', 'nosniff');
  // Clickjacking protection
  res.setHeader('X-Frame-Options', 'DENY');
  // HSTS (uncomment if using HTTPS)
  // res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  next();
});
const PORT = process.env.PORT || 3000;

// Enhanced Rate Limiting
const rateLimit = {
  windowMs: 15 * 60 * 1000, // 15 minutes
  maxRequestsPerIP: 100,     // IP based limit
  maxRequestsPerToken: 1000, // Token based limit
  blockDuration: 60 * 60 * 1000, // 1 hour block
  rateLimitStore: new Map(),
  
  checkLimit(key, maxRequests) {
    const now = Date.now();
    const record = this.rateLimitStore.get(key) || { count: 0, resetAt: now + this.windowMs };
    
    if (now > record.resetAt) {
      record.count = 1;
      record.resetAt = now + this.windowMs;
    } else {
      record.count++;
    }
    
    this.rateLimitStore.set(key, record);
    return record.count > maxRequests;
  },
  
  isBlocked(key) {
    const blockRecord = this.rateLimitStore.get(`blocked:${key}`);
    return blockRecord && Date.now() < blockRecord.until;
  },
  
  block(key) {
    this.rateLimitStore.set(`blocked:${key}`, { until: Date.now() + this.blockDuration });
  }
};

// Clean up old rate limit records every hour
setInterval(() => {
  const now = Date.now();
  for (const [key, record] of rateLimit.rateLimitStore.entries()) {
    if (record.resetAt < now || (record.until && record.until < now)) {
      rateLimit.rateLimitStore.delete(key);
    }
  }
}, 60 * 60 * 1000);

mongoose.connect(process.env.MONGO_URI, {
  useNewUrlParser: true,
  useUnifiedTopology: true,
  autoIndex: true
})
.then(() => console.log("✅ MongoDB'ye başarıyla bağlandı."))
.catch(err => console.error("❌ MongoDB bağlantı hatası:", err));

// Input Validation & Sanitization
function isSafeString(str) {
  if (typeof str !== 'string') return false;
  return !(/[\$\.\0\u0000-\u001F<>]/.test(str));
}

function sanitizeObject(obj) {
  if (Array.isArray(obj)) {
    return obj.map(sanitizeObject);
  } else if (obj && typeof obj === 'object') {
    const clean = {};
    for (const k in obj) {
      if (Object.prototype.hasOwnProperty.call(obj, k)) {
        if (isSafeString(k)) {
          clean[k] = sanitizeObject(obj[k]);
        }
      }
    }
    return clean;
  } else if (typeof obj === 'string') {
    return obj.replace(/[\$\.\0\u0000-\u001F<>]/g, '');
  }
  return obj;
}

const validateInput = (input, type) => {
  if (!input) return false;
  switch(type) {
    case 'phone':
      return typeof input === 'string' && /^\+?[1-9]\d{1,14}$/.test(input) && isSafeString(input);
    case 'text':
      return typeof input === 'string' && input.length > 0 && input.length <= 1000 && isSafeString(input);
    case 'search':
      return typeof input === 'string' && input.length > 0 && input.length <= 50 && isSafeString(input);
    case 'id':
      return typeof input === 'string' && /^[0-9a-fA-F]{24}$/.test(input) && isSafeString(input);
    case 'filename':
      return typeof input === 'string' && input.length > 0 && input.length <= 255 && isSafeString(input);
    default:
      return false;
  }
};

// 📦 Medya dosyaları için klasör
const mediaPath = path.join(__dirname, 'media');
if (!fs.existsSync(mediaPath)) fs.mkdirSync(mediaPath);


app.use('/media', express.static(mediaPath));
const twilioClient = twilio(process.env.TWILIO_ACCOUNT_SID, process.env.TWILIO_AUTH_TOKEN);
// 📁 Multer (dosya upload için)
const storage = multer.diskStorage({
  destination: function (req, file, cb) {
    cb(null, mediaPath);
  },
  filename: function (req, file, cb) {
    // Güvenli dosya uzantısı kontrolü
    const allowedExt = ['.jpg', '.jpeg', '.png', '.gif', '.mp4', '.pdf', '.doc', '.docx'];
    const ext = path.extname(file.originalname).toLowerCase();
    
    if (!allowedExt.includes(ext)) {
      return cb(new Error('Geçersiz dosya türü'));
    }
    
    // Güvenli dosya adı oluşturma
    const safeFileName = uuidv4() + ext;
    cb(null, safeFileName);
  }
});

const upload = multer({
  storage,
  limits: {
    fileSize: 10 * 1024 * 1024, // 10MB
    files: 1 // Tek seferde bir dosya
  },
  fileFilter: (req, file, cb) => {
    // MIME type kontrolü
    const allowedMimes = [
      'image/jpeg',
      'image/png',
      'image/gif',
      'video/mp4',
      'application/pdf',
      'application/msword',
      'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
    ];
    
    if (!allowedMimes.includes(file.mimetype)) {
      return cb(new Error('Geçersiz dosya türü'), false);
    }
    
    cb(null, true);
  }
});

// Dosya yükleme endpointi
app.post('/upload', upload.single('file'), (req, res) => {
  if (!req.file || !validateInput(req.file.originalname, 'filename')) {
    logYaz(logTypes.WARN, req.ip, 'Sistem', 'Geçersiz dosya adı veya dosya yüklenemedi');
    return res.status(400).json({ success: false, message: 'Dosya yüklenemedi veya dosya adı güvensiz.' });
  }
  
  if (req.file.size > 10 * 1024 * 1024) { // 10MB limit
    logYaz(logTypes.WARN, req.ip, 'Sistem', `Büyük dosya denemesi: ${req.file.size} bytes`);
    return res.status(413).json({ error: 'Dosya çok büyük' });
  }

  // Sanitize file path and create URL
  const safeFilename = sanitizeObject(req.file.filename);
  const fileUrl = `${req.protocol}://${req.get('host')}/media/${safeFilename}`;
  
  logYaz(logTypes.INFO, req.ip, 'Sistem', `Dosya başarıyla yüklendi: ${safeFilename}`);
  return res.json({ success: true, path: fileUrl });
});


// --- Sadeleştirilmiş Mongoose Şemaları ---

const deviceSchema = new mongoose.Schema({
  token: String,
  userId: mongoose.Types.ObjectId,
  createdAt: { type: Date, default: Date.now }
});

function isValidPhone(phone) {
  return /^\+?[1-9]\d{1,14}$/.test(phone); // E.164 formatı
}

const userSchema = new mongoose.Schema({
  phone: { type: String, required: true, unique: true, validate: [isValidPhone, 'Geçersiz format'] },
  name: String,
  bio: String,
  profileImage: String,
  lastSeen: Date,
  recoveryEmail: { 
    type: String, 
    validate: {
      validator: function(v) {
        return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v);
      },
      message: 'Geçersiz email formatı'
    }
  },
  passwordResetToken: String,
  passwordResetExpires: Date,
  loginAttempts: { type: Number, default: 0 },
  lockUntil: Date,
  isOnline: Boolean,
  blockedUsers: [String],
  devices: [deviceSchema],
  publicKey: String,
  twoFactorEnabled: { type: Boolean, default: false },
  twoFactorSecret: String,
  twoFactorSecretBase32: String,
  lastSeenPrivacy: { type: String, default: 'everyone', enum: ['everyone', 'my_contacts', 'nobody'] },
  profilePhotoPrivacy: { type: String, default: 'everyone', enum: ['everyone', 'my_contacts', 'nobody'] },
  aboutPrivacy: { type: String, default: 'everyone', enum: ['everyone', 'my_contacts', 'nobody'] },
  contacts: [String],
  pinnedChats: [String],
  backupEnabled: { type: Boolean, default: false },
  backupFrequency: { type: String, enum: ['daily', 'weekly', 'monthly', 'never'], default: 'never' },
  lastBackupDate: Date,
  superSecretKeyHash: String
});

const chatSchema = new mongoose.Schema({
  type: {
    type: String,
    required: true,
    enum: ['individual'],
    default: 'individual'
  },
  participants: {
    type: [String],
    required: true,
    validate: {
      validator: function(p) {
        return p.length === 2;
      },
      message: 'Bireysel sohbetler sadece 2 katılımcı içerebilir'
    }
  },
  createdAt: { type: Date, default: Date.now },
  lastActivity: Date
}, { timestamps: true });

const messageSchema = new mongoose.Schema({
  chat: {
    type: mongoose.Schema.Types.ObjectId,
    ref: 'Chat',
    required: true,
    index: true
  },
  sender: {
    type: String,
    required: true,
    index: true
  },
  type: {
    type: String,
    enum: ['text', 'image', 'video', 'file', 'system'],
    required: true
  },
  // Mesaj şifreleme için ek alanlar
  encryption: {
    algorithm: { type: String, default: 'aes-256-gcm' },
    iv: Buffer,
    authTag: Buffer,
    keyId: String // Hangi public key ile şifrelendiği
  },
  // Mesaj bütünlüğü için hash
  messageHash: String,
  // Mesaj zaman damgası
  timestamp: { type: Date, default: Date.now, index: true },
  // Silinme zamanı (otomatik silinme için)
  expiresAt: Date,
  content: {
    encrypted: { type: String, required: true },
    keyId: String,
    iv: String
  },
  status: {
    type: String,
    enum: ['sending', 'sent', 'delivered', 'read', 'failed'],
    default: 'sent'
  },
  metadata: mongoose.Schema.Types.Mixed,
  replyTo: { type: mongoose.Schema.Types.ObjectId, ref: 'Message' }
}, { timestamps: true });

messageSchema.index({ chat: 1, createdAt: 1 });
messageSchema.index({ sender: 1, chat: 1 });

const User = mongoose.model('User', userSchema);
const Message = mongoose.model('Message', messageSchema);
const Chat = mongoose.model('Chat', chatSchema);
const clients = new Map(); // token => WebSocket

// --- Yardımcı Fonksiyonlar ---

const sendPushNotification = async (userId, title, body) => {
  const user = await User.findById(userId);
  if (!user) return;
  for (let device of user.devices) {
    // Burada OneSignal, FCM, vb. çağırabilirsin.
    console.log(`[Push] To ${device.token}: ${title} - ${body}`);
  }
};
function escapeRegex(string) {
  return string.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// --- Güvenlik Kontrolleri ---
const securityUtils = {
  suspiciousIPs: new Map(),
  lastLocations: new Map(),
  
  // Şüpheli aktivite kontrolü
  async checkSuspiciousActivity(user, clientIp, action) {
    const key = `${user.phone}:${clientIp}`;
    const now = Date.now();
    
    // IP değişikliği kontrolü
    const lastLocation = this.lastLocations.get(user.phone);
    if (lastLocation && lastLocation.ip !== clientIp) {
      // Farklı IP'den işlem - doğrulama gerekebilir
      if (action === 'sensitive') {
        await this.sendVerificationCode(user.phone);
        return { requiresVerification: true, reason: 'location_change' };
      }
    }
    
    // Şüpheli işlem sayısı kontrolü
    const suspicious = this.suspiciousIPs.get(key) || { count: 0, firstSeen: now };
    if (suspicious.count > 10) {
      logYaz(logTypes.WARN, clientIp, user.phone, 'Çok fazla şüpheli aktivite');
      return { blocked: true, reason: 'suspicious_activity' };
    }
    
    // Zaman bazlı işlem kontrolü
    const recentActions = rateLimits.get(key) || { actions: [], lastReset: now };
    if (now - recentActions.lastReset > 3600000) {
      recentActions.actions = [];
      recentActions.lastReset = now;
    }
    
    // Hızlı işlemler için kontrol
    const recentActionCount = recentActions.actions.filter(a => now - a < 1000).length;
    if (recentActionCount > 5) {
      suspicious.count++;
      this.suspiciousIPs.set(key, suspicious);
      return { blocked: true, reason: 'too_fast' };
    }
    
    // İşlemi kaydet
    recentActions.actions.push(now);
    rateLimits.set(key, recentActions);
    this.lastLocations.set(user.phone, { ip: clientIp, time: now });
    
    return { ok: true };
  },
  
  // Doğrulama kodu gönderme
  async sendVerificationCode(phone) {
    const code = Math.floor(100000 + Math.random() * 900000).toString();
    // SMS gönderimi
    try {
      await twilioClient.messages.create({
        body: `Güvenlik Kodu: ${code}`,
        to: phone,
        from: process.env.TWILIO_PHONE
      });
      return code;
    } catch (error) {
      logYaz(logTypes.ERROR, 'system', phone, `SMS gönderme hatası: ${error.message}`);
      throw new Error('Doğrulama kodu gönderilemedi');
    }
  }
};

// --- Rate Limiting ---
const rateLimits = new Map(); // token => { count: number, lastReset: Date }
const MAX_MESSAGES_PER_MINUTE = 100; // Örnek limit
const MAX_AUTH_ATTEMPTS_PER_MINUTE_PER_IP = 5;
const MAX_REQUESTS_PER_MINUTE = 200; // Genel istek limiti

// Previous input validation removed
// --- WebSocket Bağlantı Yönetimi ---
ws.on('connection', (ws, req) => {
  let authToken = null; // Bu bağlantıya ait kimlik doğrulama tokenı
  const clientIp = req.socket.remoteAddress;
  
  // Check if IP is blocked
  if (rateLimit.isBlocked(clientIp)) {
    ws.close(1008, 'IP is blocked due to suspicious activity');
    return;
  }

  // Set connection timeout
  const connectionTimeout = setTimeout(() => {
    if (!authToken) {
      ws.close(1008, 'Authentication timeout');
    }
  }, 30000); // 30 seconds to authenticate

  // Set ping interval to keep connection alive and check health
  const pingInterval = setInterval(() => {
    if (ws.readyState === WebSocket.OPEN) {
      ws.ping();
    }
  }, 30000);

  // Clear intervals on close
  ws.on('close', () => {
    clearTimeout(connectionTimeout);
    clearInterval(pingInterval);
  });
  ws.on('message', async (data) => {
    let msg;
    try {
      msg = JSON.parse(data);
    } catch {
      return ws.send(JSON.stringify({ type: 'error', message: 'Geçersiz JSON formatı.' }));
    }

    // Sanitize all incoming WebSocket payloads
    if (msg && typeof msg === 'object') {
      msg.type = isSafeString(msg.type) ? msg.type : '';
      msg.payload = sanitizeObject(msg.payload);
    }

    const { type, payload } = msg;
    const now = Date.now();
    let ipLimit = rateLimits.get(clientIp);
    if (!ipLimit) {
      ipLimit = { count: 0, lastReset: now, ipCount: 0, ipLastReset: now };
      rateLimits.set(clientIp, ipLimit);
    }
    if (now - ipLimit.ipLastReset > 60 * 1000) { // 1 dakika geçtiyse sıfırla
      ipLimit.ipCount = 0;
      ipLimit.ipLastReset = now;
    }
    ipLimit.ipCount++;
    if (ipLimit.ipCount > MAX_AUTH_ATTEMPTS_PER_MINUTE_PER_IP && (type === 'send_code' || type === 'verify_code')) {
      console.warn(`[RATE_LIMIT] IP ${clientIp} exceeded auth attempt limit.`);
      return ws.send(JSON.stringify({ type: 'error', message: 'Çok fazla deneme yaptınız. Lütfen daha sonra tekrar deneyin. (IP)' }));
    }
    // Rate Limiting Kontrolü (Auth token varsa uygula)
    if (authToken) {
      let tokenLimit = rateLimits.get(authToken);
      if (!tokenLimit || (now - tokenLimit.lastReset > 60 * 1000)) { // 1 dakika geçtiyse sıfırla
        tokenLimit = { count: 0, lastReset: now };
        rateLimits.set(authToken, tokenLimit); // Token bazlı limit için ayrı bir giriş
      }
      tokenLimit.count++;
      if (tokenLimit.count > MAX_MESSAGES_PER_MINUTE) {
        console.warn(`[RATE_LIMIT] ${authToken} exceeded message limit.`);
        return ws.send(JSON.stringify({ type: 'error', message: 'Çok fazla istek gönderdiniz. Lütfen daha sonra tekrar deneyin.' }));
      }
    }

    // --- Kimlik Doğrulama & Güvenlik ---
    if (type === 'send_code') {
      const code = Math.floor(100000 + Math.random() * 900000).toString();
      const phone = payload.phone;
      let user = await User.findOne({ phone });
      if (!user) user = await User.create({ phone, code });
      else {
        user.code = code;
        await user.save();
      }
      console.log(`[Auth] ${phone} numarasına doğrulama kodu: ${code}`);
            console.log(`[Auth] ${phone} numarasına doğrulama kodu: ${code}`);
      try {
        await twilioClient.verify.services(process.env.TWILIO_VERIFY_SERVICE_SID)
          .verifications
          .create({ to: phone, channel: 'sms' });
        console.log(`[SMS] Doğrulama kodu ${phone} numarasına başarıyla gönderildi.`);
      } catch (smsError) {
        console.error(`[SMS Error] Doğrulama kodu SMS ile gönderilemedi: ${smsError.message}`);
        return ws.send(JSON.stringify({ type: 'error', message: 'Doğrulama kodu gönderilirken bir sorun oluştu. Lütfen tekrar deneyin.' }));
      }
      return ws.send(JSON.stringify({ type: 'code_sent' }));
    }

    if (type === 'verify_code') {
      const { phone, code, twoFactorCode } = payload;
      const user = await User.findOne({ phone });
      
      // Hesap kilitli mi kontrol et
      if (user && user.lockUntil && user.lockUntil > Date.now()) {
        return ws.send(JSON.stringify({ 
          type: 'auth_failed', 
          message: 'Hesabınız kilitlendi. Lütfen daha sonra tekrar deneyin.',
          lockExpires: user.lockUntil
        }));
      }
      
      if (!user) {
        logYaz(logTypes.WARN, clientIp, phone, 'Başarısız giriş denemesi: Kullanıcı bulunamadı');
        return ws.send(JSON.stringify({ type: 'auth_failed', message: 'Telefon numarası yanlış.' }));
      }
      
      // Başarısız giriş denemelerini kontrol et
      if (user.loginAttempts >= 5) {
        const lockTime = 15 * 60 * 1000; // 15 dakika
        user.lockUntil = Date.now() + lockTime;
        user.loginAttempts = 0;
        await user.save();
        
        logYaz(logTypes.WARN, clientIp, phone, 'Hesap kilitlendi: Çok fazla başarısız deneme');
        return ws.send(JSON.stringify({ 
          type: 'auth_failed', 
          message: 'Çok fazla başarısız deneme. Hesabınız 15 dakika kilitlendi.',
          lockExpires: user.lockUntil
        }));
      }
      // ✅ İyileştirme: Twilio Verify API ile kodu doğrula
      try {
        const verificationCheck = await twilioClient.verify.services(process.env.TWILIO_VERIFY_SERVICE_SID)
          .verificationChecks
          .create({ to: phone, code: code });
        if (!verificationCheck.valid) {
          return ws.send(JSON.stringify({ type: 'auth_failed', message: 'Doğrulama kodu yanlış.' }));
        }
      } catch (verifyError) {
        console.error(`[Twilio Verify Error] Kod doğrulama hatası: ${verifyError.message}`);
        return ws.send(JSON.stringify({ type: 'error', message: 'Doğrulama kodu kontrol edilirken bir sorun oluştu.' }));
      }
      // 2FA etkinse ve kod gönderilmediyse veya yanlışsa
      if (user.twoFactorEnabled) {
        // ✅ İyileştirme: Speakeasy ile 2FA kodu doğrula
        const verified = speakeasy.totp.verify({
          secret: user.twoFactorSecretBase32,
          encoding: 'base32',
          token: twoFactorCode,
          window: 1 // 1 zaman adımı tolerans
        });
        if (!verified) {
          return ws.send(JSON.stringify({ type: '2fa_required', message: 'İki faktörlü kimlik doğrulama kodu yanlış.', requires2fa: true }));
        }
      }
      if (user.devices.length >= 5) {
        return ws.send(JSON.stringify({ type: 'device_limit', message: 'Cihaz limitine ulaşıldı.' }));
      }
      const jwt = require('jsonwebtoken');
      // Enhance JWT security with more claims
      const token = jwt.sign({ 
        userId: user._id,
        phone: user.phone,
        iat: Math.floor(Date.now() / 1000),
        deviceId: crypto.randomBytes(16).toString('hex'),
        // Add fingerprint of the client
        fingerprint: crypto
          .createHash('sha256')
          .update(req.headers['user-agent'] + req.ip)
          .digest('hex')
      }, process.env.JWT_SECRET, { 
        expiresIn: '24h',
        algorithm: 'HS512', // Using stronger algorithm
        jwtid: uuidv4() // Unique JWT ID
      });
      let superSecretKey = null;
      if (!user.superSecretKeyHash) { // Eğer kullanıcının henüz bir superSecretKey'i yoksa (ilk kayıt veya sıfırlama)
        superSecretKey = crypto.randomBytes(32).toString('hex'); // 32 byte (256 bit) rastgele anahtar
        user.superSecretKeyHash = crypto.createHash('sha256').update(superSecretKey).digest('hex');
        console.log(`[Security] Yeni superSecretKey üretildi ve hash'i kaydedildi for user: ${user.phone}`);
      } else {

        console.log(`[Security] Kullanıcının zaten bir superSecretKey'i var: ${user.phone}`);
      }
      user.devices.push({ token, userId: user._id });
      user.isOnline = true;
      user.lastSeen = new Date();
      await user.save();
      authToken = token; // Yeni bağlantıyı yetkilendir
      clients.set(token, ws); // Yeni bağlantıyı kaydet
      return ws.send(JSON.stringify({ type: 'auth_success', token, userId: user._id }));
    }
    if (type === 'auth') {
      try {
        const { token } = payload;
        const user = await User.findOne({ "devices.token": token });
        if (!user) return ws.send(JSON.stringify({ type: "auth_failed", message: 'Geçersiz kimlik doğrulama tokenı.' }));
        
        authToken = token;
        clients.set(token, ws);
        await User.updateOne({ "devices.token": token }, { $set: { isOnline: true, lastSeen: new Date() } });
        return ws.send(JSON.stringify({ type: "auth_ok", user }));
      } catch (error) {
        console.error(`[Auth Error] ${error.message}`);
        return ws.send(JSON.stringify({ type: 'error', message: 'Kimlik doğrulama sırasında bir hata oluştu.' }));
      }
    }

    // Yetkilendirme gerektiren işlemler için kontrol
    if (!authToken) {
      return ws.send(JSON.stringify({ type: 'error', message: 'Yetkilendirme gerekli.' }));
    }
    const currentUser = await User.findOne({ "devices.token": authToken });
    if (!currentUser) {
      // Token geçersiz veya kullanıcı silinmiş olabilir, bağlantıyı kapat
      ws.send(JSON.stringify({ type: 'force_logout', message: 'Hesabınız başka bir cihazdan oturum açtı veya tokenınız geçersiz.' }));
      ws.close();
      return;
    }

    // --- Kimlik Doğrulama & Güvenlik Geliştirmeleri ---
    if (type === 'set_public_key') {
      try {
        const { publicKey, keySignature } = payload;
        
        // Anahtarın formatını ve imzasını doğrula
        if (!validateKeyFormat(publicKey)) {
          throw new Error('Geçersiz anahtar formatı');
        }

        // İmza doğrulaması
        if (!verifyKeySignature(publicKey, keySignature)) {
          throw new Error('Anahtar imzası doğrulanamadı');
        }

        // Kullanıcının mevcut anahtarını güncelle
        currentUser.publicKey = publicKey;
        currentUser.keySignature = keySignature;
        currentUser.keyUpdatedAt = new Date();
        
        // Anahtar geçmişini kaydet
        if (!currentUser.keyHistory) currentUser.keyHistory = [];
        currentUser.keyHistory.push({
          key: publicKey,
          signature: keySignature,
          timestamp: new Date()
        });

        await currentUser.save();

        // Kullanıcının aktif sohbetlerindeki diğer kullanıcılara yeni anahtarı bildir
        const activeChats = await Chat.find({
          $or: [
            { participants: currentUser.phone },
            { "groupInfo.members": currentUser.phone }
          ]
        });

        for (const chat of activeChats) {
          const recipients = chat.type === 'group' 
            ? chat.groupInfo.members.filter(m => m !== currentUser.phone)
            : [chat.participants.find(p => p !== currentUser.phone)];

          for (const recipient of recipients) {
            const user = await User.findOne({ phone: recipient });
            if (!user) continue;

            for (const device of user.devices) {
              const client = clients.get(device.token);
              if (client && client.readyState === WebSocket.OPEN) {
                client.send(JSON.stringify({
                  type: 'contact_key_updated',
                  contact: currentUser.phone,
                  publicKey,
                  keySignature,
                  timestamp: currentUser.keyUpdatedAt
                }));
              }
            }
          }
        }

        logYaz(logTypes.INFO, clientIp, currentUser.phone, 'E2E şifreleme anahtarı güncellendi');
        return ws.send(JSON.stringify({ 
          type: 'public_key_set', 
          publicKey,
          timestamp: currentUser.keyUpdatedAt 
        }));

      } catch (error) {
        logYaz(logTypes.ERROR, clientIp, currentUser.phone, `Anahtar güncelleme hatası: ${error.message}`);
        return ws.send(JSON.stringify({ 
          type: 'error', 
          message: 'Şifreleme anahtarı güncellenirken bir hata oluştu.' 
        }));
      }
    }
  // --- Arama, grup, story, durum, invite, ve ilgili kodlar kaldırıldı ---
    if (type === 'message_read') {
      const { messageId } = payload;
      await Message.updateOne({ _id: messageId }, { $set: { status: 'read' } });
      // Gönderene de okundu bilgisi gönderilebilir
      const message = await Message.findById(messageId);
      if (message) {
        const sender = await User.findOne({ phone: message.from });
        if (sender) {
          for (let device of sender.devices) {
            const client = clients.get(device.token);
            if (client && client.readyState === WebSocket.OPEN) {
              client.send(JSON.stringify({ type: 'message_status_updated', messageId, status: 'read' }));
            }
          }
        }
      }
    }

    if (type === 'fetch_messages') {
      const { withUser } = payload;
      const messages = await Message.find({
        $or: [
          { from: currentUser.phone, to: withUser },
          { from: withUser, to: currentUser.phone }
        ]
      }).sort({ createdAt: 1 });

      return ws.send(JSON.stringify({
        type: 'messages',
        withUser,
        messages
      }));
    }

    if (type === 'delete_message') {
      const { messageId } = payload;
      // ✅ İyileştirme: Mesajı gerçekten silmek yerine 'deleted' olarak işaretleyebiliriz
      // await Message.deleteOne({ _id: messageId, from: currentUser.phone });
      await Message.updateOne({ _id: messageId, from: currentUser.phone }, { $set: { content: 'Bu mesaj silindi.', type: 'deleted', previewImage: null, title: null } });
      return ws.send(JSON.stringify({ type: 'message_deleted', messageId }));
    }

    if (type === 'edit_message') {
      const { messageId, newContent } = payload;
      await Message.updateOne({ _id: messageId, from: currentUser.phone }, { $set: { content: newContent } }); // Sadece kendi mesajını düzenleyebilir
      return ws.send(JSON.stringify({ type: 'message_edited', messageId, newContent }));
    }

    if (type === 'toggle_pin_message') {
      const { messageId, pin } = payload;
      const message = await Message.findById(messageId);
      if (!message) return ws.send(JSON.stringify({ type: 'error', message: 'Mesaj bulunamadı.' }));

      // Grup sohbetlerinde admin kontrolü eklenebilir
      message.isPinned = pin;
      message.pinnedBy = pin ? currentUser.phone : null;
      message.pinnedAt = pin ? new Date() : null;
      await message.save();

      const targetUsers = [];
      if (message.to.length === 10 && !isNaN(message.to)) { // Basit telefon numarası kontrolü (bireysel sohbet)
        const recipient = await User.findOne({ phone: message.to });
        if (recipient) targetUsers.push(recipient);
        targetUsers.push(currentUser);
      } else { // Grup sohbeti
        const group = await Group.findById(message.to);
        if (group) {
          for (const memberPhone of group.members) {
            const member = await User.findOne({ phone: memberPhone });
            if (member) targetUsers.push(member);
          }
        }
      }

      for (const targetUser of targetUsers) {
        for (const device of targetUser.devices) {
          const client = clients.get(device.token);
          if (client && client.readyState === WebSocket.OPEN) {
            client.send(JSON.stringify({
              type: 'message_pin_toggled',
              messageId: message._id,
              isPinned: message.isPinned,
              pinnedBy: message.pinnedBy,
              pinnedAt: message.pinnedAt,
              chatId: message.to
            }));
          }
        }
      }
    }

    if (type === 'toggle_pin_chat') {
      const { chatId, pin } = payload;
      if (pin) {
        await User.updateOne({ _id: currentUser._id }, { $addToSet: { pinnedChats: chatId } });
      } else {
        await User.updateOne({ _id: currentUser._id }, { $pull: { pinnedChats: chatId } });
      }
      const updatedUser = await User.findById(currentUser._id);
      return ws.send(JSON.stringify({ type: 'chat_pin_toggled', chatId, isPinned: pin, pinnedChats: updatedUser.pinnedChats }));
    }

    // --- Arama Özellikleri ---
    if (type === 'start_call') {
      const { calleePhone, callType } = payload;
      const callee = await User.findOne({ phone: calleePhone });
      if (!callee) return ws.send(JSON.stringify({ type: 'error', message: 'Aranacak kullanıcı bulunamadı.' }));

      const callData = {
        type: 'incoming_call',
        from: currentUser.phone,
        callType,
        time: new Date()
      };

      for (let device of callee.devices) {
        const client = clients.get(device.token);
        if (client && client.readyState === WebSocket.OPEN) {
          client.send(JSON.stringify(callData));
        }
      }

      await Call.create({
        caller: currentUser.phone,
        callee: calleePhone,
        type: callType,
        startedAt: new Date(),
        status: "ringing"
      });
      logYaz(logTypes.ARAMA_LOG, clientIp, currentUser.phone, 
    `Arama başlatıldı -> ${calleePhone} (${callType})`);
      await sendPushNotification(callee._id, "Gelen Çağrı", `${currentUser.phone} sizi arıyor.`);
    }

    if (type === 'answer_call') {
      const { callerPhone } = payload;
      await Call.updateOne(
        { caller: callerPhone, callee: currentUser.phone, status: "ringing" },
        { $set: { status: "answered", startedAt: new Date() } }
      );
      // Arayan kişiye çağrının cevaplandığını bildir
      const caller = await User.findOne({ phone: callerPhone });
      if (caller) {
        for (let device of caller.devices) {
          const client = clients.get(device.token);
          if (client && client.readyState === WebSocket.OPEN) {
            client.send(JSON.stringify({ type: 'call_answered', from: currentUser.phone }));
          }
        }
      }
    }

    if (type === 'reject_call') {
      const { callerPhone } = payload;
      const call = await Call.updateOne(
        { caller: callerPhone, callee: currentUser.phone, status: "ringing" },
        { $set: { status: "rejected", endedAt: new Date() } }
      );

      if (call.modifiedCount > 0) {
        const caller = await User.findOne({ phone: callerPhone });
        if (caller) {
          for (let device of caller.devices) {
            const client = clients.get(device.token);
            if (client && client.readyState === WebSocket.OPEN) {
              client.send(JSON.stringify({
                type: 'call_rejected',
                from: currentUser.phone,
                status: 'rejected',
                time: new Date()
              }));
            }
          }
          await sendPushNotification(caller._id, "Çağrınız reddedildi", `${currentUser.phone} çağrınızı reddetti.`);
        }
      }
      ws.send(JSON.stringify({ type: 'call_rejected', callerPhone, calleePhone: currentUser.phone, status: 'rejected' }));
    }

    if (type === 'end_call') {
  const { calleePhone, callerPhone } = payload;

  // Arama kaydını bul
  const callRecord = await Call.findOne({
    $or: [
      { caller: currentUser .phone, callee: calleePhone, status: { $in: ["ringing", "answered"] } },
      { caller: callerPhone, callee: currentUser .phone, status: { $in: ["ringing", "answered"] } }
    ]
  });

  if (callRecord) {
    const endTime = new Date(); // Arama sonlandırma zamanı
    const duration = Math.floor((endTime - callRecord.startedAt) / 1000); // Süreyi saniye cinsinden hesapla

    await Call.updateOne(
      { _id: callRecord._id },
      { $set: { endedAt: endTime, status: "ended" } }
    );

    // Diğer tarafa çağrının bittiğini bildir
    const otherUserPhone = calleePhone === currentUser .phone ? callerPhone : calleePhone;
    const otherUser  = await User.findOne({ phone: otherUserPhone });
    if (otherUser ) {
      for (let device of otherUser .devices) {
        const client = clients.get(device.token);
        if (client && client.readyState === WebSocket.OPEN) {
          client.send(JSON.stringify({ type: 'call_ended', from: currentUser .phone }));
        }
      }
    }

    // Loglama
    logYaz(logTypes.CALLS, clientIp, currentUser .phone, 
      `Arama sonlandırıldı (Süre: ${duration}s)`);
  }
}


    if (type === 'missed_call') {
      const { callerPhone } = payload;
      await Call.updateOne(
        { caller: callerPhone, callee: currentUser.phone, status: "ringing" },
        { $set: { status: "missed", endedAt: new Date() } }
      );
      // Arayan kişiye cevapsız kaldığını bildir
      const caller = await User.findOne({ phone: callerPhone });
      if (caller) {
        for (let device of caller.devices) {
          const client = clients.get(device.token);
          if (client && client.readyState === WebSocket.OPEN) {
            client.send(JSON.stringify({ type: 'call_missed_by_recipient', from: currentUser.phone }));
          }
        }
      }
    }

    if (type === 'signal') {
      const { to, signalData } = payload;
      const recipient = await User.findOne({ phone: to });
      if (!recipient) return;

      for (let device of recipient.devices) {
        const client = clients.get(device.token);
        if (client && client.readyState === WebSocket.OPEN) {
          client.send(JSON.stringify({
            type: 'signal',
            from: currentUser.phone,
            signalData
          }));
        }
      }
    }

    // --- Grup Arama Özellikleri ---
    if (type === 'start_group_call') {
      try {
        const { groupId, callType, invitedMembers } = payload;
        
        // Input validasyonu
        if (!validateInput(groupId, 'id') || !['voice', 'video'].includes(callType)) {
          return ws.send(JSON.stringify({ type: 'error', message: 'Geçersiz grup araması bilgileri.' }));
        }
        
        const group = await Group.findById(groupId);
        if (!group || !group.members.includes(currentUser.phone)) {
          return ws.send(JSON.stringify({ type: 'error', message: 'Grup bulunamadı veya üye değilsiniz.' }));
        }
        const startTime = new Date(); // Arama başlatma zamanı
        const newGroupCall = await GroupCall.create({
          groupId,
          caller: currentUser.phone,
          members: [currentUser.phone, ...invitedMembers.filter(m => group.members.includes(m))],
          type: callType,
          status: "active",
          startedAt: startTime // Başlangıç zamanını kaydet
        });

        for (let phone of newGroupCall.members) {
          if (phone === currentUser.phone) continue;
          const user = await User.findOne({ phone });
          if (!user) continue;
          for (let device of user.devices) {
            const client = clients.get(device.token);
            if (client && client.readyState === WebSocket.OPEN) {
              client.send(JSON.stringify({
                type: 'incoming_group_call',
                groupCallId: newGroupCall._id,
                groupId: newGroupCall.groupId,
                from: currentUser.phone,
                callType: newGroupCall.type,
                members: newGroupCall.members,
                time: new Date()
              }));
            }
          }
          await sendPushNotification(user._id, "Grup Araması", `${currentUser.phone} sizi bir grup aramasına davet etti.`);
        }
        logYaz(logTypes.INFO, clientIp, currentUser.phone, `Grup araması başlattı: ${newGroupCall._id}`);
        return ws.send(JSON.stringify({ type: 'group_call_started', groupCall: newGroupCall }));
      } catch (error) {
        logYaz(logTypes.ERROR, clientIp, currentUser.phone, `Grup araması başlatma hatası: ${error.message}`);
        return ws.send(JSON.stringify({ type: 'error', message: 'Grup araması başlatılırken bir hata oluştu.' }));
      }
    }

    if (type === 'join_group_call') {
      try {
        const { groupCallId } = payload;
        
        // Input validasyonu
        if (!validateInput(groupCallId, 'id')) {
          return ws.send(JSON.stringify({ type: 'error', message: 'Geçersiz grup araması ID.' }));
        }
        
        const groupCall = await GroupCall.findById(groupCallId);
        if (!groupCall || groupCall.status !== 'active') {
          return ws.send(JSON.stringify({ type: 'error', message: 'Grup araması bulunamadı veya aktif değil.' }));
        }

        // Kullanıcı zaten üye mi kontrol et
        if (groupCall.members.includes(currentUser.phone)) {
          return ws.send(JSON.stringify({ type: 'group_call_joined', groupCall }));
        }
        
        // Kullanıcıyı üye olarak ekle
        await GroupCall.updateOne(
          { _id: groupCallId },
          { $addToSet: { members: currentUser.phone } }
        );
        
        // Güncel grup araması bilgilerini al
        const updatedGroupCall = await GroupCall.findById(groupCallId);
        
        // Tüm üyelere bildirim gönder
        for (let phone of updatedGroupCall.members) {
          const memberUser = await User.findOne({ phone });
          if (!memberUser) continue;
          for (let device of memberUser.devices) {
            const client = clients.get(device.token);
            if (client && client.readyState === WebSocket.OPEN) {
              client.send(JSON.stringify({
                type: 'group_call_member_joined',
                groupCallId: updatedGroupCall._id,
                memberPhone: currentUser.phone,
                currentMembers: updatedGroupCall.members
              }));
            }
          }
        }
        
        logYaz(logTypes.INFO, clientIp, currentUser.phone, `Grup aramasına katıldı: ${groupCallId}`);
        return ws.send(JSON.stringify({ type: 'group_call_joined', groupCall: updatedGroupCall }));
      } catch (error) {
        logYaz(logTypes.ERROR, clientIp, currentUser.phone, `Grup aramasına katılma hatası: ${error.message}`);
        return ws.send(JSON.stringify({ type: 'error', message: 'Grup aramasına katılırken bir hata oluştu.' }));
      }
    }

    if (type === 'leave_group_call') {
      try {
        const { groupCallId } = payload;
        
        // Input validasyonu
        if (!validateInput(groupCallId, 'id')) {
          return ws.send(JSON.stringify({ type: 'error', message: 'Geçersiz grup araması ID.' }));
        }
        
        const groupCall = await GroupCall.findById(groupCallId);
        if (!groupCall || groupCall.status !== 'active') {
          return ws.send(JSON.stringify({ type: 'error', message: 'Grup araması bulunamadı veya aktif değil.' }));
        }
        
        if (!groupCall.members.includes(currentUser.phone)) {
          return ws.send(JSON.stringify({ type: 'error', message: 'Bu grup aramasına zaten katılmamışsınız.' }));
        }

        // Kullanıcıyı üyelerden çıkar
        groupCall.members = groupCall.members.filter(m => m !== currentUser.phone);
        
        // Eğer hiç üye kalmadıysa aramayı sonlandır
        if (groupCall.members.length === 0) {
          groupCall.status = 'ended';
          groupCall.endedAt = new Date();
        }
        
        await groupCall.save();

        // Kalan üyelere bildirim gönder
        for (let phone of groupCall.members) {
          const memberUser = await User.findOne({ phone });
          if (!memberUser) continue;
          for (let device of memberUser.devices) {
            const client = clients.get(device.token);
            if (client && client.readyState === WebSocket.OPEN) {
              client.send(JSON.stringify({
                type: 'group_call_member_left',
                groupCallId: groupCall._id,
                memberPhone: currentUser.phone,
                currentMembers: groupCall.members
              }));
            }
          }
        }
        
        logYaz(logTypes.INFO, clientIp, currentUser.phone, `Grup aramasından ayrıldı: ${groupCallId}`);
        return ws.send(JSON.stringify({ type: 'group_call_left', groupCallId }));
      } catch (error) {
        logYaz(logTypes.ERROR, clientIp, currentUser.phone, `Grup aramasından ayrılma hatası: ${error.message}`);
        return ws.send(JSON.stringify({ type: 'error', message: 'Grup aramasından ayrılırken bir hata oluştu.' }));
      }
    }
    if (type === 'end_group_call') {
      try {
        const { groupCallId } = payload;
        
        // Input validasyonu
        if (!validateInput(groupCallId, 'id')) {
          return ws.send(JSON.stringify({ type: 'error', message: 'Geçersiz grup araması ID.' }));
        }

        // Grup arama kaydını bul
        const groupCallRecord = await GroupCall.findById(groupCallId);
        if (!groupCallRecord || groupCallRecord.status !== 'active') {
          return ws.send(JSON.stringify({ type: 'error', message: 'Grup araması bulunamadı veya zaten sonlandırılmış.' }));
        }
        
        // Kullanıcının grup aramasını sonlandırma yetkisi var mı kontrol et
        if (groupCallRecord.caller !== currentUser.phone && !groupCallRecord.members.includes(currentUser.phone)) {
          return ws.send(JSON.stringify({ type: 'error', message: 'Bu grup aramasını sonlandırma yetkiniz yok.' }));
        }

        const endTime = new Date(); // Arama sonlandırma zamanı
        const duration = Math.floor((endTime - groupCallRecord.startedAt) / 1000); // Süreyi saniye cinsinden hesapla

        await GroupCall.updateOne(
          { _id: groupCallRecord._id },
          { $set: { endedAt: endTime, status: "ended" } }
        );

        // Diğer kullanıcılara çağrının bittiğini bildir
        for (let phone of groupCallRecord.members) {
          if (phone === currentUser.phone) continue;
          const user = await User.findOne({ phone });
          if (!user) continue;
          for (let device of user.devices) {
            const client = clients.get(device.token);
            if (client && client.readyState === WebSocket.OPEN) {
              client.send(JSON.stringify({
                type: 'group_call_ended',
                groupCallId: groupCallRecord._id,
                from: currentUser.phone,
                duration // Süreyi gönder
              }));
            }
          }
        }

        // Loglama
        logYaz(logTypes.CALLS, clientIp, currentUser.phone, 
          `Grup araması sonlandırıldı (Süre: ${duration}s)`);
          
        return ws.send(JSON.stringify({ 
          type: 'group_call_ended_success', 
          groupCallId: groupCallRecord._id,
          duration
        }));
      } catch (error) {
        logYaz(logTypes.ERROR, clientIp, currentUser.phone, `Grup araması sonlandırma hatası: ${error.message}`);
        return ws.send(JSON.stringify({ type: 'error', message: 'Grup araması sonlandırılırken bir hata oluştu.' }));
      }
    }

    if (type === 'signal_group_call') {
      try {
        const { groupCallId, to, signalData } = payload;
        
        // Input validasyonu
        if (!validateInput(groupCallId, 'id')) {
          return ws.send(JSON.stringify({ type: 'error', message: 'Geçersiz grup araması ID.' }));
        }
        
        if (to && !validateInput(to, 'phone')) {
          return ws.send(JSON.stringify({ type: 'error', message: 'Geçersiz hedef telefon numarası.' }));
        }
        
        if (!signalData) {
          return ws.send(JSON.stringify({ type: 'error', message: 'Sinyal verisi eksik.' }));
        }
        
        const groupCall = await GroupCall.findById(groupCallId);
        if (!groupCall || groupCall.status !== 'active') {
          return ws.send(JSON.stringify({ type: 'error', message: 'Grup araması bulunamadı veya aktif değil.' }));
        }
        
        if (!groupCall.members.includes(currentUser.phone)) {
          return ws.send(JSON.stringify({ type: 'error', message: 'Bu grup aramasına üye değilsiniz.' }));
        }

        const targetPhones = to ? [to] : groupCall.members.filter(m => m !== currentUser.phone);
        let signalSent = false;
        
        for (let phone of targetPhones) {
          const recipient = await User.findOne({ phone });
          if (!recipient) continue;
          
          for (let device of recipient.devices) {
            const client = clients.get(device.token);
            if (client && client.readyState === WebSocket.OPEN) {
              client.send(JSON.stringify({
                type: 'group_call_signal',
                groupCallId,
                from: currentUser.phone,
                signalData
              }));
              signalSent = true;
            }
          }
        }
        
        // Başarılı sinyal gönderimi bildirimi
        return ws.send(JSON.stringify({ 
          type: 'signal_sent', 
          success: signalSent,
          recipients: signalSent ? targetPhones.length : 0
        }));
      } catch (error) {
        logYaz(logTypes.ERROR, clientIp, currentUser.phone, `Grup araması sinyal gönderme hatası: ${error.message}`);
        return ws.send(JSON.stringify({ type: 'error', message: 'Sinyal gönderilirken bir hata oluştu.' }));
      }
    }

    // --- Durum Özelliği (Stories) ---
    if (type === 'post_status') {
      try {
        const { content, type: statusType } = payload;
        
        // Input validasyonu
        if (!content) {
          return ws.send(JSON.stringify({ type: 'error', message: 'Durum içeriği boş olamaz.' }));
        }
        
        if (!statusType || !['text', 'image', 'video'].includes(statusType)) {
          return ws.send(JSON.stringify({ type: 'error', message: 'Geçersiz durum tipi. Tip text, image veya video olmalıdır.' }));
        }
        
        // İçerik boyutu kontrolü
        if (statusType === 'text' && content.length > 700) {
          return ws.send(JSON.stringify({ type: 'error', message: 'Metin durumu 700 karakterden fazla olamaz.' }));
        }
        
        const newStatus = await Status.create({
          user: currentUser.phone,
          type: statusType,
          content,
          viewers: [],
          createdAt: new Date()
        });
        
        // Loglama
        logYaz(logTypes.INFO, clientIp, currentUser.phone, `Yeni ${statusType} durumu paylaştı`);
        
        return ws.send(JSON.stringify({ type: 'status_posted', status: newStatus }));
      } catch (error) {
        logYaz(logTypes.ERROR, clientIp, currentUser.phone, `Durum paylaşma hatası: ${error.message}`);
        return ws.send(JSON.stringify({ type: 'error', message: 'Durum paylaşılırken bir hata oluştu.' }));
      }
    }

    if (type === 'get_status') {
      try {
        // Rate limiting kontrolü
        const rateLimitKey = `get_status:${currentUser.phone}`;
        const currentRequests = requestCounts.get(rateLimitKey) || 0;
        
        if (currentRequests >= MAX_REQUESTS_PER_MINUTE) {
          return ws.send(JSON.stringify({ 
            type: 'error', 
            message: 'Çok fazla durum isteği gönderdiniz. Lütfen bir dakika sonra tekrar deneyin.' 
          }));
        }
        
        requestCounts.set(rateLimitKey, currentRequests + 1);
        setTimeout(() => {
          const currentCount = requestCounts.get(rateLimitKey) || 0;
          if (currentCount > 0) {
            requestCounts.set(rateLimitKey, currentCount - 1);
          }
        }, 60000);
        
        const now = new Date();
        const oneDayAgo = new Date(now.getTime() - 24 * 60 * 60 * 1000);

        // Sadece kullanıcının rehberindeki kişilerin durumlarını göster
        const statuses = await Status.find({
          createdAt: { $gt: oneDayAgo },
          user: { 
            $ne: currentUser.phone,
            $in: currentUser.contacts.map(contact => contact.phone) // Sadece rehberdeki kişilerin durumları
          }
        }).sort({ createdAt: -1 });

        // Loglama
        logYaz(logTypes.INFO, clientIp, currentUser.phone, `Durum listesi alındı (${statuses.length} durum)`);
        
        return ws.send(JSON.stringify({ type: 'status_list', statuses }));
      } catch (error) {
        logYaz(logTypes.ERROR, clientIp, currentUser.phone, `Durum listesi alma hatası: ${error.message}`);
        return ws.send(JSON.stringify({ type: 'error', message: 'Durum listesi alınırken bir hata oluştu.' }));
      }
    }

    if (type === 'view_status') {
      try {
        const { statusId } = payload;
        
        // Input validasyonu
        if (!validateInput(statusId, 'id')) {
          return ws.send(JSON.stringify({ type: 'error', message: 'Geçersiz durum ID.' }));
        }
        
        // Durumun var olup olmadığını kontrol et
        const status = await Status.findById(statusId);
        if (!status) {
          return ws.send(JSON.stringify({ type: 'error', message: 'Durum bulunamadı.' }));
        }
        
        // Durumun 24 saatten eski olup olmadığını kontrol et
        const now = new Date();
        const oneDayAgo = new Date(now.getTime() - 24 * 60 * 60 * 1000);
        if (status.createdAt < oneDayAgo) {
          return ws.send(JSON.stringify({ type: 'error', message: 'Bu durum artık görüntülenemez (24 saat geçmiş).' }));
        }
        
        // İzleyici olarak ekle
        await Status.updateOne(
          { _id: statusId },
          { $addToSet: { viewers: currentUser.phone } }
        );
        
        // Loglama
        logYaz(logTypes.INFO, clientIp, currentUser.phone, `Durum görüntülendi: ${statusId}`);
        
        return ws.send(JSON.stringify({ type: 'status_viewed', statusId }));
      } catch (error) {
        logYaz(logTypes.ERROR, clientIp, currentUser.phone, `Durum görüntüleme hatası: ${error.message}`);
        return ws.send(JSON.stringify({ type: 'error', message: 'Durum görüntülenirken bir hata oluştu.' }));
      }
    }

    // --- Grup Özellikleri ---
    if (type === 'create_group') {
      try {
        const { name, image, description, members } = payload;
        
        // Input validasyonu
        if (!validateInput(name, 'text')) {
          return ws.send(JSON.stringify({ type: 'error', message: 'Geçersiz grup adı.' }));
        }
        
        // Üye sayısı kontrolü
        if (members && members.length > 100) {
          return ws.send(JSON.stringify({ type: 'error', message: 'Bir grupta en fazla 100 üye olabilir.' }));
        }
        
        // Üyelerin geçerli telefon numarası olup olmadığını kontrol et
        if (members && members.length > 0) {
          for (const member of members) {
            if (!validateInput(member, 'phone')) {
              return ws.send(JSON.stringify({ type: 'error', message: 'Geçersiz üye telefon numarası: ' + member }));
            }
          }
        }
        
        const newGroup = await Chat.create({
          type: 'group',
          participants: [currentUser.phone, ...members],
          groupInfo: {
            name,
            image,
            description,
            admins: [currentUser.phone]
          }
        });

        // Grup oluşturulduğunda tüm üyelere bildirim gönder
        for (const memberPhone of newGroup.members) {
          if (memberPhone === currentUser.phone) continue; // Kendine bildirim gönderme
          
          const memberUser = await User.findOne({ phone: memberPhone });
          if (!memberUser) continue;
          
          for (const device of memberUser.devices) {
            const client = clients.get(device.token);
            if (client && client.readyState === WebSocket.OPEN) {
              client.send(JSON.stringify({
                type: 'added_to_group',
                groupId: newGroup._id,
                groupName: newGroup.name,
                addedBy: currentUser.phone
              }));
            }
          }
          
          await sendPushNotification(memberUser._id, "Yeni Grup", `${currentUser.phone} sizi '${newGroup.name}' grubuna ekledi.`);
        }

        return ws.send(JSON.stringify({ type: 'group_created', group: newGroup }));
      } catch (error) {
        logYaz(logTypes.ERROR, clientIp, currentUser.phone, `Grup oluşturma hatası: ${error.message}`);
        return ws.send(JSON.stringify({ type: 'error', message: 'Grup oluşturulurken bir hata oluştu.' }));
      }
    }

    if (type === 'send_group_message') {
      const { groupId, messageType, content, replyTo, forwardedFrom, title, previewImage } = payload;

      const group = await Group.findById(groupId);
      if (!group || !group.members.includes(currentUser.phone)) return ws.send(JSON.stringify({ type: 'error', message: 'Grup bulunamadı veya üye değilsiniz.' }));

      // Mesaj yazma izni kontrolü
      if (group.messagePermission === 'admins_only' && !group.admins.includes(currentUser.phone)) {
        return ws.send(JSON.stringify({ type: 'error', message: 'Sadece yöneticiler bu grupta mesaj gönderebilir.' }));
      }

      // Mesaj önceliğini belirle
      const priority = calculateMessagePriority(messageType, content);

      // Mesajı oluştur
      const newMsg = await Message.create({
        from: currentUser.phone,
        to: groupId,
        type: messageType,
        content,
        status: "queued", // Başlangıçta kuyrukta
        replyTo,
        forwardedFrom,
        title,
        previewImage,
        priority,
        queuedAt: new Date(),
        attempts: 0
      });

      // Mesaj kuyruğuna ekle
      await MessageQueue.create({
        messageId: newMsg._id,
        sender: currentUser.phone,
        recipient: groupId,
        priority,
        type: 'group',
        maxAttempts: getMaxAttemptsByPriority(priority),
        nextAttempt: new Date(),
        status: 'pending'
      });

      for (let phone of group.members) {
        const user = await User.findOne({ phone });
        if (!user) continue;
        for (let device of user.devices) {
          const client = clients.get(device.token);
          if (client && client.readyState === WebSocket.OPEN) {
            client.send(JSON.stringify({
              type: 'group_message',
              groupId,
              from: currentUser.phone,
              messageType,
              content,
              createdAt: newMsg.createdAt,
              messageId: newMsg._id,
              title,
              previewImage,
              replyTo: newMsg.replyTo,
              forwardedFrom: newMsg.forwardedFrom
            }));
          }
        }
      }
    }

    if (type === 'fetch_group_messages') {
      const { groupId } = payload;
      const messages = await Message.find({ to: groupId }).sort({ createdAt: 1 });
      return ws.send(JSON.stringify({ type: 'group_messages', groupId, messages }));
    }

    if (type === 'add_admin') {
      const { groupId, phone } = payload;
      const group = await Group.findById(groupId);
      if (!group || !group.admins.includes(currentUser.phone)) return ws.send(JSON.stringify({ type: 'error', message: 'Grup bulunamadı veya yetkiniz yok.' }));
      await Group.updateOne({ _id: groupId }, { $addToSet: { admins: phone } });
      ws.send(JSON.stringify({ type: 'admin_added', groupId, phone }));
    }

    if (type === 'remove_admin') {
      const { groupId, phone } = payload;
      const group = await Group.findById(groupId);
      if (!group || !group.admins.includes(currentUser.phone)) return ws.send(JSON.stringify({ type: 'error', message: 'Grup bulunamadı veya yetkiniz yok.' }));
      await Group.updateOne({ _id: groupId }, { $pull: { admins: phone } });
      ws.send(JSON.stringify({ type: 'admin_removed', groupId, phone }));
    }

    if (type === 'update_group_settings') {
      const { groupId, name, description, image, messagePermission, invitePermission } = payload;
      const group = await Group.findById(groupId);
      if (!group || !group.admins.includes(currentUser.phone)) {
        return ws.send(JSON.stringify({ type: 'error', message: 'Grup bulunamadı veya yetkiniz yok.' }));
      }

      if (name) group.name = name;
      if (description) group.description = description;
      if (image) group.image = image;
      if (messagePermission) group.messagePermission = messagePermission;
      if (invitePermission) group.invitePermission = invitePermission;

      await group.save();

      for (let memberPhone of group.members) {
        const memberUser = await User.findOne({ phone: memberPhone });
        if (!memberUser) continue;
        for (let device of memberUser.devices) {
          const client = clients.get(device.token);
          if (client && client.readyState === WebSocket.OPEN) {
            client.send(JSON.stringify({
              type: 'group_settings_updated',
              groupId: group._id,
              group: group
            }));
          }
        }
      }
      return ws.send(JSON.stringify({ type: 'group_settings_updated', groupId: group._id, group }));
    }

    if (type === 'remove_group_member') {
      const { groupId, memberPhone } = payload;
      const group = await Group.findById(groupId);
      if (!group || !group.admins.includes(currentUser.phone)) {
        return ws.send(JSON.stringify({ type: 'error', message: 'Grup bulunamadı veya yetkiniz yok.' }));
      }

      if (memberPhone === currentUser.phone) {
        return ws.send(JSON.stringify({ type: 'error', message: 'Kendinizi gruptan çıkaramazsınız.' }));
      }

      group.members = group.members.filter(m => m !== memberPhone);
      group.admins = group.admins.filter(a => a !== memberPhone); // Admin ise adminlikten de çıkar
      await group.save();

      const removedUser = await User.findOne({ phone: memberPhone });
      if (removedUser) {
        for (let device of removedUser.devices) {
          const client = clients.get(device.token);
          if (client && client.readyState === WebSocket.OPEN) {
            client.send(JSON.stringify({
              type: 'removed_from_group',
              groupId: group._id,
              groupName: group.name,
              removedBy: currentUser.phone
            }));
          }
        }
      }

      for (let phone of group.members) {
        const memberUser = await User.findOne({ phone });
        if (!memberUser) continue;
        for (let device of memberUser.devices) {
          const client = clients.get(device.token);
          if (client && client.readyState === WebSocket.OPEN) {
            client.send(JSON.stringify({
              type: 'group_member_removed',
              groupId: group._id,
              memberPhone,
              removedBy: currentUser.phone,
              currentMembers: group.members
            }));
          }
        }
      }
      return ws.send(JSON.stringify({ type: 'group_member_removed', groupId: group._id, memberPhone }));
    }

    if (type === 'generate_group_invite_link') {
      const { groupId } = payload;
      const group = await Group.findById(groupId);
      if (!group || !group.admins.includes(currentUser.phone)) {
        return ws.send(JSON.stringify({ type: 'error', message: 'Grup bulunamadı veya yetkiniz yok.' }));
      }

      const inviteLink = uuidv4().replace(/-/g, '').slice(0, 10);
      group.joinLink = inviteLink;
      await group.save();

      return ws.send(JSON.stringify({ type: 'group_invite_link_generated', groupId: group._id, joinLink: group.joinLink }));
    }

    if (type === 'join_group_by_link') {
      const { inviteLink } = payload;
      const group = await Group.findOne({ joinLink: inviteLink });
      if (!group) {
        return ws.send(JSON.stringify({ type: 'error', message: 'Geçersiz davet linki.' }));
      }

      if (group.members.includes(currentUser.phone)) {
        return ws.send(JSON.stringify({ type: 'error', message: 'Zaten bu grubun üyesisiniz.' }));
      }

      if (group.invitePermission === 'admins_only' && !group.admins.includes(currentUser.phone)) {
        return ws.send(JSON.stringify({ type: 'error', message: 'Bu gruba sadece yöneticiler davet edebilir.' }));
      }

      group.members.push(currentUser.phone);
      await group.save();

      for (let memberPhone of group.members) {
        const memberUser = await User.findOne({ phone: memberPhone });
        if (!memberUser) continue;
        for (let device of memberUser.devices) {
          const client = clients.get(device.token);
          if (client && client.readyState === WebSocket.OPEN) {
            client.send(JSON.stringify({
              type: 'group_member_joined',
              groupId: group._id,
              memberPhone: currentUser.phone,
              currentMembers: group.members
            }));
          }
        }
      }
      return ws.send(JSON.stringify({ type: 'joined_group_by_link', group }));
    }

    // --- Profil & Ayarlar ---
    if (type === 'update_profile') {
      try {
        const { name, bio, profileImage } = payload;
        
        // Input validasyonu
        if (name && !validateInput(name, 'text')) {
          return ws.send(JSON.stringify({ type: 'error', message: 'Geçersiz isim formatı.' }));
        }
        
        if (bio && bio.length > 500) {
          return ws.send(JSON.stringify({ type: 'error', message: 'Hakkında metni 500 karakterden uzun olamaz.' }));
        }
        
        if (name) currentUser.name = name;
        if (bio) currentUser.bio = bio;
        if (profileImage) currentUser.profileImage = profileImage;

        await currentUser.save();
        
        logYaz(logTypes.INFO, clientIp, currentUser.phone, 'Profil güncellendi');
        return ws.send(JSON.stringify({ type: 'profile_updated', user: currentUser }));
      } catch (error) {
        logYaz(logTypes.ERROR, clientIp, currentUser.phone, `Profil güncellenirken hata: ${error.message}`);
        return ws.send(JSON.stringify({ type: 'error', message: 'Profil güncellenirken bir hata oluştu.' }));
      }
    }

    if (type === 'get_user') {
      const { phone } = payload;
      const requestedUser = await User.findOne({ phone });
      if (!requestedUser) return ws.send(JSON.stringify({ type: 'error', message: 'Kullanıcı bulunamadı.' }));

      const userInfo = {
        phone: requestedUser.phone,
        name: requestedUser.name,
      };

      // Gizlilik kontrolleri
      const isContact = currentUser.contacts.includes(requestedUser.phone);
      const isSelf = requestedUser.phone === currentUser.phone;

      if (requestedUser.lastSeenPrivacy === 'everyone' ||
          (requestedUser.lastSeenPrivacy === 'my_contacts' && isContact) ||
          isSelf) {
        userInfo.lastSeen = requestedUser.lastSeen;
        userInfo.isOnline = requestedUser.isOnline;
      } else {
        userInfo.lastSeen = null;
        userInfo.isOnline = false;
      }

      if (requestedUser.profilePhotoPrivacy === 'everyone' ||
          (requestedUser.profilePhotoPrivacy === 'my_contacts' && isContact) ||
          isSelf) {
        userInfo.profileImage = requestedUser.profileImage;
      } else {
        userInfo.profileImage = null;
      }

      if (requestedUser.aboutPrivacy === 'everyone' ||
          (requestedUser.aboutPrivacy === 'my_contacts' && isContact) ||
          isSelf) {
        userInfo.bio = requestedUser.bio;
      } else {
        userInfo.bio = null;
      }
      
      // Genel anahtarı her zaman gönder (E2EE için gerekli)
      userInfo.publicKey = requestedUser.publicKey;

      ws.send(JSON.stringify({ type: 'user_info', user: userInfo }));
    }

    if (type === 'block_user') {
      const { blockedPhone } = payload;
      if (!currentUser.blockedUsers) currentUser.blockedUsers = [];
      if (!currentUser.blockedUsers.includes(blockedPhone)) {
        currentUser.blockedUsers.push(blockedPhone);
        await currentUser.save();
      }
      return ws.send(JSON.stringify({ type: 'user_blocked', blockedPhone }));
    }

    if (type === 'unblock_user') {
      const { blockedPhone } = payload;
      currentUser.blockedUsers = (currentUser.blockedUsers || []).filter(p => p !== blockedPhone);
      await currentUser.save();
      return ws.send(JSON.stringify({ type: 'user_unblocked', blockedPhone }));
    }

    if (type === 'update_privacy_settings') {
      try {
        const { lastSeenPrivacy, profilePhotoPrivacy, aboutPrivacy } = payload;
        
        // Gizlilik ayarları için geçerli değerler kontrolü
        const validPrivacyOptions = ['everyone', 'my_contacts', 'nobody'];
        
        if (lastSeenPrivacy && !validPrivacyOptions.includes(lastSeenPrivacy)) {
          return ws.send(JSON.stringify({ 
            type: 'error', 
            message: 'Geçersiz son görülme gizlilik ayarı. Geçerli değerler: everyone, my_contacts, nobody' 
          }));
        }
        
        if (profilePhotoPrivacy && !validPrivacyOptions.includes(profilePhotoPrivacy)) {
          return ws.send(JSON.stringify({ 
            type: 'error', 
            message: 'Geçersiz profil fotoğrafı gizlilik ayarı. Geçerli değerler: everyone, my_contacts, nobody' 
          }));
        }
        
        if (aboutPrivacy && !validPrivacyOptions.includes(aboutPrivacy)) {
          return ws.send(JSON.stringify({ 
            type: 'error', 
            message: 'Geçersiz hakkında gizlilik ayarı. Geçerli değerler: everyone, my_contacts, nobody' 
          }));
        }
        
        if (lastSeenPrivacy) currentUser.lastSeenPrivacy = lastSeenPrivacy;
        if (profilePhotoPrivacy) currentUser.profilePhotoPrivacy = profilePhotoPrivacy;
        if (aboutPrivacy) currentUser.aboutPrivacy = aboutPrivacy;
        
        await currentUser.save();
        
        logYaz(logTypes.INFO, clientIp, currentUser.phone, 'Gizlilik ayarları güncellendi');
        return ws.send(JSON.stringify({ type: 'privacy_settings_updated', user: currentUser }));
      } catch (error) {
        logYaz(logTypes.ERROR, clientIp, currentUser.phone, `Gizlilik ayarları güncellenirken hata: ${error.message}`);
        return ws.send(JSON.stringify({ type: 'error', message: 'Gizlilik ayarları güncellenirken bir hata oluştu.' }));
      }
    }

    if (type === 'update_backup_settings') {
      try {
        const { backupEnabled, backupFrequency } = payload;
        
        // Input validasyonu
        if (typeof backupEnabled !== 'boolean') {
          return ws.send(JSON.stringify({ type: 'error', message: 'Geçersiz yedekleme etkinleştirme değeri.' }));
        }
        
        // Yedekleme sıklığı kontrolü
        const validFrequencies = ['daily', 'weekly', 'monthly', 'never'];
        if (backupFrequency && !validFrequencies.includes(backupFrequency)) {
          return ws.send(JSON.stringify({ 
            type: 'error', 
            message: 'Geçersiz yedekleme sıklığı. Geçerli değerler: daily, weekly, monthly, never' 
          }));
        }
        
        currentUser.backupEnabled = backupEnabled;
        if (backupFrequency) currentUser.backupFrequency = backupFrequency;
        
        await currentUser.save();
        
        logYaz(logTypes.INFO, clientIp, currentUser.phone, `Yedekleme ayarları güncellendi: ${backupEnabled ? 'Etkin' : 'Devre dışı'}, ${backupFrequency || currentUser.backupFrequency}`);
        return ws.send(JSON.stringify({ type: 'backup_settings_updated', user: currentUser }));
      } catch (error) {
        logYaz(logTypes.ERROR, clientIp, currentUser.phone, `Yedekleme ayarları güncellenirken hata: ${error.message}`);
        return ws.send(JSON.stringify({ type: 'error', message: 'Yedekleme ayarları güncellenirken bir hata oluştu.' }));
      }
    }

    if (type === 'start_backup') {
      try {
        // Yedekleme ayarlarını kontrol et
        if (!currentUser.backupEnabled) {
          return ws.send(JSON.stringify({ type: 'error', message: 'Yedekleme özelliği etkinleştirilmemiş.' }));
        }
        
        // Son yedekleme zamanını kontrol et (çok sık yedekleme yapılmasını engelle)
        if (currentUser.lastBackupDate) {
          const lastBackupTime = new Date(currentUser.lastBackupDate).getTime();
          const now = Date.now();
          const hoursSinceLastBackup = (now - lastBackupTime) / (1000 * 60 * 60);
          
          // Minimum 6 saat aralıkla yedekleme yapılabilsin
          if (hoursSinceLastBackup < 6) {
            return ws.send(JSON.stringify({ 
              type: 'error', 
              message: `Son yedeklemeden bu yana yeterli süre geçmedi. Lütfen daha sonra tekrar deneyin.` 
            }));
          }
        }
        
        logYaz(logTypes.INFO, clientIp, currentUser.phone, 'Yedekleme işlemi başlatıldı');
        currentUser.lastBackupDate = new Date();
        await currentUser.save();
        
        // Yedekleme işlemini başlat
        ws.send(JSON.stringify({ type: 'backup_started', message: 'Yedekleme işlemi başlatıldı.' }));
        
        // Gerçekte, yedekleme tamamlandığında veya hata oluştuğunda bir bildirim gönderilir.
        // Burada yedekleme işlemi simüle edilebilir
        setTimeout(() => {
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ 
              type: 'backup_completed', 
              message: 'Yedekleme işlemi tamamlandı.', 
              timestamp: new Date() 
            }));
          }
        }, 5000); // 5 saniye sonra tamamlandı bilgisi gönder
      } catch (error) {
        logYaz(logTypes.ERROR, clientIp, currentUser.phone, `Yedekleme başlatma hatası: ${error.message}`);
        return ws.send(JSON.stringify({ type: 'error', message: 'Yedekleme başlatılırken bir hata oluştu.' }));
      }
    }

    // --- Diğer Özellikler ---
    if (type === 'list_devices') {
      try {
        return ws.send(JSON.stringify({
          type: 'devices',
          devices: currentUser.devices.map(d => ({
            token: d.token,
            createdAt: d.createdAt
          }))
        }));
      } catch (error) {
        logYaz(logTypes.ERROR, clientIp, currentUser.phone, `Cihaz listesi alınırken hata: ${error.message}`);
        return ws.send(JSON.stringify({ type: 'error', message: 'Cihaz listesi alınırken bir hata oluştu.' }));
      }
    }

    if (type === 'remove_device') {
      try {
        const { token: removeToken } = payload;
        if (!removeToken) {
          return ws.send(JSON.stringify({ type: 'error', message: 'Geçersiz cihaz token bilgisi.' }));
        }
        currentUser.devices = currentUser.devices.filter(d => d.token !== removeToken);
        await currentUser.save();

        const removedClient = clients.get(removeToken);
        if (removedClient) {
          removedClient.send(JSON.stringify({ type: 'force_logout', message: 'Cihazınız uzaktan kaldırıldı.' }));
          removedClient.close();
          clients.delete(removeToken);
        }
        
        logYaz(logTypes.INFO, clientIp, currentUser.phone, `Cihaz kaldırıldı: ${removeToken}`);
        return ws.send(JSON.stringify({ type: 'device_removed', token: removeToken }));
      } catch (error) {
        logYaz(logTypes.ERROR, clientIp, currentUser.phone, `Cihaz kaldırılırken hata: ${error.message}`);
        return ws.send(JSON.stringify({ type: 'error', message: 'Cihaz kaldırılırken bir hata oluştu.' }));
      }
    }

    if (type === 'log_event') {
      try {
        const { event, context } = payload;
        if (!event) {
          return ws.send(JSON.stringify({ type: 'error', message: 'Geçersiz olay bilgisi.' }));
        }
        logYaz(logTypes.INFO, clientIp, currentUser.phone, `Kullanıcı olayı: ${event} — ${JSON.stringify(context)}`);
        console.log(`[LOG] ${event} —`, context);
        return ws.send(JSON.stringify({ type: 'event_logged', success: true }));
      } catch (error) {
        logYaz(logTypes.ERROR, clientIp, currentUser.phone, `Olay kaydedilirken hata: ${error.message}`);
        return ws.send(JSON.stringify({ type: 'error', message: 'Olay kaydedilirken bir hata oluştu.' }));
      }
    }

    if (type === 'search_messages') {
      try {
        const { query, chatId } = payload;
        
        // Input validasyonu
        if (!validateInput(query, 'search')) {
          return ws.send(JSON.stringify({ type: 'error', message: 'Geçersiz arama sorgusu.' }));
        }
        
        if (chatId && !validateInput(chatId, 'id') && !validateInput(chatId, 'phone')) {
          return ws.send(JSON.stringify({ type: 'error', message: 'Geçersiz sohbet ID.' }));
        }
        
        // Rate limiting kontrolü
        const now = Date.now();
        let searchLimit = rateLimits.get(authToken + '_message_search');
        if (!searchLimit) {
          searchLimit = { count: 0, lastReset: now };
          rateLimits.set(authToken + '_message_search', searchLimit);
        }
        if (now - searchLimit.lastReset > 60 * 1000) {
          searchLimit.count = 0;
          searchLimit.lastReset = now;
        }
        searchLimit.count++;
        if (searchLimit.count > 15) { // Dakikada maksimum 15 mesaj araması
          logYaz(logTypes.WARN, clientIp, currentUser.phone, `Mesaj arama limiti aşıldı: ${query}`);
          return ws.send(JSON.stringify({ type: 'error', message: 'Çok fazla arama yaptınız. Lütfen daha sonra tekrar deneyin.' }));
        }
        
        const safeQuery = escapeRegex(query);
        let searchCriteria = {
          content: { $regex: safeQuery, $options: 'i' }
        };

        if (chatId) {
          searchCriteria.$or = [
            { from: currentUser.phone, to: chatId },
            { from: chatId, to: currentUser.phone },
            { to: chatId }
          ];
        } else {
          searchCriteria.$or = [
            { from: currentUser.phone },
            { to: currentUser.phone },
            { to: { $in: (await Group.find({ members: currentUser.phone })).map(g => g._id.toString()) } }
          ];
        }

        const messages = await Message.find(searchCriteria).sort({ createdAt: -1 }).limit(50);
        return ws.send(JSON.stringify({ type: 'search_results_messages', query, messages }));
      } catch (error) {
        logYaz(logTypes.ERROR, clientIp, currentUser.phone, `Mesaj arama hatası: ${error.message}`);
        return ws.send(JSON.stringify({ type: 'error', message: 'Mesajlar aranırken bir hata oluştu.' }));
      }
    }

    if (type === 'search_users') {
      try {
        const { query } = payload;
        
        // Input validasyonu
        if (!validateInput(query, 'search')) {
          return ws.send(JSON.stringify({ type: 'error', message: 'Geçersiz arama sorgusu.' }));
        }
        
        // Rate limiting kontrolü
        const now = Date.now();
        let searchLimit = rateLimits.get(authToken + '_search');
        if (!searchLimit) {
          searchLimit = { count: 0, lastReset: now };
          rateLimits.set(authToken + '_search', searchLimit);
        }
        if (now - searchLimit.lastReset > 60 * 1000) {
          searchLimit.count = 0;
        searchLimit.lastReset = now;
        }
        searchLimit.count++;
        if (searchLimit.count > 10) { // Dakikada maksimum 10 arama
          logYaz(logTypes.WARN, clientIp, currentUser.phone, `Arama limiti aşıldı: ${query}`);
          return ws.send(JSON.stringify({ type: 'error', message: 'Çok fazla arama yaptınız. Lütfen daha sonra tekrar deneyin.' }));
        }
        
        const safeQuery = escapeRegex(query);

        const users = await User.find(
          {
            $or: [
              { phone: { $regex: safeQuery, $options: 'i' } },
              { name: { $regex: safeQuery, $options: 'i' } }
            ]
          },
          'phone name profileImage bio isOnline lastSeen'
        ).limit(20);

        logYaz(logTypes.INFO, clientIp, currentUser.phone, `Kullanıcı araması: ${query}, ${users.length} sonuç`);
        return ws.send(JSON.stringify({ type: 'search_results_users', query, users }));
      } catch (error) {
        logYaz(logTypes.ERROR, clientIp, currentUser.phone, `Kullanıcı arama hatası: ${error.message}`);
        return ws.send(JSON.stringify({ type: 'error', message: 'Kullanıcılar aranırken bir hata oluştu.' }));
      }
    }

    if (type === 'sync_contacts') {
      try {
        const { contacts } = payload; // contacts: ['+1234567890', ...]
        
        // Input validasyonu
        if (!Array.isArray(contacts)) {
          return ws.send(JSON.stringify({ type: 'error', message: 'Geçersiz kişi listesi formatı.' }));
        }
        
        // Telefon numaralarının geçerliliğini kontrol et
        const validContacts = [];
        for (const contact of contacts) {
          if (validateInput(contact, 'phone')) {
            validContacts.push(contact);
          } else {
            logYaz(logTypes.WARN, clientIp, currentUser.phone, `Geçersiz telefon numarası: ${contact}`);
          }
        }
        
        // Kişi sayısı kontrolü
        if (validContacts.length > 1000) {
          return ws.send(JSON.stringify({ type: 'error', message: 'Çok fazla kişi. Maksimum 1000 kişi senkronize edilebilir.' }));
        }
        
        currentUser.contacts = validContacts;
        await currentUser.save();
        
        logYaz(logTypes.INFO, clientIp, currentUser.phone, `Kişiler senkronize edildi: ${validContacts.length} kişi`);
        return ws.send(JSON.stringify({ type: 'contacts_synced', count: validContacts.length }));
      } catch (error) {
        logYaz(logTypes.ERROR, clientIp, currentUser.phone, `Kişi senkronizasyon hatası: ${error.message}`);
        return ws.send(JSON.stringify({ type: 'error', message: 'Kişiler senkronize edilirken bir hata oluştu.' }));
      }
    }

  });

  ws.on('close', async () => {
    if (authToken) {
      clients.delete(authToken);
      await User.updateOne({ "devices.token": authToken }, { $set: { isOnline: false, lastSeen: new Date() } });
      console.log(`[Client] ${authToken} disconnected. User set to offline.`);
    }
  });

  ws.on('error', (error) => {
    console.error(`[WebSocket Error] ${error.message}`);
  });
});

server.listen(PORT, () => {
  console.log(`✅ WebSocket sunucusu çalışıyor: ws://localhost:${PORT}`);
});
