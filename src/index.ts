import { Hono } from 'hono'
import { cors } from 'hono/cors'
import { secureHeaders } from 'hono/secure-headers'
import { getCookie, setCookie, deleteCookie } from 'hono/cookie'
import { sign, verify } from 'hono/jwt'
import { bodyLimit } from 'hono/body-limit'
import type { Context, Next } from 'hono'
import { z } from 'zod'
import nodemailer from 'nodemailer'

import { drizzle } from 'drizzle-orm/d1'
import { eq, and, or, desc, asc, lt } from 'drizzle-orm'
import * as schema from './db/schema'

type Bindings = {
  DB: D1Database
  ADMIN_PASSWORD: string
  JWT_SECRET: string
  RESEND_API_KEY?: string
  EMAIL_USER?: string
  EMAIL_PASS?: string
}

type Variables = {
  user: {
    id: string
    role: 'admin' | 'client' | 'freelancer' | 'team'
    email?: string
    name?: string
  }
}

const app = new Hono<{ Bindings: Bindings; Variables: Variables }>()

app.get('/', (c) => c.text('Nice Try :)'))

app.use('*', secureHeaders())
app.use('/*', cors({
  origin: (origin) => {
    if (origin) {
      if (/^https?:\/\/localhost(:\d+)?$/.test(origin) || /^https:\/\/([a-zA-Z0-9-]+\.)?em-connects\.pages\.dev$/.test(origin)) {
        return origin;
      }
    }
    return 'https://em-connects.pages.dev';
  },
  credentials: true,
}))
app.use('/*', bodyLimit({
  maxSize: 5 * 1024 * 1024, // 5MB limit
  onError: (c) => {
    return c.json({ error: 'Payload too large' }, 413)
  }
}))

// --- Sanitization Helper ---
function sanitizePayload(payload: any, maxLength = 2000): any {
  if (payload === null || payload === undefined) return payload;
  if (typeof payload === 'string') {
    return payload.replace(/[<>]/g, '').trim().substring(0, maxLength);
  }
  if (Array.isArray(payload)) {
    return payload.map(item => sanitizePayload(item, maxLength));
  }
  if (typeof payload === 'object') {
    const sanitized: any = {};
    for (const key in payload) {
      sanitized[key] = sanitizePayload(payload[key], maxLength);
    }
    return sanitized;
  }
  return payload;
}

// --- Drizzle Helper ---
function getDb(c: Context) {
  return drizzle(c.env.DB, { schema })
}

// Legacy hash function (SHA-256)
async function hashPasswordLegacy(password: string): Promise<string> {
  const msgUint8 = new TextEncoder().encode(password)
  const hashBuffer = await crypto.subtle.digest('SHA-256', msgUint8)
  const hashArray = Array.from(new Uint8Array(hashBuffer))
  return hashArray.map((b) => b.toString(16).padStart(2, '0')).join('')
}

// Secure hash function (PBKDF2)
async function hashPasswordPBKDF2(password: string): Promise<string> {
  const enc = new TextEncoder()
  const keyMaterial = await crypto.subtle.importKey(
    "raw", enc.encode(password), { name: "PBKDF2" }, false, ["deriveBits"]
  )
  const salt = enc.encode("em-connect-static-salt-v1")
  const hashBuffer = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: salt, iterations: 100000, hash: "SHA-256" },
    keyMaterial, 256
  )
  const hashArray = Array.from(new Uint8Array(hashBuffer))
  return hashArray.map((b) => b.toString(16).padStart(2, '0')).join('')
}

// --- Email Helper ---
async function sendApprovalEmail(env: Bindings, email: string, name: string) {
  if (!env.RESEND_API_KEY) {
    console.log('RESEND_API_KEY not set, skipping approval email.')
    return
  }
  try {
    const res = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${env.RESEND_API_KEY}`
      },
      body: JSON.stringify({
        from: 'Em Connect <onboarding@resend.dev>',
        to: [email],
        subject: 'You have been approved on Em Connect!',
        html: `<h2>Welcome to Em Connect, ${name}!</h2><p>Your freelancer application has been approved. You can now log in and start working on projects.</p>`
      })
    })
    if (!res.ok) {
      console.error('Failed to send email:', await res.text())
    }
  } catch (e) {
    console.error('Error sending email:', e)
  }
}

// --- Auth Middleware & Rate Limiting (Uses D1 Database) ---
const rateLimiter = async (c: Context, next: Next) => {
  const ip = c.req.header('cf-connecting-ip') || 'unknown'
  const path = new URL(c.req.url).pathname

  const isAuth = path.startsWith('/api/auth/')
  const isSubmission = path.startsWith('/api/submissions')

  if (!isAuth && !isSubmission) return await next()

  const type = isAuth ? 'auth' : 'sub'
  const key = `ratelimit_${type}_${ip}`
  const now = Date.now()
  const fifteenMinsAgo = now - 15 * 60 * 1000

  const db = getDb(c)

  // Cleanup expired entries periodically
  await db.delete(schema.rateLimits).where(lt(schema.rateLimits.timestamp, fifteenMinsAgo)).run()

  // Check rate limit status
  const record = await db.query.rateLimits.findFirst({
    where: eq(schema.rateLimits.key, key)
  })

  if (record) {
    if (record.count >= 5) {
      c.header('Retry-After', '900')
      return c.json({ error: 'Too Many Requests' }, 429)
    }
    await db.update(schema.rateLimits)
      .set({ count: record.count + 1 })
      .where(eq(schema.rateLimits.key, key))
      .run()
  } else {
    await db.insert(schema.rateLimits).values({
      key,
      count: 1,
      timestamp: now
    }).run()
  }

  await next()
}

app.use('/api/auth/*', rateLimiter)
app.use('/api/submissions', rateLimiter)

const authMiddleware = async (c: Context, next: Next) => {
  let token = c.req.header('Authorization')?.split(' ')[1]
  if (!token) {
    token = getCookie(c, 'auth_token')
  }

  if (!token) {
    return c.json({ error: 'Unauthorized', details: 'Token missing' }, 401)
  }

  if (!c.env.JWT_SECRET) {
    return c.json({ error: 'Internal Configuration Error', details: 'JWT secret not configured' }, 500)
  }

  try {
    const payload = await verify(token, c.env.JWT_SECRET, 'HS256') as any
    if (payload.role === 'admin') {
      if (!c.env.ADMIN_PASSWORD) {
        return c.json({ error: 'Internal Configuration Error', details: 'Admin password not configured' }, 500)
      }
      const currentHash = await hashPasswordLegacy(c.env.ADMIN_PASSWORD)
      if (payload.passwordHash !== currentHash) {
        return c.json({ error: 'Unauthorized', details: 'Session expired' }, 401)
      }
    }
    c.set('user', payload)
    await next()
  } catch (err: any) {
    return c.json({ error: 'Invalid or expired token', details: err.message }, 401)
  }
}

const requireRole = (roles: string[]) => async (c: Context, next: Next) => {
  const user = c.get('user')
  if (!user || !roles.includes(user.role)) {
    return c.json({ error: 'Forbidden' }, 403)
  }
  await next()
}

// --- Auth Endpoints ---

const loginSchema = z.object({
  email: z.string().email().max(254).or(z.literal('admin')),
  password: z.string().min(1).max(200),
  isAdminLogin: z.boolean().optional()
})

// Login
app.post('/api/auth/login', async (c) => {
  const bodyResult = loginSchema.safeParse(await c.req.json())
  if (!bodyResult.success) return c.json({ error: 'Invalid input data' }, 400)

  const { email, password, isAdminLogin } = bodyResult.data

  // Admin login check
  if (isAdminLogin || email === 'admin') {
    if (!c.env.ADMIN_PASSWORD || !c.env.JWT_SECRET) {
      return c.json({ error: 'Internal Configuration Error', details: 'Server is not configured' }, 500)
    }
    if (password === c.env.ADMIN_PASSWORD) {
      const passwordHash = await hashPasswordLegacy(c.env.ADMIN_PASSWORD)
      const token = await sign({ id: 'admin', role: 'admin', name: 'Admin', passwordHash }, c.env.JWT_SECRET, 'HS256')
      setCookie(c, 'auth_token', token, { httpOnly: true, secure: true, sameSite: 'None', maxAge: 60 * 60 * 24 * 7 })
      return c.json({ token, user: { id: 'admin', role: 'admin', name: 'Admin' } })
    }
    return c.json({ error: 'Invalid admin credentials' }, 401)
  }

  // Client/Freelancer login check
  const db = getDb(c)
  const user = await db.query.users.findFirst({
    where: eq(schema.users.email, email)
  })

  if (!user) {
    return c.json({ error: 'Invalid credentials or not approved' }, 401)
  }

  // Check if user is currently locked out
  if (user.lockoutUntil && Date.now() < new Date(user.lockoutUntil).getTime()) {
    const minutesLeft = Math.ceil((new Date(user.lockoutUntil).getTime() - Date.now()) / 60000)
    return c.json({ error: `Too many login attempts. Please try again in ${minutesLeft} minute(s).` }, 423)
  }

  let isPasswordValid = false
  let needsUpgrade = false

  if (user.hashVersion === 2) {
    const hashedPassword = await hashPasswordPBKDF2(password)
    isPasswordValid = (user.passwordHash === hashedPassword)
  } else {
    const hashedPassword = await hashPasswordLegacy(password)
    isPasswordValid = (user.passwordHash === hashedPassword)
    if (isPasswordValid) needsUpgrade = true
  }

  if (isPasswordValid) {
    // Reset login attempts on success
    let updatedHash = user.passwordHash
    let updatedVersion = user.hashVersion

    if (needsUpgrade) {
      updatedHash = await hashPasswordPBKDF2(password)
      updatedVersion = 2
    }

    await db.update(schema.users)
      .set({
        loginAttempts: 0,
        lockoutUntil: null,
        passwordHash: updatedHash,
        hashVersion: updatedVersion
      })
      .where(eq(schema.users.id, user.id))
      .run()

    const token = await sign({ id: user.id, role: user.role, email: user.email, name: user.name }, c.env.JWT_SECRET, 'HS256')
    setCookie(c, 'auth_token', token, { httpOnly: true, secure: true, sameSite: 'None', maxAge: 60 * 60 * 24 * 7 })
    
    // Format to return matching type with frontend
    const profileDataParsed = user.profileData ? JSON.parse(user.profileData) : null
    const { passwordHash, loginAttempts, lockoutUntil, resetCode, resetCodeExpires, lastPasswordChange, profileData, ...safeUser } = user
    return c.json({ token, user: { ...safeUser, profileData: profileDataParsed } })
  } else {
    // Increment login attempts on failure
    const newAttempts = (user.loginAttempts || 0) + 1
    if (newAttempts >= 5) {
      const lockoutTime = new Date(Date.now() + 60 * 60 * 1000).toISOString() // Block for 1 hour
      await db.update(schema.users)
        .set({ loginAttempts: newAttempts, lockoutUntil: lockoutTime })
        .where(eq(schema.users.id, user.id))
        .run()
      return c.json({ error: 'Too many login attempts. Login attempts are blocked for 1 hour.' }, 423)
    } else {
      await db.update(schema.users)
        .set({ loginAttempts: newAttempts })
        .where(eq(schema.users.id, user.id))
        .run()
      return c.json({ error: `Invalid credentials or not approved. Attempt ${newAttempts}/5.` }, 401)
    }
  }
})

app.post('/api/auth/logout', async (c) => {
  deleteCookie(c, 'auth_token', { secure: true, sameSite: 'None' })
  return c.json({ success: true })
})

const registerClientSchema = z.object({
  fullName: z.string().min(1).max(100),
  email: z.string().email().max(254),
  phone: z.string().regex(/^\d{10}$/, 'Phone number must be exactly 10 digits.'),
  company: z.string().max(100).optional(),
  category: z.string().max(100).optional(),
  password: z.string().min(6).max(200)
})

// Register Client
app.post('/api/auth/register-client', async (c) => {
  const bodyResult = registerClientSchema.safeParse(await c.req.json())
  if (!bodyResult.success) return c.json({ error: bodyResult.error.issues[0]?.message || 'Invalid input' }, 400)

  const { fullName, email, phone, company, category, password } = bodyResult.data

  const db = getDb(c)
  const existing = await db.select({ id: schema.users.id })
    .from(schema.users)
    .where(eq(schema.users.email, email))
    .limit(1)
    .then(r => r[0])

  if (existing) {
    return c.json({ error: 'Email already exists' }, 400)
  }

  const passwordHash = await hashPasswordPBKDF2(password)
  const clientId = 'client_' + Date.now()
  const createdAt = new Date().toISOString()

  await db.insert(schema.users).values({
    id: clientId,
    role: 'client',
    email,
    passwordHash,
    hashVersion: 2,
    name: fullName,
    phone,
    company: company || null,
    category: category || null,
    createdAt
  }).run()

  const token = await sign({ id: clientId, role: 'client', email, name: fullName }, c.env.JWT_SECRET, 'HS256')
  setCookie(c, 'auth_token', token, { httpOnly: true, secure: true, sameSite: 'None', maxAge: 60 * 60 * 24 * 7 })
  return c.json({ token, user: { id: clientId, role: 'client', email, name: fullName } })
})

// Forgot Password
app.post('/api/auth/forgot-password', async (c) => {
  const { email } = sanitizePayload(await c.req.json())
  if (!email) return c.json({ error: 'Email is required.' }, 400)

  const db = getDb(c)
  const existing = await db.select({ id: schema.users.id })
    .from(schema.users)
    .where(eq(schema.users.email, email))
    .limit(1)
    .then(r => r[0])

  if (!existing) {
    return c.json({ error: 'Invalid details - email does not exist.' }, 400)
  }

  // Generate 6-digit verification code
  const code = Math.floor(100000 + Math.random() * 900000).toString()
  const expires = new Date(Date.now() + 10 * 60 * 1000).toISOString() // 10 minutes expiry

  await db.update(schema.users)
    .set({ resetCode: code, resetCodeExpires: expires })
    .where(eq(schema.users.email, email))
    .run()

  // Send email via nodemailer
  try {
    const transporter = nodemailer.createTransport({
      host: 'smtp.gmail.com',
      port: 465,
      secure: true,
      auth: {
        user: c.env.EMAIL_USER,
        pass: c.env.EMAIL_PASS
      }
    })

    await transporter.sendMail({
      from: `"Em Connects Support" <${c.env.EMAIL_USER}>`,
      to: email,
      subject: 'EM Connects - Password Reset Verification Code',
      text: `Your password reset verification code is: ${code}. This code is valid for 10 minutes.`,
      html: `
        <div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto; padding: 20px; border: 1px solid #e5e7eb; border-radius: 8px; background-color: #0d0d0d; color: #ffffff;">
          <h2 style="color: #e8d5a3; letter-spacing: 0.15em; font-family: 'Times New Roman', Times, serif;">EM CONNECTS</h2>
          <hr style="border: 0; border-top: 1px solid #262626; margin: 20px 0;" />
          <p style="font-size: 16px; line-height: 1.6; color: #a3a3a3;">You requested to reset your password. Use the following verification code to proceed:</p>
          <div style="text-align: center; margin: 30px 0;">
            <span style="font-family: monospace; font-size: 32px; font-weight: bold; color: #e8d5a3; background: #1a1a1a; padding: 12px 24px; border-radius: 4px; border: 1px solid #e8d5a3; letter-spacing: 0.1em;">${code}</span>
          </div>
          <p style="font-size: 14px; color: #737373;">This code is valid for 10 minutes. If you did not request a password reset, please ignore this email.</p>
        </div>
      `
    })

    return c.json({ success: true, message: 'Verification code sent to email.' })
  } catch (err: any) {
    console.error('Nodemailer error:', err)
    return c.json({ error: 'Failed to send email. Please check server logs or SMTP configuration.', details: err.message }, 500)
  }
})

// Reset Password
app.post('/api/auth/reset-password', async (c) => {
  const { email, code, newPassword } = sanitizePayload(await c.req.json())
  if (!email || !code || !newPassword) {
    return c.json({ error: 'All fields are required.' }, 400)
  }

  const db = getDb(c)
  const user = await db.query.users.findFirst({
    where: eq(schema.users.email, email)
  })

  if (!user) {
    return c.json({ error: 'User not found.' }, 404)
  }

  if (!user.resetCode || user.resetCode !== code) {
    return c.json({ error: 'Invalid verification code.' }, 400)
  }

  if (!user.resetCodeExpires || Date.now() > new Date(user.resetCodeExpires).getTime()) {
    return c.json({ error: 'Verification code has expired.' }, 400)
  }

  // Hash new password
  const newPasswordHash = await hashPasswordPBKDF2(newPassword)
  const lastPasswordChange = new Date().toISOString()

  await db.update(schema.users)
    .set({ 
      passwordHash: newPasswordHash,
      hashVersion: 2, 
      resetCode: null, 
      resetCodeExpires: null,
      loginAttempts: 0, 
      lockoutUntil: null, 
      lastPasswordChange
    })
    .where(eq(schema.users.email, email))
    .run()

  return c.json({ success: true, message: 'Password reset successfully.' })
})

// --- Public / Submission Endpoints ---

const submissionSchema = z.object({
  type: z.enum(['individual', 'team', 'agency', 'bid']),
  password: z.string().min(6, 'Password must be at least 6 characters.').max(200).optional(),
  data: z.record(z.string(), z.any())
})

// Submit Application (Freelancer) or Project
app.post('/api/submissions', async (c) => {
  const json = await c.req.json()
  const bodyResult = submissionSchema.safeParse(json)
  if (!bodyResult.success) {
    return c.json({ error: bodyResult.error.issues[0]?.message || 'Invalid input data' }, 400)
  }

  const body = sanitizePayload(bodyResult.data)

  // Validate phone numbers in submission data
  const phone = body.data?.phone || body.data?.whatsapp;
  if (phone && !/^\d{10}$/.test(phone)) {
    return c.json({ error: 'Phone/WhatsApp number must be exactly 10 digits.' }, 400)
  }

  let passwordHash = null
  let hashVersion = null
  if (body.password) {
    if (body.password.length > 200) {
      return c.json({ error: 'Password too long' }, 400)
    }
    passwordHash = await hashPasswordPBKDF2(body.password)
    hashVersion = 2
  }

  const subId = Date.now().toString()
  const timestamp = new Date().toISOString()

  const db = getDb(c)
  await db.insert(schema.submissions).values({
    id: subId,
    type: body.type,
    data: JSON.stringify(body.data),
    status: 'pending',
    passwordHash,
    hashVersion,
    timestamp
  }).run()

  return c.json({ success: true, message: 'Submission received successfully' }, 201)
})

// --- Protected Endpoints ---

app.use('/api/protected/*', authMiddleware)

// --- Admin Endpoints ---

app.get('/api/protected/admin/submissions', requireRole(['admin']), async (c) => {
  const db = getDb(c)
  const results = await db.select().from(schema.submissions).orderBy(desc(schema.submissions.timestamp)).all()
  
  const mapped = results.map(row => ({
    id: row.id,
    type: row.type,
    status: row.status,
    passwordHash: row.passwordHash,
    hashVersion: row.hashVersion,
    timestamp: row.timestamp,
    updatedAt: row.updatedAt,
    data: JSON.parse(row.data)
  }))
  return c.json(mapped)
})

// Update submission status
app.put('/api/protected/admin/submissions/:id/status', requireRole(['admin']), async (c) => {
  const id = c.req.param('id')
  const { status } = sanitizePayload(await c.req.json())

  const db = getDb(c)
  const sub = await db.query.submissions.findFirst({
    where: eq(schema.submissions.id, id)
  })

  if (!sub) {
    return c.json({ error: 'Submission not found' }, 404)
  }

  const nowStr = new Date().toISOString()
  await db.update(schema.submissions)
    .set({ status, updatedAt: nowStr })
    .where(eq(schema.submissions.id, id))
    .run()

  // If approved, create a freelancer account
  if (status === 'approved' && sub.passwordHash) {
    const parsedData = JSON.parse(sub.data)
    const email = parsedData.email
    const existingUser = await db.select({ id: schema.users.id })
      .from(schema.users)
      .where(eq(schema.users.email, email))
      .limit(1)
      .then(r => r[0])

    if (!existingUser) {
      const uId = 'freelancer_' + Date.now()
      const uName = parsedData.fullName || parsedData.teamName || 'Freelancer'
      const role = (sub.type === 'team' || sub.type === 'agency') ? 'team' : 'freelancer'
      const createdAt = new Date().toISOString()

      await db.insert(schema.users).values({
        id: uId,
        role,
        email,
        passwordHash: sub.passwordHash,
        hashVersion: sub.hashVersion || 1,
        name: uName,
        profileData: sub.data, // already JSON string
        createdAt
      }).run()

      // Send approval email asynchronously
      c.executionCtx.waitUntil(sendApprovalEmail(c.env, email, uName))
    }
  }

  return c.json({ success: true })
})

app.get('/api/protected/admin/users', requireRole(['admin']), async (c) => {
  const db = getDb(c)
  const results = await db.select({
    id: schema.users.id,
    role: schema.users.role,
    email: schema.users.email,
    name: schema.users.name,
    phone: schema.users.phone,
    company: schema.users.company,
    category: schema.users.category,
    profileData: schema.users.profileData,
    referralCode: schema.users.referralCode,
    createdAt: schema.users.createdAt,
    updatedAt: schema.users.updatedAt
  }).from(schema.users).all()

  const safeUsers = results.map((row) => ({
    id: row.id,
    role: row.role,
    email: row.email,
    name: row.name,
    phone: row.phone,
    company: row.company,
    category: row.category,
    profileData: row.profileData ? JSON.parse(row.profileData) : null,
    referralCode: row.referralCode,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt
  }))

  return c.json(safeUsers)
})

app.put('/api/protected/admin/users/:id/referral', requireRole(['admin']), async (c) => {
  const id = c.req.param('id')
  const { referralCode } = sanitizePayload(await c.req.json())

  const db = getDb(c)
  const user = await db.query.users.findFirst({
    where: eq(schema.users.id, id)
  })

  if (!user) {
    return c.json({ error: 'User not found' }, 404)
  }
  if (user.role !== 'client') {
    return c.json({ error: 'Only clients can have referral codes' }, 400)
  }

  const updatedCode = referralCode ? referralCode.trim() : null
  const nowStr = new Date().toISOString()

  await db.update(schema.users)
    .set({ referralCode: updatedCode, updatedAt: nowStr })
    .where(eq(schema.users.id, id))
    .run()

  const updatedUser = await db.query.users.findFirst({
    where: eq(schema.users.id, id)
  })
  
  if (updatedUser) {
    const profileDataParsed = updatedUser.profileData ? JSON.parse(updatedUser.profileData) : null
    const { passwordHash, loginAttempts, lockoutUntil, resetCode, resetCodeExpires, lastPasswordChange, profileData, ...safeUser } = updatedUser
    return c.json({ success: true, user: { ...safeUser, profileData: profileDataParsed } })
  }
  return c.json({ error: 'Failed to update' }, 500)
})

// --- Team & Freelancer API ---

app.get('/api/protected/freelancers', requireRole(['admin', 'freelancer', 'team']), async (c) => {
  const db = getDb(c)
  const results = await db.select({
    id: schema.users.id,
    name: schema.users.name,
    email: schema.users.email,
    profileData: schema.users.profileData
  }).from(schema.users)
    .where(or(eq(schema.users.role, 'freelancer'), eq(schema.users.role, 'team')))
    .all()

  const freelancers = results.map((row) => {
    const profile = row.profileData ? JSON.parse(row.profileData) : {}
    return {
      id: row.id,
      name: row.name,
      email: row.email,
      skills: profile.skills || [],
      interestedInTeams: !!profile.interestedInTeams
    }
  })

  return c.json(freelancers)
})

app.post('/api/protected/teams', requireRole(['freelancer', 'team']), async (c) => {
  const user = c.get('user')
  const { name, members } = sanitizePayload(await c.req.json())

  if (!name || !members || !Array.isArray(members)) {
    return c.json({ error: 'Invalid data' }, 400)
  }

  const teamId = 'team_' + Date.now()
  const createdAt = new Date().toISOString()

  const db = getDb(c)

  // 1. Insert team statement
  const teamStmt = db.insert(schema.teams).values({
    id: teamId,
    name,
    createdBy: user.id,
    createdAt
  })

  // 2. Insert creator team member statement
  const memberStmt = db.insert(schema.teamMembers).values({
    teamId,
    userId: user.id
  })

  const statements: any[] = [teamStmt, memberStmt]

  // 3. Insert invitations for other members
  const otherMembers = members.filter(m => m !== user.id)
  for (const inviteeId of otherMembers) {
    const inviteId = 'inv_' + Date.now() + '_' + Math.random().toString(36).substring(7)
    statements.push(
      db.insert(schema.teamInvitations).values({
        id: inviteId,
        teamId,
        teamName: name,
        inviterId: user.id,
        inviterName: user.name || user.email,
        inviteeId,
        status: 'pending',
        createdAt
      })
    )
  }

  await db.batch(statements as any)

  return c.json({ success: true, team: { id: teamId, name, createdBy: user.id, members: [user.id], createdAt } })
})

app.put('/api/protected/teams/:id/members', requireRole(['freelancer', 'team']), async (c) => {
  const user = c.get('user')
  const teamId = c.req.param('id')
  const { newMembers } = sanitizePayload(await c.req.json())

  if (!newMembers || !Array.isArray(newMembers)) {
    return c.json({ error: 'Invalid data' }, 400)
  }

  const db = getDb(c)
  const teamRow = await db.query.teams.findFirst({
    where: eq(schema.teams.id, teamId)
  })
  if (!teamRow) {
    return c.json({ error: 'Team not found' }, 404)
  }

  // Check if current user is part of team members
  const isMember = await db.select({ userId: schema.teamMembers.userId })
    .from(schema.teamMembers)
    .where(and(eq(schema.teamMembers.teamId, teamId), eq(schema.teamMembers.userId, user.id)))
    .limit(1)
    .then(r => r.length > 0)

  if (!isMember) {
    return c.json({ error: 'Forbidden' }, 403)
  }

  // Get current members to avoid duplicating invitations
  const existingMembers = await db.select({ userId: schema.teamMembers.userId })
    .from(schema.teamMembers)
    .where(eq(schema.teamMembers.teamId, teamId))
    .all()
  const memberIds = existingMembers.map((r) => r.userId)

  const validNewMembers = newMembers.filter(m => !memberIds.includes(m))
  const statements = []

  if (validNewMembers.length > 0) {
    const nowStr = new Date().toISOString()
    for (const inviteeId of validNewMembers) {
      const inviteId = 'inv_' + Date.now() + '_' + Math.random().toString(36).substring(7)
      statements.push(
        db.insert(schema.teamInvitations).values({
          id: inviteId,
          teamId,
          teamName: teamRow.name,
          inviterId: user.id,
          inviterName: user.name || user.email,
          inviteeId,
          status: 'pending',
          createdAt: nowStr
        })
      )
    }
    await db.batch(statements as any)
  }

  return c.json({ success: true })
})

app.put('/api/protected/teams/:id', requireRole(['freelancer', 'team']), async (c) => {
  const user = c.get('user')
  const teamId = c.req.param('id')
  const { name } = sanitizePayload(await c.req.json())

  const db = getDb(c)
  const teamRow = await db.query.teams.findFirst({
    where: eq(schema.teams.id, teamId)
  })
  if (!teamRow) return c.json({ error: 'Team not found' }, 404)
  if (teamRow.createdBy !== user.id) return c.json({ error: 'Forbidden' }, 403)

  await db.update(schema.teams).set({ name }).where(eq(schema.teams.id, teamId)).run()
  return c.json({ success: true, team: { id: teamId, name, createdBy: teamRow.createdBy, createdAt: teamRow.createdAt } })
})

app.delete('/api/protected/teams/:id', requireRole(['freelancer', 'team']), async (c) => {
  const user = c.get('user')
  const teamId = c.req.param('id')

  const db = getDb(c)
  const teamRow = await db.query.teams.findFirst({
    where: eq(schema.teams.id, teamId)
  })
  if (!teamRow) return c.json({ error: 'Team not found' }, 404)
  if (teamRow.createdBy !== user.id) return c.json({ error: 'Forbidden' }, 403)

  // SQLite foreign key cascade handles deleting member records, invitations, and chats.
  const deleteTeamStmt = db.delete(schema.teams).where(eq(schema.teams.id, teamId))
  const clearProjectsStmt = db.update(schema.projects).set({ assignedTeamId: null }).where(eq(schema.projects.assignedTeamId, teamId))
  
  await db.batch([deleteTeamStmt, clearProjectsStmt] as any)

  return c.json({ success: true })
})

app.delete('/api/protected/teams/:id/members/:memberId', requireRole(['freelancer', 'team']), async (c) => {
  const user = c.get('user')
  const teamId = c.req.param('id')
  const memberId = c.req.param('memberId')

  const db = getDb(c)
  const teamRow = await db.query.teams.findFirst({
    where: eq(schema.teams.id, teamId)
  })
  if (!teamRow) return c.json({ error: 'Team not found' }, 404)
  if (teamRow.createdBy !== user.id) return c.json({ error: 'Forbidden' }, 403)
  if (memberId === user.id) return c.json({ error: 'Cannot remove creator' }, 400)

  await db.delete(schema.teamMembers).where(and(eq(schema.teamMembers.teamId, teamId), eq(schema.teamMembers.userId, memberId))).run()
  
  // Return team representation
  const results = await db.select({ userId: schema.teamMembers.userId })
    .from(schema.teamMembers)
    .where(eq(schema.teamMembers.teamId, teamId))
    .all()
  const members = results.map((r) => r.userId)

  return c.json({ success: true, team: { id: teamId, name: teamRow.name, createdBy: teamRow.createdBy, members, createdAt: teamRow.createdAt } })
})

app.get('/api/protected/invitations', requireRole(['freelancer', 'team']), async (c) => {
  const user = c.get('user')
  const db = getDb(c)
  const results = await db.select().from(schema.teamInvitations)
    .where(and(eq(schema.teamInvitations.inviteeId, user.id), eq(schema.teamInvitations.status, 'pending')))
    .all()
  return c.json(results)
})

app.post('/api/protected/invitations/:id/respond', requireRole(['freelancer', 'team']), async (c) => {
  const user = c.get('user')
  const inviteId = c.req.param('id')
  const { action } = sanitizePayload(await c.req.json()) // 'accept' or 'reject'

  const db = getDb(c)
  const inviteRow = await db.query.teamInvitations.findFirst({
    where: eq(schema.teamInvitations.id, inviteId)
  })
  if (!inviteRow || inviteRow.inviteeId !== user.id) {
    return c.json({ error: 'Invitation not found or forbidden' }, 404)
  }

  if (action === 'accept') {
    const insertMember = db.insert(schema.teamMembers).values({ teamId: inviteRow.teamId, userId: user.id }).onConflictDoNothing()
    const deleteInvite = db.delete(schema.teamInvitations).where(eq(schema.teamInvitations.id, inviteId))
    await db.batch([insertMember, deleteInvite] as any)
  } else {
    await db.delete(schema.teamInvitations).where(eq(schema.teamInvitations.id, inviteId)).run()
  }

  return c.json({ success: true })
})

app.get('/api/protected/teams', async (c) => {
  const user = c.get('user')
  const db = getDb(c)

  // Fetch all teams and join their members
  const results = await db.select({
    id: schema.teams.id,
    name: schema.teams.name,
    createdBy: schema.teams.createdBy,
    createdAt: schema.teams.createdAt,
    userId: schema.teamMembers.userId
  }).from(schema.teams)
    .leftJoin(schema.teamMembers, eq(schema.teams.id, schema.teamMembers.teamId))
    .all()

  // Reconstruct nested arrays
  const teamMap: Record<string, any> = {}
  for (const row of results) {
    if (!teamMap[row.id]) {
      teamMap[row.id] = {
        id: row.id,
        name: row.name,
        createdBy: row.createdBy,
        createdAt: row.createdAt,
        members: []
      }
    }
    if (row.userId) {
      teamMap[row.id].members.push(row.userId)
    }
  }

  let teamsList = Object.values(teamMap)
  if (user.role !== 'admin') {
    teamsList = teamsList.filter((t: any) => t.members.includes(user.id))
  }

  return c.json(teamsList)
})

app.post('/api/protected/teams/:id/chat', async (c) => {
  const user = c.get('user')
  const teamId = c.req.param('id')
  const { message } = sanitizePayload(await c.req.json())

  const db = getDb(c)
  const teamRow = await db.query.teams.findFirst({
    where: eq(schema.teams.id, teamId)
  })
  if (!teamRow) return c.json({ error: 'Team not found' }, 404)

  // Verify member
  const isMember = await db.select({ userId: schema.teamMembers.userId })
    .from(schema.teamMembers)
    .where(and(eq(schema.teamMembers.teamId, teamId), eq(schema.teamMembers.userId, user.id)))
    .limit(1)
    .then(r => r.length > 0)

  if (!isMember && user.role !== 'admin') {
    return c.json({ error: 'Forbidden' }, 403)
  }

  const chatId = 'chat_' + Date.now()
  const timestamp = new Date().toISOString()

  await db.insert(schema.teamChats).values({
    id: chatId,
    teamId,
    senderId: user.id,
    message,
    timestamp
  }).run()

  return c.json({ id: chatId, teamId, senderId: user.id, message, timestamp })
})

app.get('/api/protected/teams/:id/chat', async (c) => {
  const user = c.get('user')
  const teamId = c.req.param('id')

  const db = getDb(c)
  const teamRow = await db.query.teams.findFirst({
    where: eq(schema.teams.id, teamId)
  })
  if (!teamRow) return c.json({ error: 'Team not found' }, 404)

  // Verify member
  const isMember = await db.select({ userId: schema.teamMembers.userId })
    .from(schema.teamMembers)
    .where(and(eq(schema.teamMembers.teamId, teamId), eq(schema.teamMembers.userId, user.id)))
    .limit(1)
    .then(r => r.length > 0)

  if (!isMember && user.role !== 'admin') {
    return c.json({ error: 'Forbidden' }, 403)
  }

  // Get chat messages joined with user names
  const results = await db.select({
    id: schema.teamChats.id,
    teamId: schema.teamChats.teamId,
    senderId: schema.teamChats.senderId,
    message: schema.teamChats.message,
    timestamp: schema.teamChats.timestamp,
    name: schema.users.name,
    email: schema.users.email
  }).from(schema.teamChats)
    .leftJoin(schema.users, eq(schema.teamChats.senderId, schema.users.id))
    .where(eq(schema.teamChats.teamId, teamId))
    .orderBy(asc(schema.teamChats.timestamp))
    .all()

  const enrichedChats = results.map((row) => ({
    id: row.id,
    teamId: row.teamId,
    senderId: row.senderId,
    message: row.message,
    timestamp: row.timestamp,
    senderName: row.name || row.email || 'Unknown'
  }))

  return c.json(enrichedChats)
})

// --- Projects Endpoints ---

// Get projects based on role
app.get('/api/protected/projects', async (c) => {
  const user = c.get('user')
  const db = getDb(c)

  const allProjects = await db.select({
    id: schema.projects.id,
    clientId: schema.projects.clientId,
    name: schema.projects.name,
    description: schema.projects.description,
    deliverables: schema.projects.deliverables,
    timeline: schema.projects.timeline,
    status: schema.projects.status,
    statusHistory: schema.projects.statusHistory,
    assignedTo: schema.projects.assignedTo,
    assignedTeamId: schema.projects.assignedTeamId,
    assignedAt: schema.projects.assignedAt,
    createdAt: schema.projects.createdAt,
    ohProvided: schema.projects.ohProvided,
    ohName: schema.projects.ohName,
    ohReferralCode: schema.projects.ohReferralCode,
    freelancerName: schema.users.name,
    freelancerEmail: schema.users.email,
    teamName: schema.teams.name
  }).from(schema.projects)
    .leftJoin(schema.users, eq(schema.projects.assignedTo, schema.users.id))
    .leftJoin(schema.teams, eq(schema.projects.assignedTeamId, schema.teams.id))
    .orderBy(desc(schema.projects.createdAt))
    .all()

  const enrichedProjects = allProjects.map((row) => ({
    id: row.id,
    clientId: row.clientId,
    name: row.name,
    description: row.description,
    deliverables: row.deliverables,
    timeline: row.timeline,
    status: row.status,
    statusHistory: JSON.parse(row.statusHistory),
    assignedTo: row.assignedTo,
    assignedTeamId: row.assignedTeamId,
    assignedAt: row.assignedAt,
    createdAt: row.createdAt,
    ohProvided: row.ohProvided === 1,
    ohName: row.ohName,
    ohReferralCode: row.ohReferralCode,
    assignedFreelancerName: row.freelancerName || row.freelancerEmail || (row.assignedTo ? 'Unknown Freelancer' : null),
    assignedTeamName: row.teamName || (row.assignedTeamId ? 'Unknown Team' : null)
  }))

  if (user.role === 'admin') {
    return c.json(enrichedProjects)
  } else if (user.role === 'client') {
    return c.json(enrichedProjects.filter((p: any) => p.clientId === user.id))
  } else if (user.role === 'freelancer' || user.role === 'team') {
    // Get freelancer's teams
    const teamMemberships = await db.select({ teamId: schema.teamMembers.teamId })
      .from(schema.teamMembers)
      .where(eq(schema.teamMembers.userId, user.id))
      .all()
    const myTeamIds = teamMemberships.map((r) => r.teamId)

    return c.json(enrichedProjects.filter((p: any) => p.assignedTo === user.id || (p.assignedTeamId && myTeamIds.includes(p.assignedTeamId))))
  }
  return c.json([])
})

// Client submits a project
app.post('/api/protected/projects', requireRole(['client']), async (c) => {
  const user = c.get('user')
  const body = sanitizePayload(await c.req.json())

  const db = getDb(c)
  const clientUserRow = await db.query.users.findFirst({
    where: eq(schema.users.id, user.id)
  })
  let ohProvided = false
  let ohName = null
  let ohReferralCode = null

  if (clientUserRow && clientUserRow.referralCode) {
    ohProvided = true
    ohName = clientUserRow.name || clientUserRow.email || 'Client'
    ohReferralCode = clientUserRow.referralCode
  }

  const projId = 'proj_' + Date.now()
  const createdAt = new Date().toISOString()
  const statusHistory = [{ status: 'Submitted', timestamp: createdAt }]

  await db.insert(schema.projects).values({
    id: projId,
    clientId: user.id,
    name: body.name,
    description: body.description,
    deliverables: body.deliverables,
    timeline: body.timeline,
    status: 'Submitted',
    statusHistory: JSON.stringify(statusHistory),
    createdAt,
    ohProvided: ohProvided ? 1 : 0,
    ohName,
    ohReferralCode
  }).run()

  return c.json({
    id: projId,
    clientId: user.id,
    name: body.name,
    description: body.description,
    deliverables: body.deliverables,
    timeline: body.timeline,
    status: 'Submitted',
    statusHistory,
    assignedTo: null,
    assignedTeamId: null,
    createdAt,
    ohProvided,
    ohName,
    ohReferralCode
  }, 201)
})

// Update project status/assignment
app.put('/api/protected/projects/:id', async (c) => {
  const user = c.get('user')
  const id = c.req.param('id')
  const body = sanitizePayload(await c.req.json())

  const db = getDb(c)
  const project = await db.query.projects.findFirst({
    where: eq(schema.projects.id, id)
  })
  if (!project) return c.json({ error: 'Not found' }, 404)

  const parsedStatusHistory = JSON.parse(project.statusHistory)

  // Role checks
  if (user.role === 'freelancer' || user.role === 'team') {
    // Get freelancer's teams
    const teamMemberships = await db.select({ teamId: schema.teamMembers.teamId })
      .from(schema.teamMembers)
      .where(eq(schema.teamMembers.userId, user.id))
      .all()
    const myTeamIds = teamMemberships.map((r) => r.teamId)

    const isAssignedDirectly = project.assignedTo === user.id
    const isAssignedToMyTeam = project.assignedTeamId && myTeamIds.includes(project.assignedTeamId)

    if (!isAssignedDirectly && !isAssignedToMyTeam) {
      return c.json({ error: 'Forbidden' }, 403)
    }

    const allowedStatuses = ['Accepted', 'Started', 'In Progress', 'Waiting Review', 'Completed']
    if (body.status && !allowedStatuses.includes(body.status)) {
      return c.json({ error: 'Freelancers cannot set this status' }, 403)
    }
  } else if (user.role === 'client') {
    return c.json({ error: 'Clients cannot update project status directly' }, 403)
  }

  let becameAssigned = false
  let assignedTo = project.assignedTo
  let assignedTeamId = project.assignedTeamId
  let assignedAt = project.assignedAt
  let status = project.status

  if (user.role === 'admin') {
    if (body.assignedTo !== undefined) {
      if (body.assignedTo && project.assignedTo !== body.assignedTo) {
        becameAssigned = true
      }
      assignedTo = body.assignedTo
    }
    if (body.assignedTeamId !== undefined) {
      if (body.assignedTeamId && project.assignedTeamId !== body.assignedTeamId) {
        becameAssigned = true
      }
      assignedTeamId = body.assignedTeamId
    }

    if (becameAssigned) {
      assignedAt = new Date().toISOString()
      if (['Submitted', 'Received', 'Under Review'].includes(status)) {
        status = 'Assigned'
        parsedStatusHistory.push({ status: 'Assigned', timestamp: assignedAt })
      }
    } else if (assignedTo === null && assignedTeamId === null) {
      assignedAt = null
    }
  }

  if (body.status && status !== body.status) {
    status = body.status
    parsedStatusHistory.push({ status: body.status, timestamp: new Date().toISOString() })
  }

  await db.update(schema.projects)
    .set({ 
      assignedTo,
      assignedTeamId,
      assignedAt,
      status,
      statusHistory: JSON.stringify(parsedStatusHistory)
    })
    .where(eq(schema.projects.id, id))
    .run()

  // Return updated project representation
  const updatedProject = await db.query.projects.findFirst({
    where: eq(schema.projects.id, id)
  })
  
  if (updatedProject) {
    return c.json({
      ...updatedProject,
      ohProvided: updatedProject.ohProvided === 1,
      statusHistory: JSON.parse(updatedProject.statusHistory)
    })
  }
  return c.json({ error: 'Update failed' }, 500)
})

// Delete a project (Admin only)
app.delete('/api/protected/projects/:id', requireRole(['admin']), async (c) => {
  const id = c.req.param('id')
  const db = getDb(c)
  const res = await db.delete(schema.projects).where(eq(schema.projects.id, id)).run()
  if (res.meta.changes === 0) {
    return c.json({ error: 'Not found' }, 404)
  }
  return c.json({ success: true })
})

// Add current user info endpoint
app.get('/api/protected/me', async (c) => {
  const reqUser = c.get('user')
  if (reqUser.role === 'admin') {
    return c.json(reqUser)
  }
  const db = getDb(c)
  const user = await db.query.users.findFirst({
    where: eq(schema.users.id, reqUser.id)
  })
  if (!user) return c.json({ error: 'User not found' }, 404)

  const profileDataParsed = user.profileData ? JSON.parse(user.profileData) : null
  const { passwordHash, ...safeUser } = user
  return c.json({ ...safeUser, profileData: profileDataParsed })
})

app.put('/api/protected/me', async (c) => {
  const reqUser = c.get('user')
  const body = sanitizePayload(await c.req.json())

  if (reqUser.role === 'admin') {
    return c.json({ error: 'Admin profile cannot be updated here' }, 403)
  }

  const db = getDb(c)
  const user = await db.query.users.findFirst({
    where: eq(schema.users.id, reqUser.id)
  })
  if (!user) {
    return c.json({ error: 'User not found' }, 404)
  }

  let name = user.name
  let phone = user.phone
  let company = user.company
  let category = user.category
  let profileData = user.profileData ? JSON.parse(user.profileData) : {}

  if (body.name !== undefined) {
    name = body.name
    if (profileData.fullName !== undefined) {
      profileData.fullName = body.name
    }
    if (profileData.teamName !== undefined) {
      profileData.teamName = body.name
    }
  }

  // Client-specific fields
  if (user.role === 'client') {
    if (body.phone !== undefined) {
      if (body.phone && !/^\d{10}$/.test(body.phone)) {
        return c.json({ error: 'Phone number must be exactly 10 digits.' }, 400)
      }
      phone = body.phone
    }
    if (body.company !== undefined) {
      company = body.company
    }
    if (body.category !== undefined) {
      category = body.category
    }
  }

  // Freelancer-specific fields
  if (user.role === 'freelancer' || user.role === 'team') {
    if (body.whatsapp !== undefined) {
      if (body.whatsapp && !/^\d{10}$/.test(body.whatsapp)) {
        return c.json({ error: 'WhatsApp number must be exactly 10 digits.' }, 400)
      }
      profileData.whatsapp = body.whatsapp
    }
    if (body.portfolio !== undefined) {
      profileData.portfolio = body.portfolio
    }
    if (body.skills !== undefined) {
      profileData.skills = Array.isArray(body.skills)
        ? body.skills
        : typeof body.skills === 'string'
          ? body.skills.split(',').map((s: string) => s.trim()).filter(Boolean)
          : []
    }
    if (body.interestedInTeams !== undefined) {
      profileData.interestedInTeams = !!body.interestedInTeams
    }
    if (body.pricing !== undefined) {
      profileData.pricing = body.pricing
    }
    if (body.experience !== undefined) {
      profileData.experience = body.experience
    }
  }

  const nowStr = new Date().toISOString()

  await db.update(schema.users)
    .set({
      name,
      phone: phone || null,
      company: company || null,
      category: category || null,
      profileData: JSON.stringify(profileData),
      updatedAt: nowStr
    })
    .where(eq(schema.users.id, user.id))
    .run()

  const updatedUser = await db.query.users.findFirst({
    where: eq(schema.users.id, user.id)
  })
  
  if (updatedUser) {
    const profileDataParsed = updatedUser.profileData ? JSON.parse(updatedUser.profileData) : null
    const { passwordHash, ...safeUser } = updatedUser
    return c.json({ ...safeUser, profileData: profileDataParsed })
  }
  return c.json({ error: 'Failed to update' }, 500)
})

// Change Password (authenticated users, restricted to once a week)
app.post('/api/protected/change-password', async (c) => {
  const reqUser = c.get('user')
  const { oldPassword, newPassword } = sanitizePayload(await c.req.json())

  if (!oldPassword || !newPassword) {
    return c.json({ error: 'Both old and new passwords are required.' }, 400)
  }

  const db = getDb(c)
  const user = await db.query.users.findFirst({
    where: eq(schema.users.id, reqUser.id)
  })
  if (!user) {
    return c.json({ error: 'User not found.' }, 404)
  }

  // Enforce weekly password change restriction (7 days)
  if (user.lastPasswordChange) {
    const lastChange = new Date(user.lastPasswordChange).getTime()
    const oneWeek = 7 * 24 * 60 * 60 * 1000
    const timeSinceLastChange = Date.now() - lastChange
    if (timeSinceLastChange < oneWeek) {
      const nextAllowed = new Date(lastChange + oneWeek)
      return c.json({
        error: `You can only change your password once a week. Next change allowed on ${nextAllowed.toLocaleDateString()} at ${nextAllowed.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}.`
      }, 400)
    }
  }

  // Verify old password
  let isPasswordValid = false
  if (user.hashVersion === 2) {
    const hashedOld = await hashPasswordPBKDF2(oldPassword)
    isPasswordValid = (user.passwordHash === hashedOld)
  } else {
    const hashedOld = await hashPasswordLegacy(oldPassword)
    isPasswordValid = (user.passwordHash === hashedOld)
  }

  if (!isPasswordValid) {
    return c.json({ error: 'Incorrect old password.' }, 400)
  }

  // Update password
  const newHash = await hashPasswordPBKDF2(newPassword)
  const lastPasswordChange = new Date().toISOString()

  await db.update(schema.users)
    .set({ 
      passwordHash: newHash,
      hashVersion: 2, 
      lastPasswordChange,
      loginAttempts: 0, 
      lockoutUntil: null
    })
    .where(eq(schema.users.id, user.id))
    .run()

  return c.json({ success: true, message: 'Password updated successfully.' })
})

app.delete('/api/protected/me', async (c) => {
  const reqUser = c.get('user')
  if (reqUser.role === 'admin') {
    return c.json({ error: 'Admin account cannot be deleted' }, 403)
  }

  const db = getDb(c)
  const res = await db.delete(schema.users).where(eq(schema.users.id, reqUser.id)).run()
  if (res.meta.changes === 0) {
    return c.json({ error: 'User not found' }, 404)
  }

  return c.json({ success: true, message: 'Account deleted' })
})

// --- Support Tickets Endpoints ---

app.get('/api/protected/support', async (c) => {
  const user = c.get('user')
  const db = getDb(c)

  if (user.role === 'admin') {
    const results = await db.select().from(schema.supportTickets).orderBy(desc(schema.supportTickets.createdAt)).all()
    return c.json(results)
  } else if (user.role === 'client') {
    const results = await db.select().from(schema.supportTickets).where(eq(schema.supportTickets.clientId, user.id)).orderBy(desc(schema.supportTickets.createdAt)).all()
    return c.json(results)
  }
  return c.json([])
})

app.post('/api/protected/support', requireRole(['client']), async (c) => {
  const user = c.get('user')
  const body = sanitizePayload(await c.req.json())

  const ticketId = 'ticket_' + Date.now()
  const nowStr = new Date().toISOString()

  const db = getDb(c)
  await db.insert(schema.supportTickets).values({
    id: ticketId,
    clientId: user.id,
    projectId: body.projectId || null,
    subject: body.subject,
    message: body.message,
    status: 'Open',
    createdAt: nowStr,
    updatedAt: nowStr
  }).run()

  return c.json({
    id: ticketId,
    clientId: user.id,
    projectId: body.projectId || null,
    subject: body.subject,
    message: body.message,
    status: 'Open',
    adminReply: null,
    createdAt: nowStr,
    updatedAt: nowStr
  }, 201)
})

app.put('/api/protected/admin/support/:id', requireRole(['admin']), async (c) => {
  const id = c.req.param('id')
  const body = sanitizePayload(await c.req.json())

  const db = getDb(c)
  const ticketRow = await db.query.supportTickets.findFirst({
    where: eq(schema.supportTickets.id, id)
  })
  if (!ticketRow) return c.json({ error: 'Not found' }, 404)

  let adminReply = ticketRow.adminReply
  let status = ticketRow.status

  if (body.adminReply !== undefined) adminReply = body.adminReply
  if (body.status !== undefined) status = body.status
  const nowStr = new Date().toISOString()

  await db.update(schema.supportTickets)
    .set({ adminReply, status, updatedAt: nowStr })
    .where(eq(schema.supportTickets.id, id))
    .run()

  const updatedTicketRow = await db.query.supportTickets.findFirst({
    where: eq(schema.supportTickets.id, id)
  })
  return c.json(updatedTicketRow)
})

app.delete('/api/protected/support/:id', requireRole(['client', 'admin']), async (c) => {
  const user = c.get('user')
  const id = c.req.param('id')

  const db = getDb(c)
  const ticketRow = await db.query.supportTickets.findFirst({
    where: eq(schema.supportTickets.id, id)
  })
  if (!ticketRow) return c.json({ error: 'Not found' }, 404)

  if (user.role === 'client' && ticketRow.clientId !== user.id) {
    return c.json({ error: 'Forbidden' }, 403)
  }

  await db.delete(schema.supportTickets).where(eq(schema.supportTickets.id, id)).run()
  return c.json({ success: true })
})

// --- Bug Reports / Contact Endpoints ---

app.post('/api/protected/bugs', async (c) => {
  const user = c.get('user')
  const body = sanitizePayload(await c.req.json())

  if (!body.message || !body.message.trim()) {
    return c.json({ error: 'Message is required' }, 400)
  }

  const bugId = 'bug_' + Date.now()
  const nowStr = new Date().toISOString()

  const db = getDb(c)
  await db.insert(schema.bugReports).values({
    id: bugId,
    userId: user.id,
    userName: user.name || user.email || 'Unknown User',
    userRole: user.role,
    message: body.message,
    createdAt: nowStr
  }).run()

  return c.json({ success: true, bug: { id: bugId, userId: user.id, userName: user.name || user.email || 'Unknown User', userRole: user.role, message: body.message, createdAt: nowStr } }, 201)
})

app.get('/api/protected/admin/bugs', requireRole(['admin']), async (c) => {
  const db = getDb(c)
  const results = await db.select().from(schema.bugReports).orderBy(desc(schema.bugReports.createdAt)).all()
  return c.json(results)
})

app.delete('/api/protected/admin/bugs/:id', requireRole(['admin']), async (c) => {
  const id = c.req.param('id')
  const db = getDb(c)
  const res = await db.delete(schema.bugReports).where(eq(schema.bugReports.id, id)).run()
  if (res.meta.changes === 0) {
    return c.json({ error: 'Bug report not found' }, 404)
  }
  return c.json({ success: true })
})

export default app
