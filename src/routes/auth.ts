import { Router, Request, Response, NextFunction } from 'express';
import bcrypt from 'bcryptjs';
import { OAuth2Client } from 'google-auth-library';
import { z } from 'zod';
import { prisma } from '../lib/prisma';
import { clearAuthCookie, setAuthCookie, signToken } from '../lib/jwt';
import { checkNotBlocked, verifyToken } from '../middleware/auth';

const router = Router();
const googleClient = new OAuth2Client(process.env.GOOGLE_CLIENT_ID);

/**
 * Prevents open-redirect vulnerabilities by allowing only relative paths on our frontend.
 * Rejects protocol-relative URLs like "//evil.com" or "/\\evil.com".
 */
function getSafeRedirectPath(rawRedirect: unknown): string {
  if (
    typeof rawRedirect === 'string' &&
    rawRedirect.startsWith('/') &&
    !rawRedirect.startsWith('//') &&
    !rawRedirect.startsWith('/\\')
  ) {
    return rawRedirect;
  }
  return '/';
}

function getGoogleCallbackUrl(req: Request): string {
  return process.env.GOOGLE_CALLBACK_URL || `${req.protocol}://${req.get('host')}/api/auth/google/callback`;
}

function createGoogleOAuthClient(req: Request): OAuth2Client {
  return new OAuth2Client(
    process.env.GOOGLE_CLIENT_ID,
    process.env.GOOGLE_CLIENT_SECRET,
    getGoogleCallbackUrl(req)
  );
}

// Never allow clients to self-assign ADMIN during public registration.
const registerSchema = z.object({
  name: z.string().trim().min(2, 'Name must be at least 2 characters').max(100),
  email: z.string().trim().email('Invalid email address').toLowerCase(),
  password: z.string().min(8, 'Password must be at least 8 characters').max(128),
  role: z.enum(['USER', 'PROVIDER']).optional().default('USER'),
});

const loginSchema = z.object({
  email: z.string().trim().email('Invalid email address').toLowerCase(),
  password: z.string().min(1, 'Password is required'),
});

const googleLoginSchema = z.object({
  idToken: z.string().min(1, 'Google ID token is required'),
});

const SAFE_USER_SELECT = {
  id: true,
  name: true,
  email: true,
  role: true,
  isBlocked: true,
  createdAt: true,
} as const;

router.post('/register', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const parsed = registerSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten().fieldErrors });
      return;
    }

    const { name, email, password, role } = parsed.data;

    const existingUser = await prisma.user.findUnique({ where: { email } });
    if (existingUser) {
      res.status(409).json({ error: 'An account with this email already exists' });
      return;
    }

    // Cost factor 12 balances brute-force resistance with acceptable login latency.
    const passwordHash = await bcrypt.hash(password, 12);

    const user = await prisma.user.create({
      data: { name, email, passwordHash, role },
      select: SAFE_USER_SELECT,
    });

    const token = signToken({ userId: user.id, role: user.role });
    setAuthCookie(res, token);

    res.status(201).json({ user, token });
  } catch (error) {
    next(error);
  }
});

router.post('/login', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const parsed = loginSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten().fieldErrors });
      return;
    }

    const { email, password } = parsed.data;

    const user = await prisma.user.findUnique({ where: { email } });

    // Return a generic error for both missing users and wrong passwords to prevent email enumeration.
    if (!user || !user.passwordHash) {
      res.status(401).json({ error: 'Invalid email or password' });
      return;
    }

    const isPasswordValid = await bcrypt.compare(password, user.passwordHash);
    if (!isPasswordValid) {
      res.status(401).json({ error: 'Invalid email or password' });
      return;
    }

    if (user.isBlocked) {
      res.status(403).json({ error: 'Your account has been blocked' });
      return;
    }

    const token = signToken({ userId: user.id, role: user.role });
    setAuthCookie(res, token);

    res.status(200).json({
      user: {
        id: user.id,
        name: user.name,
        email: user.email,
        role: user.role,
        isBlocked: user.isBlocked,
        createdAt: user.createdAt,
      },
      token,
    });
  } catch (error) {
    next(error);
  }
});

router.get('/google', (req: Request, res: Response) => {
  if (!process.env.GOOGLE_CLIENT_ID || !process.env.GOOGLE_CLIENT_SECRET) {
    res.status(500).json({ error: 'Google OAuth is not configured on the server' });
    return;
  }

  const safeRedirect = getSafeRedirectPath(req.query.redirect);
  const state = Buffer.from(JSON.stringify({ redirect: safeRedirect }), 'utf8').toString('base64url');
  const oauthClient = createGoogleOAuthClient(req);

  const authUrl = oauthClient.generateAuthUrl({
    access_type: 'offline',
    scope: ['openid', 'email', 'profile'],
    state,
    prompt: 'select_account',
  });

  res.redirect(authUrl);
});

router.get('/google/callback', async (req: Request, res: Response, next: NextFunction) => {
  const clientUrl = process.env.CLIENT_URL || 'http://localhost:5173';

  let safeRedirect = '/';
  if (typeof req.query.state === 'string') {
    try {
      const decoded = JSON.parse(Buffer.from(req.query.state, 'base64url').toString('utf8')) as {
        redirect?: unknown;
      };
      safeRedirect = getSafeRedirectPath(decoded.redirect);
    } catch {
      safeRedirect = '/';
    }
  }

  const code = req.query.code;
  if (req.query.error || typeof code !== 'string' || !code) {
    res.redirect(`${clientUrl}/login?error=google_auth_failed`);
    return;
  }

  if (!process.env.GOOGLE_CLIENT_ID || !process.env.GOOGLE_CLIENT_SECRET) {
    res.status(500).json({ error: 'Google OAuth is not configured on the server' });
    return;
  }

  try {
    const oauthClient = createGoogleOAuthClient(req);
    const { tokens } = await oauthClient.getToken(code);

    if (!tokens.id_token) {
      res.redirect(`${clientUrl}/login?error=google_auth_failed`);
      return;
    }

    const ticket = await oauthClient.verifyIdToken({
      idToken: tokens.id_token,
      audience: process.env.GOOGLE_CLIENT_ID,
    });

    const payload = ticket.getPayload();
    if (!payload || !payload.email || !payload.email_verified) {
      res.redirect(`${clientUrl}/login?error=google_email_unverified`);
      return;
    }

    const email = payload.email.toLowerCase();
    const name = payload.name || email.split('@')[0];

    const user = await prisma.user.upsert({
      where: { email },
      update: {},
      create: {
        name,
        email,
        passwordHash: null,
        role: 'USER',
      },
      select: SAFE_USER_SELECT,
    });

    if (user.isBlocked) {
      res.redirect(`${clientUrl}/login?error=account_blocked`);
      return;
    }

    const token = signToken({ userId: user.id, role: user.role });
    setAuthCookie(res, token);

    res.redirect(`${clientUrl}${safeRedirect}`);
  } catch (error) {
    next(error);
  }
});

router.post('/google', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const parsed = googleLoginSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten().fieldErrors });
      return;
    }

    const googleClientId = process.env.GOOGLE_CLIENT_ID;
    if (!googleClientId) {
      res.status(500).json({ error: 'Google OAuth is not configured on the server' });
      return;
    }

    // Verify the ID token's signature and audience server-side so clients cannot forge identity claims.
    const ticket = await googleClient.verifyIdToken({
      idToken: parsed.data.idToken,
      audience: googleClientId,
    });

    const payload = ticket.getPayload();
    if (!payload || !payload.email || !payload.email_verified) {
      res.status(401).json({ error: 'Google account email could not be verified' });
      return;
    }

    const email = payload.email.toLowerCase();
    const name = payload.name || email.split('@')[0];

    let user = await prisma.user.findUnique({
      where: { email },
      select: SAFE_USER_SELECT,
    });

    if (!user) {
      user = await prisma.user.create({
        data: {
          name,
          email,
          passwordHash: null,
          role: 'USER',
        },
        select: SAFE_USER_SELECT,
      });
    }

    if (user.isBlocked) {
      res.status(403).json({ error: 'Your account has been blocked' });
      return;
    }

    const token = signToken({ userId: user.id, role: user.role });
    setAuthCookie(res, token);

    res.status(200).json({ user, token });
  } catch (error) {
    // Invalid or expired Google tokens throw from verifyIdToken
    if (error instanceof Error && error.message.toLowerCase().includes('token')) {
      res.status(401).json({ error: 'Invalid or expired Google ID token' });
      return;
    }
    next(error);
  }
});

router.post('/logout', (_req: Request, res: Response) => {
  clearAuthCookie(res);
  res.status(200).json({ message: 'Logged out successfully' });
});

router.get('/me', verifyToken, checkNotBlocked, async (req: Request, res: Response, next: NextFunction) => {
  try {
    const user = await prisma.user.findUnique({
      where: { id: req.user!.userId },
      select: SAFE_USER_SELECT,
    });

    if (!user) {
      res.status(404).json({ error: 'User not found' });
      return;
    }

    res.status(200).json({ user });
  } catch (error) {
    next(error);
  }
});

export default router;
