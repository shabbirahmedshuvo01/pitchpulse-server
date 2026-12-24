import { Request, Response, NextFunction } from 'express';
import jwt from 'jsonwebtoken';
import { Role } from '@prisma/client';
import { prisma } from '../lib/prisma';
import { AUTH_COOKIE_NAME, getJwtSecret, JwtPayload } from '../lib/jwt';

// Augment Express's Request type so downstream handlers have typed access to req.user.
declare global {
  namespace Express {
    interface Request {
      user?: JwtPayload;
    }
  }
}

/**
 * Extracts and verifies the JWT from the Authorization: Bearer header first
 * (supporting cross-site/Incognito clients), falling back to the HttpOnly cookie.
 */
export function verifyToken(req: Request, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization;
  const bearerToken = authHeader?.startsWith('Bearer ') ? authHeader.slice(7).trim() : undefined;
  const cookieToken = req.cookies?.[AUTH_COOKIE_NAME] as string | undefined;

  const token = bearerToken || cookieToken;

  if (!token) {
    res.status(401).json({ error: 'Authentication required' });
    return;
  }

  try {
    const decoded = jwt.verify(token, getJwtSecret()) as JwtPayload;
    req.user = { userId: decoded.userId, role: decoded.role };
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired token' });
  }
}

/**
 * Queries the database to confirm the user still exists and is not blocked.
 * Why: JWTs are stateless and remain valid until expiry; checking the DB ensures
 * an admin blocking a user takes effect immediately instead of waiting for token expiration.
 */
export async function checkNotBlocked(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  if (!req.user) {
    res.status(401).json({ error: 'Authentication required' });
    return;
  }

  try {
    const user = await prisma.user.findUnique({
      where: { id: req.user.userId },
      select: { id: true, isBlocked: true, role: true },
    });

    if (!user) {
      res.status(401).json({ error: 'User account no longer exists' });
      return;
    }

    if (user.isBlocked) {
      res.status(403).json({ error: 'Your account has been blocked' });
      return;
    }

    // Keep req.user.role in sync with the database in case an admin updated it.
    req.user.role = user.role;
    next();
  } catch (error) {
    next(error);
  }
}

/**
 * Restricts route access to users holding one of the specified roles.
 */
export function verifyRole(...allowedRoles: Role[]) {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (!req.user) {
      res.status(401).json({ error: 'Authentication required' });
      return;
    }

    if (!allowedRoles.includes(req.user.role)) {
      res.status(403).json({ error: 'Insufficient permissions' });
      return;
    }

    next();
  };
}
