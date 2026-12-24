import { Router, Request, Response, NextFunction } from 'express';
import { z } from 'zod';
import { prisma } from '../lib/prisma';
import { checkNotBlocked, verifyRole, verifyToken } from '../middleware/auth';

const router = Router();

// Protect every route in this router so only active ADMIN users can access them.
router.use(verifyToken, checkNotBlocked, verifyRole('ADMIN'));

const listUsersQuerySchema = z.object({
  page: z.coerce.number().int().min(1).optional().default(1),
  limit: z.coerce.number().int().min(1).max(100).optional().default(20),
});

const updateRoleSchema = z.object({
  role: z.enum(['USER', 'PROVIDER', 'ADMIN']),
});

const updateBlockSchema = z.object({
  isBlocked: z.boolean(),
});

const SAFE_USER_SELECT = {
  id: true,
  name: true,
  email: true,
  role: true,
  isBlocked: true,
  createdAt: true,
} as const;

router.get('/users', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const parsed = listUsersQuerySchema.safeParse(req.query);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid query parameters', details: parsed.error.flatten().fieldErrors });
      return;
    }

    const { page, limit } = parsed.data;
    const skip = (page - 1) * limit;

    const [users, total] = await Promise.all([
      prisma.user.findMany({
        orderBy: { createdAt: 'desc' },
        skip,
        take: limit,
        select: SAFE_USER_SELECT,
      }),
      prisma.user.count(),
    ]);

    res.status(200).json({
      data: users,
      pagination: {
        page,
        limit,
        total,
        totalPages: Math.ceil(total / limit),
      },
    });
  } catch (error) {
    next(error);
  }
});

router.patch('/users/:id/role', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const parsed = updateRoleSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten().fieldErrors });
      return;
    }

    const targetUserId = req.params.id as string;

    // Prevent an admin from accidentally locking themselves out of admin routes.
    if (targetUserId === req.user!.userId && parsed.data.role !== 'ADMIN') {
      res.status(400).json({ error: 'You cannot demote your own admin account' });
      return;
    }

    const existing = await prisma.user.findUnique({ where: { id: targetUserId } });
    if (!existing) {
      res.status(404).json({ error: 'User not found' });
      return;
    }

    const user = await prisma.user.update({
      where: { id: targetUserId },
      data: { role: parsed.data.role },
      select: SAFE_USER_SELECT,
    });

    res.status(200).json({ user });
  } catch (error) {
    next(error);
  }
});

router.patch('/users/:id/block', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const parsed = updateBlockSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten().fieldErrors });
      return;
    }

    const targetUserId = req.params.id as string;

    if (targetUserId === req.user!.userId && parsed.data.isBlocked) {
      res.status(400).json({ error: 'You cannot block your own account' });
      return;
    }

    const existing = await prisma.user.findUnique({ where: { id: targetUserId } });
    if (!existing) {
      res.status(404).json({ error: 'User not found' });
      return;
    }

    const user = await prisma.user.update({
      where: { id: targetUserId },
      data: { isBlocked: parsed.data.isBlocked },
      select: SAFE_USER_SELECT,
    });

    res.status(200).json({ user });
  } catch (error) {
    next(error);
  }
});

router.get('/stats', async (_req: Request, res: Response, next: NextFunction) => {
  try {
    const [
      totalUsers,
      totalProviders,
      blockedUsers,
      totalTurfs,
      totalBookings,
      pendingBookings,
      paidBookings,
      completedBookings,
      cancelledBookings,
      revenueAgg,
    ] = await Promise.all([
      prisma.user.count(),
      prisma.user.count({ where: { role: 'PROVIDER' } }),
      prisma.user.count({ where: { isBlocked: true } }),
      prisma.turf.count(),
      prisma.booking.count(),
      prisma.booking.count({ where: { status: 'PENDING' } }),
      prisma.booking.count({ where: { status: 'PAID' } }),
      prisma.booking.count({ where: { status: 'COMPLETED' } }),
      prisma.booking.count({ where: { status: 'CANCELLED' } }),
      prisma.payment.aggregate({
        where: { status: 'PAID' },
        _sum: { amount: true },
      }),
    ]);

    res.status(200).json({
      stats: {
        users: {
          total: totalUsers,
          providers: totalProviders,
          blocked: blockedUsers,
        },
        turfs: {
          total: totalTurfs,
        },
        bookings: {
          total: totalBookings,
          pending: pendingBookings,
          paid: paidBookings,
          completed: completedBookings,
          cancelled: cancelledBookings,
        },
        revenue: {
          totalPaid: revenueAgg._sum.amount ?? 0,
        },
      },
    });
  } catch (error) {
    next(error);
  }
});

export default router;
