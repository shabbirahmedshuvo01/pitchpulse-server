import { Router, Request, Response, NextFunction } from 'express';
import { Prisma } from '@prisma/client';
import { z } from 'zod';
import { prisma } from '../lib/prisma';
import { checkNotBlocked, verifyRole, verifyToken } from '../middleware/auth';

const router = Router();

const listTurfsQuerySchema = z.object({
  search: z.string().trim().optional(),
  sportType: z.string().trim().optional(),
  city: z.string().trim().optional(),
  sort: z.enum(['price_asc', 'price_desc', 'newest', 'oldest']).optional().default('newest'),
  page: z.coerce.number().int().min(1).optional().default(1),
  limit: z.coerce.number().int().min(1).max(50).optional().default(10),
});

const createTurfSchema = z.object({
  name: z.string().trim().min(2, 'Name must be at least 2 characters').max(120),
  location: z.string().trim().min(2, 'Location is required').max(200),
  sportType: z.string().trim().min(2, 'Sport type is required').max(60),
  pricePerHour: z.number().positive('Price per hour must be positive'),
  description: z.string().trim().min(10, 'Description must be at least 10 characters').max(2000),
  imageUrl: z.string().url('Invalid image URL').optional().nullable(),
  amenities: z.array(z.string().trim().min(1)).optional().default([]),
});

const updateTurfSchema = createTurfSchema.partial().refine(
  (data) => Object.keys(data).length > 0,
  { message: 'At least one field must be provided for update' }
);

const SORT_ORDER_MAP: Record<string, Prisma.TurfOrderByWithRelationInput> = {
  price_asc: { pricePerHour: 'asc' },
  price_desc: { pricePerHour: 'desc' },
  newest: { createdAt: 'desc' },
  oldest: { createdAt: 'asc' },
};

router.get('/', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const parsed = listTurfsQuerySchema.safeParse(req.query);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid query parameters', details: parsed.error.flatten().fieldErrors });
      return;
    }

    const { search, sportType, city, sort, page, limit } = parsed.data;

    const where: Prisma.TurfWhereInput = {};

    if (search) {
      where.OR = [
        { name: { contains: search, mode: 'insensitive' } },
        { location: { contains: search, mode: 'insensitive' } },
        { description: { contains: search, mode: 'insensitive' } },
      ];
    }

    if (sportType) {
      where.sportType = { equals: sportType, mode: 'insensitive' };
    }

    if (city) {
      where.location = { contains: city, mode: 'insensitive' };
    }

    const skip = (page - 1) * limit;

    const [turfs, total] = await Promise.all([
      prisma.turf.findMany({
        where,
        orderBy: SORT_ORDER_MAP[sort],
        skip,
        take: limit,
        include: {
          owner: { select: { id: true, name: true } },
        },
      }),
      prisma.turf.count({ where }),
    ]);

    res.status(200).json({
      data: turfs,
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

// Placed before GET /:id so Express matches "/my" literally instead of treating "my" as a turf id.
router.get(
  '/my',
  verifyToken,
  checkNotBlocked,
  verifyRole('PROVIDER', 'ADMIN'),
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const turfs = await prisma.turf.findMany({
        where: { ownerId: req.user!.userId },
        orderBy: { createdAt: 'desc' },
      });

      res.status(200).json({ turfs });
    } catch (error) {
      next(error);
    }
  }
);

router.get('/:id', async (req: Request, res: Response, next: NextFunction) => {
  try {
    const turfId = req.params.id as string;
    const turf = await prisma.turf.findUnique({
      where: { id: turfId },
      include: {
        owner: { select: { id: true, name: true, email: true } },
      },
    });

    if (!turf) {
      res.status(404).json({ error: 'Turf not found' });
      return;
    }

    res.status(200).json({ turf });
  } catch (error) {
    next(error);
  }
});

router.post(
  '/',
  verifyToken,
  checkNotBlocked,
  verifyRole('PROVIDER', 'ADMIN'),
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const parsed = createTurfSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten().fieldErrors });
        return;
      }

      // Derive ownerId from the verified JWT so users cannot create turfs on behalf of others.
      const turf = await prisma.turf.create({
        data: {
          ...parsed.data,
          ownerId: req.user!.userId,
        },
      });

      res.status(201).json({ turf });
    } catch (error) {
      next(error);
    }
  }
);

router.patch('/:id', verifyToken, checkNotBlocked, async (req: Request, res: Response, next: NextFunction) => {
  try {
    const turfId = req.params.id as string;
    const existing = await prisma.turf.findUnique({ where: { id: turfId } });
    if (!existing) {
      res.status(404).json({ error: 'Turf not found' });
      return;
    }

    if (existing.ownerId !== req.user!.userId && req.user!.role !== 'ADMIN') {
      res.status(403).json({ error: 'Only the turf owner or an admin can update this turf' });
      return;
    }

    const parsed = updateTurfSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten().fieldErrors });
      return;
    }

    const turf = await prisma.turf.update({
      where: { id: turfId },
      data: parsed.data,
    });

    res.status(200).json({ turf });
  } catch (error) {
    next(error);
  }
});

router.delete('/:id', verifyToken, checkNotBlocked, async (req: Request, res: Response, next: NextFunction) => {
  try {
    const turfId = req.params.id as string;
    const existing = await prisma.turf.findUnique({ where: { id: turfId } });
    if (!existing) {
      res.status(404).json({ error: 'Turf not found' });
      return;
    }

    if (existing.ownerId !== req.user!.userId && req.user!.role !== 'ADMIN') {
      res.status(403).json({ error: 'Only the turf owner or an admin can delete this turf' });
      return;
    }

    await prisma.turf.delete({ where: { id: turfId } });
    res.status(200).json({ message: 'Turf deleted successfully' });
  } catch (error) {
    next(error);
  }
});

export default router;
