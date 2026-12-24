import { Router, Request, Response, NextFunction } from 'express';
import { BookingStatus, Prisma } from '@prisma/client';
import { z } from 'zod';
import { prisma } from '../lib/prisma';
import { checkNotBlocked, verifyRole, verifyToken } from '../middleware/auth';

const router = Router();

const createBookingSchema = z.object({
  turfId: z.string().min(1, 'Turf ID is required'),
  date: z.string().regex(/^\d{4}-\d{2}-\d{2}$/, 'Date must be in YYYY-MM-DD format'),
  timeSlot: z.string().trim().min(3, 'Time slot is required').max(40),
});

const updateBookingStatusSchema = z.object({
  status: z.enum(['PENDING', 'PAID', 'APPROVED', 'COMPLETED', 'CANCELLED']),
});

class HttpError extends Error {
  constructor(
    public statusCode: number,
    message: string
  ) {
    super(message);
  }
}

router.post('/', verifyToken, checkNotBlocked, async (req: Request, res: Response, next: NextFunction) => {
  try {
    const parsed = createBookingSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten().fieldErrors });
      return;
    }

    const { turfId, date, timeSlot } = parsed.data;
    const userId = req.user!.userId;

    // Run inside a transaction alongside the DB unique constraint [turfId, date, timeSlot]
    // so concurrent requests cannot double-book the same slot.
    const booking = await prisma.$transaction(async (tx) => {
      const turf = await tx.turf.findUnique({
        where: { id: turfId },
        select: { id: true, pricePerHour: true },
      });

      if (!turf) {
        throw new HttpError(404, 'Turf not found');
      }

      const existing = await tx.booking.findUnique({
        where: { turfId_date_timeSlot: { turfId, date, timeSlot } },
      });

      if (existing) {
        if (existing.status !== 'CANCELLED') {
          throw new HttpError(409, 'This time slot is already booked');
        }
        // Free up a previously cancelled slot so another user can book it.
        await tx.booking.delete({ where: { id: existing.id } });
      }

      return tx.booking.create({
        data: {
          userId,
          turfId,
          date,
          timeSlot,
          // Always compute totalAmount server-side from the turf's price rather than trusting client input.
          totalAmount: turf.pricePerHour,
          status: 'PENDING',
        },
        include: {
          turf: { select: { id: true, name: true, location: true, sportType: true } },
        },
      });
    });

    res.status(201).json({ booking });
  } catch (error) {
    if (error instanceof HttpError) {
      res.status(error.statusCode).json({ error: error.message });
      return;
    }
    // Catch race-condition unique constraint violations (P2002) at the database level.
    if (error instanceof Prisma.PrismaClientKnownRequestError && error.code === 'P2002') {
      res.status(409).json({ error: 'This time slot is already booked' });
      return;
    }
    next(error);
  }
});

router.get('/my', verifyToken, checkNotBlocked, async (req: Request, res: Response, next: NextFunction) => {
  try {
    const bookings = await prisma.booking.findMany({
      where: { userId: req.user!.userId },
      orderBy: { createdAt: 'desc' },
      include: {
        turf: { select: { id: true, name: true, location: true, sportType: true, imageUrl: true } },
        payment: { select: { id: true, status: true, gateway: true, amount: true, verifiedAt: true } },
      },
    });

    res.status(200).json({ bookings });
  } catch (error) {
    next(error);
  }
});

router.get(
  '/owner',
  verifyToken,
  checkNotBlocked,
  verifyRole('PROVIDER', 'ADMIN'),
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const bookings = await prisma.booking.findMany({
        where: { turf: { ownerId: req.user!.userId } },
        orderBy: { createdAt: 'desc' },
        include: {
          user: { select: { id: true, name: true, email: true } },
          turf: { select: { id: true, name: true, location: true, sportType: true } },
          payment: { select: { id: true, status: true, gateway: true, amount: true, verifiedAt: true } },
        },
      });

      res.status(200).json({ bookings });
    } catch (error) {
      next(error);
    }
  }
);

router.patch('/:id/status', verifyToken, checkNotBlocked, async (req: Request, res: Response, next: NextFunction) => {
  try {
    const parsed = updateBookingStatusSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten().fieldErrors });
      return;
    }

    const bookingId = req.params.id as string;
    const nextStatus: BookingStatus = parsed.data.status;

    const booking = await prisma.booking.findUnique({
      where: { id: bookingId },
      include: { turf: { select: { ownerId: true } } },
    });

    if (!booking) {
      res.status(404).json({ error: 'Booking not found' });
      return;
    }

    const { userId, role } = req.user!;
    const isBookingOwner = booking.userId === userId;
    const isTurfOwner = booking.turf.ownerId === userId;
    const isAdmin = role === 'ADMIN';

    if (!isBookingOwner && !isTurfOwner && !isAdmin) {
      res.status(403).json({ error: 'You do not have permission to modify this booking' });
      return;
    }

    if (booking.status === nextStatus) {
      res.status(200).json({ booking });
      return;
    }

    // Enforce role-specific state transitions; PAID must normally come from server-side payment verification.
    if (!isAdmin) {
      if (nextStatus === 'PAID') {
        res.status(403).json({ error: 'Bookings can only be marked PAID via payment verification' });
        return;
      }

      if (isBookingOwner && !isTurfOwner) {
        const canCancel = nextStatus === 'CANCELLED' && (booking.status === 'PENDING' || booking.status === 'PAID');
        if (!canCancel) {
          res.status(403).json({ error: 'Users can only cancel their own PENDING or PAID bookings' });
          return;
        }
      } else if (isTurfOwner) {
        const allowedProviderTransitions: Record<BookingStatus, BookingStatus[]> = {
          PENDING: ['CANCELLED'],
          PAID: ['APPROVED', 'CANCELLED'],
          APPROVED: ['COMPLETED', 'CANCELLED'],
          COMPLETED: [],
          CANCELLED: [],
        };

        if (!allowedProviderTransitions[booking.status].includes(nextStatus)) {
          res.status(400).json({
            error: `Cannot transition booking from ${booking.status} to ${nextStatus}`,
          });
          return;
        }
      }
    }

    const updated = await prisma.booking.update({
      where: { id: bookingId },
      data: { status: nextStatus },
    });

    res.status(200).json({ booking: updated });
  } catch (error) {
    next(error);
  }
});

export default router;
