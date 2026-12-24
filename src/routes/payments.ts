import { Router, Request, Response, NextFunction } from 'express';
import Stripe from 'stripe';
import { z } from 'zod';
import { prisma } from '../lib/prisma';
import { checkNotBlocked, verifyRole, verifyToken } from '../middleware/auth';

const router = Router();

const initPaymentSchema = z.object({
  bookingId: z.string().min(1, 'Booking ID is required'),
});

const verifyPaymentSchema = z.object({
  sessionId: z.string().min(1, 'Stripe session ID is required'),
});

const adminPaymentsQuerySchema = z.object({
  page: z.coerce.number().int().min(1).optional().default(1),
  limit: z.coerce.number().int().min(1).max(100).optional().default(20),
});

function getStripeClient(): Stripe | null {
  const key = process.env.STRIPE_SECRET_KEY;
  if (!key) {
    return null;
  }
  return new Stripe(key);
}

router.post('/init', verifyToken, checkNotBlocked, async (req: Request, res: Response, next: NextFunction) => {
  try {
    const parsed = initPaymentSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten().fieldErrors });
      return;
    }

    const booking = await prisma.booking.findUnique({
      where: { id: parsed.data.bookingId },
      include: {
        turf: { select: { name: true, location: true } },
        payment: true,
      },
    });

    if (!booking) {
      res.status(404).json({ error: 'Booking not found' });
      return;
    }

    if (booking.userId !== req.user!.userId) {
      res.status(403).json({ error: 'You can only pay for your own bookings' });
      return;
    }

    if (booking.status !== 'PENDING') {
      res.status(400).json({ error: `Booking is already ${booking.status}` });
      return;
    }

    const stripe = getStripeClient();
    if (!stripe) {
      res.status(503).json({ error: 'Payment service is not configured on the server' });
      return;
    }
    const clientUrl = process.env.CLIENT_URL || 'http://localhost:5173';

    const session = await stripe.checkout.sessions.create({
      mode: 'payment',
      line_items: [
        {
          price_data: {
            currency: 'usd',
            product_data: {
              name: `${booking.turf.name} (${booking.date} ${booking.timeSlot})`,
              description: booking.turf.location,
            },
            // Stripe expects amounts in the smallest currency unit (cents).
            unit_amount: Math.round(booking.totalAmount * 100),
          },
          quantity: 1,
        },
      ],
      metadata: {
        bookingId: booking.id,
        userId: req.user!.userId,
      },
      success_url: `${clientUrl}/payment/success?session_id={CHECKOUT_SESSION_ID}`,
      cancel_url: `${clientUrl}/payment/cancel?booking_id=${booking.id}`,
    });

    // Upsert so retrying checkout for the same PENDING booking replaces the old pending session ID.
    await prisma.payment.upsert({
      where: { bookingId: booking.id },
      create: {
        bookingId: booking.id,
        transactionId: session.id,
        gateway: 'stripe',
        amount: booking.totalAmount,
        status: 'PENDING',
      },
      update: {
        transactionId: session.id,
        amount: booking.totalAmount,
        status: 'PENDING',
        verifiedAt: null,
      },
    });

    res.status(200).json({
      sessionId: session.id,
      checkoutUrl: session.url,
    });
  } catch (error) {
    next(error);
  }
});

router.post('/verify', verifyToken, checkNotBlocked, async (req: Request, res: Response, next: NextFunction) => {
  try {
    const parsed = verifyPaymentSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Validation failed', details: parsed.error.flatten().fieldErrors });
      return;
    }

    const stripe = getStripeClient();
    if (!stripe) {
      res.status(503).json({ error: 'Payment service is not configured on the server' });
      return;
    }
    // Always verify payment status directly with Stripe's API rather than trusting client redirect params.
    const session = await stripe.checkout.sessions.retrieve(parsed.data.sessionId);

    const paymentRecord = await prisma.payment.findUnique({
      where: { transactionId: session.id },
      include: { booking: true },
    });

    if (!paymentRecord) {
      res.status(404).json({ error: 'Payment record not found for this session' });
      return;
    }

    if (paymentRecord.booking.userId !== req.user!.userId && req.user!.role !== 'ADMIN') {
      res.status(403).json({ error: 'You do not have permission to verify this payment' });
      return;
    }

    if (session.payment_status !== 'paid') {
      await prisma.payment.update({
        where: { id: paymentRecord.id },
        data: { status: 'FAILED' },
      });
      res.status(400).json({ error: 'Payment has not been completed', paymentStatus: session.payment_status });
      return;
    }

    // Update payment and booking atomically so they never drift out of sync.
    const [payment, booking] = await prisma.$transaction([
      prisma.payment.update({
        where: { id: paymentRecord.id },
        data: {
          status: 'PAID',
          verifiedAt: new Date(),
        },
      }),
      prisma.booking.update({
        where: { id: paymentRecord.bookingId },
        data: { status: 'PAID' },
      }),
    ]);

    res.status(200).json({ payment, booking });
  } catch (error) {
    next(error);
  }
});

router.get(
  '/admin/all',
  verifyToken,
  checkNotBlocked,
  verifyRole('ADMIN'),
  async (req: Request, res: Response, next: NextFunction) => {
    try {
      const parsed = adminPaymentsQuerySchema.safeParse(req.query);
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid query parameters', details: parsed.error.flatten().fieldErrors });
        return;
      }

      const { page, limit } = parsed.data;
      const skip = (page - 1) * limit;

      const [payments, total] = await Promise.all([
        prisma.payment.findMany({
          orderBy: { createdAt: 'desc' },
          skip,
          take: limit,
          include: {
            booking: {
              select: {
                id: true,
                date: true,
                timeSlot: true,
                status: true,
                user: { select: { id: true, name: true, email: true } },
                turf: { select: { id: true, name: true } },
              },
            },
          },
        }),
        prisma.payment.count(),
      ]);

      res.status(200).json({
        data: payments,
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
  }
);

export default router;
