import 'dotenv/config';
import { PrismaClient, Role } from '@prisma/client';
import bcrypt from 'bcryptjs';

const prisma = new PrismaClient();

async function main() {
  const passwordHash = await bcrypt.hash('Password123!', 12);

  const users: Array<{
    name: string;
    email: string;
    role: Role;
  }> = [
    {
      name: 'PitchPulse Admin',
      email: 'admin@pitchpulse.com',
      role: 'ADMIN',
    },
    {
      name: 'Turf Owner',
      email: 'owner@pitchpulse.com',
      role: 'PROVIDER',
    },
    {
      name: 'Alex Player',
      email: 'player@pitchpulse.com',
      role: 'USER',
    },
  ];

  for (const u of users) {
    await prisma.user.upsert({
      where: { email: u.email },
      update: {
        name: u.name,
        passwordHash,
        role: u.role,
        isBlocked: false,
      },
      create: {
        name: u.name,
        email: u.email,
        passwordHash,
        role: u.role,
      },
    });
  }

  const provider = await prisma.user.findUniqueOrThrow({
    where: { email: 'owner@pitchpulse.com' },
  });

  const sampleTurfs = [
    {
      id: 'turf-seed-1',
      name: 'Metro 5v5 Arena',
      location: 'Downtown, Dhaka',
      sportType: 'Football',
      pricePerHour: 45,
      description: 'FIFA-grade artificial turf with LED floodlights and covered dugouts for evening 5-a-side matches.',
      imageUrl: 'https://images.unsplash.com/photo-1529900748604-07564a03e7a6?auto=format&fit=crop&w=1200&q=80',
      amenities: ['Floodlights', 'Changing Rooms', 'Drinking Water', 'Parking'],
    },
    {
      id: 'turf-seed-2',
      name: 'Skyline Cricket Box',
      location: 'Banani, Dhaka',
      sportType: 'Cricket',
      pricePerHour: 55,
      description: 'High-netted rooftop indoor cricket pitch with shock-absorbent matting and bowling machine rental.',
      imageUrl: 'https://images.unsplash.com/photo-1531415074968-036ba1b575da?auto=format&fit=crop&w=1200&q=80',
      amenities: ['Netting', 'Floodlights', 'Equipment Rental', 'Cafe'],
    },
    {
      id: 'turf-seed-3',
      name: 'Emerald Padel Club',
      location: 'Gulshan, Dhaka',
      sportType: 'Padel',
      pricePerHour: 60,
      description: 'Panoramic glass-walled padel courts with pro-surface turf, racket rentals, and lounge seating.',
      imageUrl: 'https://images.unsplash.com/photo-1554068865-24cecd4e34b8?auto=format&fit=crop&w=1200&q=80',
      amenities: ['Racket Rental', 'Lockers', 'Showers', 'Pro Shop'],
    },
    {
      id: 'turf-seed-4',
      name: 'Summit 7v7 Pitch',
      location: 'Uttara, Dhaka',
      sportType: 'Football',
      pricePerHour: 70,
      description: 'Spacious 7-a-side outdoor turf with drainage system, spectator bleachers, and scoreboard.',
      imageUrl: 'https://images.unsplash.com/photo-1575361204480-aadea25e6e68?auto=format&fit=crop&w=1200&q=80',
      amenities: ['Floodlights', 'Bleachers', 'First Aid', 'Parking'],
    },
  ];

  for (const turf of sampleTurfs) {
    await prisma.turf.upsert({
      where: { id: turf.id },
      update: {
        name: turf.name,
        location: turf.location,
        sportType: turf.sportType,
        pricePerHour: turf.pricePerHour,
        description: turf.description,
        imageUrl: turf.imageUrl,
        amenities: turf.amenities,
        ownerId: provider.id,
      },
      create: {
        ...turf,
        ownerId: provider.id,
      },
    });
  }

  console.log('Seeded 3 users (ADMIN, PROVIDER, USER) and 4 sample turfs.');
}

main()
  .catch((error) => {
    console.error('Seed failed:', error);
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
