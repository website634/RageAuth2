"use client";

export default function ComingSoonHero() {
  return <div className="flex h-full w-full items-center justify-center bg-gradient-to-b from-primary-color/0 via-primary-color/10 to-primary-color/80 p-6">
      <div className="max-w-2xl">
        <div className="flex flex-col items-center justify-center text-center">
          <h1 className="mb-6 text-5xl font-bold md:text-7xl">Coming Soon</h1>
          <p className="mb-8 text-lg opacity-80 delay-100 md:text-xl">
            We are working hard to bring you something amazing. Stay tuned!
          </p>
        </div>
      </div>
    </div>;
}