"use client";

import { ReactNode, useEffect, useRef, useState } from "react";

export function RevealSection({
  title,
  children,
  delay = 0,
}: {
  title: string;
  children: ReactNode;
  delay?: number;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [revealed, setRevealed] = useState(false);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const observer = new IntersectionObserver(
      ([entry]) => {
        if (entry.isIntersecting) {
          window.setTimeout(() => setRevealed(true), delay);
          observer.disconnect();
        }
      },
      { threshold: 0.18, rootMargin: "0px 0px -40px 0px" },
    );
    observer.observe(el);
    return () => observer.disconnect();
  }, [delay]);

  return (
    <section
      ref={ref}
      className={[
        "border-b border-zinc-900 py-6 transition-all duration-700 ease-out will-change-[opacity,transform]",
        revealed ? "opacity-100 translate-y-0" : "opacity-0 translate-y-4",
      ].join(" ")}
    >
      <div className="flex items-center gap-3 mb-4">
        <span className="h-px flex-1 bg-zinc-900" aria-hidden />
        <h2 className="text-xs uppercase tracking-[0.18em] font-semibold text-zinc-400">
          {title}
        </h2>
        <span className="h-px flex-1 bg-zinc-900" aria-hidden />
      </div>
      <div className="text-sm text-zinc-300 leading-relaxed">{children}</div>
    </section>
  );
}
