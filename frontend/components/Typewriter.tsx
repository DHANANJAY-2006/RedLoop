"use client";

import { useEffect, useRef, useState } from "react";

export function Typewriter({
  lines,
  onComplete,
  speedMs = 22,
  pauseMs = 320,
  startDelayMs = 200,
}: {
  lines: string[];
  onComplete?: () => void;
  speedMs?: number;
  pauseMs?: number;
  startDelayMs?: number;
}) {
  const [shown, setShown] = useState<string[]>([""]);
  const [done, setDone] = useState(false);
  const cancelledRef = useRef(false);
  const onCompleteRef = useRef(onComplete);
  useEffect(() => {
    onCompleteRef.current = onComplete;
  }, [onComplete]);

  useEffect(() => {
    cancelledRef.current = false;
    let lineIdx = 0;
    let charIdx = 0;

    const tick = () => {
      if (cancelledRef.current) return;

      if (lineIdx >= lines.length) {
        setDone(true);
        onCompleteRef.current?.();
        return;
      }

      const line = lines[lineIdx];
      if (charIdx <= line.length) {
        setShown((prev) => {
          const next = [...prev];
          next[lineIdx] = line.slice(0, charIdx);
          return next;
        });
        charIdx++;
        window.setTimeout(tick, speedMs);
      } else {
        lineIdx++;
        charIdx = 0;
        if (lineIdx < lines.length) {
          setShown((prev) => [...prev, ""]);
        }
        window.setTimeout(tick, pauseMs);
      }
    };

    const startTimer = window.setTimeout(tick, startDelayMs);

    return () => {
      cancelledRef.current = true;
      window.clearTimeout(startTimer);
    };
  }, [lines, speedMs, pauseMs, startDelayMs]);

  const skip = () => {
    if (done) return;
    cancelledRef.current = true;
    setShown(lines);
    setDone(true);
    onCompleteRef.current?.();
  };

  return (
    <div onClick={skip} className="cursor-default select-none">
      <div className="space-y-2">
        {shown.map((text, i) => (
          <p
            key={i}
            className="text-sm md:text-base text-zinc-200 leading-relaxed"
          >
            {text}
            {i === shown.length - 1 && !done && (
              <span className="inline-block w-[7px] h-[1.05em] bg-red-500 align-text-bottom ml-0.5 animate-pulse" />
            )}
          </p>
        ))}
      </div>
      {!done && (
        <p className="mt-4 text-[10px] uppercase tracking-widest text-zinc-700">
          (click to skip)
        </p>
      )}
    </div>
  );
}
