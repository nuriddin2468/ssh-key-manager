import { useEffect, useState } from 'react';
import { secondsLeft } from './model';

/** Seconds left until `until`, ticking every second; `null` without one. */
export function useCountdown(until: string | null): number | null {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!until) return;
    setNow(Date.now());
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [until]);
  return secondsLeft(until, now);
}
