import { useEffect, useRef, useState } from 'react';
import { getTopology } from '../api/system';

// Hỏi /system/topology theo chu kỳ. Lượt hỏi hỏng thì BỎ số cũ: trang hiện "không hỏi được" kèm giờ thử,
// không hiện số cũ như số mới.
export function useTopology(intervalMs = 5000) {
  const [state, setState] = useState({ data: null, failed: false, forbidden: false, attemptedAt: null });
  const busy = useRef(false);

  useEffect(() => {
    let alive = true;
    const ask = async () => {
      if (busy.current || document.hidden) return;
      busy.current = true;
      try {
        const data = await getTopology();
        if (alive) setState({ data, failed: false, forbidden: false, attemptedAt: new Date() });
      } catch (error) {
        const status = error?.response?.status;
        if (alive) setState({ data: null, failed: true, forbidden: status === 403 || status === 401, attemptedAt: new Date() });
      } finally {
        busy.current = false;
      }
    };
    ask();
    const timer = setInterval(ask, intervalMs);
    const onVisible = () => { if (!document.hidden) ask(); };
    document.addEventListener('visibilitychange', onVisible);
    return () => { alive = false; clearInterval(timer); document.removeEventListener('visibilitychange', onVisible); };
  }, [intervalMs]);

  return state;
}

export const clock = (value) => {
  if (!value) return '—';
  const date = value instanceof Date ? value : new Date(value);
  return Number.isNaN(date.getTime()) ? '—' : date.toLocaleTimeString('vi-VN', { hour12: false });
};

export const dateTime = (value) => {
  if (!value) return '—';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '—';
  return `${date.toLocaleDateString('vi-VN')} ${date.toLocaleTimeString('vi-VN', { hour12: false })}`;
};
