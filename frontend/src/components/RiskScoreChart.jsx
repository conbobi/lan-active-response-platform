// src/components/RiskScoreChart.jsx
import React, { useMemo } from 'react';
import {
  LineChart,
  Line,
  XAxis,
  YAxis,
  Tooltip,
  Legend,
  ResponsiveContainer,
  CartesianGrid
} from 'recharts';
import { useTheme } from '../hooks/useTheme';
import { getChartThemeTokens } from '../utils/chartTheme';

export function RiskScoreChart({ data }) {
  const { resolvedTheme } = useTheme();
  const tokens = useMemo(() => getChartThemeTokens(), [resolvedTheme]);
  const chartData = (data || [])
    .slice()
    .reverse()
    .map((r) => ({
      time: new Date(r.timestamp).toLocaleTimeString('vi-VN', {
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
      }),
      raw: Number(Number(r.score).toFixed(2)),
      smoothed: Number(Number(r.smoothed_score ?? r.score).toFixed(2)),
    }));

  return (
    <div style={{ width: '100%', height: 320, marginTop: '16px' }}>
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={chartData} margin={{ top: 10, right: 30, left: 0, bottom: 0 }}>
          <CartesianGrid strokeDasharray="3 3" stroke={tokens.grid} />
          <XAxis dataKey="time" stroke={tokens.textMuted} fontSize={11} />
          <YAxis domain={[0, 100]} stroke={tokens.textMuted} fontSize={11} />
          <Tooltip
            contentStyle={{
              backgroundColor: tokens.tooltipBg,
              borderColor: tokens.tooltipBorder,
              color: tokens.tooltipTitle,
              borderRadius: '6px',
              fontSize: '12px'
            }}
          />
          <Legend wrapperStyle={{ paddingTop: '10px', color: tokens.textSecondary }} />
          <Line
            type="monotone"
            dataKey="raw"
            stroke={tokens.primary}
            name="Raw Score"
            dot={false}
            strokeWidth={1.5}
          />
          <Line
            type="monotone"
            dataKey="smoothed"
            stroke={tokens.success}
            name="Smoothed (EMA)"
            strokeWidth={2.5}
            dot={false}
          />
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}

export default RiskScoreChart;
