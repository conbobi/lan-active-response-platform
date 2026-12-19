// Dynamic Chart.js token reader so charts adapt cleanly to Light and Dark modes.

function readCssVar(styles, name, fallback) {
  const val = styles.getPropertyValue(name)?.trim();
  return val || fallback;
}

export function getChartThemeTokens() {
  if (typeof window === 'undefined' || typeof document === 'undefined') {
    return {
      isLight: false,
      textPrimary: '#f8fafc',
      textSecondary: '#cbd5e1',
      textMuted: '#94a3b8',
      grid: 'rgba(148, 163, 184, 0.14)',
      surface: '#162032',
      tooltipBg: '#0f172a',
      tooltipBorder: '#334155',
      tooltipTitle: '#f8fafc',
      tooltipBody: '#cbd5e1',
      primary: '#38bdf8',
      success: '#10b981',
      warning: '#f59e0b',
      danger: '#ef4444',
      ai: '#a855f7',
      neutral: '#94a3b8',
    };
  }
  const root = document.documentElement;
  const isLight = root.getAttribute('data-theme') === 'light';
  const styles = getComputedStyle(root);
  return {
    isLight,
    textPrimary: readCssVar(styles, '--text-primary', isLight ? '#1E1B4B' : '#f8fafc'),
    textSecondary: readCssVar(styles, '--text-secondary', isLight ? '#434A70' : '#cbd5e1'),
    textMuted: readCssVar(styles, '--text-muted', isLight ? '#5B648E' : '#94a3b8'),
    grid: readCssVar(styles, '--chart-grid', isLight ? '#DCE5F9' : 'rgba(148, 163, 184, 0.14)'),
    surface: readCssVar(styles, '--bg-surface', isLight ? '#FFFFFF' : '#162032'),
    tooltipBg: readCssVar(styles, '--chart-tooltip-bg', isLight ? '#4F46E5' : '#0f172a'),
    tooltipBorder: readCssVar(styles, '--chart-tooltip-border', isLight ? '#4338CA' : '#334155'),
    tooltipTitle: readCssVar(styles, '--chart-tooltip-title', isLight ? '#FFFFFF' : '#F8FAFC'),
    tooltipBody: readCssVar(styles, '--chart-tooltip-body', isLight ? '#EEF2FF' : '#CBD5E1'),
    primary: readCssVar(styles, '--chart-primary', isLight ? '#6D28D9' : '#38bdf8'),
    secondary: readCssVar(styles, '--chart-secondary', isLight ? '#0284C7' : '#60a5fa'),
    success: readCssVar(styles, '--chart-success', isLight ? '#047857' : '#10b981'),
    warning: readCssVar(styles, '--chart-warning', isLight ? '#EA580C' : '#f59e0b'),
    danger: readCssVar(styles, '--chart-danger', isLight ? '#E11D48' : '#ef4444'),
    ai: readCssVar(styles, '--chart-ai', isLight ? '#7C3AED' : '#a855f7'),
    neutral: readCssVar(styles, '--chart-neutral', isLight ? '#5B648E' : '#94a3b8'),
  };
}

export function buildChartTooltipOptions(tokens) {
  return {
    backgroundColor: tokens.tooltipBg,
    borderColor: tokens.tooltipBorder,
    borderWidth: 1,
    titleColor: tokens.tooltipTitle,
    bodyColor: tokens.tooltipBody,
    padding: 10,
    cornerRadius: 8,
  };
}

