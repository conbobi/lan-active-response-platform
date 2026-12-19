import React from 'react';
import { FiCheckCircle, FiAlertTriangle, FiXCircle, FiSliders } from 'react-icons/fi';

export default function ValidationResultPanel({ result }) {
  if (!result) {
    return (
      <div style={{
        borderRadius: '0.75rem',
        border: '1px solid var(--border-primary, #334155)',
        background: 'var(--bg-secondary, #162032)',
        padding: '1.5rem',
        textAlign: 'center',
        color: 'var(--text-secondary, #cbd5e1)',
        fontSize: '0.8125rem'
      }}>
        No validation results available. Run validation using Agent B.
      </div>
    );
  }

  const {
    passed,
    verdict,
    reason,
    fpr = 0,
    precision = 0,
    recall = 0,
    f1 = 0,
    confusion = { tp: 0, fp: 0, fn: 0, tn: 0 },
    thresholds = { fpr: 0.05, precision: 0.95 },
    llm_explanation,
    fp_samples = [],
    fn_samples = []
  } = result;

  const isPassed = passed || verdict === 'PASSED';
  const dataset = result.dataset;

  const datasetSummary = dataset && (
    <div>
      {dataset.datasets?.map(d => d.name).join(', ')} · {dataset.attack} attack / {dataset.benign} benign
      {Object.entries(dataset.by_source || {}).map(([source, counts]) => (
        <span key={source}> · {source} ({counts.attack + counts.benign})</span>
      ))}
    </div>
  );

  // No statistics to show: never render missing metrics as 0%.
  if (!result.confusion || fpr == null || verdict === 'INCONCLUSIVE' || verdict === 'UNSUPPORTED_BY_ENGINE') {
    const title = verdict === 'UNSUPPORTED_BY_ENGINE' ? 'Detection Engine không hỗ trợ rule này'
      : verdict === 'INCONCLUSIVE' ? 'Chưa đủ dữ liệu kiểm định' : 'Kiểm định không thành công';
    return (
      <div role="status" style={{ padding: '1rem 1.25rem', borderRadius: '0.75rem', border: '1px solid var(--sev-medium-border)',
                                  background: 'var(--sev-medium-bg)', color: 'var(--sev-medium-fg)' }}>
        <strong>{title}</strong>
        {reason && <div style={{ marginTop: '0.35rem', color: 'var(--text-primary)' }}>{reason}</div>}
        {datasetSummary}
      </div>
    );
  }

  // Helper colors
  const fprClass = fpr < 0.05 ? 'good' : fpr <= 0.10 ? 'warn' : 'bad';
  const fprColor = fpr < 0.05 ? 'var(--sev-success-fg)' : fpr <= 0.10 ? 'var(--sev-medium-fg)' : 'var(--sev-critical-fg)';

  const precisionClass = precision == null ? 'bad' : precision >= 0.95 ? 'good' : precision >= 0.85 ? 'warn' : 'bad';
  const precisionColor = precision == null ? 'var(--sev-critical-fg)' : precision >= 0.95 ? 'var(--sev-success-fg)' : precision >= 0.85 ? 'var(--sev-medium-fg)' : 'var(--sev-critical-fg)';

  return (
    <div className="val-panel-root" style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem', width: '100%' }}>
      {/* 1. Verdict Banner */}
      <div
        className={`val-verdict-banner ${isPassed ? 'passed' : 'failed'}`}
        style={{
          display: 'flex',
          alignItems: 'flex-start',
          gap: '0.875rem',
          padding: '1rem 1.25rem',
          borderRadius: '0.75rem',
          border: '1px solid',
          borderColor: isPassed ? 'var(--sev-success-border)' : 'var(--sev-critical-border)',
          background: isPassed ? 'var(--sev-success-bg)' : 'var(--sev-critical-bg)',
          color: isPassed ? 'var(--sev-success-fg)' : 'var(--sev-critical-fg)'
        }}
      >
        <div style={{ marginTop: '0.125rem' }}>
          {isPassed ? (
            <FiCheckCircle size={22} color="var(--sev-success-fg)" />
          ) : (
            <FiXCircle size={22} color="var(--sev-critical-fg)" />
          )}
        </div>
        <div style={{ flex: 1, minWidth: 0 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.625rem', flexWrap: 'wrap' }}>
            <span style={{ fontWeight: 800, fontSize: '0.875rem', letterSpacing: '0.025em' }}>
              AGENT B VERDICT: {verdict || (isPassed ? 'PASSED' : 'FAILED')}
            </span>
            <span
              style={{
                fontSize: '0.6875rem',
                fontFamily: 'ui-monospace, monospace',
                padding: '0.15rem 0.5rem',
                borderRadius: '9999px',
                fontWeight: 600,
                background: isPassed ? 'var(--sev-success-bg)' : 'var(--sev-critical-bg)',
                border: `1px solid ${isPassed ? 'var(--sev-success-border)' : 'var(--sev-critical-border)'}`,
                color: isPassed ? 'var(--sev-success-fg)' : 'var(--sev-critical-fg)'
              }}
            >
              FPR Target &le; {(thresholds.fpr * 100).toFixed(1)}% | Precision &ge;{' '}
              {(thresholds.precision * 100).toFixed(1)}%
            </span>
          </div>
          <p style={{ margin: '0.375rem 0 0 0', fontSize: '0.75rem', color: 'var(--text-primary)', lineHeight: 1.5 }}>
            {reason}
          </p>
        </div>
      </div>

      {datasetSummary}
      {/* 2. Key Metrics Grid */}
      <div
        className="val-kpi-grid"
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(130px, 1fr))',
          gap: '0.75rem'
        }}
      >
        {/* FPR */}
        <div
          className={`val-kpi-card ${fprClass}`}
          style={{
            background: 'var(--bg-surface)',
            border: '1px solid',
            borderColor: fprColor,
            borderRadius: '0.625rem',
            padding: '0.875rem',
            display: 'flex',
            flexDirection: 'column',
            gap: '0.25rem'
          }}
        >
          <div style={{ fontSize: '0.6875rem', fontWeight: 600, textTransform: 'uppercase', color: 'var(--text-muted)' }}>
            FPR (False Positive)
          </div>
          <div style={{ fontSize: '1.5rem', fontWeight: 800, fontFamily: 'monospace', color: fprColor }}>
            {(fpr * 100).toFixed(2)}%
          </div>
          <div style={{ fontSize: '0.6875rem', color: 'var(--text-muted)' }}>
            Threshold: &le; {(thresholds.fpr * 100).toFixed(1)}%
          </div>
        </div>

        {/* Precision */}
        <div
          className={`val-kpi-card ${precisionClass}`}
          style={{
            background: 'var(--bg-surface)',
            border: '1px solid',
            borderColor: precisionColor,
            borderRadius: '0.625rem',
            padding: '0.875rem',
            display: 'flex',
            flexDirection: 'column',
            gap: '0.25rem'
          }}
        >
          <div style={{ fontSize: '0.6875rem', fontWeight: 600, textTransform: 'uppercase', color: 'var(--text-muted)' }}>
            Precision
          </div>
          <div style={{ fontSize: '1.5rem', fontWeight: 800, fontFamily: 'monospace', color: precisionColor }}>
            {precision == null ? 'Không xác định' : `${(precision * 100).toFixed(2)}%`}
          </div>
          <div style={{ fontSize: '0.6875rem', color: 'var(--text-muted)' }}>
            Threshold: &ge; {(thresholds.precision * 100).toFixed(1)}%
          </div>
        </div>

        {/* Recall */}
        <div
          className="val-kpi-card"
          style={{
            background: 'var(--bg-surface)',
            border: '1px solid var(--border-strong)',
            borderRadius: '0.625rem',
            padding: '0.875rem',
            display: 'flex',
            flexDirection: 'column',
            gap: '0.25rem'
          }}
        >
          <div style={{ fontSize: '0.6875rem', fontWeight: 600, textTransform: 'uppercase', color: 'var(--text-muted)' }}>
            Recall (Sensitivity)
          </div>
          <div style={{ fontSize: '1.5rem', fontWeight: 800, fontFamily: 'monospace', color: 'var(--sev-info-fg)' }}>
            {recall == null ? 'Không xác định' : `${(recall * 100).toFixed(2)}%`}
          </div>
          <div style={{ fontSize: '0.6875rem', color: 'var(--text-muted)' }}>
            Malicious attack hit rate
          </div>
        </div>

        {/* F1 Score */}
        <div
          className="val-kpi-card"
          style={{
            background: 'var(--bg-surface)',
            border: '1px solid var(--border-strong)',
            borderRadius: '0.625rem',
            padding: '0.875rem',
            display: 'flex',
            flexDirection: 'column',
            gap: '0.25rem'
          }}
        >
          <div style={{ fontSize: '0.6875rem', fontWeight: 600, textTransform: 'uppercase', color: 'var(--text-muted)' }}>
            F1 Score
          </div>
          <div style={{ fontSize: '1.5rem', fontWeight: 800, fontFamily: 'monospace', color: 'var(--sev-ai-fg)' }}>
            {f1 == null ? 'Không xác định' : `${(f1 * 100).toFixed(2)}%`}
          </div>
          <div style={{ fontSize: '0.6875rem', color: 'var(--text-muted)' }}>
            Harmonic balance
          </div>
        </div>
      </div>

      {/* 3. Confusion Matrix 2x2 */}
      <div
        className="val-table-container"
        style={{
          background: 'var(--bg-surface)',
          border: '1px solid var(--border-strong)',
          borderRadius: '0.625rem',
          padding: '1rem',
          overflowX: 'auto'
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.75rem', fontWeight: 700, textTransform: 'uppercase', color: 'var(--text-secondary)', marginBottom: '0.75rem' }}>
          <FiSliders size={14} color="var(--sev-ai-fg)" />
          Statistical Confusion Matrix (Historical Benchmark Logs)
        </div>

        <table
          className="val-table"
          style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.75rem', textAlign: 'center' }}
        >
          <thead>
            <tr style={{ background: 'var(--bg-subtle)' }}>
              <th style={{ padding: '0.625rem', border: '1px solid var(--border-subtle)', textAlign: 'left', color: 'var(--text-muted)' }}>
                Ground Truth \ Predicted
              </th>
              <th style={{ padding: '0.625rem', border: '1px solid var(--border-subtle)', color: 'var(--sev-success-fg)' }}>
                Alerted (Positive)
              </th>
              <th style={{ padding: '0.625rem', border: '1px solid var(--border-subtle)', color: 'var(--text-muted)' }}>
                Not Alerted (Negative)
              </th>
              <th style={{ padding: '0.625rem', border: '1px solid var(--border-subtle)', textAlign: 'right', color: 'var(--text-muted)' }}>
                Total
              </th>
            </tr>
          </thead>
          <tbody style={{ fontFamily: 'ui-monospace, monospace' }}>
            <tr>
              <td style={{ padding: '0.625rem', border: '1px solid var(--border-subtle)', textAlign: 'left', color: 'var(--sev-critical-fg)', fontWeight: 600, fontFamily: 'inherit' }}>
                Malicious (Actual Attack)
              </td>
              <td style={{ padding: '0.625rem', border: '1px solid var(--border-subtle)', background: 'var(--sev-success-bg)', color: 'var(--sev-success-fg)', fontWeight: 700 }}>
                TP: {confusion.tp || 0}
              </td>
              <td style={{ padding: '0.625rem', border: '1px solid var(--border-subtle)', background: 'var(--sev-critical-bg)', color: 'var(--sev-critical-fg)', fontWeight: 700 }}>
                FN: {confusion.fn || 0}
              </td>
              <td style={{ padding: '0.625rem', border: '1px solid var(--border-subtle)', textAlign: 'right', color: 'var(--text-muted)' }}>
                {(confusion.tp || 0) + (confusion.fn || 0)}
              </td>
            </tr>
            <tr>
              <td style={{ padding: '0.625rem', border: '1px solid var(--border-subtle)', textAlign: 'left', color: 'var(--sev-info-fg)', fontWeight: 600, fontFamily: 'inherit' }}>
                Benign (Normal System)
              </td>
              <td style={{ padding: '0.625rem', border: '1px solid var(--border-subtle)', background: 'var(--sev-critical-bg)', color: 'var(--sev-critical-fg)', fontWeight: 700 }}>
                FP: {confusion.fp || 0}
              </td>
              <td style={{ padding: '0.625rem', border: '1px solid var(--border-subtle)', background: 'var(--sev-success-bg)', color: 'var(--sev-success-fg)', fontWeight: 700 }}>
                TN: {confusion.tn || 0}
              </td>
              <td style={{ padding: '0.625rem', border: '1px solid var(--border-subtle)', textAlign: 'right', color: 'var(--text-muted)' }}>
                {(confusion.fp || 0) + (confusion.tn || 0)}
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      {/* 4. FP Samples Preview if any */}
      {fp_samples && fp_samples.length > 0 && (
        <div style={{
          background: 'var(--sev-critical-bg)',
          border: '1px solid var(--sev-critical-border)',
          borderRadius: '0.625rem',
          padding: '0.875rem'
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.75rem', fontWeight: 700, color: 'var(--sev-critical-fg)', marginBottom: '0.5rem' }}>
            <FiAlertTriangle size={14} />
            <span>Sample False Positives Triggered on Benign Logs ({fp_samples.length} items):</span>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.375rem', maxHeight: '160px', overflowY: 'auto' }}>
            {fp_samples.slice(0, 5).map((sample, idx) => (
              <div key={idx} style={{
                background: 'var(--code-bg)',
                border: '1px solid var(--code-border)',
                borderRadius: '0.375rem',
                padding: '0.375rem 0.625rem',
                fontSize: '0.6875rem',
                fontFamily: 'monospace',
                color: 'var(--code-fg)',
                wordBreak: 'break-all'
              }}>
                <span style={{ color: 'var(--code-key)', fontWeight: 600 }}>{sample.process}</span>: {sample.cmdline}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 5. LLM Analysis / Exclusions suggestion (if present) */}
      {llm_explanation && (
        <div style={{
          borderRadius: '0.625rem',
          border: '1px solid var(--sev-medium-border)',
          background: 'var(--sev-medium-bg)',
          padding: '1rem',
          fontSize: '0.75rem'
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontWeight: 700, color: 'var(--sev-medium-fg)', marginBottom: '0.375rem' }}>
            <FiAlertTriangle size={14} />
            <span>Agent A Tuning Advice for High False Positive Rate:</span>
          </div>
          <div style={{ color: 'var(--text-primary)', lineHeight: 1.6, whiteSpace: 'pre-wrap', fontFamily: 'inherit' }}>
            {llm_explanation}
          </div>
        </div>
      )}
    </div>
  );
}
