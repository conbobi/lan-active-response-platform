import React from 'react';

const SUSPICIOUS_TOKEN_RE =
  /(\bvssadmin\b|\breverse[\s_-]*shell\b|\/bin\/(?:ba)?sh|\bnc\b|\bncat\b|\bpython3?\b.*\bsocket\b|\bcurl\b|\bwget\b|\bchmod\b\s+\+x|\bmkfifo\b|-[ec]\s|\/dev\/tcp\/)/i;

function renderYamlLine(line) {
  const trimmed = line.trim();
  if (trimmed.startsWith('#')) {
    return <span style={{ color: 'var(--code-comment)' }}>{line}</span>;
  }
  const match = line.match(/^(\s*-?\s*)([A-Za-z0-9_.-]+)(\s*:\s*)(.*)$/);
  if (match) {
    const [, indent, key, sep, val] = match;
    const isNum = /^-?\d+(\.\d+)?$/.test(val.trim());
    const isFlag = SUSPICIOUS_TOKEN_RE.test(val);
    const valColor = isFlag
      ? 'var(--code-flag)'
      : isNum
      ? 'var(--code-number)'
      : 'var(--code-string)';
    return (
      <>
        <span>{indent}</span>
        <span style={{ color: 'var(--code-key)', fontWeight: 600 }}>{key}</span>
        <span style={{ color: 'var(--code-comment)' }}>{sep}</span>
        <span style={{ color: valColor }}>{val}</span>
      </>
    );
  }
  const listMatch = line.match(/^(\s*-\s+)(.*)$/);
  if (listMatch) {
    const [, prefix, val] = listMatch;
    const isFlag = SUSPICIOUS_TOKEN_RE.test(val);
    return (
      <>
        <span style={{ color: 'var(--code-comment)' }}>{prefix}</span>
        <span style={{ color: isFlag ? 'var(--code-flag)' : 'var(--code-string)', fontWeight: isFlag ? 600 : 400 }}>{val}</span>
      </>
    );
  }
  return line;
}

function renderJsonLine(line) {
  const match = line.match(/^(\s*)("[^"]+")(\s*:\s*)(.*)$/);
  if (match) {
    const [, indent, key, sep, val] = match;
    const trimmedVal = val.trim().replace(/,$/, '');
    const isNumOrBool = /^(-?\d+(\.\d+)?|true|false|null)$/.test(trimmedVal);
    const isFlag = SUSPICIOUS_TOKEN_RE.test(val);
    const valColor = isFlag
      ? 'var(--code-flag)'
      : isNumOrBool
      ? 'var(--code-number)'
      : 'var(--code-string)';
    return (
      <>
        <span>{indent}</span>
        <span style={{ color: 'var(--code-key)', fontWeight: 600 }}>{key}</span>
        <span style={{ color: 'var(--code-comment)' }}>{sep}</span>
        <span style={{ color: valColor }}>{val}</span>
      </>
    );
  }
  return line;
}

export default function CodeViewer({
  code = '',
  language = 'yaml',
  maxHeight,
  style = {},
}) {
  const lines = String(code ?? '').split('\n');

  return (
    <pre
      style={{
        margin: 0,
        padding: '0.9rem 1rem',
        background: 'var(--code-bg)',
        color: 'var(--code-fg)',
        border: '1px solid var(--code-border)',
        borderRadius: '0.5rem',
        fontFamily: "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
        fontSize: '0.78rem',
        lineHeight: 1.6,
        overflowX: 'auto',
        overflowY: maxHeight ? 'auto' : 'visible',
        maxHeight,
        whiteSpace: 'pre-wrap',
        wordBreak: 'break-word',
        ...style,
      }}
    >
      {lines.map((line, idx) => {
        const isHot = SUSPICIOUS_TOKEN_RE.test(line);
        const content =
          language === 'json'
            ? renderJsonLine(line)
            : language === 'yaml'
            ? renderYamlLine(line)
            : line;
        return (
          <div
            key={idx}
            style={
              isHot
                ? {
                    background: 'var(--code-highlight-bg)',
                    borderLeft: '3px solid var(--code-highlight-border)',
                    paddingLeft: '0.45rem',
                    marginLeft: '-0.45rem',
                    borderRadius: '2px',
                  }
                : undefined
            }
          >
            {content || ' '}
          </div>
        );
      })}
    </pre>
  );
}

