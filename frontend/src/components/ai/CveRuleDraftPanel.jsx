import React, { useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import toast from 'react-hot-toast';
import {
  FiCheckCircle,
  FiCpu,
  FiPlay,
  FiSend,
  FiShield,
  FiAlertCircle,
  FiExternalLink,
} from 'react-icons/fi';
import api from '../../api/api';
import { draftRuleFromCve, validateDraftRule } from '../../api/cveAgent';
import Button from '../ui/Button';
import CodeViewer from '../ui/CodeViewer';
import ValidationResultPanel from './ValidationResultPanel';

export default function CveRuleDraftPanel() {
  const location = useLocation();
  const navigate = useNavigate();
  const initialCitations = Array.isArray(location.state?.cveCitations) ? location.state.cveCitations : [];
  const initialPrompt = location.state?.seedPrompt || '';

  const [description, setDescription] = useState(initialPrompt);
  const [citations] = useState(initialCitations);
  const [draftState, setDraftState] = useState(null);
  const [stage, setStage] = useState('idle'); // idle | need_input | confirm | draft | error
  const [message, setMessage] = useState('');
  const [paraphrase, setParaphrase] = useState('');
  const [questions, setQuestions] = useState([]);
  const [draftYaml, setDraftYaml] = useState('');
  const [attachedCitations, setAttachedCitations] = useState(initialCitations);

  const [drafting, setDrafting] = useState(false);
  const [validating, setValidating] = useState(false);
  const [validationResult, setValidationResult] = useState(null);
  const [creating, setCreating] = useState(false);
  const [createdRule, setCreatedRule] = useState(null);

  // Task 5: Paraphrase -> Confirm -> Draft YAML
  const runDraftTurn = async (confirm = false) => {
    if (!confirm && !description.trim()) {
      toast.error('Vui lòng nhập mô tả hành vi cần phát hiện');
      return;
    }
    setDrafting(true);
    setValidationResult(null);
    setCreatedRule(null);
    try {
      const res = await draftRuleFromCve({
        description: confirm ? '' : description.trim(),
        state: draftState,
        confirm,
        citations: citations.length > 0 ? citations : null,
      });
      setStage(res.stage || 'error');
      setDraftState(res.intent || draftState);
      setParaphrase(res.paraphrase || '');
      setMessage(res.message || '');
      setQuestions(Array.isArray(res.questions) ? res.questions : []);
      if (res.draft_yaml) {
        setDraftYaml(res.draft_yaml);
      }
      if (Array.isArray(res.citations)) {
        setAttachedCitations(res.citations);
      }
    } catch (err) {
      const msg = err?.message || 'Không thể soạn rule nháp (kiểm tra AI_CVE_AGENT_ENABLED)';
      setStage('error');
      setMessage(msg);
      toast.error(msg);
    } finally {
      setDrafting(false);
    }
  };

  // Task 6: Validate DRAFT via Agent B (stateless, never auto-enables)
  const handleValidateDraft = async () => {
    if (!draftYaml.trim()) return;
    setValidating(true);
    try {
      const res = await validateDraftRule(draftYaml);
      setValidationResult(res);
      if (res?.passed || res?.verdict === 'PASSED') {
        toast.success('Agent B: Rule nháp ĐẠT kiểm định!');
      } else {
        toast.error(res?.reason || 'Agent B: Rule nháp chưa đạt ngưỡng kiểm định');
      }
    } catch (err) {
      toast.error(err?.message || 'Kiểm định Agent B thất bại');
    } finally {
      setValidating(false);
    }
  };

  // Task 7: Persist validated rule via /rules/assistant/create & sync to Response Policies
  const handleCreateAndSyncPolicy = async () => {
    if (!draftState) {
      toast.error('Thiếu thông tin intent để lưu rule');
      return;
    }
    setCreating(true);
    try {
      const saved = await api.post('/rules/assistant/create', {
        intent: draftState,
        description: paraphrase || description.trim(),
        model_used: true,
      });
      setCreatedRule(saved);
      toast.success(`Đã tạo rule "${saved?.rule_name || 'Sigma Rule'}" thành công!`);
    } catch (err) {
      toast.error(err?.message || 'Không thể lưu rule vào hệ thống');
    } finally {
      setCreating(false);
    }
  };

  const syncToPolicies = () => {
    const severity = draftState?.severity || createdRule?.severity || 'high';
    const minScore = severity === 'critical' ? 85 : severity === 'high' ? 70 : 50;
    navigate('/policies', {
      state: {
        fromRule: {
          rule_id: createdRule?.rule_id || createdRule?.id || null,
          name: `Phản ứng cho ${createdRule?.rule_name || paraphrase || 'Rule mới'}`,
          description: `Đồng bộ từ AI Rule Harvest (${paraphrase || description.slice(0, 120)})`,
          min_score: minScore,
          max_score: 100,
          action_type: severity === 'critical' ? 'block_ip' : 'alert',
        },
      },
    });
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
      {/* Step 1: Task 5 — Draft authoring */}
      <div className="card" style={{ padding: '1.1rem 1.25rem', display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
          <div>
            <h2 style={{ margin: 0, fontSize: '0.96rem', fontWeight: 700, color: 'var(--text-primary)', display: 'flex', alignItems: 'center', gap: '0.45rem' }}>
              <FiCpu size={16} color="var(--primary)" /> Bước 1 — Soạn Rule Nháp từ CVE / Mô tả (Draft-only)
            </h2>
            <p style={{ margin: '0.2rem 0 0', fontSize: '0.78rem', color: 'var(--text-muted)' }}>
              AI tóm tắt ý định và hỏi xác nhận trước khi xuất Sigma YAML nháp (chưa ghi vào detection_rules, chưa kích hoạt).
            </p>
          </div>
          {attachedCitations.length > 0 && (
            <span
              style={{
                fontSize: '0.73rem',
                fontWeight: 600,
                padding: '3px 9px',
                borderRadius: '999px',
                background: 'var(--sev-info-bg)',
                color: 'var(--sev-info-fg)',
                border: '1px solid var(--sev-info-border)',
              }}
            >
              Đính kèm {attachedCitations.length} trích dẫn CVE
            </span>
          )}
        </div>

        <textarea
          rows={3}
          value={description}
          onChange={(e) => setDescription(e.target.value)}
          placeholder="Ví dụ: Phát hiện mức cao trên Linux khi tiến trình web python3/nginx sinh shell sh/bash có nối lệnh..."
          style={{
            width: '100%',
            background: 'var(--bg-input)',
            color: 'var(--text-primary)',
            border: '1px solid var(--border-strong)',
            borderRadius: '10px',
            padding: '0.7rem 0.85rem',
            fontSize: '0.84rem',
            resize: 'vertical',
          }}
        />

        <div style={{ display: 'flex', gap: '0.55rem', flexWrap: 'wrap', alignItems: 'center' }}>
          <Button
            variant="primary"
            size="sm"
            disabled={drafting}
            iconLeft={<FiSend size={13} />}
            onClick={() => runDraftTurn(false)}
          >
            {drafting ? 'Đang phân tích ý định...' : 'Phân tích & diễn giải ý định'}
          </Button>
          {stage === 'confirm' && (
            <Button
              variant="success"
              size="sm"
              disabled={drafting}
              iconLeft={<FiCheckCircle size={13} />}
              onClick={() => runDraftTurn(true)}
            >
              Đúng rồi — Xuất Rule Nháp (YAML)
            </Button>
          )}
        </div>

        {message && (
          <div
            style={{
              padding: '0.75rem 0.9rem',
              borderRadius: '10px',
              background: stage === 'error' ? 'var(--sev-critical-bg)' : 'var(--bg-subtle)',
              border: `1px solid ${stage === 'error' ? 'var(--sev-critical-border)' : 'var(--border-strong)'}`,
              color: stage === 'error' ? 'var(--sev-critical-fg)' : 'var(--text-primary)',
              fontSize: '0.82rem',
              lineHeight: 1.5,
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontWeight: 600 }}>
              {stage === 'error' && <FiAlertCircle size={14} />}
              <span>{message}</span>
            </div>
            {questions.length > 0 && (
              <ul style={{ margin: '0.45rem 0 0 1.2rem', padding: 0 }}>
                {questions.map((q, idx) => (
                  <li key={idx} style={{ marginTop: '0.2rem' }}>
                    {typeof q === 'string' ? q : q?.prompt || q?.question || JSON.stringify(q)}
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
      </div>

      {/* Step 2 & 3: Task 6 (Agent B Validation) + Task 7 (Create Rule & Sync Policies) */}
      {draftYaml && (
        <div className="card" style={{ padding: '1.1rem 1.25rem', display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
            <h3 style={{ margin: 0, fontSize: '0.92rem', fontWeight: 700, color: 'var(--text-primary)' }}>
              Bước 2 &amp; 3 — Rule Nháp (Sigma YAML) → Kiểm định Agent B → Tạo Rule &amp; Đồng bộ Policies
            </h3>
            <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
              <Button
                variant="secondary"
                size="sm"
                disabled={validating}
                iconLeft={<FiPlay size={13} />}
                onClick={handleValidateDraft}
              >
                {validating ? 'Agent B đang kiểm định...' : 'Kiểm định (Agent B)'}
              </Button>
              <Button
                variant="primary"
                size="sm"
                disabled={creating}
                iconLeft={<FiShield size={13} />}
                onClick={handleCreateAndSyncPolicy}
              >
                {creating ? 'Đang lưu rule...' : 'Tạo rule'}
              </Button>
              {createdRule && (
                <Button
                  variant="success"
                  size="sm"
                  iconRight={<FiExternalLink size={13} />}
                  onClick={syncToPolicies}
                >
                  Đồng bộ Response Policies
                </Button>
              )}
            </div>
          </div>

          <CodeViewer code={draftYaml} language="yaml" />

          {validationResult && (
            <div style={{ marginTop: '0.25rem' }}>
              <ValidationResultPanel result={validationResult} />
            </div>
          )}
        </div>
      )}
    </div>
  );
}

