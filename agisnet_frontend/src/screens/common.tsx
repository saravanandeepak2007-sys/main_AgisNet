import { AlertTriangle, CheckCircle2, ShieldAlert } from 'lucide-react';
import type { AnalysisResult, RiskLevel, SavedCheck } from '../types';
import { riskLevel } from '../api';

export function PageHeading({ eyebrow, title, description }: { eyebrow: string; title: string; description: string }) {
  return (
    <div className="page-heading">
      <span className="eyebrow">{eyebrow}</span>
      <h1>{title}</h1>
      <p>{description}</p>
    </div>
  );
}

const riskLabels: Record<RiskLevel, string> = {
  low: 'Low risk',
  medium: 'Medium risk',
  high: 'High risk',
};

const riskIcons = {
  low: CheckCircle2,
  medium: AlertTriangle,
  high: ShieldAlert,
};

export function RiskPill({ result }: { result: AnalysisResult }) {
  const level = riskLevel(result);
  const Icon = riskIcons[level];
  return <span className={`risk-pill risk-${level}`}><Icon size={15} />{riskLabels[level]}</span>;
}

export function ResultCard({ result, title = 'Analysis result' }: { result: AnalysisResult; title?: string }) {
  const level = riskLevel(result);
  const confidence = Number.isFinite(result.confidence) ? Math.round(result.confidence * 100) : null;
  return (
    <section className={`panel result-card result-${level}`} aria-live="polite">
      <div className="result-topline">
        <div><span className="eyebrow">{title}</span><RiskPill result={result} /></div>
        <div className="score-block"><strong>{result.risk_score}</strong><span> / 100 risk score</span></div>
      </div>
      <div className="score-track" aria-label={`Risk score ${result.risk_score} out of 100`}>
        <span style={{ width: `${Math.min(100, Math.max(0, result.risk_score))}%` }} />
      </div>
      <p className="result-summary">{result.summary}</p>
      <div className="result-meta">
        <span>Confidence <strong>{confidence === null ? 'Unknown' : `${confidence}%`}</strong></span>
        <span>Check coverage <strong>{Math.round((result.coverage?.value ?? 0) * 100)}%</strong></span>
      </div>
      {level === 'low' && (
        <p className="caution-note">A low score is not a guarantee of safety. {result.low_risk_assurance
          ? `Assurance: ${result.low_risk_assurance}.` : 'Review confidence and which checks completed.'}</p>
      )}
      {result.reasons?.length > 0 && (
        <div className="result-section">
          <h3>Why this result</h3>
          <ul className="reason-list">
            {result.reasons.map((reason, index) => (
              <li key={`${reason.code}-${index}`}><strong>{reason.title}</strong><span>{reason.message}</span></li>
            ))}
          </ul>
        </div>
      )}
      {result.recommended_actions?.length > 0 && (
        <div className="result-section">
          <h3>Recommended next steps</h3>
          <ul className="action-list">{result.recommended_actions.map((action, index) => <li key={index}>{action}</li>)}</ul>
        </div>
      )}
      {result.provider_statuses?.length > 0 && (
        <details className="provider-details">
          <summary>Check sources</summary>
          <ul>{result.provider_statuses.map((provider, index) => (
            <li key={`${provider.provider}-${index}`}>
              <span>{provider.provider.replaceAll('_', ' ')}</span>
              <strong>{formatVerdict(provider.verdict)}</strong>
            </li>
          ))}</ul>
        </details>
      )}
    </section>
  );
}

function formatVerdict(verdict: string): string {
  if (['unknown', 'error', 'timeout', 'rate_limited', 'unavailable'].includes(verdict)) return 'Could not be checked';
  if (verdict === 'not_configured') return 'Not checked';
  if (verdict === 'skipped_privacy') return 'Not checked to protect privacy';
  if (verdict === 'not_listed') return 'Not on this list';
  if (verdict === 'clean') return 'Nothing found (not a guarantee)';
  if (['listed', 'suspicious'].includes(verdict)) return verdict;
  return 'Could not be checked';
}

export function savedCheck(result: AnalysisResult, channel: SavedCheck['channel'], title: string, preview: string): SavedCheck {
  return {
    id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    channel,
    title: title.trim().slice(0, 100) || channel,
    preview: preview.trim().slice(0, 180),
    checkedAt: Date.now(),
    result,
  };
}

export function formatTime(timestamp: number): string {
  return new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(timestamp);
}
