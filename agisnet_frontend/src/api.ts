import type { AnalysisReason, AnalysisResult, ApiStatus, GmailConnection, GmailMessage, GmailMessagePage, ProviderStatus, RiskLevel } from './types';

const API_ROOT = '/api';

export class ApiError extends Error {
  readonly code: string;
  readonly requestId?: string;
  readonly status: number;

  constructor(code: string, status: number, requestId?: string) {
    super(code);
    this.name = 'ApiError';
    this.code = code;
    this.status = status;
    this.requestId = requestId;
  }
}

function assertContract(response: Response): void {
  const apiVersion = response.headers.get('x-agisnet-api-version');
  const contractVersion = response.headers.get('x-agisnet-contract-version');
  if (apiVersion !== '1' || !contractVersion || !/^1\.\d+$/.test(contractVersion)) {
    throw new ApiError(response.status >= 500 ? 'backend_unavailable' : 'incompatible_api_version',
      response.status, response.headers.get('x-request-id') ?? undefined);
  }
}

async function request(path: string, token: string, init?: RequestInit): Promise<unknown> {
  let response: Response;
  try {
    response = await fetch(`${API_ROOT}${path}`, {
      ...init,
      redirect: 'error',
      cache: 'no-store',
      headers: {
        Accept: 'application/json',
        Authorization: `Bearer ${token}`,
        ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
        ...init?.headers,
      },
    });
  } catch {
    throw new ApiError('network_error', 0);
  }

  assertContract(response);
  const body: unknown = await response.json().catch(() => null);
  if (!response.ok) {
    const errorBody = isRecord(body) && isRecord(body.error) ? body.error : undefined;
    const detail = isRecord(body) && typeof body.detail === 'string' ? body.detail : undefined;
    throw new ApiError(
      typeof errorBody?.code === 'string' ? errorBody.code : detail ?? 'http_error',
      response.status,
      typeof errorBody?.request_id === 'string' ? errorBody.request_id : response.headers.get('x-request-id') ?? undefined,
    );
  }
  if (!body || typeof body !== 'object') throw new ApiError('invalid_response', response.status);
  return body;
}

function isGmailId(value: unknown): value is string {
  return typeof value === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(value);
}

function gmailId(value: string): string {
  if (!isGmailId(value)) throw new ApiError('invalid_response', 200);
  return value;
}

function isGmailConnection(value: unknown): value is GmailConnection {
  return isRecord(value)
    && isGmailId(value.id) && typeof value.account_email === 'string'
    && (value.status === 'connected' || value.status === 'reauth_required' || value.status === 'revocation_pending')
    && typeof value.sync_status === 'string'
    && typeof value.full_content_consent === 'boolean'
    && typeof value.cloud_analysis_consent === 'boolean'
    && typeof value.external_url_analysis_consent === 'boolean'
    && (value.full_content_consent || (!value.cloud_analysis_consent && !value.external_url_analysis_consent))
    && (value.last_synced_at === undefined || value.last_synced_at === null || typeof value.last_synced_at === 'string')
    && (value.last_error_code === undefined || value.last_error_code === null || typeof value.last_error_code === 'string');
}

function isGmailMessage(value: unknown): value is GmailMessage {
  return isRecord(value) && isGmailId(value.id)
    && (value.sender === undefined || value.sender === null || typeof value.sender === 'string')
    && (value.subject === undefined || value.subject === null || typeof value.subject === 'string')
    && typeof value.completeness === 'string' && typeof value.analysis_status === 'string'
    && (value.analysis_status === 'completed'
      ? value.completeness === 'full_text' && isAnalysisResult(value.analysis_result)
      : value.analysis_result == null);
}

export async function getGmailConnections(token: string): Promise<GmailConnection[]> {
  const value = await request('/v1/email/connections', token);
  if (!isRecord(value) || !Array.isArray(value.connections) || !value.connections.every(isGmailConnection)
    || new Set(value.connections.map((row) => row.id)).size !== value.connections.length) {
    throw new ApiError('invalid_response', 200);
  }
  return value.connections;
}

export async function startGmailOAuth(token: string): Promise<string> {
  const value = await request('/v1/email/oauth/start', token, { method: 'POST', body: JSON.stringify({ consent: true }) });
  if (!isRecord(value) || typeof value.authorization_url !== 'string') throw new ApiError('invalid_response', 200);
  let url: URL;
  try { url = new URL(value.authorization_url); } catch { throw new ApiError('invalid_response', 200); }
  if (url.origin !== 'https://accounts.google.com' || url.pathname !== '/o/oauth2/v2/auth'
    || url.username || url.password || !url.search || url.hash) {
    throw new ApiError('invalid_response', 200);
  }
  return url.toString();
}

export async function getGmailMessages(token: string, connectionId: string, search = '', pageToken?: string): Promise<GmailMessagePage> {
  const query = new URLSearchParams({ limit: '50' });
  if (search) query.set('search', search);
  if (pageToken) query.set('page_token', pageToken);
  const value = await request(`/v1/email/connections/${gmailId(connectionId)}/messages?${query}`, token);
  if (!isRecord(value) || !Array.isArray(value.messages) || !value.messages.every(isGmailMessage)
    || new Set(value.messages.map((row) => row.id)).size !== value.messages.length
    || (value.next_page_token !== null && value.next_page_token !== undefined && typeof value.next_page_token !== 'string')) {
    throw new ApiError('invalid_response', 200);
  }
  return { messages: value.messages, next_page_token: typeof value.next_page_token === 'string' ? value.next_page_token : null };
}

export async function setGmailConsent(token: string, connectionId: string,
  type: 'full-content' | 'cloud-analysis' | 'external-url-analysis', enabled: boolean): Promise<GmailConnection> {
  const value = await request(`/v1/email/connections/${gmailId(connectionId)}/${type}-consent`, token, {
    method: 'PUT', body: JSON.stringify({ enabled }),
  });
  if (!isGmailConnection(value) || value.id !== connectionId) throw new ApiError('invalid_response', 200);
  return value;
}

export async function syncGmail(token: string, connectionId: string): Promise<void> {
  const value = await request(`/v1/email/connections/${gmailId(connectionId)}/sync`, token, { method: 'POST' });
  if (!isRecord(value) || typeof value.processed !== 'number' || !Number.isSafeInteger(value.processed)
    || value.processed < 0 || value.metadata_only !== value.processed) throw new ApiError('invalid_response', 200);
}

export async function analyzeGmailMessage(token: string, connectionId: string, messageId: string): Promise<GmailMessage> {
  const value = await request(`/v1/email/connections/${gmailId(connectionId)}/messages/${gmailId(messageId)}/analyze`, token, { method: 'POST' });
  if (!isGmailMessage(value) || value.id !== messageId) throw new ApiError('invalid_response', 200);
  return value;
}

export async function disconnectGmail(token: string, connectionId: string): Promise<'disconnected' | 'revocation_pending'> {
  const value = await request(`/v1/email/connections/${gmailId(connectionId)}`, token, { method: 'DELETE' });
  if (!isRecord(value) || (value.status !== 'disconnected' && value.status !== 'revocation_pending')) {
    throw new ApiError('invalid_response', 200);
  }
  return value.status;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isStringRecord(value: unknown): value is Record<string, string> {
  return isRecord(value) && Object.values(value).every((item) => typeof item === 'string');
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === 'string');
}

function isAnalysisReason(value: unknown): value is AnalysisReason {
  return isRecord(value)
    && typeof value.code === 'string'
    && typeof value.severity === 'string'
    && typeof value.title === 'string'
    && typeof value.message === 'string'
    && (value.category === undefined || value.category === null || typeof value.category === 'string')
    && (value.source === undefined || value.source === null || typeof value.source === 'string');
}

function isProviderStatus(value: unknown): value is ProviderStatus {
  return isRecord(value)
    && typeof value.provider === 'string'
    && typeof value.verdict === 'string'
    && (value.detail === undefined || value.detail === null || typeof value.detail === 'string')
    && (value.latency_ms === undefined || value.latency_ms === null || typeof value.latency_ms === 'number');
}

function isAnalysisResult(value: unknown): value is AnalysisResult {
  if (!isRecord(value) || typeof value.contract_version !== 'string' || !/^1\.\d+$/.test(value.contract_version)) return false;
  if (typeof value.risk_score !== 'number' || !Number.isInteger(value.risk_score) || value.risk_score < 0 || value.risk_score > 100) return false;
  if (typeof value.risk_level !== 'string' || typeof value.confidence_level !== 'string') return false;
  if (typeof value.confidence !== 'number' || value.confidence < 0 || value.confidence > 1) return false;
  if (!isRecord(value.coverage) || typeof value.coverage.value !== 'number'
    || value.coverage.value < 0 || value.coverage.value > 1
    || (value.coverage.answered !== undefined && !isStringArray(value.coverage.answered))
    || (value.coverage.failed !== undefined && !isStringRecord(value.coverage.failed))
    || (value.coverage.missing !== undefined && !isStringArray(value.coverage.missing))
    || (value.coverage.not_applicable !== undefined && !isStringArray(value.coverage.not_applicable))) return false;
  if (!Array.isArray(value.reasons) || !value.reasons.every(isAnalysisReason)) return false;
  if (typeof value.summary !== 'string' || !Array.isArray(value.recommended_actions)
    || !value.recommended_actions.every((item) => typeof item === 'string')) return false;
  if (value.category_scores !== undefined
    && (!isRecord(value.category_scores) || !Object.values(value.category_scores).every((score) => typeof score === 'number'))) return false;
  if (value.low_risk_assurance !== undefined && value.low_risk_assurance !== null
    && typeof value.low_risk_assurance !== 'string') return false;
  return Array.isArray(value.provider_statuses) && value.provider_statuses.every(isProviderStatus);
}

function isApiStatus(value: unknown): value is ApiStatus {
  if (!isRecord(value)) return false;
  return value.api_version === '1'
    && typeof value.contract_version === 'string'
    && /^1\.\d+$/.test(value.contract_version)
    && typeof value.max_message_chars === 'number'
    && Number.isInteger(value.max_message_chars)
    && value.max_message_chars > 0
    && isRecord(value.providers_configured)
    && Object.values(value.providers_configured).every((provider) => typeof provider === 'boolean');
}

export async function getApiStatus(token: string): Promise<ApiStatus> {
  const value = await request('/v1/status', token);
  if (!isApiStatus(value)) throw new ApiError('invalid_response', 200);
  return value;
}

export function errorMessage(error: unknown): string {
  if (!(error instanceof ApiError)) return 'The check could not be completed. No verdict is available.';
  const messages: Record<string, string> = {
    network_error: 'Could not reach the AgisNet backend. No verdict is available.',
    backend_not_configured: 'The website administrator has not configured the backend yet.',
    backend_unavailable: 'The AgisNet backend is unavailable. No verdict is available.',
    incompatible_api_version: 'This server uses an incompatible API version. Update the app before checking messages.',
    invalid_response: 'The backend returned an unreadable response. No verdict is available.',
    unauthorized: 'This access token was not accepted. Check it in Settings or request a new token.',
    rate_limited: 'Too many checks were made. Wait briefly, then try again.',
    busy: 'The backend is busy. Please wait, then try again.',
    auth_not_configured: 'The backend is not configured for access tokens yet.',
    empty_message: 'Enter some readable text before checking.',
    message_too_long: 'This text exceeds the backend limit. Shorten it before checking.',
    payload_too_large: 'This request is too large to process.',
    unsupported_media_type: 'The backend rejected the request format.',
    invalid_request: 'The backend rejected the request. Review the fields and try again.',
    internal_error: 'The backend could not complete this check. No verdict is available.',
    http_error: 'The backend could not complete this check. No verdict is available.',
    gmail_not_configured: 'Gmail is not configured on this backend. Metadata access is unavailable until the operator finishes setup.',
    gmail_body_analysis_disabled: 'The server operator has disabled Gmail body analysis. Metadata synchronization remains available.',
    gmail_full_content_consent_required: 'Enable full-content access for this Gmail account before analyzing a message.',
    gmail_connection_not_found: 'This Gmail connection is no longer available. Refresh the account list.',
    gmail_message_not_found: 'This message is no longer available. Sync metadata again.',
    gmail_consent_changed: 'Your Gmail sharing choices changed. Refresh and review them before analyzing again.',
    google_reauth_required: 'Google access expired or was revoked. Use Connect Gmail to authorize this account again.',
    gmail_api_permission_denied: 'Google denied Gmail access. Check read-only access before reconnecting.',
    google_timeout: 'Google did not respond in time. Try again later. No new verdict is available.',
  };
  const detail = messages[error.code] ?? 'The backend could not complete this check. No verdict is available.';
  return error.requestId ? `${detail} Reference: ${error.requestId}` : detail;
}

export function riskLevel(result: AnalysisResult): RiskLevel {
  if (result.risk_level === 'low') return 'low';
  if (result.risk_level === 'medium') return 'medium';
  return 'high';
}
