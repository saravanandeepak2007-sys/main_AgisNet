export type Page = 'overview' | 'messages' | 'gmail' | 'qr' | 'history' | 'settings';
export type AnalysisKind = 'sms' | 'email' | 'text';
export type RiskLevel = 'low' | 'medium' | 'high';

export interface AnalysisReason {
  code: string;
  severity: string;
  title: string;
  message: string;
  category?: string | null;
  source?: string | null;
}

export interface ProviderStatus {
  provider: string;
  verdict: string;
  detail?: string | null;
  latency_ms?: number | null;
}

export interface AnalysisResult {
  contract_version: string;
  risk_score: number;
  risk_level: string;
  confidence: number;
  confidence_level: string;
  coverage: {
    value: number;
    answered?: string[];
    failed?: Record<string, string>;
    missing?: string[];
    not_applicable?: string[];
    by_group?: Record<string, unknown>;
  };
  primary_category?: string | null;
  category_scores?: Record<string, number>;
  reasons: AnalysisReason[];
  summary: string;
  recommended_actions: string[];
  provider_statuses: ProviderStatus[];
  low_risk_assurance?: string | null;
}

export interface SavedCheck {
  id: string;
  channel: 'SMS' | 'Email' | 'QR' | 'Text';
  title: string;
  preview: string;
  checkedAt: number;
  result: AnalysisResult;
}

export interface ApiStatus {
  api_version: string;
  contract_version: string;
  providers_configured: Record<string, boolean>;
  max_message_chars: number;
}

export interface GmailConnection {
  id: string;
  account_email: string;
  status: string;
  sync_status: string;
  full_content_consent: boolean;
  cloud_analysis_consent: boolean;
  external_url_analysis_consent: boolean;
  last_synced_at?: string | null;
  watch_expiration_at?: string | null;
  last_error_code?: string | null;
}

export interface GmailMessage {
  id: string;
  sender?: string | null;
  subject?: string | null;
  received_at?: string | null;
  completeness: string;
  analysis_status: string;
  analysis_result?: AnalysisResult | null;
}

export interface GmailMessagePage {
  messages: GmailMessage[];
  next_page_token: string | null;
}
